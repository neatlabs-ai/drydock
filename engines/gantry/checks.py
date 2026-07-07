"""GANTRY checks engine. Static analysis of parsed workflows: compromised
actions, pwn-request patterns, script injection, token scope, credential
hygiene, runner exposure, remote-pipe execution, and action inventory.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .parsers import Workflow, Job, Step

DATA = Path(__file__).resolve().parent / "data"
IOC = json.loads((DATA / "action_iocs.json").read_text())
CMMC = json.loads((DATA / "cmmc_map.json").read_text())

_LOCAL = DATA / "ioc_local.json"
if _LOCAL.exists():
    try:
        IOC["indicators"] += json.loads(_LOCAL.read_text()).get("indicators", [])
    except Exception:
        pass

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "": 0}

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UNTRUSTED_TRIGGERS = {"pull_request_target", "issue_comment", "issues",
                      "discussion", "discussion_comment", "workflow_run", "fork"}
FIRST_PARTY = ("actions/", "github/")

# expressions an outside contributor controls
INJECTION_CONTEXTS = [
    r"github\.event\.issue\.title", r"github\.event\.issue\.body",
    r"github\.event\.pull_request\.title", r"github\.event\.pull_request\.body",
    r"github\.event\.comment\.body", r"github\.event\.review\.body",
    r"github\.event\.review_comment\.body",
    r"github\.event\.commits\[[^\]]*\]\.message", r"github\.event\.head_commit\.message",
    r"github\.event\.head_commit\.author\.\w+", r"github\.event\.commits\[[^\]]*\]\.author\.\w+",
    r"github\.event\.pull_request\.head\.ref", r"github\.event\.pull_request\.head\.label",
    r"github\.head_ref",
    r"github\.event\.workflow_run\.head_branch", r"github\.event\.workflow_run\.head_commit\.message",
    r"github\.event\.pull_request\.user\.login", r"github\.event\.sender\.login",
]
INJECTION_RE = re.compile(
    r"\$\{\{[^}]*(" + "|".join(INJECTION_CONTEXTS) + r")[^}]*\}\}", re.I)

PIPE_EXEC_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?python3?\b"
    r"|\biex\s*\(\s*(?:new-object\s+net\.webclient|invoke-webrequest|iwr)\b", re.I)

SECRET_PATTERNS = [
    ("GitHub personal access token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("GitHub OAuth/refresh token", re.compile(r"\bgh[ours]_[A-Za-z0-9]{36}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Slack webhook", re.compile(r"hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]

CHECKOUT_HEAD_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref", re.I)


def _ioc_index():
    idx = {}
    for e in IOC["indicators"]:
        idx.setdefault(e["action"].lower(), []).append(e)
    return idx


IOC_INDEX = _ioc_index()


def _mk(ftype: str, wf: Workflow, where: str, title: str, detail: str,
        severity: str, reference: str = "", advisory_id: str = "") -> dict:
    m = CMMC["finding_map"][ftype]
    return {"type": ftype, "severity": severity, "workflow": wf.filename,
            "location": where, "title": title, "detail": detail,
            "reference": reference, "advisory_id": advisory_id,
            "controls": m["controls"], "assessor_note": m["assessor_note"],
            "poam_seed": m["poam_seed"]}


def _split_uses(uses: str):
    """'owner/repo[/path]@ref' -> (action, ref) | None for local/docker."""
    if not uses or uses.startswith(("./", "docker://")):
        return None
    if "@" not in uses:
        return uses.lower(), ""
    action, ref = uses.rsplit("@", 1)
    return action.lower(), ref.strip()


def _perm_is_writeall(p) -> bool:
    return isinstance(p, str) and p.strip().lower() == "write-all"


# ---------------------------------------------------------------- checks

def check_workflow(wf: Workflow) -> tuple[list[dict], list[dict]]:
    """Returns (findings, inventory_rows) for one workflow."""
    findings: list[dict] = []
    inventory: dict[tuple[str, str], dict] = {}
    triggers = set(wf.triggers)
    untrusted = triggers & UNTRUSTED_TRIGGERS
    raw = wf.raw

    # --- hardcoded secrets (whole file) ---
    for label, pat in SECRET_PATTERNS:
        for m in pat.finditer(raw):
            token = m.group(0)
            shown = token[:8] + "…" + token[-4:] if len(token) > 16 else token[:6] + "…"
            findings.append(_mk(
                "HARDCODED_SECRET", wf, "workflow file",
                f"{label} committed in {wf.filename}",
                f"Matched pattern: {shown}. A credential in version control is exposed to "
                "every reader and every fork, and must be treated as compromised.",
                "CRITICAL"))

    # --- unsecure commands flag ---
    if re.search(r"ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*['\"]?true", raw, re.I):
        findings.append(_mk(
            "UNSECURE_COMMANDS", wf, "workflow env",
            "ACTIONS_ALLOW_UNSECURE_COMMANDS is enabled",
            "Re-enables deprecated set-env/add-path commands removed for enabling "
            "environment-injection attacks (CVE-2020-15228).", "MEDIUM"))

    # --- workflow-level permissions ---
    if _perm_is_writeall(wf.permissions):
        findings.append(_mk(
            "EXCESSIVE_PERMISSIONS", wf, "workflow permissions",
            f"{wf.filename} grants write-all to GITHUB_TOKEN",
            "Every job in this workflow can push code, modify releases, and change "
            "repository settings. One injected step owns the repository.", "HIGH"))

    uses_third_party = False
    secrets_used = bool(re.search(r"\$\{\{\s*secrets\.", raw))

    for job in wf.jobs:
        jloc = f"job: {job.job_id}"

        if _perm_is_writeall(job.permissions):
            findings.append(_mk(
                "EXCESSIVE_PERMISSIONS", wf, jloc,
                f"Job '{job.job_id}' grants write-all to GITHUB_TOKEN",
                "This job's token can modify anything in the repository.", "HIGH"))

        # self-hosted runner exposed to untrusted triggers
        if any("self-hosted" in r for r in job.runs_on) and \
                (untrusted or "pull_request" in triggers):
            findings.append(_mk(
                "SELF_HOSTED_UNTRUSTED", wf, jloc,
                f"Self-hosted runner wired to untrusted trigger "
                f"({', '.join(sorted((untrusted | (triggers & {'pull_request'}))))})",
                "Untrusted contributions can execute arbitrary code on organizational "
                "infrastructure. Persistent runners can be backdoored across jobs.",
                "HIGH"))

        # reusable workflow call with inherited secrets
        if job.uses and job.secrets == "inherit" and untrusted:
            findings.append(_mk(
                "SECRETS_TO_UNTRUSTED", wf, jloc,
                f"Reusable workflow call inherits all secrets under untrusted trigger",
                f"'{job.uses}' receives every repository secret via secrets: inherit "
                f"while this workflow fires on {', '.join(sorted(untrusted))}.",
                "HIGH"))

        checkout_head_here = False
        for step in job.steps:
            sloc = f"{jloc} · step {step.index + 1} ({step.name})"

            # ---- action references ----
            parsed = _split_uses(step.uses)
            if parsed:
                action, ref = parsed
                first_party = action.startswith(FIRST_PARTY)
                if not first_party:
                    uses_third_party = True
                pin = "sha" if SHA_RE.match(ref or "") else \
                      ("branch" if ref in ("main", "master", "dev", "develop", "latest") or
                       (ref and not re.match(r"^v?\d", ref) and not SHA_RE.match(ref))
                       else ("tag" if ref else "none"))

                inv = inventory.setdefault((action, ref), {
                    "action": action, "ref": ref or "(none)", "pin": pin,
                    "first_party": first_party, "count": 0, "workflows": set()})
                inv["count"] += 1
                inv["workflows"].add(wf.filename)

                # compromised action IOC
                for entry in IOC_INDEX.get(action, []):
                    refs = entry["refs"]
                    if refs == "*" or ref in refs:
                        findings.append(_mk(
                            "COMPROMISED_ACTION", wf, sloc,
                            f"{step.uses} matches a documented compromise: {entry['campaign']}",
                            entry["summary"], "CRITICAL",
                            reference=entry["reference"],
                            advisory_id=f"seed:{entry['campaign']} ({entry['date']})"))

                # pinning
                if pin == "branch":
                    findings.append(_mk(
                        "UNPINNED_ACTION", wf, sloc,
                        f"{step.uses} pinned to a mutable branch",
                        "A branch reference executes whatever the branch points to at run "
                        "time - the action's author (or their attacker) controls your pipeline.",
                        "HIGH" if not first_party else "MEDIUM"))
                elif pin == "tag" and not first_party:
                    findings.append(_mk(
                        "UNPINNED_ACTION", wf, sloc,
                        f"{step.uses} pinned to a mutable tag",
                        "Tags can be rewritten - the tj-actions compromise redirected existing "
                        "version tags to a malicious commit. Pin third-party actions to a full "
                        "commit SHA.", "MEDIUM"))
                elif pin == "none":
                    findings.append(_mk(
                        "UNPINNED_ACTION", wf, sloc,
                        f"{step.uses} has no version reference",
                        "Resolves to the default branch at run time.", "HIGH"))

                # checkout of PR head
                if action == "actions/checkout":
                    ref_val = str(step.with_.get("ref", ""))
                    if CHECKOUT_HEAD_RE.search(ref_val):
                        checkout_head_here = True

            # ---- run-block analysis ----
            if step.run:
                for m in INJECTION_RE.finditer(step.run):
                    findings.append(_mk(
                        "SCRIPT_INJECTION", wf, sloc,
                        f"Attacker-controlled expression interpolated into run script",
                        f"Expression: ${{{{ {m.group(1)} }}}} — an outside contributor "
                        "controls this value; shell metacharacters in it execute on the runner.",
                        "CRITICAL" if untrusted else "HIGH"))
                if PIPE_EXEC_RE.search(step.run):
                    findings.append(_mk(
                        "REMOTE_PIPE_EXEC", wf, sloc,
                        "Remote download piped directly into a shell",
                        "The remote host controls what executes on this runner; the content "
                        "is unverified and outside the software baseline.", "MEDIUM"))

        # pwn request: untrusted privileged trigger + PR-head checkout in same workflow
        if checkout_head_here and "pull_request_target" in triggers:
            sev_detail = ("This workflow runs with the base repository's secrets and a "
                          "write-scoped token, then checks out and can execute code from "
                          "the fork that opened the PR - the 'pwn request' pattern.")
            findings.append(_mk(
                "PWN_REQUEST", wf, jloc,
                "pull_request_target checks out untrusted PR head code",
                sev_detail, "CRITICAL"))
            if secrets_used:
                findings.append(_mk(
                    "SECRETS_TO_UNTRUSTED", wf, jloc,
                    "Secrets referenced in a workflow that executes fork code",
                    "Any secret this workflow can read should be considered reachable from "
                    "an anonymous pull request.", "HIGH"))
        elif secrets_used and untrusted and not checkout_head_here:
            # secrets under untrusted trigger without the checkout combo — advisory
            pass  # covered per-job above for inherit; avoid noise otherwise

    # missing permissions block while using third-party actions
    if wf.permissions is None and uses_third_party and wf.kind == "workflow":
        findings.append(_mk(
            "EXCESSIVE_PERMISSIONS", wf, "workflow permissions",
            f"{wf.filename} sets no permissions block",
            "GITHUB_TOKEN falls back to repository defaults, which are often write-scoped. "
            "Third-party actions in this workflow inherit whatever that default grants.",
            "LOW"))

    inv_rows = []
    for (_, _), row in sorted(inventory.items()):
        row["workflows"] = sorted(row["workflows"])
        inv_rows.append(row)
    return findings, inv_rows


# ---------------------------------------------------------------- verdict + scan

def compute_verdict(findings: list[dict]) -> dict:
    n_comp = sum(1 for f in findings if f["type"] == "COMPROMISED_ACTION")
    n_cred = sum(1 for f in findings if f["type"] == "HARDCODED_SECRET")
    actionable = [f for f in findings if f["severity"] != "INFO"]
    if n_comp or n_cred:
        parts = []
        if n_comp:
            parts.append(f"{n_comp} COMPROMISED ACTION{'S' if n_comp != 1 else ''}")
        if n_cred:
            parts.append(f"{n_cred} EXPOSED CREDENTIAL{'S' if n_cred != 1 else ''}")
        return {"code": "EXPOSURE",
                "label": "PIPELINE EXPOSURE — " + " · ".join(parts),
                "guidance": "Rotate every secret reachable by the affected workflows, audit "
                            "run logs, and invoke the incident response process before "
                            "remediating the workflow files themselves."}
    if any(f["severity"] == "CRITICAL" for f in actionable):
        return {"code": "ELEVATED",
                "label": "CRITICAL PIPELINE WEAKNESS — EXPLOITABLE PATTERN PRESENT",
                "guidance": "No confirmed compromise, but at least one finding is a known, "
                            "actively exploited attack pattern. Remediate before merging "
                            "further untrusted contributions."}
    if any(f["severity"] == "HIGH" for f in actionable):
        return {"code": "ELEVATED",
                "label": "ELEVATED RISK — HIGH-SEVERITY FINDINGS REQUIRE REVIEW",
                "guidance": "High-severity items need verification or remediation on a "
                            "documented timeline."}
    if actionable:
        return {"code": "REVIEW", "label": "FINDINGS FOR REVIEW — NO CONFIRMED EXPOSURE",
                "guidance": "Address hygiene findings to strengthen configuration-management "
                            "and least-privilege evidence."}
    return {"code": "CLEAR", "label": "NO PIPELINE WEAKNESSES DETECTED IN SCANNED WORKFLOWS",
            "guidance": "Scanned workflows match current hardening guidance for the checks "
                        "in scope."}


def scan(workflows: list[Workflow]) -> dict:
    findings: list[dict] = []
    inventory: dict[tuple[str, str], dict] = {}
    total_jobs = 0
    for wf in workflows:
        f, inv = check_workflow(wf)
        findings += f
        total_jobs += len(wf.jobs)
        for row in inv:
            key = (row["action"], row["ref"])
            slot = inventory.setdefault(key, {**row, "count": 0, "workflows": []})
            slot["count"] += row["count"]
            slot["workflows"] = sorted(set(slot["workflows"]) | set(row["workflows"]))

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0),
                                 f["workflow"], f["location"]))

    control_hits: dict[str, dict] = {}
    for f in findings:
        if f["severity"] == "INFO":
            continue
        for c in f["controls"]:
            slot = control_hits.setdefault(c, {"count": 0, **CMMC["controls"][c], "id": c})
            slot["count"] += 1

    inv_rows = sorted(inventory.values(),
                      key=lambda r: (r["first_party"], r["action"]))

    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "workflow_count": len(workflows),
        "job_count": total_jobs,
        "workflows": [w.filename for w in workflows],
        "verdict": compute_verdict(findings),
        "findings": findings,
        "inventory": inv_rows,
        "controls": sorted(control_hits.values(), key=lambda c: c["id"]),
        "watch_context": IOC.get("watch_context", []),
        "forward_reference": CMMC["forward_reference"],
        "seed_meta": IOC["meta"],
    }
