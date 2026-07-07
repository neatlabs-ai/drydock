"""GitHub Actions workflow parsing. Accepts a single workflow YAML, a
composite action.yml, or a zip archive (repo or .github/workflows folder);
normalizes into Workflow/Job/Step records for the checks engine.
"""
from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field

import yaml


class ParseError(Exception):
    pass


@dataclass
class Step:
    index: int
    name: str
    uses: str = ""          # owner/repo[/path]@ref | ./local | docker://...
    run: str = ""
    env: dict = field(default_factory=dict)
    with_: dict = field(default_factory=dict)


@dataclass
class Job:
    job_id: str
    name: str
    runs_on: list[str]
    permissions: object      # None | "write-all" | dict
    steps: list[Step]
    env: dict = field(default_factory=dict)
    uses: str = ""           # reusable workflow call
    secrets: object = None   # "inherit" | dict | None


@dataclass
class Workflow:
    filename: str
    name: str
    triggers: list[str]
    permissions: object      # None | "write-all" | dict
    env: dict = field(default_factory=dict)
    jobs: list[Job] = field(default_factory=list)
    raw: str = ""
    kind: str = "workflow"   # workflow | composite-action


def _as_dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _triggers(on) -> list[str]:
    if on is None:
        return []
    if isinstance(on, str):
        return [on]
    if isinstance(on, list):
        return [str(t) for t in on]
    if isinstance(on, dict):
        return [str(t) for t in on.keys()]
    return []


def _runs_on(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        return [str(x) for x in v]
    if isinstance(v, dict):  # runs-on: {group: ..., labels: [...]}
        labels = v.get("labels", [])
        out = [str(x) for x in (labels if isinstance(labels, list) else [labels])]
        if v.get("group"):
            out.append(f"group:{v['group']}")
        return out
    return []


def _steps(raw_steps) -> list[Step]:
    out = []
    if not isinstance(raw_steps, list):
        return out
    for i, s in enumerate(raw_steps):
        if not isinstance(s, dict):
            continue
        out.append(Step(
            index=i,
            name=str(s.get("name", "") or f"step {i + 1}"),
            uses=str(s.get("uses", "") or ""),
            run=str(s.get("run", "") or "")[:200_000],  # bound regex scan surface
            env=_as_dict(s.get("env")),
            with_=_as_dict(s.get("with")),
        ))
    return out


def parse_workflow(filename: str, text: str) -> Workflow:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ParseError(f"{filename}: YAML parse error: {e}")
    if not isinstance(data, dict):
        raise ParseError(f"{filename}: not a workflow document")

    # composite action file
    if "runs" in data and "jobs" not in data:
        runs = _as_dict(data.get("runs"))
        if runs.get("using") == "composite":
            job = Job(job_id="composite", name=str(data.get("name", "composite action")),
                      runs_on=[], permissions=None, steps=_steps(runs.get("steps")))
            return Workflow(filename=filename, name=str(data.get("name", filename)),
                            triggers=[], permissions=None, jobs=[job], raw=text,
                            kind="composite-action")
        raise ParseError(f"{filename}: action.yml is not a composite action "
                         "(docker/javascript actions have no scannable steps)")

    # YAML 1.1 quirk: bare `on:` parses as boolean True
    on = data.get("on", data.get(True))
    jobs_raw = data.get("jobs")
    if not isinstance(jobs_raw, dict):
        raise ParseError(f"{filename}: no jobs found — is this a GitHub Actions workflow?")

    jobs = []
    for job_id, j in jobs_raw.items():
        if not isinstance(j, dict):
            continue
        jobs.append(Job(
            job_id=str(job_id),
            name=str(j.get("name", "") or job_id),
            runs_on=_runs_on(j.get("runs-on")),
            permissions=j.get("permissions"),
            steps=_steps(j.get("steps")),
            env=_as_dict(j.get("env")),
            uses=str(j.get("uses", "") or ""),
            secrets=j.get("secrets"),
        ))
    return Workflow(filename=filename, name=str(data.get("name", filename)),
                    triggers=_triggers(on), permissions=data.get("permissions"),
                    env=_as_dict(data.get("env")), jobs=jobs, raw=text)


_WF_PATH = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$")


def parse_input(filename: str, payload: bytes) -> list[Workflow]:
    """Dispatch: zip archive -> every workflow inside; otherwise single YAML."""
    fn = (filename or "").lower()

    if fn.endswith(".zip") or payload[:4] == b"PK\x03\x04":
        workflows, errors = [], []
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            names = zf.namelist()
            targets = [n for n in names if _WF_PATH.search(n)]
            if not targets:  # loose zip of yml files
                targets = [n for n in names
                           if n.lower().endswith((".yml", ".yaml")) and not n.endswith("/")]
            if not targets:
                raise ParseError("Zip contains no .yml/.yaml workflow files "
                                 "(expected .github/workflows/*.yml)")
            for n in targets[:200]:
                try:
                    text = zf.read(n).decode("utf-8", errors="replace")
                    workflows.append(parse_workflow(n, text))
                except ParseError as e:
                    errors.append(str(e))
        if not workflows:
            raise ParseError("No parseable workflows in zip. " + "; ".join(errors[:3]))
        return workflows

    text = payload.decode("utf-8", errors="replace")
    return [parse_workflow(filename or "workflow.yml", text)]
