"""DRYDOCK combined evidence report: one standalone HTML covering the
dependency and pipeline sides with a unified repository verdict.
"""
from __future__ import annotations

import html

VERDICT_COLORS = {"EXPOSURE": "#A61C1C", "ELEVATED": "#D4820A",
                  "REVIEW": "#0B1E3F", "CLEAR": "#007A45"}
VERDICT_TEXT = {"EXPOSURE": "#fff", "ELEVATED": "#0B1E3F",
                "REVIEW": "#F4EFE6", "CLEAR": "#fff"}
SEV_COLORS = {"CRITICAL": "#A61C1C", "HIGH": "#D4820A", "MEDIUM": "#1E4080",
              "MODERATE": "#1E4080", "LOW": "#8a8172", "INFO": "#8a8172"}

_CSS = """
body{font-family:Georgia,'Times New Roman',serif;color:#0B1E3F;background:#fff;
     max-width:8in;margin:0 auto;padding:.6in .5in;font-size:11.5pt;line-height:1.5}
.mono{font-family:'Courier New',monospace}
header{border-bottom:3px double #0B1E3F;padding-bottom:12px;margin-bottom:18px}
.eyebrow{font-family:'Courier New',monospace;font-size:8.5pt;letter-spacing:.18em;color:#1E4080}
h1{font-size:26pt;margin:4px 0 2px;letter-spacing:-.01em}
.sub{font-size:10pt;color:#1A3060}
.meta{font-family:'Courier New',monospace;font-size:8.5pt;color:#1E4080;margin-top:8px}
.banner{padding:10px 14px;text-align:center;font-family:'Courier New',monospace;
        font-weight:bold;letter-spacing:.14em;font-size:11pt;margin:18px 0 6px;
        -webkit-print-color-adjust:exact;print-color-adjust:exact}
.guidance{font-size:10.5pt;color:#1A3060;margin-bottom:16px}
h2{font-size:15pt;border-bottom:2px solid #0B1E3F;padding-bottom:4px;margin:26px 0 4px}
h2 .engine{font-family:'Courier New',monospace;font-size:8pt;letter-spacing:.14em;
           color:#D4820A;margin-left:8px}
h3.sect{font-size:12pt;margin:16px 0 8px}
table{width:100%;border-collapse:collapse;font-size:9.5pt}
th{font-family:'Courier New',monospace;font-size:8pt;letter-spacing:.1em;text-align:left;
   border-bottom:1.5px solid #0B1E3F;padding:4px 6px}
td{border-bottom:.5px solid rgba(11,30,63,.25);padding:5px 6px;vertical-align:top}
.sev{font-family:'Courier New',monospace;font-weight:bold;font-size:8pt;
     -webkit-print-color-adjust:exact;print-color-adjust:exact}
.fdetail{margin:14px 0;padding:10px 12px;border:.75px solid rgba(11,30,63,.3);
         page-break-inside:avoid}
.fdetail h4{font-size:11pt;margin:0 0 4px}
.fdetail .tag{font-family:'Courier New',monospace;font-size:8pt;letter-spacing:.08em}
.block{background:#F4EFE6;padding:8px 10px;margin-top:8px;font-size:9.5pt;
       -webkit-print-color-adjust:exact;print-color-adjust:exact}
.block b{font-family:'Courier New',monospace;font-size:7.5pt;letter-spacing:.12em;display:block;
         color:#1E4080;margin-bottom:2px}
.ctl{font-family:'Courier New',monospace;font-size:8pt;border:.75px solid #0B1E3F;
     padding:1px 5px;margin-right:4px;display:inline-block;margin-top:4px}
.foot{margin-top:26px;padding-top:10px;border-top:1.5px solid #0B1E3F;
      font-size:8.5pt;color:#1E4080}
a{color:#1565C0;word-break:break-all}
.small{font-size:9pt;color:#1A3060}
"""


def _e(s) -> str:
    return html.escape(str(s or ""))


def _finding_detail(f: dict, loc: str) -> str:
    return f"""<div class="fdetail">
    <h4>{_e(f['title'])}</h4>
    <div class="tag" style="color:{SEV_COLORS.get(f['severity'], '#0B1E3F')}">{_e(f['severity'])}
    {'· FIXTURE-PATH SOURCE (verify intent)' if f.get('fixture_hint') else ''}
    · {_e(loc)}{('· ' + _e(f['advisory_id'])) if f.get('advisory_id') else ''}</div>
    <p class="small">{_e(f['detail'])}</p>
    <div class="block"><b>ASSESSOR PERSPECTIVE</b>{_e(f['assessor_note'])}</div>
    <div class="block"><b>POA&amp;M STARTING POINT</b>{_e(f['poam_seed'])}</div>
    <div>{''.join(f"<span class='ctl'>{_e(c)}</span>" for c in f['controls'])}</div>
    {('<p class="small">Reference: <a href="' + _e(f['reference']) + '">' + _e(f['reference']) + '</a></p>') if f.get('reference') else ''}
    </div>"""


def render_report(r: dict) -> str:
    v = r["verdict"]
    vc, vt = VERDICT_COLORS.get(v["code"], "#0B1E3F"), VERDICT_TEXT.get(v["code"], "#fff")
    dep, pipe = r.get("dependencies"), r.get("pipeline")

    meta_bits = [f"SOURCE {_e(r['source_name'])}", f"SCANNED {_e(r['scanned_at'])}",
                 f"MODE {_e(r['mode']).upper()}"]
    if dep:
        meta_bits.append(f"{dep['dependency_count']} DEPENDENCIES "
                         f"({_e(', '.join(dep['ecosystems']))})")
        meta_bits.append("ADVISORY " + ("ONLINE + CORPUS" if dep["osv"]["online"]
                                        else "OFFLINE CORPUS "
                                        f"({dep.get('corpus', {}).get('packages', 0):,} pkgs)"))
    if pipe:
        meta_bits.append(f"{pipe['workflow_count']} WORKFLOWS · {pipe['job_count']} JOBS")

    dep_html = ""
    if dep:
        rows = "".join(
            f"<tr><td class='sev' style='color:{SEV_COLORS.get(f['severity'], '#0B1E3F')}'>{_e(f['severity'])}</td>"
            f"<td class='mono'>{_e(f['package'])}@{_e(f['version'])}</td>"
            f"<td>{_e(f['type'].replace('_', ' ').title())}</td>"
            f"<td class='mono'>{_e(f.get('source', ''))}</td>"
            f"<td class='mono'>{_e(', '.join(f['controls']))}</td></tr>"
            for f in dep["findings"])
        details = "".join(_finding_detail(
            f, f"{f['ecosystem']} · {f.get('source', '')}") for f in dep["findings"])
        dep_html = f"""
<h2>Dependency Exposure <span class="engine">MANIFEST ENGINE</span></h2>
<p class="small">{_e(dep['verdict']['label'])}</p>
{'<table><tr><th>SEV</th><th>PACKAGE</th><th>FINDING</th><th>SOURCE</th><th>PRACTICES</th></tr>' + rows + '</table>' if dep['findings'] else '<p>No dependency findings. This scan is objective evidence toward RA.L2-3.11.2.</p>'}
{'<h3 class="sect">Finding Detail</h3>' + details if dep['findings'] else ''}"""

    pipe_html = ""
    if pipe:
        rows = "".join(
            f"<tr><td class='sev' style='color:{SEV_COLORS.get(f['severity'], '#0B1E3F')}'>{_e(f['severity'])}</td>"
            f"<td class='mono'>{_e(f['workflow'])}</td>"
            f"<td>{_e(f['type'].replace('_', ' ').title())}</td>"
            f"<td class='mono'>{_e(f['location'])}</td>"
            f"<td class='mono'>{_e(', '.join(f['controls']))}</td></tr>"
            for f in pipe["findings"])
        details = "".join(_finding_detail(
            f, f"{f['workflow']} · {f['location']}") for f in pipe["findings"])
        inv = "".join(
            f"<tr><td class='mono'>{_e(row['action'])}</td><td class='mono'>{_e(row['ref'])}</td>"
            f"<td class='mono'>{_e(row['pin']).upper()}</td>"
            f"<td>{'first-party' if row['first_party'] else 'third-party'}</td>"
            f"<td class='mono'>{row['count']}</td></tr>"
            for row in pipe.get("inventory", []))
        pipe_html = f"""
<h2>Pipeline Security <span class="engine">GANTRY ENGINE</span></h2>
<p class="small">{_e(pipe['verdict']['label'])}</p>
{'<table><tr><th>SEV</th><th>WORKFLOW</th><th>FINDING</th><th>LOCATION</th><th>PRACTICES</th></tr>' + rows + '</table>' if pipe['findings'] else '<p>No pipeline findings in the checks in scope.</p>'}
{'<h3 class="sect">Finding Detail</h3>' + details if pipe['findings'] else ''}
<h3 class="sect">Third-Party Action Inventory — CM.L2-3.4.1 evidence</h3>
{'<table><tr><th>ACTION</th><th>REF</th><th>PIN</th><th>ORIGIN</th><th>USES</th></tr>' + inv + '</table>' if inv else '<p>No actions referenced.</p>'}"""

    controls = "".join(
        f"<tr><td class='mono'><b>{_e(c['id'])}</b></td><td>{_e(c['family'])}</td>"
        f"<td>{_e(c['title'])}</td><td class='mono'>{c['count']}</td></tr>"
        for c in r["controls"])

    watch = "".join(
        f"<p><b>{_e(w['campaign'])}</b> <span class='mono small'>({_e(w['date'])})</span><br>"
        f"<span class='small'>{_e(w['summary'])}</span><br>"
        f"<a class='small' href='{_e(w['reference'])}'>{_e(w['reference'])}</a></p>"
        for w in r.get("watch_context", []))

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>DRYDOCK Repository Audit — {_e(r['source_name'])}</title>
<style>{_CSS}</style></head><body>
<header>
  <div class="eyebrow">FULL-HULL REPOSITORY AUDIT · OBJECTIVE EVIDENCE — RA.L2-3.11.2 / CM.L2-3.4.1</div>
  <h1>DRYDOCK Repository Audit</h1>
  <div class="sub">Security 360, LLC DBA NEATLABS™ · Powered by the MANIFEST and GANTRY engines</div>
  <div class="meta">{' · '.join(meta_bits)}</div>
</header>
<div class="banner" style="background:{vc};color:{vt}">{_e(v['label'])}</div>
<p class="guidance">{_e(v['guidance'])}</p>
{dep_html}
{pipe_html}
<h2>Practices Implicated — CMMC 2.0 Level 2 / NIST SP 800-171 r2</h2>
{'<table><tr><th>PRACTICE</th><th>FAMILY</th><th>REQUIREMENT</th><th>FINDINGS</th></tr>' + controls + '</table>' if r['controls'] else '<p>No practices implicated by findings.</p>'}
<p class="small">{_e(r['forward_reference'])}</p>
<h2>Active Campaign Context</h2>
{watch}
<div class="foot">
DRYDOCK is a screening tool that produces objective evidence for vulnerability-scanning,
configuration-management, and least-privilege practices. It is not an assessment and does not
assert compliance. Verify findings against linked references before inclusion in assessment
artifacts. Zero-Custody architecture: scanned files were parsed in memory and were not stored;
in online mode only package name/version tuples are transmitted (dependency engine only) —
the pipeline engine makes no network calls.
<br><br>Security 360, LLC DBA NEATLABS™ · Founded 2012 · Veteran-Owned Small Business
</div>
</body></html>"""
