"use strict";

const $ = (id) => document.getElementById(id);
const dropzone = $("dropzone"), fileInput = $("file-input"), pasteArea = $("paste-area");
const runBtn = $("run-btn"), statusEl = $("intake-status"), results = $("results");

let pendingFile = null;
let lastReport = null;

fetch("/api/health").then(r => r.json())
  .then(h => {
    $("corpus-count").textContent = (h.engines.manifest.corpus_packages || 0).toLocaleString();
    $("seed-version").textContent = h.engines.manifest.seed_version;
    $("ioc-version").textContent = h.engines.gantry.ioc_version;
    if (h.corpus_stale) {
      setStatus(`Note: the offline malicious-package corpus is ${h.corpus_age_days} days old — run tools/sync_malicious.py to refresh.`);
    }
  })
  .catch(() => { $("seed-version").textContent = "unavailable"; });

/* ---------------- intake ---------------- */

function setStatus(msg, isError = false) {
  statusEl.textContent = msg;
  statusEl.classList.toggle("error", isError);
}

function acceptFile(f) {
  if (!f) return;
  pendingFile = f;
  pasteArea.value = "";
  setStatus(`Ready: ${f.name} (${(f.size / 1024).toFixed(1)} KB) — press Run audit`);
}

dropzone.addEventListener("click", () => fileInput.click());
dropzone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); }
});
fileInput.addEventListener("change", () => acceptFile(fileInput.files[0]));

["dragenter", "dragover"].forEach(ev =>
  dropzone.addEventListener(ev, (e) => { e.preventDefault(); dropzone.classList.add("dragover"); }));
["dragleave", "drop"].forEach(ev =>
  dropzone.addEventListener(ev, (e) => { e.preventDefault(); dropzone.classList.remove("dragover"); }));
dropzone.addEventListener("drop", (e) => acceptFile(e.dataTransfer.files[0]));

pasteArea.addEventListener("input", () => {
  if (pasteArea.value.trim()) { pendingFile = null; fileInput.value = ""; }
});

runBtn.addEventListener("click", runScan);

async function runScan() {
  const pasted = pasteArea.value.trim();
  if (!pendingFile && !pasted) {
    setStatus("Drop a file, a repo zip, or paste contents first.", true);
    return;
  }
  runBtn.disabled = true;
  setStatus("Auditing…");

  const form = new FormData();
  if (pendingFile) form.append("file", pendingFile);
  else form.append("text", pasted);
  form.append("online", $("online-toggle").checked);

  try {
    const resp = await fetch("/api/scan", { method: "POST", body: form });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || `Audit failed (${resp.status})`);
    lastReport = data;
    render(data);
    setStatus("");
  } catch (err) {
    setStatus(err.message, true);
  } finally {
    runBtn.disabled = false;
  }
}

/* ---------------- rendering ---------------- */

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g,
    c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function findingCard(f, i, prefix, metaRight) {
  return `
    <div class="finding sev-${esc(f.severity)}" id="${prefix}-${i}">
      <button class="finding-head" aria-expanded="false">
        <span class="sev-chip sev-${esc(f.severity)}">${esc(f.severity)}</span>
        ${f.fixture_hint ? '<span class="fixture-chip" title="This finding comes from a sample/fixture path — it may be an intentional test artifact">FIXTURE?</span>' : ""}
        <span class="finding-title">${esc(f.title)}</span>
        <span class="finding-pkg">${esc(metaRight)}</span>
        <span class="finding-caret">›</span>
      </button>
      <div class="finding-body">
        <div class="fb-detail">${f.location ? `<span class="mono-loc">${esc(f.location)}</span><br>` : ""}${esc(f.detail)}</div>
        ${f.advisory_id ? `<div class="fb-ref">Advisory: <b>${esc(f.advisory_id)}</b></div>` : ""}
        <div class="fb-block"><b>What an assessor will ask</b>${esc(f.assessor_note)}</div>
        <div class="fb-block"><b>POA&amp;M starting point</b>${esc(f.poam_seed)}</div>
        <div class="fb-controls">${f.controls.map(c => `<span class="ctl-chip">${esc(c)}</span>`).join("")}</div>
        ${f.reference ? `<div class="fb-ref"><a href="${esc(f.reference)}" target="_blank" rel="noopener noreferrer">${esc(f.reference)}</a></div>` : ""}
      </div>
    </div>`;
}

function wireExpand(container) {
  container.querySelectorAll(".finding-head").forEach(btn => {
    btn.addEventListener("click", () => {
      const open = btn.parentElement.classList.toggle("open");
      btn.setAttribute("aria-expanded", open);
    });
  });
}

function render(r) {
  const banner = $("verdict-banner");
  banner.className = "verdict-banner v-" + r.verdict.code;
  $("verdict-label").textContent = r.verdict.label;
  $("verdict-guidance").textContent = r.verdict.guidance;

  const dep = r.dependencies, pipe = r.pipeline;
  const stats = [];
  if (dep) {
    stats.push([dep.dependency_count, "dependencies scanned"]);
    stats.push([dep.findings.length, "dependency findings"]);
  }
  if (pipe) {
    stats.push([`${pipe.workflow_count} / ${pipe.job_count}`, "workflows / jobs"]);
    stats.push([pipe.findings.length, "pipeline findings"]);
  }
  stats.push([r.controls.length, "practices implicated"]);
  if (dep) stats.push([dep.osv.online ? "ONLINE + CORPUS" : "OFFLINE CORPUS", "dep advisory mode"]);
  $("statrow").innerHTML = stats.map(([v, l]) =>
    `<div class="stat"><b>${v}</b><span>${l}</span></div>`).join("");

  // dependency section
  $("dep-section").hidden = !dep;
  if (dep) {
    $("dep-sub").innerHTML =
      `<span class="v-word v-${esc(dep.verdict.code)}">${esc(dep.verdict.code)}</span> · ` +
      `${dep.findings.length} findings · ${esc(dep.ecosystems.join(" · "))} · ` +
      `${esc((dep.sources || []).join(", ") || dep.format)}`;
    const el = $("dep-findings");
    el.innerHTML = dep.findings.length
      ? dep.findings.map((f, i) => findingCard(f, i, "df",
          `${f.package}@${f.version} · ${f.ecosystem}${f.source ? " · " + f.source : ""}`)).join("")
      : `<div class="empty-findings">NO DEPENDENCY FINDINGS AGAINST THE ADVISORY CORPUS IN SCOPE</div>`;
    wireExpand(el);
  }

  // pipeline section
  $("pipe-section").hidden = !pipe;
  if (pipe) {
    $("pipe-sub").innerHTML =
      `<span class="v-word v-${esc(pipe.verdict.code)}">${esc(pipe.verdict.code)}</span> · ` +
      `${pipe.findings.length} findings · ${pipe.workflow_count} workflow${pipe.workflow_count !== 1 ? "s" : ""}`;
    const el = $("pipe-findings");
    el.innerHTML = pipe.findings.length
      ? pipe.findings.map((f, i) => findingCard(f, i, "pf", f.workflow)).join("")
      : `<div class="empty-findings">NO PIPELINE WEAKNESSES DETECTED IN THE CHECKS IN SCOPE</div>`;
    wireExpand(el);

    const inv = $("inv-table");
    if (pipe.inventory.length) {
      inv.innerHTML = `<tr><th>ACTION</th><th>REF</th><th>PIN</th><th>ORIGIN</th><th>USES</th></tr>` +
        pipe.inventory.map(row => `
          <tr class="${row.pin === 'sha' ? '' : 'inv-warn'}">
            <td>${esc(row.action)}</td><td>${esc(row.ref)}</td>
            <td class="pin-${esc(row.pin)}">${esc(row.pin).toUpperCase()}</td>
            <td>${row.first_party ? "first-party" : "third-party"}</td>
            <td>${row.count}</td>
          </tr>`).join("");
    } else {
      inv.innerHTML = `<tr><td>No actions referenced in scanned workflows.</td></tr>`;
    }
  }

  $("control-grid").innerHTML = r.controls.length
    ? r.controls.map(c => `
        <div class="control-card">
          <div class="cid">${esc(c.id)} <span class="count">${c.count} finding${c.count !== 1 ? "s" : ""}</span></div>
          <div class="cfam">${esc(c.family)} · Level ${c.level}</div>
          <div class="ctitle">${esc(c.title)}</div>
        </div>`).join("")
    : `<div class="control-card"><div class="ctitle">No practices implicated. The audit itself remains objective evidence toward RA.L2-3.11.2 and CM.L2-3.4.1.</div></div>`;

  $("forward-ref").textContent = r.forward_reference;

  $("watch-list").innerHTML = r.watch_context.map(w => `
    <div class="watch">
      <div class="w-head">${esc(w.campaign)} <span class="w-date">${esc(w.date)}</span></div>
      <p>${esc(w.summary)}</p>
      <a href="${esc(w.reference)}" target="_blank" rel="noopener noreferrer">${esc(w.reference)}</a>
    </div>`).join("");

  results.hidden = false;
  results.scrollIntoView({ behavior: "smooth", block: "start" });
}

/* ---------------- actions ---------------- */

$("export-html").addEventListener("click", async () => {
  if (!lastReport) return;
  try {
    const resp = await fetch("/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ report: lastReport }),
    });
    if (!resp.ok) throw new Error("Report generation failed");
    const blob = await resp.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `drydock-evidence-${(lastReport.scanned_at || "").slice(0, 10)}.html`;
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (err) {
    setStatus(err.message, true);
  }
});

$("export-json").addEventListener("click", () => {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `drydock-audit-${(lastReport.scanned_at || "").slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
});

$("print-report").addEventListener("click", () => window.print());

$("new-scan").addEventListener("click", () => {
  results.hidden = true;
  pendingFile = null;
  fileInput.value = "";
  pasteArea.value = "";
  lastReport = null;
  setStatus("");
  window.scrollTo({ top: 0, behavior: "smooth" });
});
