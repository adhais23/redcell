/* RedCell dashboard — plain JavaScript, no frameworks, no CDN. */
"use strict";

// Static MITRE coverage list (kept in sync with data/mitre.json).
var MITRE_TECHNIQUES = [
  { id: "T1595", name: "Active Scanning", tactic: "Reconnaissance" },
  { id: "T1595.002", name: "Vulnerability Scanning", tactic: "Reconnaissance" },
  { id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access" },
  { id: "T1059", name: "Command and Scripting Interpreter", tactic: "Execution" },
  { id: "T1078", name: "Valid Accounts", tactic: "Persistence" },
  { id: "T1068", name: "Privilege Escalation", tactic: "Privilege Escalation" },
  { id: "T1548", name: "Abuse Elevation Control Mechanism", tactic: "Privilege Escalation" },
  { id: "T1021", name: "Remote Services", tactic: "Lateral Movement" },
  { id: "T1021.004", name: "SSH", tactic: "Lateral Movement" },
  { id: "T1071", name: "Application Layer Protocol", tactic: "Command and Control" },
  { id: "T1071.001", name: "Web Protocols", tactic: "Command and Control" },
  { id: "T1105", name: "Ingress Tool Transfer", tactic: "Command and Control" }
];

function el(id) { return document.getElementById(id); }

function renderMitre() {
  var list = el("mitre-list");
  list.innerHTML = "";
  MITRE_TECHNIQUES.forEach(function (t) {
    var li = document.createElement("li");
    li.textContent = t.id + " — " + t.name + " (" + t.tactic + ")";
    list.appendChild(li);
  });
}

function renderStatus(s) {
  el("eng-name").textContent = s.name || "—";
  el("eng-targets").textContent = (s.targets || []).join(", ") || "—";
  el("eng-operator").textContent = s.operator || "—";
  el("eng-phase").textContent = s.phase || "—";
  el("eng-audit-count").textContent = String(s.audit_count != null ? s.audit_count : "—");
}

function renderAudit(records) {
  var body = el("audit-body");
  body.innerHTML = "";
  if (!records || records.length === 0) {
    var row = document.createElement("tr");
    var cell = document.createElement("td");
    cell.colSpan = 6;
    cell.textContent = "No audit records yet.";
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  records.slice().reverse().forEach(function (r) {
    var tr = document.createElement("tr");
    [r.ts || "", r.phase || "", r.actor || "", r.tool || "",
     r.exit_code != null ? String(r.exit_code) : "",
     r.approved ? "yes" : "no"].forEach(function (v) {
      var td = document.createElement("td");
      td.textContent = v;
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
}

function renderFindings(data) {
  el("findings-content").textContent =
    (data && data.content) ? data.content : "No findings report yet.";
}

function fetchJson(path) {
  return fetch(path).then(function (resp) {
    if (!resp.ok) throw new Error("HTTP " + resp.status + " for " + path);
    return resp.json();
  });
}

function refreshAll() {
  fetchJson("/api/status").then(renderStatus).catch(function (e) {
    var err = el("status-error");
    err.hidden = false;
    err.textContent = "Could not load status: " + e.message;
  });
  fetchJson("/api/audit").then(renderAudit).catch(function () {});
  fetchJson("/api/findings").then(renderFindings).catch(function () {});
}

document.addEventListener("DOMContentLoaded", function () {
  renderMitre();
  refreshAll();
  el("refresh-audit").addEventListener("click", refreshAll);
  setInterval(refreshAll, 15000);
});
