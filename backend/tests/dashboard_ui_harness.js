/* SYNTHETIC UI wiring test: dependency-free Node DOM/fetch harness, no listeners. */
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const assert = require("node:assert/strict");

class Element {
  constructor(tag) { this.tagName = tag.toLowerCase(); this.children = []; this.attributes = {}; this.events = {}; this.dataset = {}; this.parentNode = null; this._text = ""; this.value = ""; this.files = []; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(c => c.textContent).join(""); }
  set innerHTML(_) { throw new Error("HTML parsing of dynamic content is prohibited"); }
  append(...items) { for (let item of items) { if (!(item instanceof Element)) { const text = new Element("text"); text.textContent = item; item = text; } if (item.parentNode) item.remove(); item.parentNode = this; this.children.push(item); if (this.tagName === "select" && this.children.length === 1) this.value = item.value; } }
  replaceChildren(...items) { this.children.forEach(c => { c.parentNode = null; }); this.children = []; this._text = ""; this.append(...items); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter(c => c !== this); this.parentNode = null; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) { return this.attributes[name] ?? null; }
  focus() { document.activeElement = this; }
  removeAttribute(name) { delete this.attributes[name]; }
  addEventListener(name, callback) { (this.events[name] ||= []).push(callback); }
  get isConnected() { return this === body || Boolean(this.parentNode && this.parentNode.isConnected); }
  all() { return this.children.flatMap(child => [child, ...child.all()]); }
  querySelectorAll(selector) { return this.all().filter(e => selector.startsWith(".") ? (e.className || "").split(" ").includes(selector.slice(1)) : e.tagName === selector); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  reportValidity() { return this.all().every(e => !e.required || (e.type === "file" ? e.files.length : e.value !== "")); }
}
const body = new Element("body"), ids = {};
const skipLink = new Element("a"); skipLink.className = "skip-link"; body.append(skipLink);
for (const name of ["main", "toast", "dataset-banner", "connection-label", "build-label", "refresh"]) { ids[name] = new Element(name === "refresh" ? "button" : "div"); body.append(ids[name]); }
const nav = new Element("nav"); body.append(nav);
for (const page of ["overview", "alerts", "cases", "hunt", "iocs", "rules", "health"]) { const a = new Element("a"); a.dataset.page = page; nav.append(a); }
const document = {title: "", createElement: tag => new Element(tag), createElementNS: (namespace, tag) => { const e = new Element(tag); e.namespaceURI = namespace; return e; }, getElementById: id => ids[id], querySelector: selector => body.querySelector(selector), querySelectorAll: selector => selector === "nav a" ? nav.children : body.querySelectorAll(selector)};
const caseId = "AEGIS-CASE-" + "a".repeat(32), runId = "b".repeat(32);
const hostile = '<img src=x onerror="globalThis.pwned=true"><script>globalThis.pwned=true</script>';
const event = {source: "windows_sysmon", record_id: 1, fingerprint: "c".repeat(64), time: "2026-12-13T00:00:00Z", hostname: "SYNTHETIC-WIN", account: "LAB\\synthetic", image: "powershell.exe", command_line: hostile, message: hostile, original: {Message: hostile}};
let alert = {id: 1, title: hostile, explanation: "SYNTHETIC static test", severity: "High", score: 70, rule_id: "WIN-PS-001", status: "open", version: 1, first_event_utc: event.time, last_event_utc: event.time, fingerprint: "d".repeat(64), evidence_count: 1, evidence: [event], details: {risk_factors: [{reason: "Synthetic factor", points: 70}], techniques: ["T1059.001"], attack_release: "SYNTHETIC test snapshot"}, history: [{version: 1, actor: "engine", changed_at_utc: event.time, to_status: "open", note: "Synthetic"}]};
let incident = {id: caseId, title: "SYNTHETIC case", owner: "student", severity: "High", priority: "P2", status: "open", version: 1, classification: "unclassified", evidence_label: "synthetic", resolution: "", alerts: [], bookmarks: [], entries: [], audit: []};
const calls = [];
const clone = value => JSON.parse(JSON.stringify(value));
async function fetchMock(raw, options) {
  const url = new URL(raw, "http://127.0.0.1:8765"), target = url.pathname, payload = options.body ? JSON.parse(options.body) : null;
  calls.push({path: target, query: Object.fromEntries(url.searchParams), options, payload});
  let data;
  if (options.method === "POST") {
    assert.equal(options.headers["X-AEGIS-CSRF"], "synthetic-csrf"); assert.equal(options.credentials, "same-origin");
    if (target === "/api/alerts/1/transition") { assert.equal(payload.expected_version, alert.version); alert.status = payload.target; alert.version++; data = alert; }
    else if (target === "/api/cases") { assert.equal(payload.evidence_label, "synthetic"); data = incident; }
    else if (target.endsWith("/update")) { assert.equal(payload.expected_version, incident.version); Object.assign(incident, payload.changes); incident.version++; data = incident; }
    else if (target.endsWith("/entry")) { assert.equal(payload.expected_version, incident.version); incident.entries.push({...payload, actor: payload.actor, at_utc: event.time}); incident.version++; data = incident; }
    else if (target.endsWith("/link-alert")) { assert.equal(payload.expected_version, incident.version); incident.alerts.push({alert: clone(alert)}); incident.version++; data = incident; }
    else if (target.endsWith("/bookmark")) { assert.equal(payload.fingerprint, event.fingerprint); assert.equal(payload.source, event.source); data = incident; }
    else if (target.endsWith("/report")) data = {report_id: "e".repeat(32), case_version: incident.version, files: {markdown: "/api/reports/" + "e".repeat(32) + "/markdown", json: "/api/reports/" + "e".repeat(32) + "/json"}};
    else if (target === "/api/iocs/import") { assert.ok(Array.isArray(payload.data)); data = {inserted: 1, duplicates: 0}; }
    else throw new Error("Unexpected mutation " + target);
  } else if (target === "/api/bootstrap") data = {csrf_token: "synthetic-csrf", dataset: {label: "SYNTHETIC"}, build: "Synthetic UI harness"};
  else if (target === "/api/dataset") data = {dataset: {label: "SYNTHETIC"}};
  else if (target === "/api/overview") data = {counts: {events: 14, windows: 5, linux: 9, alerts: 20, cases: 1, rules: 11, iocs: 2}, severity_counts: {High: 7, Critical: 5}, status_counts: {open: 20}, case_status_counts: {open: 1}, activity: [{time: event.time, source: "windows_sysmon", count: 5}], freshness: {last_source_time: event.time}, ioc_observations: {total: 7}};
  else if (target === "/api/alerts") data = {alerts: [alert], total: 1};
  else if (target === "/api/alerts/1") data = alert;
  else if (target === "/api/cases") data = {cases: [incident], total: 1};
  else if (target === "/api/cases/" + caseId) data = incident;
  else if (target.endsWith("/timeline")) data = {timeline: [{kind: "source_event", time: event.time, source: event.source}]};
  else if (target.endsWith("/related")) data = {alerts: [{id: 1, rule_id: "WIN-PS-001", score: 70, reasons: {endpoint: [event.hostname]}}]};
  else if (target === "/api/hunt") data = {events: [event], total: 1, statistics: {rows_read: 1}};
  else if (target === "/api/iocs") data = {indicators: [{id: 1, type: "ip", value: "192.0.2.10", confidence: 80, provenance: "SYNTHETIC", expires_at: null}], total: 1};
  else if (target === "/api/iocs/matches") data = {matches: [{indicator: {value: "192.0.2.10", provenance: "SYNTHETIC"}, event}], total: 1, as_of: event.time};
  else if (target === "/api/rules") data = {engine_version: "test", attack_release: "SYNTHETIC snapshot", attack: {"T1059.001": "PowerShell"}, rules: {"WIN-PS-001": {title: "Synthetic PowerShell", score: 40, kind: "single", possible_techniques: ["T1059.001"], tuning: {enabled: true, score: 40}}, "CORR-TEST": {title: "Synthetic correlation", kind: "correlation", score: 60, possible_techniques: ["T9999"], tuning: {enabled: true, score: 60}}}};
  else if (target === "/api/runs") data = {runs: [{id: runId, engine_version: "test", started_at_utc: event.time, status: "completed"}]};
  else if (target === "/api/runs/" + runId) data = {id: runId, config: {synthetic: true}, options: {}, observations: []};
  else if (target === "/api/health") data = {ok: true, stores: {events: {integrity: ["ok"], available: true, foreign_key_errors: 0}, alerts: {integrity: ["ok"], available: true, foreign_key_errors: 0}}, event_counts: {total: 14, windows: 5, linux: 9}, duplicate_alert_groups: 0, recognized_replay_observations: 20, limitations: ["Synthetic local harness"]};
  else throw new Error("Unexpected GET " + target);
  return {ok: true, status: 200, json: async () => clone(data)};
}
const location = {hash: "#overview", reload() {}};
const context = vm.createContext({document, Node: Element, location, URLSearchParams, fetch: fetchMock, FormData: class { constructor(form) { this.form = form; } entries() { return this.form.all().filter(e => e.name && e.type !== "file").map(e => [e.name, e.value]); } }, window: {addEventListener() {}}, setTimeout() {return 0;}, clearTimeout() {}, console});
const source = fs.readFileSync(path.join(__dirname, "../app/dashboard_static/app.js"), "utf8");
assert.equal(/\binnerHTML\b/.test(source), false);
vm.runInContext(source, context);
async function flush() { for (let i = 0; i < 4; i++) await new Promise(resolve => setImmediate(resolve)); }
async function navigate(hash) { location.hash = "#" + hash; await vm.runInContext("route()", context); await flush(); assert.equal(ids.main.getAttribute("aria-busy"), "false"); assert.equal(ids.main.querySelectorAll(".error").length, 0); }
function findForm(submitLabel) { return ids.main.querySelectorAll("form").find(form => form.querySelectorAll("button").some(b => b.textContent === submitLabel)); }
async function submitForm(label, input) {
  const form = findForm(label); assert.ok(form, "Missing functional form: " + label);
  for (const [name, value] of Object.entries(input)) { const field = form.all().find(e => e.name === name); assert.ok(field, "Missing field " + name); field.value = String(value); }
  assert.equal(form.reportValidity(), true, label + " must be valid");
  await form.events.submit[0]({preventDefault() {}}); await flush();
  assert.equal(form.querySelectorAll(".error").length, 0, "Form failed: " + label);
}
async function click(label) { const item = ids.main.querySelectorAll("button").find(b => b.textContent === label); assert.ok(item, label); await item.events.click[0]({currentTarget: item}); await flush(); }
(async () => {
  await flush(); assert.ok(ids.main.textContent.includes("Security events")); assert.ok(ids["dataset-banner"].textContent.includes("SYNTHETIC"));
  skipLink.events.click[0]({preventDefault() {}}); assert.equal(document.activeElement, ids.main); assert.equal(location.hash, "#overview");
  await navigate("alerts"); assert.ok(ids.main.textContent.includes(hostile));
  await navigate("alerts/1"); assert.ok(ids.main.textContent.includes("Supporting source evidence"));
  await submitForm("Save triage decision", {target: "acknowledged", actor: "synthetic-analyst", note: "Test evidence reviewed"}); assert.equal(alert.version, 2);
  await navigate("cases"); await submitForm("Create case", {title: "SYNTHETIC new", owner: "student", actor: "student"}); assert.equal(location.hash, "cases/" + caseId);
  await navigate("cases/" + caseId);
  await submitForm("Save case update", {owner: "tier-two", status: "in_progress", actor: "student", note: "Assign investigation"}); assert.equal(incident.owner, "tier-two");
  await submitForm("Append assessment", {kind: "finding", body: hostile, actor: "student", note: "Synthetic assessment"}); assert.ok(ids.main.textContent.includes(hostile));
  await submitForm("Link verified alert", {alert_id: 1, actor: "student", note: "Related evidence"}); assert.equal(incident.alerts.length, 1);
  await click("Generate verified report"); assert.ok(ids.main.querySelectorAll("a").some(a => String(a.href).endsWith("/markdown")));
  await click("Discover related alerts"); assert.ok(calls.some(c => c.path.endsWith("/related")));
  await navigate("hunt"); await submitForm("Run read-only hunt", {process: "powershell"}); assert.ok(calls.some(c => c.path === "/api/hunt" && c.query.process === "powershell"));
  await submitForm("Preserve evidence bookmark", {case_id: caseId, version: incident.version, actor: "student", note: "Verified source context"});
  await navigate("iocs");
  const importer = findForm("Validate and import local indicators"), file = importer.all().find(e => e.type === "file"); file.files = [{size: 20, text: async () => JSON.stringify([{type: "ip", value: "192.0.2.10", confidence: 80, provenance: "SYNTHETIC"}])}];
  await submitForm("Validate and import local indicators", {actor: "student"}); await submitForm("Execute local IOC matching", {min_confidence: 50});
  await navigate("rules"); await click("Inspect full execution"); assert.ok(calls.some(c => c.path === "/api/runs/" + runId));
  await navigate("health"); assert.ok(ids.main.textContent.includes("recognized" ) || ids.main.textContent.includes("Recognized"));
  assert.equal(context.pwned, undefined); assert.equal(body.all().filter(e => ["script", "img", "iframe"].includes(e.tagName)).length, 0);
  assert.ok(calls.filter(c => c.options.method === "POST").every(c => c.options.headers["X-AEGIS-CSRF"] === "synthetic-csrf"));
  console.log("PASS: seven routes, alert triage, case create/edit/link/notes/reports, evidence bookmarking, IOC import/match, execution inspection, literal XSS and CSRF wiring.");
})().catch(error => { console.error(error); process.exitCode = 1; });
