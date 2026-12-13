"use strict";

// Local assets only. All evidence and analyst-controlled values enter the DOM
// through textContent/form values, never HTML parsing or executable attributes.
const state = {csrf: null, dataset: {}, build: {}, actor: "local-analyst", route: 0};
const main = document.getElementById("main");
const severities = ["Informational", "Low", "Medium", "High", "Critical"];
const alertStates = ["open", "acknowledged", "in_progress", "resolved", "false_positive"];
const caseStates = ["open", "in_progress", "escalated", "resolved", "closed"];
const classifications = ["unclassified", "true_positive", "false_positive", "benign_positive", "inconclusive"];
const sources = ["windows_sysmon", "linux_journal"];
const display = value => value === null || value === undefined || value === "" ? "Unknown" : String(value);
const human = value => display(value).replaceAll("_", " ");
const number = value => Number.isFinite(Number(value)) ? Number(value).toLocaleString() : "Unknown";
const time = value => value ? display(value) : "Source time unavailable";

function el(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== null && text !== undefined) item.textContent = String(text);
  if (className) item.className = className;
  return item;
}
function append(parent, ...children) { children.filter(Boolean).forEach(child => parent.append(child)); return parent; }
function button(text, callback, kind = "secondary") {
  const item = el("button", text, `button ${kind}`); item.type = "button";
  if (callback) item.addEventListener("click", callback);
  return item;
}
function badge(value) {
  const safe = String(value || "unknown");
  const allowed = [...severities.map(v => v.toLowerCase()), ...alertStates, ...caseStates];
  return el("span", human(safe), "badge " + (allowed.includes(safe.toLowerCase()) ? safe.toLowerCase() : ""));
}
function link(text, route) { const a = el("a", text); a.href = "#" + route; return a; }
function section(root, title, subtitle) {
  const head = el("div", null, "page-head"), left = el("div");
  append(left, el("span", "SECURITY WORKSPACE", "eyebrow cyan"), el("h1", title), el("p", subtitle));
  append(head, left); root.append(head); return head;
}
function card(title, subtitle) {
  const item = el("section", null, "card");
  append(item, el("h2", title), subtitle ? el("p", subtitle, "card-subtitle") : null); return item;
}
function jsonDetails(title, data) {
  const details = el("details"), pre = el("pre", JSON.stringify(data, null, 2));
  append(details, el("summary", title), pre); return details;
}
function note(parent, text, kind = "") { const p = el("p", text, "notice " + kind); parent.append(p); return p; }
function empty(parent, text = "No records match this view.") { parent.append(el("div", text, "empty")); }
function status(parent, text = "Loading verified backend data…") { const p = el("div", text, "loading"); parent.append(p); return p; }
function errorBox(parent, error) {
  const message = el("div", error.message || String(error), "error"); message.setAttribute("role", "alert");
  parent.append(message); return message;
}
function toast(text, failure = false) {
  const item = document.getElementById("toast"); item.textContent = text;
  item.className = "toast" + (failure ? " error-toast" : ""); item.hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => { item.hidden = true; }, 7000);
}
async function api(path, payload) {
  if (!path.startsWith("/api/") || path.startsWith("//")) throw new Error("Invalid local API path");
  const options = {credentials: "same-origin", headers: {"Accept": "application/json"}, cache: "no-store"};
  if (payload !== undefined) {
    options.method = "POST"; options.headers["Content-Type"] = "application/json";
    options.headers["X-AEGIS-CSRF"] = state.csrf || ""; options.body = JSON.stringify(payload);
  }
  const response = await fetch(path, options);
  const content = await response.json().catch(() => ({error: "The local backend returned an unreadable response"}));
  if (!response.ok) {
    const value = typeof content.error === "string" ? content.error : JSON.stringify(content.error || content.detail || content);
    const err = new Error(value + (response.status === 409 ? " Refresh this record before editing again." : ""));
    err.status = response.status; throw err;
  }
  if (content.dataset) updateDataset(content.dataset);
  if (payload !== undefined) {
    try { updateDataset((await api("/api/dataset")).dataset); }
    catch { updateDataset({label: "UNVERIFIED", description: "Mutation saved; dataset provenance refresh unavailable"}); }
  }
  return content;
}
function updateDataset(dataset) {
  state.dataset = dataset || {};
  const label = String(state.dataset.label || "UNVERIFIED"), banner = document.getElementById("dataset-banner");
  banner.textContent = `${label} DATASET · ${state.dataset.description || "Local configured evidence only"} · Live operational acceptance is not implied.`;
  banner.className = "dataset-banner " + (label.toLowerCase().includes("synthetic") ? "synthetic" : label.toLowerCase().includes("genuine") ? "genuine" : "");
}
function query(values) {
  const params = new URLSearchParams();
  Object.entries(values).forEach(([key, value]) => { if (value !== "" && value !== undefined && value !== null) params.set(key, String(value)); });
  return params.toString();
}
function values(form) { return Object.fromEntries(new FormData(form).entries()); }
function field(form, label, name, options = {}) {
  const wrapper = el("label", label, "field" + (options.wide ? " wide" : ""));
  let input;
  if (options.options) {
    input = document.createElement("select");
    for (const choice of options.options) {
      const value = typeof choice === "object" ? choice.value : choice;
      const option = el("option", typeof choice === "object" ? choice.label : human(choice)); option.value = value;
      input.append(option);
    }
  } else input = document.createElement(options.multiline ? "textarea" : "input");
  input.name = name;
  if (!options.options && !options.multiline) input.type = options.type || "text";
  if (options.required) input.required = true;
  if (options.value !== undefined && options.value !== null) input.value = String(options.value);
  if (options.placeholder) input.placeholder = options.placeholder;
  if (options.min !== undefined) input.min = String(options.min);
  if (options.max !== undefined) input.max = String(options.max);
  if (options.readonly) input.readOnly = true;
  append(wrapper, input, options.help ? el("span", options.help, "help") : null); form.append(wrapper); return input;
}
function formButton(form, text) {
  const row = el("div", null, "form-actions"), submit = el("button", text, "button"); submit.type = "submit";
  row.append(submit); form.append(row); return submit;
}
function submit(form, callback) {
  form.addEventListener("submit", async event => {
    event.preventDefault(); if (!form.reportValidity()) return;
    const buttons = [...form.querySelectorAll("button")]; buttons.forEach(b => { b.disabled = true; });
    const previous = form.querySelector(".error"); if (previous) previous.remove();
    try { await callback(values(form)); }
    catch (error) { errorBox(form, error); }
    finally { buttons.forEach(b => { b.disabled = false; }); }
  });
}
function actorFields(form) {
  const actor = field(form, "Analyst attribution", "actor", {value: state.actor, required: true, help: "Local audit label; this is not authenticated identity."});
  actor.addEventListener("change", () => { state.actor = actor.value; });
  field(form, "Audit note", "note", {required: true, placeholder: "Explain the decision and evidence reviewed"});
}
function editBody(data, version) { return {actor: data.actor, note: data.note, expected_version: Number(version)}; }
function table(parent, caption, columns, data, rowBuilder) {
  if (!data.length) { empty(parent); return; }
  const wrap = el("div", null, "table-wrap"), t = el("table"), head = el("thead"), row = el("tr"), body = el("tbody");
  t.append(el("caption", caption));
  columns.forEach(column => { const th = el("th", column); th.scope = "col"; row.append(th); }); head.append(row);
  for (const item of data) {
    const tr = el("tr");
    for (const value of rowBuilder(item)) { const td = el("td"); if (value instanceof Node) td.append(value); else td.textContent = display(value); tr.append(td); }
    body.append(tr);
  }
  append(t, head, body); wrap.append(t); parent.append(wrap);
}
function pagination(parent, total, offset, limit, callback, returned) {
  const footer = el("div", null, "pagination");
  const known = Number.isFinite(Number(total));
  footer.append(el("span", `${number(offset + (returned ? 1 : 0))}–${number(offset + returned)} ${known ? "of " + number(total) : "shown"}`));
  const actions = el("div");
  const previous = button("Previous", () => callback(Math.max(0, offset - limit))); previous.disabled = offset === 0;
  const next = button("Next", () => callback(offset + limit)); next.disabled = known ? offset + returned >= Number(total) : returned < limit;
  append(actions, previous, next); footer.append(actions); parent.append(footer);
}
function pairs(parent, data) {
  const list = el("dl", null, "key-values");
  Object.entries(data).forEach(([key, value]) => { append(list, el("dt", human(key)), el("dd", typeof value === "object" && value !== null ? JSON.stringify(value) : display(value))); });
  parent.append(list);
}
function chart(parent, data, label) {
  const rows = Object.entries(data || {});
  if (!rows.length) { empty(parent, "No distribution is available for this dataset."); return; }
  const max = Math.max(1, ...rows.map(([, value]) => Number(value) || 0));
  for (const [key, raw] of rows) {
    const count = Number(raw) || 0, row = el("div", null, "bar-row");
    row.append(el("span", human(key)));
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.setAttribute("viewBox", "0 0 100 10"); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("role", "img"); svg.setAttribute("aria-label", `${label}: ${human(key)} ${count}`);
    for (const [width, klass] of [[100, "bar-track"], [Math.max(0, Math.min(100, count / max * 100)), "bar-fill " + key.toLowerCase()]]) {
      const rect = document.createElementNS(svg.namespaceURI, "rect"); rect.setAttribute("x", "0"); rect.setAttribute("y", "0"); rect.setAttribute("width", String(width)); rect.setAttribute("height", "10"); rect.setAttribute("rx", "3"); rect.setAttribute("class", klass); svg.append(rect);
    }
    append(row, svg, el("span", number(count), "bar-count")); parent.append(row);
  }
}
function metrics(parent, entries) {
  const row = el("div", null, "cards metrics");
  entries.forEach(([label, value, foot]) => { const item = el("section", null, "card metric"); append(item, el("div", label, "metric-label"), el("div", number(value), "metric-value"), el("div", foot || "Configured local dataset", "metric-foot")); row.append(item); });
  parent.append(row);
}
function normalizeCounts(data) {
  const c = data.counts || data;
  return {events: c.events ?? c.total_events ?? c.total_security_events, windows: c.windows ?? c.windows_events, linux: c.linux ?? c.linux_events,
    alerts: c.alerts ?? c.total_alerts, cases: c.cases ?? c.total_cases, rules: c.rules ?? c.rule_count, iocs: c.iocs ?? c.indicators ?? c.ioc_count};
}
function timelineView(parent, items, max = 100) {
  if (!items.length) { empty(parent, "No timestamped activity or analyst actions yet."); return; }
  const list = el("ol", null, "timeline-list");
  items.slice(0, max).forEach(item => {
    const row = el("li"); append(row, el("time", time(item.time || item.timestamp_utc || item.at_utc)),
      el("strong", human(item.kind || item.source || item.action || "activity")),
      el("p", item.title || item.note || item.message || item.rule_id || (item.count !== undefined ? `${number(item.count)} events` : item.time_basis || "Source record")),
      jsonDetails("Inspect activity data", item)); list.append(row);
  }); parent.append(list);
  if (items.length > max) parent.append(el("p", `Showing ${max} of ${items.length} entries. Full data remains available through the backend.`, "muted"));
}

async function overview(root) {
  section(root, "SOC Overview", "A single view of the configured local evidence, alert and case stores. Counts reflect actual backend records.");
  const wait = status(root), data = await api("/api/overview"); wait.remove();
  const c = normalizeCounts(data);
  metrics(root, [["Security events", c.events, `${number(c.windows)} Windows · ${number(c.linux)} Linux`], ["Alerts", c.alerts, "Initial findings and correlations"], ["Incident cases", c.cases, "Independent analyst investigations"], ["Detection rules", c.rules, "Implemented rule catalogue"], ["IOC indicators", c.iocs, "Local provenance catalogue"]]);
  const grid = el("div", null, "grid-two"), severity = card("Alert severity", "Explainable prioritization, not confirmed incident ratings"), source = card("Event sources", "Preserved Windows and Linux evidence");
  chart(severity, data.severity_counts || data.alert_severity || data.alert_severities, "Alert severity"); chart(source, {Windows: c.windows, Linux: c.linux}, "Source distribution"); append(grid, severity, source); root.append(grid);
  const grid2 = el("div", null, "grid-two"), states = card("Alert workflow", "Lifecycle state is independent of case classification"), cases = card("Case workflow", "Versioned investigations with analyst ownership");
  chart(states, data.status_counts || data.alert_status || data.alert_statuses, "Alert status"); chart(cases, data.case_status_counts || data.case_status || data.case_statuses, "Case status"); append(grid2, states, cases); root.append(grid2);
  const activity = card("Security activity timeline", "Source timestamps remain distinct from detection and analyst action time");
  timelineView(activity, data.activity || data.timeline || [], 18); root.append(activity);
  const context = el("div", null, "grid-two section-gap"), fresh = card("Data freshness", "Refresh reads local state; no background collection is started"), ioc = card("IOC observations", "Local sightings are not proof of network contact or compromise");
  pairs(fresh, data.freshness || {status: "See System Health for source availability"}); pairs(ioc, data.ioc_observations || {status: "Open IOC Intelligence to execute a local match"}); append(context, fresh, ioc); root.append(context);
}

async function alertsPage(root) {
  section(root, "Alert Management", "Search preserved findings, inspect source evidence and record explicit, version-checked triage decisions.");
  const panel = card("Alert queue", "Filters are validated and bound by the local backend."), form = el("form", null, "filters"), results = el("div");
  field(form, "Severity", "severity", {options: [{value: "", label: "All severities"}, ...severities]});
  field(form, "Status", "status", {options: [{value: "", label: "All states"}, ...alertStates]});
  field(form, "Rule ID", "rule_id", {placeholder: "WIN-PS-001"}); field(form, "Endpoint hostname", "hostname"); field(form, "Account", "account");
  field(form, "Risk minimum", "min_score", {type: "number", min: 0, max: 100}); field(form, "Risk maximum", "max_score", {type: "number", min: 0, max: 100}); field(form, "Literal search", "query");
  formButton(form, "Search alerts"); append(panel, form, results); root.append(panel);
  async function load(offset = 0) {
    results.replaceChildren(); const wait = status(results);
    try {
      const data = await api("/api/alerts?" + query({...values(form), limit: 20, offset})); wait.remove();
      const rows = data.alerts || [];
      table(results, "Filtered local alert records", ["Alert", "Severity / risk", "Rule", "State", "Source activity", "Evidence"], rows,
        a => [link(`#${a.id} · ${a.title}`, `alerts/${a.id}`), append(el("div"), badge(a.severity), el("div", `${a.score}/100`, "rule-score")), a.rule_id, badge(a.status), time(a.last_event_utc), a.evidence_count]);
      pagination(results, data.total, offset, 20, load, rows.length);
    } catch (error) { wait.remove(); errorBox(results, error); }
  }
  submit(form, () => load()); await load();
}
function evidenceTable(parent, evidence, bookmark = false) {
  table(parent, "Original source event references", ["Source / row", "UTC time", "Endpoint / account", "Process or command", "Inspect"], evidence, event => {
    const commands = el("div"); append(commands, el("div", event.image || event.service || "Journal record", "cell-title"), el("div", event.command_line || event.message || "No scalar message", "mono"));
    const details = jsonDetails("Original JSON and fingerprint", event);
    if (bookmark) details.append(bookmarkForm(event));
    return [`${event.source} · #${event.record_id}`, time(event.time), `${display(event.hostname)} / ${display(event.account)}`, commands, details];
  });
}
function bookmarkForm(event) {
  const container = el("div", null, "card"), form = el("form", null, "form-grid"); container.append(el("h3", "Bookmark in a case"));
  field(form, "Case ID", "case_id", {required: true, placeholder: "AEGIS-CASE-…"});
  field(form, "Current case version", "version", {type: "number", min: 1, required: true}); actorFields(form); formButton(form, "Preserve evidence bookmark");
  submit(form, async data => {
    await api(`/api/cases/${encodeURIComponent(data.case_id)}/bookmark`, {source: event.source, fingerprint: event.fingerprint, ...editBody(data, data.version)});
    toast("Verified source evidence bookmarked. Refresh the case for its new version.");
  }); container.append(form); return container;
}
async function alertDetail(root, id) {
  section(root, `Alert #${id}`, "Review observed behavior separately from intent and command success."); root.append(link("← Back to alert queue", "alerts"));
  const wait = status(root), data = await api(`/api/alerts/${encodeURIComponent(id)}`); wait.remove();
  const top = el("div", null, "grid-two section-gap"), summary = card(data.title, (data.details || {}).explanation), risk = card("Explainable risk", "Score factors and supported ATT&CK behaviors");
  append(summary, badge(data.severity), el("p", `Risk ${data.score}/100 · ${human(data.status)} · version ${data.version}`));
  pairs(summary, {rule: data.rule_id, source_time_start: data.first_event_utc, source_time_end: data.last_event_utc, finding_fingerprint: data.fingerprint});
  const details = data.details || {};
  table(risk, "Named risk factors", ["Factor", "Points"], details.risk_factors || [], item => [item.reason, item.points]);
  const techniques = el("div", null, "pill-list section-gap"); (details.techniques || []).forEach(t => techniques.append(el("span", t, "badge"))); risk.append(techniques);
  risk.append(el("p", details.attack_release || "See versioned rule catalogue", "muted")); append(top, summary, risk); root.append(top);
  const evidence = card("Supporting source evidence", "Original event stores are read-only. Snapshots retain their source fingerprints."); evidenceTable(evidence, data.evidence || [], true); root.append(evidence);
  const history = card("Lifecycle history", "Duplicate detections never erase analyst decisions.");
  table(history, "Alert audit history", ["Version", "UTC action time", "Actor", "Transition", "Note"], data.history || [], item => [item.version, item.changed_at_utc, item.actor, `${human(item.from_status || "new")} → ${human(item.to_status)}`, item.note]); root.append(append(el("div", null, "section-gap"), history));
  const change = card("Record a triage decision", `This edit must match displayed version ${data.version}. Refresh after another analyst changes the record.`), form = el("form", null, "form-grid");
  const allowed = {open: ["acknowledged", "in_progress", "resolved", "false_positive"], acknowledged: ["in_progress", "resolved", "false_positive"], in_progress: ["resolved", "false_positive"], resolved: ["open"], false_positive: ["open"]};
  field(form, "New lifecycle state", "target", {options: allowed[data.status] || alertStates, required: true}); actorFields(form); formButton(form, "Save triage decision");
  submit(form, async value => { await api(`/api/alerts/${id}/transition`, {target: value.target, ...editBody(value, data.version)}); toast("Alert decision saved with audit history."); await route(); });
  change.append(form); root.append(append(el("div", null, "section-gap"), change));
}

async function casesPage(root) {
  section(root, "Incident Investigation", "Independent, versioned cases preserve evidence snapshots, analyst assessments and resolution history.");
  const create = card("Create an investigation", "Choose the evidence origin deliberately. Synthetic markers remain visible in reports."), form = el("form", null, "form-grid");
  field(form, "Case title", "title", {required: true, wide: true}); field(form, "Analyst owner", "owner", {required: true, value: state.actor}); field(form, "Creating analyst", "actor", {required: true, value: state.actor});
  field(form, "Severity", "severity", {options: severities, value: "Medium"}); field(form, "Priority", "priority", {options: ["P1", "P2", "P3", "P4"], value: "P3"});
  field(form, "Evidence origin declaration", "evidence_label", {options: ["unverified", "synthetic", "genuine"], value: String(state.dataset.label || "").toLowerCase().includes("synthetic") ? "synthetic" : "unverified"});
  formButton(form, "Create case"); submit(form, async data => { const created = await api("/api/cases", data); toast("Investigation created."); location.hash = "cases/" + created.id; }); create.append(form); root.append(create);
  const queue = card("Case register", "Case closure does not automatically change linked alert lifecycle."), filters = el("form", null, "filters"), results = el("div");
  field(filters, "Status", "status", {options: [{value: "", label: "All states"}, ...caseStates]}); field(filters, "Owner", "owner");
  field(filters, "Severity", "severity", {options: [{value: "", label: "All severities"}, ...severities]}); field(filters, "Classification", "classification", {options: [{value: "", label: "All classifications"}, ...classifications]}); formButton(filters, "Search cases"); append(queue, filters, results); root.append(append(el("div", null, "section-gap"), queue));
  async function load(offset = 0) {
    results.replaceChildren(); const wait = status(results);
    try { const data = await api("/api/cases?" + query({...values(filters), limit: 20, offset})); wait.remove(); const rows = data.cases || [];
      table(results, "Versioned case register", ["Case", "Severity / priority", "Owner", "Status", "Classification", "Version"], rows, c => [link(c.title, "cases/" + encodeURIComponent(c.id)), append(el("div"), badge(c.severity), el("div", c.priority)), c.owner, badge(c.status), human(c.classification), c.version]);
      pagination(results, data.total, offset, 20, load, rows.length);
    } catch (error) { wait.remove(); errorBox(results, error); }
  }
  submit(filters, () => load()); await load();
}
async function caseDetail(root, id) {
  section(root, "Investigation workspace", "Observed evidence remains separate from analyst hypotheses, findings and recommendations."); root.append(link("← Back to case register", "cases"));
  const wait = status(root), data = await api(`/api/cases/${encodeURIComponent(id)}`); wait.remove();
  const summary = card(data.title, data.id); append(summary, badge(data.severity), el("span", " " + data.priority + " · " + human(data.status) + " · version " + data.version));
  pairs(summary, {owner: data.owner, classification: human(data.classification), evidence_label: data.evidence_label, resolution: data.resolution, updated_utc: data.updated_at_utc}); root.append(append(el("div", null, "section-gap"), summary));
  if (data.status === "closed") note(root, "This case is closed. Reopen explicitly through a version-checked update before adding evidence or entries.", "warning");
  const grid = el("div", null, "grid-two section-gap"), update = card("Manage case", "Resolution requires a finding, classification and resolution text."), form = el("form", null, "form-grid");
  field(form, "Case title", "title", {value: data.title, required: true, wide: true});
  field(form, "Owner", "owner", {value: data.owner, required: true}); field(form, "Priority", "priority", {options: ["P1", "P2", "P3", "P4"], value: data.priority});
  field(form, "Severity", "severity", {options: severities, value: data.severity}); field(form, "Status", "status", {options: caseStates, value: data.status});
  field(form, "Classification", "classification", {options: classifications, value: data.classification}); field(form, "Resolution", "resolution", {multiline: true, value: data.resolution, wide: true}); actorFields(form); formButton(form, "Save case update");
  submit(form, async value => { const {actor, note, ...changes} = value; await api(`/api/cases/${encodeURIComponent(id)}/update`, {changes, actor, note, expected_version: data.version}); toast("Case update recorded."); await route(); }); update.append(form);
  const add = card("Record analyst assessment", "Corrections are new entries; evidence and prior notes are not erased."), entry = el("form", null, "form-grid");
  field(entry, "Entry kind", "kind", {options: ["note", "summary", "hypothesis", "finding", "recommendation"]}); field(entry, "Analyst text", "body", {multiline: true, wide: true, required: true}); actorFields(entry); formButton(entry, "Append assessment");
  submit(entry, async value => { await api(`/api/cases/${encodeURIComponent(id)}/entry`, {kind: value.kind, body: value.body, ...editBody(value, data.version)}); toast("Assessment appended."); await route(); }); add.append(entry); append(grid, update, add); root.append(grid);
  const links = card("Linked alerts", "Snapshots describe the alert state at linking, with its original evidence."), linkForm = el("form", null, "form-grid");
  field(linkForm, "Alert ID to link", "alert_id", {type: "number", min: 1, required: true}); actorFields(linkForm); formButton(linkForm, "Link verified alert");
  submit(linkForm, async value => { await api(`/api/cases/${encodeURIComponent(id)}/link-alert`, {alert_id: Number(value.alert_id), ...editBody(value, data.version)}); toast("Alert linked or recognized as already linked."); await route(); });
  table(links, "Archived alert references", ["Alert", "Rule", "Risk", "Fingerprint"], data.alerts || [], item => [link(`#${item.alert.id} ${item.alert.title}`, "alerts/" + item.alert.id), item.alert.rule_id, `${item.alert.score}/100`, el("span", item.alert.fingerprint, "mono")]); links.append(linkForm); root.append(links);
  const book = card("Evidence bookmarks", "Bookmark source records from Threat Hunting or an alert's evidence inspector."); evidenceTable(book, (data.bookmarks || []).map(item => item.event)); root.append(append(el("div", null, "section-gap"), book));
  const entries = card("Analyst entries", "Human assessments are distinguished from original source observations.");
  table(entries, "Append-only analyst entries", ["Kind", "Analyst", "Recorded UTC", "Assessment"], data.entries || [], item => [human(item.kind), item.actor, item.at_utc, item.body]); root.append(append(el("div", null, "section-gap"), entries));
  const timeline = card("Investigation chronology", "Source activity, alert actions and case actions retain explicit time bases."), timelineState = status(timeline); root.append(append(el("div", null, "section-gap"), timeline));
  try { const result = await api(`/api/cases/${encodeURIComponent(id)}/timeline`); timelineState.remove(); timelineView(timeline, result.timeline || [], 100); }
  catch (error) { timelineState.remove(); errorBox(timeline, error); }
  const related = card("Related alert leads", "Shared entities do not establish causality, actor identity or compromise.");
  const relatedResults = el("div"); related.append(button("Discover related alerts", async () => { relatedResults.replaceChildren(); const wait = status(relatedResults); try { const result = await api(`/api/cases/${encodeURIComponent(id)}/related`); wait.remove(); table(relatedResults, "Related candidates", ["Alert", "Rule", "Risk", "Shared entities"], result.alerts || [], item => [link("#" + item.id, "alerts/" + item.id), item.rule_id, item.score, JSON.stringify(item.reasons)]); } catch (error) { wait.remove(); errorBox(relatedResults, error); } })); related.append(relatedResults); root.append(append(el("div", null, "section-gap"), related));
  const reports = card("Investigation report", "Generate private Markdown and JSON artifacts. Review/redact before sharing."), downloads = el("div", null, "form-actions");
  reports.append(button("Generate verified report", async event => {
    const b = event.currentTarget; b.disabled = true; downloads.replaceChildren();
    try { const report = await api(`/api/cases/${encodeURIComponent(id)}/report`, {});
      for (const [kind, path] of Object.entries(report.files || {})) {
        if (!/^\/api\/reports\/[a-fA-F0-9-]+\/(?:markdown|json)$/.test(path)) throw new Error("Invalid report download reference");
        const a = el("a", "Download " + human(kind), "button secondary button-link"); a.href = path; a.download = ""; downloads.append(a);
      } downloads.append(el("span", "Case version " + display(report.case_version), "muted")); toast(`Report generated from case version ${display(report.case_version)}. Source evidence remains unchanged.`);
    } catch (error) { errorBox(downloads, error); } finally { b.disabled = false; }
  }, "")); reports.append(downloads); root.append(append(el("div", null, "section-gap"), reports));
  root.append(jsonDetails("Versioned case audit and integrity chain", data.audit || []));
}

async function huntPage(root) {
  section(root, "Threat Hunting", "Literal filters over verified Windows/Linux evidence. This interface cannot modify source events.");
  const panel = card("Search source evidence", "Time ranges are [since, until). Hashes are attributed file-hash text; source fingerprints are separate."), form = el("form", null, "filters"), results = el("div");
  field(form, "Source", "source", {options: [{value: "", label: "Windows and Linux"}, ...sources]}); field(form, "Endpoint", "endpoint"); field(form, "Account", "account"); field(form, "Source / observed IP", "ip");
  field(form, "Process", "process"); field(form, "Literal command text", "command_line"); field(form, "File hash", "hash"); field(form, "Source fingerprint", "fingerprint");
  field(form, "Since (ISO UTC / offset)", "since", {placeholder: "2026-12-13T00:00:00Z"}); field(form, "Until (exclusive)", "until", {placeholder: "2026-12-14T00:00:00Z"});
  field(form, "Event type", "event_type", {options: [{value: "", label: "All event types"}, "process_creation", "auth_failure", "auth_success", "sudo_command", "journal_record"]});
  formButton(form, "Run read-only hunt"); append(panel, form, results); root.append(panel);
  async function load(offset = 0) {
    results.replaceChildren(); const wait = status(results, "Reading a bounded source snapshot…");
    try { const data = await api("/api/hunt?" + query({...values(form), limit: 20, offset})); wait.remove();
      const records = data.events || []; evidenceTable(results, records, true); pagination(results, data.total, offset, 20, load, records.length);
      results.append(jsonDetails("Source quality and scan statistics", data.statistics || {}));
    } catch (error) { wait.remove(); errorBox(results, error); }
  }
  submit(form, () => load()); await load();
}

async function iocPage(root) {
  section(root, "IOC Intelligence", "Local indicators with explicit provenance, confidence and expiry. No DNS lookup, reputation API or external transmission.");
  const importPanel = card("Import a local indicator file", "JSON array or version-1 envelope. Identical records deduplicate; conflicting provenance is rejected."), form = el("form", null, "form-grid");
  const file = field(form, "Local JSON file", "file", {type: "file", required: true, wide: true}); file.accept = ".json,application/json";
  field(form, "Importing analyst", "actor", {required: true, value: state.actor}); formButton(form, "Validate and import local indicators");
  submit(form, async value => { if (!file.files[0]) throw new Error("Choose a JSON file"); if (file.files[0].size > 1024 * 1024) throw new Error("Use a JSON file smaller than 1 MiB"); const data = JSON.parse(await file.files[0].text()); const result = await api("/api/iocs/import", {data, actor: value.actor}); toast(`IOC import: ${number(result.inserted)} inserted, ${number(result.duplicates)} duplicates.`); await inventoryLoad(); }); importPanel.append(form); root.append(importPanel);
  const inventory = card("Indicator catalogue", "Inventory can include expired entries; local matching uses active indicators at its analysis time."), filters = el("form", null, "filters"), resultArea = el("div");
  field(filters, "Indicator type", "kind", {options: [{value: "", label: "All types"}, "ip", "domain", "hash"]}); field(filters, "Exact normalized value", "value"); field(filters, "Minimum confidence", "min_confidence", {type: "number", min: 0, max: 100, value: 0}); field(filters, "Active at (optional ISO)", "active_at"); formButton(filters, "Search indicators"); append(inventory, filters, resultArea); root.append(append(el("div", null, "section-gap"), inventory));
  async function inventoryLoad(offset = 0) {
    resultArea.replaceChildren(); const wait = status(resultArea);
    try { const data = await api("/api/iocs?" + query({...values(filters), limit: 20, offset})); wait.remove(); const rows = data.indicators || [];
      table(resultArea, "Local indicator provenance", ["ID / type", "Value", "Confidence", "Provenance", "Expiry UTC"], rows, i => [`#${i.id} · ${i.type}`, el("span", i.value, "mono"), `${i.confidence}/100`, i.provenance, i.expires_at || "No declared expiry"]); pagination(resultArea, data.total, offset, 20, inventoryLoad, rows.length);
    } catch (error) { wait.remove(); errorBox(resultArea, error); }
  }
  submit(filters, () => inventoryLoad());
  const matcher = card("Match local observations", "A sighting is not proof of network contact or compromise. Source evidence remains read-only."), matchForm = el("form", null, "form-grid"), matches = el("div");
  field(matchForm, "Analysis as-of (optional ISO)", "as_of", {placeholder: "Defaults to current analysis time"}); field(matchForm, "Minimum confidence", "min_confidence", {type: "number", min: 0, max: 100, value: 0}); formButton(matchForm, "Execute local IOC matching");
  async function matchLoad(offset = 0) {
    matches.replaceChildren(); const wait = status(matches, "Matching local text/address/hash observations…");
    try { const data = await api("/api/iocs/matches?" + query({...values(matchForm), limit: 20, offset})); wait.remove(); const rows = data.matches || [];
      table(matches, "Exact indicator observations", ["Indicator", "Provenance", "Source / UTC", "Endpoint", "Evidence"], rows, item => [item.indicator.value, item.indicator.provenance, `${item.event.source} · ${time(item.event.time)}`, item.event.hostname, append(el("div"), jsonDetails("Observation and original event", item), bookmarkForm(item.event))]); pagination(matches, data.total, offset, 20, matchLoad, rows.length);
      matches.append(el("p", "Analysis as-of: " + display(data.as_of), "muted"));
    } catch (error) { wait.remove(); errorBox(matches, error); }
  }
  submit(matchForm, () => matchLoad()); append(matcher, matchForm, matches); root.append(append(el("div", null, "section-gap"), matcher)); await inventoryLoad();
}

async function rulesPage(root) {
  section(root, "Detection Rules & MITRE ATT&CK", "Implemented behavior coverage, effective local tuning and execution history. Technique associations do not prove intrusion.");
  const wait = status(root), [data, history] = await Promise.all([api("/api/rules"), api("/api/runs")]); wait.remove();
  const rules = Object.entries(data.rules || {}).map(([id, spec]) => ({id, ...spec})), coverage = {};
  rules.filter(rule => rule.kind !== "correlation").forEach(rule => (rule.possible_techniques || []).forEach(id => { (coverage[id] ||= []).push(rule.id); }));
  metrics(root, [["Implemented rules", rules.length, `Engine ${display(data.engine_version)}`], ["Base / sequence", rules.filter(r => r.kind !== "correlation").length], ["Correlation rules", rules.filter(r => r.kind === "correlation").length], ["Mapped techniques", Object.keys(coverage).length, data.attack_release]]);
  const mapped = card("Implemented ATT&CK coverage", "Based on actual base/sequence rule metadata, not every observed technique or inherited correlation mapping."), grid = el("div", null, "coverage");
  Object.entries(coverage).sort().forEach(([id, ids]) => { const item = el("div", null, "coverage-item"); append(item, el("strong", id), el("span", (data.attack || {})[id] || "Versioned behavior mapping"), el("small", ids.join(" · "))); grid.append(item); }); mapped.append(grid); root.append(mapped);
  const catalogue = card("Rule catalogue and effective configuration", "Rule controls are read-only in this console; review configuration changes through the existing engineering workflow.");
  table(catalogue, "Implemented detector metadata", ["Rule / description", "Kind / state", "Base risk", "Threshold / window", "Technique mappings"], rules, rule => {
    const tuning = rule.tuning || {}, base = tuning.score ?? rule.score;
    const level = Number(base) >= 85 ? "Critical" : Number(base) >= 60 ? "High" : Number(base) >= 30 ? "Medium" : Number(base) >= 10 ? "Low" : "Informational";
    return [append(el("div"), el("strong", rule.id), el("div", rule.title), jsonDetails("Rule configuration", rule)), `${human(rule.kind)} · ${tuning.enabled === false ? "Disabled" : "Enabled"}`, append(el("div"), badge(level), el("div", `${base}/100 base`)), `${display(tuning.threshold ?? rule.threshold)} records · ${display(tuning.window_seconds ?? rule.window_seconds)}s`, (rule.possible_techniques || []).join(", ") || "No automatic technique claim"];
  }); root.append(append(el("div", null, "section-gap"), catalogue));
  const runs = card("Detection execution history", "Config digests and source-time options preserve the context of each scan.");
  table(runs, "Persisted execution records", ["Run", "State", "Started UTC", "Engine", "Statistics / error"], history.runs || [], run => {
    const details = append(el("div"), jsonDetails("Execution summary", run));
    details.append(button("Inspect full execution", async event => {
      const b = event.currentTarget; b.disabled = true;
      try { const full = await api(`/api/runs/${encodeURIComponent(run.id)}`); details.append(jsonDetails("Configuration, options and observations", full)); }
      catch (error) { errorBox(details, error); }
      finally { b.disabled = false; }
    }, "secondary small"));
    return [el("span", run.id, "mono"), badge(run.status), run.started_at_utc, run.engine_version, details];
  }); root.append(append(el("div", null, "section-gap"), runs));
}

async function healthPage(root) {
  section(root, "System Health", "Database consistency, source availability and execution quality. Local lab health is not enterprise operational acceptance.");
  const wait = status(root), data = await api("/api/health"); wait.remove();
  const counts = data.event_counts || {};
  const verifiedStores = Object.values(data.stores || data.databases || {}).filter(store => Array.isArray(store.integrity) && store.integrity.length === 1 && store.integrity[0] === "ok" && Number(store.foreign_key_errors || 0) === 0).length;
  metrics(root, [["Stores verified", verifiedStores, data.ok === true ? "All configured stores verified" : "Review health details"],
                ["Security events", counts.total, `${number(counts.windows)} Windows · ${number(counts.linux)} Linux`],
                ["Duplicate alert groups", data.duplicate_alert_groups, "Fingerprint uniqueness check"],
                ["Recognized replays", data.recognized_replay_observations, "Preserved duplicate observations"]]);
  const summary = card("Operational boundaries", "The dashboard does not start collectors, exporters, scheduled tasks or detection jobs.");
  note(summary, "Localhost is not an enterprise authentication boundary. Anyone with access to this computer's browser/session or files may access private evidence. Keep the host trusted and review reports before publication.", "warning");
  pairs(summary, {dataset: state.dataset.label, build: typeof state.build === "object" ? JSON.stringify(state.build) : state.build, source_access: "Read-only event store", dashboard: "Local HTTP, no external telemetry"}); root.append(summary);
  const grid = el("div", null, "grid-two section-gap"), databases = data.databases || data.integrity || data.stores;
  if (databases && typeof databases === "object") {
    for (const [name, detail] of Object.entries(databases)) { const item = card(human(name), "Backend integrity and availability result"); pairs(item, typeof detail === "object" && detail !== null ? detail : {status: detail}); grid.append(item); }
  } else { const item = card("Database health"); pairs(item, data); grid.append(item); }
  root.append(grid);
  root.append(jsonDetails("Complete system health, freshness, duplicates and execution statistics", data));
  if (Array.isArray(data.limitations)) { const limitations = card("Known operational limitations"); const list = el("ul"); data.limitations.forEach(value => list.append(el("li", value))); limitations.append(list); root.append(append(el("div", null, "section-gap"), limitations)); }
}

async function route() {
  const generation = ++state.route, path = (location.hash.slice(1) || "overview").split("/"), page = path[0];
  document.title = "AEGIS · " + ({overview: "SOC Overview", alerts: "Alert Management", cases: "Incident Investigation", hunt: "Threat Hunting", iocs: "IOC Intelligence", rules: "Rules & ATT&CK", health: "System Health"}[page] || "Local workspace");
  document.querySelectorAll("nav a").forEach(a => { if (a.dataset.page === page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
  const root = el("div"); main.replaceChildren(root); main.setAttribute("aria-busy", "true");
  try {
    if (page === "alerts" && path.length === 2 && /^[0-9]+$/.test(path[1])) await alertDetail(root, path[1]);
    else if (page === "cases" && path.length === 2 && /^AEGIS-CASE-[a-f0-9]{32}$/.test(path[1])) await caseDetail(root, path[1]);
    else if (path.length === 1) {
      const handler = {overview, alerts: alertsPage, cases: casesPage, hunt: huntPage, iocs: iocPage, rules: rulesPage, health: healthPage}[page];
      if (!handler) throw new Error("Choose a page from the navigation sidebar.");
      await handler(root);
    } else throw new Error("Invalid local workspace route");
  } catch (error) { if (root.isConnected) { root.querySelectorAll(".loading").forEach(n => n.remove()); errorBox(root, error); root.append(button("Retry current view", route)); } }
  finally { if (generation === state.route) main.setAttribute("aria-busy", "false"); }
}
async function start() {
  try {
    const bootstrap = await api("/api/bootstrap");
    state.csrf = bootstrap.csrf_token; state.dataset = bootstrap.dataset || {}; state.build = bootstrap.build || {};
    updateDataset(state.dataset);
    document.getElementById("connection-label").textContent = "Connected to local backend · manual refresh";
    document.getElementById("build-label").textContent = typeof state.build === "object" ? Object.entries(state.build).map(([k, v]) => `${k}: ${v}`).join(" · ") : String(state.build);
    document.querySelector(".skip-link").addEventListener("click", event => { event.preventDefault(); main.focus(); });
    document.getElementById("refresh").addEventListener("click", async () => { try { await api("/api/dataset"); } catch { updateDataset({label: "UNVERIFIED"}); } await route(); });
    window.addEventListener("hashchange", route); await route();
  } catch (error) { main.replaceChildren(); errorBox(main, error); document.getElementById("connection-label").textContent = "Local connection unavailable"; main.append(button("Reconnect to local backend", () => location.reload())); }
}
start();
