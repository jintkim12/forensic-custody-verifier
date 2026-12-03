"use strict";

const byId = id => document.getElementById(id);
const report = JSON.parse(byId("report").textContent);
const actors = new Map(report.principals.map(actor => [actor.id, actor.name]));
const actions = {collect: "Collection", transfer: "Transfer", archive: "Archival deposit"};
const packageNotes = {
  reference: "All four signed receipts and the relay log agree with the witness’s acquisition and final checkpoint.",
  "missing-receipt": "Receipt 3 has a release signature from the forensics analyst. The evidence custodian’s countersignature is absent.",
  "altered-bytes": "The presented file has the expected byte count. Its SHA-256 differs from the acquired copy. All four custody receipts verify.",
  "unauthorized-transfer": "Receipt 4 records a deposit with the case observer. The observer’s signature verifies. Only the records archivist may receive this deposit.",
  "clock-regression": "Receipt 3 is dated 18 minutes before receipt 2. Both signatures verify. The recorded times contradict the sequence."
};
const views = Array.from(document.querySelectorAll("[data-view]"));
const selection = {item: null, receipt: null, view: "timeline"};
let fileReadVersion = 0;

function element(tag, text, cssClass) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cssClass) node.className = cssClass;
  return node;
}

function pair(label, content, cssClass) {
  const row = element("div", undefined, cssClass);
  row.append(element("dt", label), element("dd", content));
  return row;
}

function checkList(checks) {
  return checks.map(check => {
    const row = pair(check.label, check.detail);
    row.firstChild.append(element("span", check.ok ? "Pass" : "Review", "check-state " + (check.ok ? "pass" : "hold")));
    return row;
  });
}

function showView(view) {
  selection.view = view;
  views.forEach(button => {
    const selected = button.dataset.view === view;
    button.setAttribute("aria-pressed", selected);
    byId(button.dataset.view + "-panel").hidden = !selected;
  });
}

function setCase(item) {
  selection.item = item;
  byId("case-options").querySelectorAll("button").forEach(button => {
    button.setAttribute("aria-pressed", button.dataset.case === item.id);
  });
  const integrity = item.checks.find(check => check.id === "bytes");
  const custody = item.checks.filter(check => check.id !== "bytes");
  const failed = custody.filter(check => !check.ok);
  byId("case-title").textContent = item.title;
  const checkpoint = item.checkpoint;
  byId("case-context").textContent = item.id === "truncated-log"
    ? "Received " + checkpoint.presentedSequence + " signed receipts. The witness recorded " + checkpoint.expectedSequence
      + ". The submitted record ends with the evidence custodian at " + item.timeline.at(-1).at.slice(11, 16) + " UTC."
    : packageNotes[item.id] || item.context;
  byId("as-of").textContent = checkpoint.asOf.slice(0, 10) + " · " + checkpoint.asOf.slice(11, 16) + " UTC";
  byId("verdict").textContent = item.decision === "ACCEPT" ? "Accept" : "Hold";
  byId("verdict").className = "verdict " + (item.decision === "ACCEPT" ? "pass" : "hold");
  byId("payload-status").textContent = integrity.ok ? "Hash matches" : "Hash mismatch";
  byId("payload-note").textContent = " · " + item.observedBytes + " bytes · SHA-256 " + item.observedDigest.slice(0, 12) + "…";
  byId("custody-status").textContent = failed.length ? "Review required" : "Verified";
  byId("custody-note").textContent = " · " + (failed.length ? failed.map(check => check.label).join(" · ") : "All five custody checks passed");
  byId("checks").replaceChildren(...checkList(item.checks));
  byId("hash-summary").textContent = integrity.detail;
  byId("hashes").replaceChildren(pair("Witnessed SHA-256", item.expectedDigest), pair("Presented SHA-256", item.observedDigest));
  byId("artifact-download").href = item.id === "altered-bytes" ? "fixtures/changed.ndjson" : "fixtures/relay-queue.ndjson";
  fileReadVersion++;
  byId("local-file").value = "";
  byId("local-result").textContent = "";
  const hashes = element("dl", undefined, "digest-pair");
  hashes.append(pair("Witnessed head · receipt " + checkpoint.expectedSequence, checkpoint.expectedHead),
    pair("Presented head · receipt " + checkpoint.presentedSequence, checkpoint.presentedHead));
  byId("checkpoint").replaceChildren(element("p", item.checks.find(check => check.id === "checkpoint").detail), hashes);
  const problem = item.timeline.find(receipt => receipt.checks.some(check => !check.ok));
  selection.receipt = checkpoint.presentedSequence < checkpoint.expectedSequence ? "absent" : (problem || item.timeline.at(-1))?.sequence;
  renderTimeline();
  showView(selection.view);
}

function renderTimeline() {
  const {item} = selection;
  const list = [];
  function add(sequence, title, subtitle, problem) {
    const row = element("li");
    const button = element("button", undefined, "event" + (problem ? " problem" : ""));
    button.type = "button";
    button.dataset.receipt = String(sequence);
    button.setAttribute("aria-pressed", sequence === selection.receipt);
    const icon = element("span", sequence === "absent" ? "—" : String(sequence).padStart(2, "0"), "node");
    icon.setAttribute("aria-hidden", "true");
    const label = element("span");
    label.append(element("strong", title), element("small", subtitle));
    button.append(icon, label);
    button.addEventListener("click", () => {
      selection.receipt = sequence;
      byId("timeline").querySelectorAll("button").forEach(other => other.setAttribute("aria-pressed", other === button));
      renderReceipt();
    });
    row.append(button);
    list.push(row);
  }
  item.timeline.forEach(receipt => {
    const problem = receipt.checks.some(check => !check.ok);
    const target = actors.get(receipt.to) || receipt.to;
    const clock = receipt.at.slice(11, 16) + " UTC";
    add(receipt.sequence, actions[receipt.action] + " · " + target, clock + (problem ? " · Review" : ""), problem);
  });
  if (item.checkpoint.expectedSequence > item.checkpoint.presentedSequence) {
    add("absent", "Expected endpoint", "Receipt " + item.checkpoint.expectedSequence + " missing", true);
  }
  byId("timeline").replaceChildren(...list);
  renderReceipt();
}

function renderReceipt() {
  const {item, receipt: chosen} = selection;
  const top = element("div", undefined, "receipt-top");
  const body = element("div", undefined, "receipt-body");
  if (chosen === "absent") {
    const point = item.checkpoint;
    top.append(element("p", "Checkpoint comparison", "receipt-kicker"), element("h4", "Missing final receipt"));
    const values = element("dl");
    values.append(pair("Expected endpoint", "Receipt " + point.expectedSequence, "receipt-row"),
      pair("Presented endpoint", "Receipt " + point.presentedSequence, "receipt-row"),
      pair("Witness time", point.asOf.replace("T", " ").replace("Z", " UTC"), "receipt-row"));
    body.append(values);
    const heads = element("dl", undefined, "digest-pair");
    heads.append(pair("Witnessed receipt digest", point.expectedHead), pair("Presented receipt digest", point.presentedHead));
    body.append(heads);
  } else {
    const receipt = item.timeline.find(entry => entry.sequence === chosen);
    if (!receipt) {
      top.append(element("h4", "No receipts presented"));
    } else {
      top.append(element("p", "Receipt " + receipt.sequence, "receipt-kicker"), element("h4", actions[receipt.action]));
      const values = element("dl");
      values.append(pair("Recorded at", receipt.at.replace("T", " ").replace("Z", " UTC"), "receipt-row"));
      if (receipt.from) values.append(pair("Released by", actors.get(receipt.from) || receipt.from, "receipt-row"));
      values.append(pair("Received by", actors.get(receipt.to) || receipt.to, "receipt-row"));
      body.append(values);
      const failing = receipt.checks.filter(check => !check.ok);
      if (failing.length) body.append(element("p", failing.map(check => check.detail).join(" ")));
      const details = element("details");
      const checks = element("dl", undefined, "checks");
      checks.append(...checkList(receipt.checks));
      const digest = element("dl", undefined, "digest-pair");
      digest.append(pair("Receipt SHA-256", receipt.hash));
      details.append(element("summary", "Receipt checks and digest"), checks, digest);
      body.append(details);
    }
  }
  byId("receipt").replaceChildren(top, body);
}

byId("local-file").addEventListener("change", async event => {
  const file = event.target.files[0];
  const result = byId("local-result");
  const version = ++fileReadVersion;
  result.textContent = "";
  if (!file) return;
  if (file.size > 16 * 1024 * 1024) {
    result.textContent = "Choose a file no larger than 16 MiB.";
    return;
  }
  try {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", await file.arrayBuffer()));
    if (version !== fileReadVersion) return;
    const hex = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
    const matches = hex === selection.item.expectedDigest && file.size === report.artifact.bytes;
    result.textContent = (matches ? "Matches the witnessed artifact. " : "Differs from the witnessed artifact. ") + hex;
  } catch {
    if (version === fileReadVersion) result.textContent = "Browser hashing is unavailable. Use the command-line verifier.";
  }
});

byId("artifact-name").textContent = report.artifact.name;
byId("exhibit-id").textContent = "Exhibit " + report.artifact.id;
byId("case-count").textContent = report.cases.length;
const options = report.cases.map(item => {
  const button = element("button", undefined, "case-choice");
  button.type = "button";
  button.dataset.case = item.id;
  button.append(element("span", item.title), element("small", item.id));
  button.addEventListener("click", () => setCase(item));
  return button;
});
byId("case-options").replaceChildren(...options);
views.forEach(button => button.addEventListener("click", () => showView(button.dataset.view)));
setCase(report.cases.find(item => item.id === "truncated-log") || report.cases[0]);
