const pollInterval = 5000;
const telemetry = document.getElementById("telemetry");

function updateText(id, value) {
  const element = document.getElementById(id);
  const text = String(value ?? "—");
  if (element && element.textContent !== text) element.textContent = text;
}

function makeElement(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function renderClients(clients) {
  const body = document.getElementById("client-table-body");
  if (!body) return;
  const rows = document.createDocumentFragment();
  for (const client of clients) {
    const row = makeElement("tr");
    const name = makeElement("th", client.display_name);
    name.scope = "row";
    name.append(makeElement("small", client.mac, "table-sub"));
    const state = makeElement("td");
    const badge = makeElement("span", client.connected ? "Associated" : "Lease only", "table-badge");
    badge.dataset.running = String(Boolean(client.connected));
    state.append(badge);
    row.append(name, makeElement("td", client.ip || "Unknown"), state);
    for (const value of [client.signal_label, client.rx_label, client.tx_label, client.lease_remaining_label]) {
      row.append(makeElement("td", value || "—"));
    }
    rows.append(row);
  }
  if (!clients.length) {
    const row = makeElement("tr", null, "empty-row");
    const cell = makeElement("td", "No hotspot clients are visible yet.");
    cell.colSpan = 7;
    row.append(cell);
    rows.append(row);
  }
  body.replaceChildren(rows);
}

let previousClients;
let previousWarnings;
function applySnapshot(snapshot) {
  const pill = document.getElementById("status-pill");
  const status = snapshot.runtime_status ?? (snapshot.running ? "Running" : "Stopped");
  pill.dataset.running = String(status === "Running");
  updateText("status-pill", status);
  for (const [field, value] of Object.entries({
    mode: snapshot.mode_label,
    gateway: snapshot.gateway,
    uptime: snapshot.uptime_label,
    connected: snapshot.connected_count,
    leases: snapshot.lease_count,
    "client-count": snapshot.client_count,
    ssid: snapshot.ssid || "—",
    interface: snapshot.interface,
    egress: snapshot.egress_interface,
    pid: snapshot.pid,
    config: snapshot.config_valid ? "Valid" : "Needs attention",
  })) updateText(`stat-${field}`, value);

  for (const key of ["ap", "egress"]) {
    updateText(`traffic-${key}-rx`, snapshot.traffic?.[key]?.rx_label);
    updateText(`traffic-${key}-tx`, snapshot.traffic?.[key]?.tx_label);
  }
  updateText("log-lines", snapshot.logs.length ? snapshot.logs.join("\n") : "No dashboard launch log yet.");

  const clientsKey = JSON.stringify(snapshot.clients);
  if (clientsKey !== previousClients) {
    renderClients(snapshot.clients);
    previousClients = clientsKey;
  }
  const warningsKey = JSON.stringify(snapshot.warnings);
  if (warningsKey !== previousWarnings) {
    const notices = snapshot.warnings.map((message) => {
      const node = makeElement("div", null, "notice");
      node.append(makeElement("strong", "Warning"), document.createTextNode(` ${message}`));
      return node;
    });
    document.getElementById("status-warnings").replaceChildren(...notices);
    previousWarnings = warningsKey;
  }
}

let pollTimer;
let polling = false;
async function pollStatus() {
  if (document.hidden || polling) return;
  polling = true;
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(document.body.dataset.statusUrl, {
      headers: { Accept: "application/json" }, cache: "no-store", signal: controller.signal,
    });
    if (!response.ok) throw new Error("Status request failed");
    const snapshot = await response.json();
    if (typeof snapshot?.running !== "boolean" ||
        ![snapshot.clients, snapshot.logs, snapshot.warnings].every(Array.isArray)) {
      throw new Error("Invalid status response");
    }
    applySnapshot(snapshot);
    if (telemetry) telemetry.dataset.stale = "false";
    updateText("telemetry", "Live · refreshes every 5s");
  } catch {
    if (telemetry) telemetry.dataset.stale = "true";
    updateText("telemetry", "Refresh failed · showing last known status");
  } finally {
    window.clearTimeout(timeout);
    polling = false;
    if (!document.hidden) pollTimer = window.setTimeout(pollStatus, pollInterval);
  }
}

document.addEventListener("visibilitychange", () => {
  window.clearTimeout(pollTimer);
  if (!document.hidden) pollStatus();
});
pollTimer = window.setTimeout(pollStatus, pollInterval);

document.querySelector(".advanced-block")?.addEventListener("invalid", (event) => {
  event.currentTarget.open = true;
}, true);
