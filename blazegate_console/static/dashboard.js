function updateText(id, value) {
  const element = document.getElementById(id);
  if (!element) {
    return;
  }
  element.textContent = value ?? "";
}

function setActiveTab(tabName, updateUrl = true) {
  const tabs = document.querySelectorAll("[data-tab-target]");
  const panels = document.querySelectorAll("[data-tab-panel]");
  const activeTab = tabName === "settings" ? "settings" : "dashboard";

  tabs.forEach((tab) => {
    const isActive = tab.dataset.tabTarget === activeTab;
    tab.classList.toggle("is-active", isActive);
    tab.setAttribute("aria-selected", isActive ? "true" : "false");
  });

  panels.forEach((panel) => {
    panel.classList.toggle("is-active", panel.dataset.tabPanel === activeTab);
  });

  if (!updateUrl) {
    return;
  }

  const url = new URL(window.__BLAZEGATE_INDEX_URL__ || window.location.href, window.location.origin);
  if (activeTab === "settings") {
    url.searchParams.set("tab", "settings");
  } else {
    url.searchParams.delete("tab");
  }
  window.history.replaceState({}, "", url);
}

function initTabs() {
  const tabs = document.querySelectorAll("[data-tab-target]");
  if (!tabs.length) {
    return;
  }

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      setActiveTab(tab.dataset.tabTarget);
    });
  });

  const urlTab = new URL(window.location.href).searchParams.get("tab");
  const markupTab = document.querySelector("[data-tab-target].is-active")?.dataset.tabTarget;
  setActiveTab(urlTab || markupTab, false);
}

function renderClients(clients) {
  const body = document.getElementById("client-table-body");
  if (!body) {
    return;
  }

  if (!clients.length) {
    body.innerHTML = '<tr class="empty-row"><td colspan="7">No hotspot clients are visible yet.</td></tr>';
    return;
  }

  body.innerHTML = clients.map((client) => `
    <tr>
      <td>
        <strong>${escapeHtml(client.display_name)}</strong>
        <span class="table-sub">${escapeHtml(client.mac)}</span>
      </td>
      <td>${escapeHtml(client.ip || "Unknown")}</td>
      <td>
        <span class="table-badge ${client.connected ? "table-badge-live" : "table-badge-idle"}">
          ${client.connected ? "Associated" : "Lease only"}
        </span>
      </td>
      <td>${escapeHtml(client.signal_label || "Unknown")}</td>
      <td>${escapeHtml(client.rx_label || "Unavailable")}</td>
      <td>${escapeHtml(client.tx_label || "Unavailable")}</td>
      <td>${escapeHtml(client.lease_remaining_label || "Unknown")}</td>
    </tr>
  `).join("");
}

function renderLogs(lines) {
  const logBox = document.getElementById("log-lines");
  if (!logBox) {
    return;
  }
  logBox.textContent = lines.length ? lines.join("\n") : "No dashboard launch log yet.";
}

function applyRunningState(running) {
  document.body.dataset.gatewayState = running ? "running" : "stopped";

  const statusPill = document.getElementById("status-pill");
  if (statusPill) {
    statusPill.textContent = running ? "Running" : "Stopped";
    statusPill.classList.toggle("pill-live", running);
    statusPill.classList.toggle("pill-idle", !running);
  }

  const beacon = document.getElementById("status-beacon");
  if (beacon) {
    beacon.classList.toggle("is-live", running);
    beacon.classList.toggle("is-idle", !running);
  }

  const chip = document.getElementById("gateway-stat-chip");
  if (chip) {
    chip.textContent = running ? "Running" : "Stopped";
    chip.classList.toggle("stat-chip-live", running);
    chip.classList.toggle("stat-chip-idle", !running);
  }

  updateText("control-status-label", running ? "Gateway running" : "Gateway stopped");
  updateText("control-runtime-state", running ? "Running" : "Stopped");
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function applySnapshot(snapshot) {
  updateText("stat-status", snapshot.running ? "Running" : "Stopped");
  updateText("stat-pid", snapshot.pid || "None");
  updateText("stat-connected", snapshot.connected_count);
  updateText("stat-leases", snapshot.lease_count);
  updateText("telemetry-leases", snapshot.lease_count);
  updateText("stat-gateway", snapshot.gateway);
  updateText("stat-interface", snapshot.interface);
  updateText("stat-egress", snapshot.egress_interface);
  updateText("stat-uptime", snapshot.uptime_label);
  updateText("stat-mode", snapshot.mode_label);
  updateText("traffic-ap-name", snapshot.traffic.ap.interface);
  updateText("traffic-ap-rx", snapshot.traffic.ap.rx_label);
  updateText("traffic-ap-tx", snapshot.traffic.ap.tx_label);
  updateText("traffic-egress-name", snapshot.traffic.egress.interface);
  updateText("traffic-egress-rx", snapshot.traffic.egress.rx_label);
  updateText("traffic-egress-tx", snapshot.traffic.egress.tx_label);

  applyRunningState(Boolean(snapshot.running));
  renderClients(snapshot.clients || []);
  renderLogs(snapshot.logs || []);
}

async function pollStatus() {
  try {
    const response = await fetch("/api/status", { headers: { Accept: "application/json" } });
    if (!response.ok) {
      return;
    }
    const snapshot = await response.json();
    applySnapshot(snapshot);
  } catch (_error) {
    // Keep the existing UI state if polling fails.
  }
}

initTabs();
applySnapshot(window.__BLAZEGATE_SNAPSHOT__ || {});
window.setInterval(pollStatus, 5000);
