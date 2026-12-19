document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-sim]").forEach((btn) => {
    btn.addEventListener("click", () => sim(btn.dataset.sim));
  });

  document.querySelectorAll("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  const exportBtn = document.querySelector("[data-download-url]");
  exportBtn?.addEventListener("click", () => {
    downloadFile(exportBtn.dataset.downloadUrl, exportBtn.dataset.downloadName);
  });

  document.getElementById("filter-type")?.addEventListener("change", refresh);
  document.getElementById("search-q")?.addEventListener("input", refresh);
  document.getElementById("allow-ip-btn")?.addEventListener("click", allowIpPrompt);
  document.getElementById("clear-logs-btn")?.addEventListener("click", clearLogs);
});

function handleDashboardClick(event) {
  const target = event.target.closest("[data-action]");
  if (!target || !document.contains(target)) {
    return;
  }

  const action = target.dataset.action;
  switch (action) {
    case "sim":
      if (target.dataset.sim && typeof sim === "function") {
        sim(target.dataset.sim);
      }
      break;
    case "download":
      if (target.dataset.url && target.dataset.filename && typeof downloadFile === "function") {
        downloadFile(target.dataset.url, target.dataset.filename);
      }
      break;
    case "tab":
      if (target.dataset.tab && typeof switchTab === "function") {
        switchTab(target.dataset.tab);
      }
      break;
    case "allow-ip":
      if (typeof allowIpPrompt === "function") {
        allowIpPrompt();
      }
      break;
    case "clear-logs":
      if (typeof clearLogs === "function") {
        clearLogs();
      }
      break;
    default:
      break;
  }
}

function handleDashboardChange(event) {
  const target = event.target.closest("[data-action='filter-refresh']");
  if (target && typeof refresh === "function") {
    refresh();
  }
}

function handleDashboardInput(event) {
  const target = event.target.closest("[data-action='search-refresh']");
  if (target && typeof refresh === "function") {
    refresh();
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.addEventListener("click", handleDashboardClick);
  document.addEventListener("change", handleDashboardChange);
  document.addEventListener("input", handleDashboardInput);
});
