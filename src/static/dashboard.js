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
