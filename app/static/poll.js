document.addEventListener("DOMContentLoaded", () => {
  const el = document.getElementById("run-status-container");
  if (!el) return;

  const runId = el.getAttribute("data-run-id");
  const bar = document.getElementById("progress-bar");
  const text = document.getElementById("progress-text");
  const errorBox = document.getElementById("error-box");
  const cancelForm = document.getElementById("cancel-run-form");

  const MAX_ERRORS = 5;
  const FETCH_TIMEOUT_MS = 8000;
  let errorCount = 0;

  function showError(message) {
    if (errorBox) {
      errorBox.textContent = message;
      errorBox.style.display = "block";
    }
  }

  function hideCancel() {
    if (cancelForm) {
      cancelForm.style.display = "none";
    }
  }

  function poll() {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller
      ? window.setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS)
      : null;

    fetch(`/runs/${encodeURIComponent(runId)}/status`, {
      headers: { Accept: "application/json" },
      signal: controller ? controller.signal : undefined,
    })
      .then(async (r) => {
        if (timer) window.clearTimeout(timer);
        if (r.redirected || r.status === 401) {
          hideCancel();
          text.textContent = "Your session has expired. Please log in again.";
          showError("Authentication required to continue monitoring this run.");
          return null;
        }
        if (r.status === 403 || r.status === 404) {
          hideCancel();
          text.textContent = "Run status is unavailable.";
          showError("You are not authorized to view this run, or it no longer exists.");
          return null;
        }
        if (!r.ok) {
          throw new Error(`HTTP ${r.status}`);
        }
        const ctype = r.headers.get("content-type") || "";
        if (!ctype.includes("application/json")) {
          throw new Error("Unexpected response format");
        }
        return r.json();
      })
      .then((data) => {
        if (!data) return;
        errorCount = 0;
        if (data.status === "running") {
          const pct = data.n_total > 0 ? Math.min(100, (data.n_done / data.n_total) * 100) : 0;
          bar.style.width = `${pct}%`;
          text.textContent = `${data.n_done} / ${data.n_total} processed`;
          window.setTimeout(poll, 1500);
        } else if (data.status === "queued") {
          text.textContent = "Queued...";
          window.setTimeout(poll, 1500);
        } else if (data.status === "done") {
          hideCancel();
          bar.style.width = "100%";
          text.textContent = "Run complete. Loading results...";
          window.setTimeout(() => {
            window.location.href = `/runs/${encodeURIComponent(runId)}/results`;
          }, 800);
        } else if (data.status === "failed") {
          hideCancel();
          bar.style.backgroundColor = "#e53e3e";
          text.textContent = "Run failed.";
          showError(data.error || "The experiment failed. Check server logs for details.");
        } else if (data.status === "cancelled") {
          hideCancel();
          bar.style.backgroundColor = "#718096";
          text.textContent = "Run cancelled.";
        } else {
          window.setTimeout(poll, 1500);
        }
      })
      .catch(() => {
        if (timer) window.clearTimeout(timer);
        errorCount += 1;
        if (errorCount >= MAX_ERRORS) {
          text.textContent = "Stopped polling due to repeated connection errors.";
          showError("Could not reach the server. Refresh the page to try again.");
          return;
        }
        text.textContent = "Connection interrupted; retrying...";
        window.setTimeout(poll, 3000);
      });
  }

  poll();
});
