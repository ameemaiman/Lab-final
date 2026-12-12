document.addEventListener("DOMContentLoaded", () => {
    const el = document.getElementById("run-status-container");
    if (!el) return;

    const runId = el.getAttribute("data-run-id");
    const bar = document.getElementById("progress-bar");
    const text = document.getElementById("progress-text");
    const errorBox = document.getElementById("error-box");

    function poll() {
        fetch(`/runs/${runId}/status`)
            .then(r => r.json())
            .then(data => {
                if (data.status === "running") {
                    const pct = data.n_total > 0 ? (data.n_done / data.n_total) * 100 : 0;
                    bar.style.width = pct + "%";
                    text.textContent = `${data.n_done} / ${data.n_total} processed`;
                    setTimeout(poll, 1500);
                } else if (data.status === "done") {
                    bar.style.width = "100%";
                    text.textContent = "Run complete. Loading results...";
                    setTimeout(() => window.location.href = `/runs/${runId}/results`, 1000);
                } else if (data.status === "failed") {
                    bar.style.backgroundColor = "red";
                    text.textContent = "Run failed.";
                    errorBox.textContent = data.error;
                    errorBox.style.display = "block";
                } else {
                    setTimeout(poll, 1500);
                }
            })
            .catch(() => setTimeout(poll, 3000));
    }

    poll();
});