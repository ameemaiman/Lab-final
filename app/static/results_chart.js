document.addEventListener("DOMContentLoaded", () => {
  const canvas = document.getElementById("sweepChart");
  if (!canvas || typeof Chart === "undefined") return;

  let sweepData = [];
  try {
    sweepData = JSON.parse(canvas.getAttribute("data-sweep") || "[]");
  } catch (_err) {
    return;
  }
  if (!Array.isArray(sweepData) || sweepData.length === 0) return;

  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  new Chart(ctx, {
    type: "line",
    data: {
      labels: sweepData.map((d) => d.threshold),
      datasets: [
        {
          label: "Detection Rate (Recall)",
          data: sweepData.map((d) => d.recall),
          borderColor: "#593c8f",
          backgroundColor: "rgba(89, 60, 143, 0.1)",
          fill: false,
          spanGaps: true,
        },
        {
          label: "False Positive Rate",
          data: sweepData.map((d) => d.fpr),
          borderColor: "#e53e3e",
          backgroundColor: "rgba(229, 62, 62, 0.1)",
          fill: false,
          spanGaps: true,
        },
      ],
    },
    options: {
      responsive: true,
      scales: {
        y: { beginAtZero: true, max: 1.0 },
      },
    },
  });
});
