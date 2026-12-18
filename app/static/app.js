document.addEventListener("DOMContentLoaded", () => {
  // CSP-safe confirmation handler (replaces inline onsubmit="return confirm(...)").
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });

  // Prevent accidental double submissions on state-changing POST forms.
  document.querySelectorAll("form[method='post'], form[method='POST']").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (event.defaultPrevented) return;
      if (form.dataset.submitted === "1") {
        event.preventDefault();
        return;
      }
      form.dataset.submitted = "1";
      const submitBtn = form.querySelector("button[type='submit'], input[type='submit']");
      if (submitBtn) {
        submitBtn.disabled = true;
        if (submitBtn.tagName === "BUTTON" && !submitBtn.dataset.origLabel) {
          submitBtn.dataset.origLabel = submitBtn.textContent;
          submitBtn.setAttribute("aria-busy", "true");
        }
      }
      // Restore after navigation stalls (e.g. validation errors or downloads).
      window.setTimeout(() => {
        delete form.dataset.submitted;
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.removeAttribute("aria-busy");
        }
      }, 5000);
    });
  });
});
