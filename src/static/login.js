document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("f");
  const tokenInput = document.getElementById("tok");
  const errEl = document.getElementById("err");
  if (!form || !tokenInput) return;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (errEl) errEl.textContent = "";

    const response = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: tokenInput.value }),
    });

    if (response.ok) {
      window.location.reload();
      return;
    }

    if (errEl) {
      errEl.textContent = "Invalid token or rate limited.";
    }
  });
});
