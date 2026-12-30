const form = document.querySelector("[data-auth-form]");

const registrationNotice = document.querySelector("[data-registration-notice]");
if (registrationNotice && new URLSearchParams(window.location.search).has("registered")) {
  registrationNotice.hidden = false;
}

if (form) {
  const status = form.querySelector("[data-form-status]");
  const submitButton = form.querySelector('button[type="submit"]');
  const mode = form.dataset.authForm;
  const endpoint = mode === "register" ? "/api/auth/register" : "/api/auth/login";

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    status.textContent = "";
    status.dataset.state = "";

    if (!form.reportValidity()) {
      return;
    }

    const formData = new FormData(form);
    const payload = Object.fromEntries(formData.entries());
    delete payload.registeredAt;
    submitButton.disabled = true;
    submitButton.setAttribute("aria-busy", "true");

    try {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const result = await response.json();
      if (!response.ok) {
        throw new Error(result.error || "Something went wrong. Please try again.");
      }

      status.dataset.state = "success";
      if (mode === "register") {
        status.textContent = "Account created. Taking you to sign in…";
        window.setTimeout(() => {
          window.location.assign("login.html?registered=1");
        }, 700);
      } else {
        status.textContent = result.message;
        window.alert(result.message);
        window.location.assign("dashboard.html");
      }
      form.reset();
      if (mode === "register") {
        form.querySelector("#registered-at").value = result.registeredAt;
      }
    } catch (error) {
      status.dataset.state = "error";
      const message = error instanceof Error
        ? error.message
        : "Unable to connect. Please try again.";
      status.textContent = message;
      if (mode === "login") {
        window.alert(message);
      }
    } finally {
      submitButton.disabled = false;
      submitButton.removeAttribute("aria-busy");
    }
  });
}
