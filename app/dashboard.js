const dashboard = document.querySelector("[data-dashboard]");
const loadingState = document.querySelector("[data-dashboard-check]");
const errorState = document.querySelector("[data-dashboard-error]");

async function loadDashboard() {
  try {
    const response = await fetch("/api/auth/status", { cache: "no-store" });
    const result = await response.json();
    if (!response.ok) {
      throw new Error(result.error || "Unable to verify your sign-in.");
    }
    if (!result.authenticated) {
      window.location.replace("login.html");
      return;
    }

    const user = result.user;
    const firstName = user.name.trim().split(/\s+/)[0] || "learner";
    document.querySelector("[data-first-name]").textContent = firstName;
    document.querySelector("[data-user-name]").textContent = user.name;
    document.querySelector("[data-account-name]").textContent = user.name;
    document.querySelector("[data-account-email]").textContent = user.email;
    document.querySelector("[data-account-whatsapp]").textContent = user.whatsapp;
    document.querySelector("[data-avatar]").textContent = firstName.charAt(0).toUpperCase();
    document.querySelector("[data-registered-at]").textContent = new Date(
      `${user.registeredAt.replace(" ", "T")}Z`,
    ).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
    document.querySelector("[data-today]").textContent = new Date().toLocaleDateString(
      undefined,
      { weekday: "long", month: "long", day: "numeric", year: "numeric" },
    );

    dashboard.hidden = false;
    loadingState.hidden = true;
    bindLogout(result.csrfToken);
  } catch (error) {
    loadingState.hidden = true;
    errorState.hidden = false;
    document.querySelector("[data-dashboard-error-message]").textContent = error instanceof Error
      ? error.message
      : "Unable to connect. Please try again.";
  }
}

function bindLogout(csrfToken) {
  document.querySelectorAll("[data-logout]").forEach((button) => {
    button.addEventListener("click", async () => {
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
      try {
        const response = await fetch("/api/auth/logout", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
          body: "{}",
        });
        const result = await response.json();
        if (!response.ok) {
          throw new Error(result.error || "Unable to sign out.");
        }
        window.location.replace("login.html");
      } catch (error) {
        button.disabled = false;
        button.removeAttribute("aria-busy");
        const status = document.querySelector("[data-logout-status]");
        status.textContent = error instanceof Error ? error.message : "Unable to sign out.";
        status.dataset.state = "error";
      }
    });
  });
}

loadDashboard();
