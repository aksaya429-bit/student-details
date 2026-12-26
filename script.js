const themeToggle = document.querySelector("[data-theme-toggle]");

if (themeToggle) {
  const themeKey = "aksaya-theme";
  const savedTheme = localStorage.getItem(themeKey);
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  let currentTheme = savedTheme || (prefersDark ? "dark" : "light");

  const applyTheme = () => {
    document.documentElement.dataset.theme = currentTheme;
    const nextTheme = currentTheme === "dark" ? "light" : "dark";
    themeToggle.textContent = nextTheme === "dark" ? "Dark mode" : "Light mode";
    themeToggle.setAttribute("aria-label", `Switch to ${nextTheme} theme`);
  };

  applyTheme();

  themeToggle.addEventListener("click", () => {
    currentTheme = currentTheme === "dark" ? "light" : "dark";
    localStorage.setItem(themeKey, currentTheme);
    applyTheme();
  });
}

const contactForm = document.querySelector("[data-contact-form]");

if (contactForm) {
  const status = contactForm.querySelector("[data-form-status]");
  const submitButton = contactForm.querySelector('button[type="submit"]');

  contactForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    status.textContent = "";
    status.dataset.state = "";
    submitButton.disabled = true;

    const formData = new FormData(contactForm);
    const payload = Object.fromEntries(formData.entries());

    try {
      const response = await fetch("/api/contact", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.error || "Unable to send your message.");
      }

      status.textContent = result.message;
      status.dataset.state = "success";
      contactForm.reset();
    } catch (error) {
      status.textContent = error instanceof Error
        ? error.message
        : "Unable to connect to the server. Please try again.";
      status.dataset.state = "error";
    } finally {
      submitButton.disabled = false;
    }
  });
}
