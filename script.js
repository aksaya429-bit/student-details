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
