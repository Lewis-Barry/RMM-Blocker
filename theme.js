const toggle = document.getElementById("theme-toggle");

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const label = `Switch to ${theme === "dark" ? "light" : "dark"} theme`;
  toggle.setAttribute("aria-label", label);
  toggle.title = label;
}

function restoreTheme() {
  if (window.self !== window.top) return;
  try {
    applyTheme(localStorage.getItem("rmm-theme") === "light" ? "light" : "dark");
  } catch { /* Storage is optional. */ }
}

restoreTheme();
window.addEventListener("pageshow", event => { if (event.persisted) restoreTheme(); });
toggle.addEventListener("click", () => {
  const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(theme);
  if (window.self !== window.top) return;
  try { localStorage.setItem("rmm-theme", theme); } catch { /* Keep the current page usable. */ }
});
