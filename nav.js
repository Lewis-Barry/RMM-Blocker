const menu = document.querySelector(".nav-menu");
const buttons = [...document.querySelectorAll(".mobile-toggle")];
const guide = document.querySelector(".help-guide");
const help = document.getElementById("help-link");
const screenshots = document.getElementById("screenshots");

function closeMenus() {
  menu.open = false;
  for (const button of buttons) button.setAttribute("aria-expanded", "false");
}

for (const button of buttons) {
  button.hidden = false;
  button.addEventListener("click", () => {
    const open = button.getAttribute("aria-expanded") === "true";
    closeMenus();
    button.setAttribute("aria-expanded", String(!open));
  });
}

document.addEventListener("click", event => {
  if (!menu.contains(event.target)) menu.open = false;
  if (event.target.closest("a") || !event.target.closest(".mobile-toggle, #main-nav, #guide-nav")) closeMenus();
});
document.addEventListener("focusin", event => {
  if (!menu.contains(event.target)) menu.open = false;
});
document.addEventListener("keydown", event => {
  if (event.key !== "Escape") return;
  if (menu.open) {
    menu.open = false;
    menu.querySelector("summary").focus();
    return;
  }
  const button = buttons.find(item => item.getAttribute("aria-expanded") === "true");
  if (button) {
    closeMenus();
    button.focus();
  }
});
matchMedia("(max-width: 740px)").addEventListener("change", closeMenus);

// Each guide starts illustrated. Hiding images affects only the current page.
if (screenshots) {
  screenshots.hidden = false;
  screenshots.addEventListener("click", () => {
    const visible = screenshots.getAttribute("aria-expanded") !== "true";
    for (const figure of guide.querySelectorAll("figure")) figure.hidden = !visible;
    screenshots.setAttribute("aria-expanded", String(visible));
    screenshots.querySelector("span").textContent = visible ? "Hide screenshots" : "Show screenshots";
  });
}

function restoreNavigation() {
  closeMenus();
  try {
    if (guide) sessionStorage.setItem("rmm-guide", help.getAttribute("href"));
    const lastGuide = sessionStorage.getItem("rmm-guide");
    if ([...menu.querySelectorAll("a")].some(link => link.getAttribute("href") === lastGuide)) {
      help.setAttribute("href", lastGuide);
    }
  } catch { /* No storage required for navigation. */ }
}

restoreNavigation();
window.addEventListener("pageshow", event => { if (event.persisted) restoreNavigation(); });

if (guide) {
  const sections = [...document.querySelectorAll(".help-sections a")];
  const targets = sections.map(link => document.getElementById(link.hash.slice(1)));
  function markSection() {
    const index = targets.findLastIndex(target => target.getBoundingClientRect().top <= 48);
    // Near the end of short guides several anchors share one scroll position.
    const atEnd = window.scrollY + innerHeight >= document.documentElement.scrollHeight - 1;
    const requested = sections.find((link, i) => link.hash === location.hash && targets[i].getBoundingClientRect().top >= 0);
    const current = atEnd ? requested || (window.scrollY ? sections.at(-1) : sections[0]) : sections[Math.max(index, 0)];
    for (const link of sections) {
      if (link === current) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  }
  markSection();
  window.addEventListener("hashchange", markSection);
  screenshots?.addEventListener("click", markSection);
  window.addEventListener("scroll", markSection, { passive: true });
  window.addEventListener("resize", markSection);
  for (const link of sections) link.addEventListener("click", () => {
    const target = document.getElementById(link.hash.slice(1));
    target.tabIndex = -1;
    target.focus({ preventScroll: true });
  });
}
