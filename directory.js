import { collection, rememberView } from "./collection.js";

// Enhance the static directory only when matching rule data is available.
// All the original page links remain usable if loading fails or JS is disabled.
const list = document.getElementById("tool-list");
const panel = document.getElementById("tool-detail");
const aside = panel.parentElement;
const search = document.getElementById("search");
const narrow = matchMedia("(max-width: 740px)");

function create(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function groups(product) {
  return [
    ["Windows rules", product.paths || []],
    ["macOS signatures", (product.macos?.rules || []).map(({ teamId, signingId }) => signingId ? teamId + " · " + signingId : teamId)],
    ["Network indicators", [...(product.domains || []), ...(product.vendorDomains || []), ...(product.ips || [])]],
  ];
}

function enhance({ products, version }) {
  const rows = [...list.children].sort((a, b) => a.querySelector("a").textContent.localeCompare(b.querySelector("a").textContent));
  const names = rows.map(row => row.querySelector("a").textContent);
  if (names.some(name => !Object.hasOwn(products, name))) return;
  let selected;
  let controls;
  const saved = rememberView("directory:" + version, () => ({
    ...controls.state(), selected: selected?.name, scroll: scrollY, focus: document.activeElement.id,
  }));
  const entries = rows.map((row, index) => {
    const link = row.querySelector("a");
    const name = names[index];
    const rules = groups(products[name]);
    const values = rules.flatMap(([, values]) => values);
    const coverage = row.querySelector(".muted");
    coverage.id = "directory-coverage-" + index;
    const title = create("span", name);
    title.append(coverage);
    const button = create("button", "", "row-button");
    button.append(title);
    button.id = "directory-tool-" + index;
    button.type = "button";
    button.setAttribute("aria-label", name);
    button.setAttribute("aria-describedby", coverage.id);
    button.setAttribute("aria-controls", panel.id);
    const entry = { row, name, button, rules, link, search: [name, ...values].join(" ").toLowerCase() };
    button.addEventListener("click", () => {
      select(entry);
      if (narrow.matches) button.scrollIntoView({ block: "nearest" });
    });
    link.id = "directory-guide-" + index;
    link.setAttribute("aria-label", "Open guide for " + name);
    link.textContent = "Open";
    row.replaceChildren(button, create("span", values.length, "rule-total"), link);
    return entry;
  });

  function select(entry) {
    selected?.button.removeAttribute("aria-current");
    selected = entry;
    panel.hidden = !selected;
    if (!selected) return;
    entry.button.setAttribute("aria-current", "true");
    panel.replaceChildren(create("h2", entry.name));
    panel.scrollTop = 0;
    for (const [label, values] of entry.rules) {
      if (!values.length) continue;
      const group = document.createElement("section");
      const items = create("ul", "", "mono-list");
      for (const value of values) items.append(create("li", value));
      group.append(create("h3", label), items);
      panel.append(group);
    }
    const fullGuide = create("a", "View full guide →");
    fullGuide.id = "full-guide";
    fullGuide.href = entry.link.href;
    panel.append(fullGuide);
    positionPanel();
  }

  function positionPanel() {
    if (narrow.matches && selected) selected.row.append(panel);
    else aside.append(panel);
  }

  function refresh() {
    const query = search.value.trim().toLowerCase();
    for (const entry of entries) entry.row.hidden = !entry.search.includes(query);
    const visible = controls.display(entries.length);
    if (!visible.includes(selected?.row)) select(entries.find(entry => entry.row === visible[0]));
  }

  controls = collection({ rows, noun: "Tool", refresh, saved });
  list.classList.add("interactive");
  document.getElementById("directory-controls").hidden = false;
  narrow.addEventListener("change", positionPanel);
  if (saved?.selected) select(entries.find(entry => entry.name === saved.selected));
  refresh();
  if (saved) {
    document.getElementById(saved.focus)?.focus({ preventScroll: true });
    window.scrollTo(0, saved.scroll);
  }
}

const data = await fetch("./products.json", { cache: "no-cache" }).then(response => response.ok ? response.json() : null).catch(() => null);
if (data) enhance(data);
