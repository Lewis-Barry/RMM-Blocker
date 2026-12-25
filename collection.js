// Shared keyboard-accessible list controls. Filtering belongs to the calling page.
// Keep every record in the DOM so expanding a rule or editing an exclusion survives paging.
export function collection({ rows, noun, refresh, saved }) {
  const list = document.getElementById("tool-list");
  const sort = document.getElementById("sort");
  const search = document.getElementById("search");
  const clear = document.getElementById("clear");
  const filter = document.getElementById("filter");
  const results = document.getElementById("results");
  const empty = document.getElementById("empty");
  const pager = document.createElement("div");
  pager.className = "pagination";
  pager.innerHTML = `
    <label>Rows <span class="select-wrap"><select aria-label="Rows per page">
      <option>10</option><option>25</option><option>50</option><option value="0">All</option>
    </select></span></label>
    <span role="status" aria-atomic="true"></span>
    <button type="button" aria-label="Previous page"></button>
    <button type="button" aria-label="Next page"></button>`;
  empty.after(pager);
  const [previous, next] = pager.querySelectorAll("button");
  const size = pager.querySelector("select");
  const range = pager.querySelector('[role="status"]');
  let page = 0;
  let restoredPage = saved?.page;
  let descending = saved?.descending || false;
  if (saved) {
    size.value = saved.size;
    search.value = saved.search;
    if (filter) filter.value = saved.filter;
  }

  function order() {
    sort.dataset.direction = descending ? "descending" : "ascending";
    sort.setAttribute("aria-label", `${noun} name, sorted ${sort.dataset.direction}. Sort ${descending ? "ascending" : "descending"}`);
    list.append(...(descending ? rows.slice().reverse() : rows));
  }
  order();

  function showPage(number) {
    restoredPage = undefined;
    page = number;
    refresh();
  }
  const restart = () => showPage(0);
  sort.addEventListener("click", () => {
    descending = !descending;
    order();
    restart();
  });
  search.addEventListener("input", restart);
  filter?.addEventListener("change", restart);
  clear.addEventListener("click", () => {
    search.value = "";
    if (filter) filter.value = "all";
    restart();
    search.focus();
  });
  size.addEventListener("change", restart);
  function changePage(delta) {
    showPage(page + delta);
    if (sort.getBoundingClientRect().top < 0) {
      list.querySelector("li:not([hidden], .off-page) .row-button")?.focus({ preventScroll: true });
      sort.scrollIntoView({ block: "start" });
      return;
    }
    const control = delta < 0 ? previous : next;
    if (control.disabled) (delta < 0 ? next : previous).focus({ preventScroll: true });
  }
  previous.addEventListener("click", () => changePage(-1));
  next.addEventListener("click", () => changePage(1));

  return {
    restart,
    state: () => ({ page: restoredPage ?? page, descending, size: size.value, search: search.value, filter: filter?.value }),
    display(eligible, loading = false) {
      const matches = [...list.children].filter(row => !row.hidden);
      const length = Number(size.value) || matches.length || 1;
      // A saved search may have no results until the optional rule files arrive.
      page = Math.min(restoredPage ?? page, Math.max(0, Math.ceil(matches.length / length) - 1));
      if (!loading) restoredPage = undefined;
      const first = page * length;
      matches.forEach((row, i) => row.classList.toggle("off-page", i < first || i >= first + length));
      results.textContent = `${matches.length} / ${eligible} ${noun.toLowerCase()}s`;
      clear.hidden = !search.value && (!filter || filter.value === "all");
      empty.hidden = matches.length > 0;
      pager.hidden = matches.length <= 10 && size.value === "10";
      range.textContent = matches.length ? `${first + 1}–${Math.min(first + length, matches.length)} of ${matches.length}` : "0 results";
      previous.disabled = page === 0;
      next.disabled = first + length >= matches.length;
      return matches.slice(first, first + length);
    },
  };
}

// Restore only when returning to this page in the same tab. Don't carry a policy
// selection across different versions, into a new visit or between builders.
export function rememberView(key, snapshot) {
  // Embedded builders have separate lifetimes but share the parent tab's storage.
  if (window.self !== window.top) return;
  const storageKey = "rmm-view:" + key;
  window.addEventListener("pagehide", () => {
    try { sessionStorage.setItem(storageKey, JSON.stringify(snapshot())); } catch {}
  });
  try {
    const saved = sessionStorage.getItem(storageKey);
    sessionStorage.removeItem(storageKey);
    const navigation = performance.getEntriesByType("navigation")[0]?.type;
    const internal = navigation === "navigate" && document.referrer.startsWith(location.origin + "/");
    if (saved && (navigation === "back_forward" || internal)) return JSON.parse(saved);
  } catch {}
}
