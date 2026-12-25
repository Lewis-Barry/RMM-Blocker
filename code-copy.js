// Copy icon on every code block. Styles live here so the block and its button always ship together.
document.head.insertAdjacentHTML("beforeend", `<style>
  .code-block { position: relative; margin: 12px 0 0; }
  .code-block .kql-code { padding-right: 52px; }
  .code-copy { position: absolute; top: 8px; right: 8px; display: inline-flex; align-items: center; justify-content: center; width: 34px; height: 34px; min-height: 34px; padding: 0; border: 1px solid var(--line); border-radius: var(--radius); background: var(--surface); color: var(--muted); cursor: pointer; }
  .code-copy:hover, .code-copy.copied { border-color: var(--accent); color: var(--accent); }
  @media (pointer: coarse) {
    .code-copy { width: 44px; height: 44px; }
    .code-block .kql-code { padding-right: 62px; min-height: 60px; }
  }
</style>`);
const copy = '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" stroke="currentColor"/><path d="M10.5 5.5v-2a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2" stroke="currentColor"/></svg>';
const check = '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M3 8.5l3 3 7-7" stroke="currentColor" stroke-width="1.5"/></svg>';
for (const pre of document.querySelectorAll("pre.kql-code")) {
  const wrap = Object.assign(document.createElement("div"), { className: "code-block" });
  const button = Object.assign(document.createElement("button"), { type: "button", className: "code-copy", title: "Copy", innerHTML: copy });
  button.setAttribute("aria-label", "Copy code");
  button.addEventListener("click", async () => {
    let ok = true;
    try { await navigator.clipboard.writeText(pre.textContent); } catch { ok = false; }
    button.innerHTML = ok ? check : copy;
    button.title = ok ? "Copied" : "Copy failed";
    button.classList.toggle("copied", ok);
    clearTimeout(button._copyTimer);
    button._copyTimer = setTimeout(() => { button.innerHTML = copy; button.title = "Copy"; button.classList.remove("copied"); }, 2000);
  });
  pre.replaceWith(wrap);
  wrap.append(pre, button);
}
