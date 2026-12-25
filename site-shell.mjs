// Shared static navigation. The root pages and generated tool pages work without JS.
export const guides = [
  ["help.html", "Windows WDAC", '<path fill="currentColor" stroke="none" d="M2 2h9v9H2zm11 0h9v9h-9zM2 13h9v9H2zm11 0h9v9h-9z"/>'],
  ["help-ioc.html", "Defender IOCs", '<path d="M12 2 3 6v6c0 5 6 9 9 10 3-1 9-5 9-10V6zM8 12l3 3 5-6"/>'],
  ["help-macos.html", "macOS", '<path d="M4 17V5h16v12M4 17l-2 3h20l-2-3z"/>'],
  ["help-automation.html", "Automation", '<path d="m4 5 7 7-7 7m9 0h8"/>'],
];

export const icon = content => `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true">${content}</svg>`;
export const current = active => active ? ' aria-current="page"' : "";

export function guideMenu(page) {
  const guide = guides.find(([path]) => path === page);
  return `      <button type="button" class="mobile-toggle" aria-expanded="false" aria-controls="guide-nav" hidden>Guides / ${guide[1]}</button>
      <div id="guide-nav">
        <nav class="help-nav" aria-labelledby="guides-title">
          <h2 id="guides-title">Deployment guides</h2>
${guides.map(([path, label, drawing]) => `          <a href="./${path}"${current(path === page)}>${icon(drawing)}${label}</a>`).join("\n")}
        </nav>`;
}

export function footer(page) {
  const browser = page === "browsers.html";
  const builder = browser || page === "index.html";
  const links = [];
  if (builder) links.push(`<span class="footer-warning">It is your responsibility to test appropriately with application${browser ? "" : " and network"} blocking tools.</span>`);
  else links.push('<a href="./index.html">Back to the builder</a>');
  if (page.startsWith("tools/")) {
    links.push('<a href="./tools/index.html">All tools</a>', '<a href="https://lolrmm.io" target="_blank" rel="noopener noreferrer">Data from lolRMM <span aria-hidden="true">↗</span></a>');
  } else if (page === "help-ioc.html") {
    links.push('<a href="./help.html">WDAC guide</a>');
  } else if (page === "help-macos.html" || page === "help-automation.html") {
    links.push('<a href="./index.html#exports">Downloads</a>');
  } else {
    links.push(`<a href="./${browser ? "Browsers/Blocking_Web_Browsers_-_Except_Edge.xml" : "Blocking_RMMsv5.xml"}" download>Source policy <span aria-hidden="true">↗</span></a>`);
  }
  return `  <footer>
    <div class="container footer-content">
      ${links.join("\n      ")}
      <span class="byline">by <a href="https://conditionalaccess.uk" target="_blank" rel="noopener noreferrer">Lewis Barry</a></span>
      <button id="credits-open" class="footer-button" type="button" aria-haspopup="dialog">Credits &amp; licence</button>
      <a class="source-link" href="https://github.com/Lewis-Barry/RMM-Blocker" target="_blank" rel="noopener noreferrer">GitHub <span aria-hidden="true">↗</span></a>
    </div>
  </footer>`;
}
