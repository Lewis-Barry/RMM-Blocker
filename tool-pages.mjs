// Static pages for search and answer engines: one per tool, an index of them, and the sitemap that lists them.
// Called by build.mjs, so a tool added to products.json gets its page in the same build.
import { guides, icon, current, footer } from "./site-shell.mjs";
import { screenConnect } from "./screenconnect.js";

const site = "https://rmmguard.com";

export const escape = value => value.replace(/[&<>"]/g, char => `&${{ "&": "amp", "<": "lt", ">": "gt", '"': "quot" }[char]};`);
export const slug = name => name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
// Shared by every page. Run node build.mjs after editing.
export function siteHeader(href) {
  const page = href.replace(/^\.\//, "");
  const help = guides.some(([path]) => path === page);
  return `  <header>
    <div class="container header-content">
      <a class="brand" href="./index.html" aria-label="RMM Guard home"><img class="brand-mark" src="./RMMBlocker.png" alt="" width="30" height="30">RMM Guard</a>
      <button type="button" class="mobile-toggle" aria-expanded="false" aria-controls="main-nav" hidden>${icon('<path d="M3 6h18M3 12h18M3 18h18"/>')}Menu</button>
      <nav id="main-nav" aria-label="Main navigation">
        <a href="./index.html"${current(page === "index.html")}>Policy builder</a>
        <a href="./tools/index.html"${current(page.startsWith("tools/"))}>Tool directory</a>
        <a href="./browsers.html"${current(page === "browsers.html")}>Browsers</a>
        <a href="./changelog.html"${current(page === "changelog.html")}>Changelog</a>
        <div class="help-menu">
          <a href="./${help ? page : "help.html"}" id="help-link"${current(help)}>Help</a>
          <details class="nav-menu">
            <summary aria-label="Choose a deployment guide"></summary>
            <div class="nav-dropdown">
${guides.map(([path, label]) => `              <a href="./${path}"${current(path === page)}>${label}</a>`).join("\n")}
            </div>
          </details>
        </div>
      </nav>
      <button id="theme-toggle" type="button" aria-label="Switch to light theme">
        ${icon('<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/>')}
        ${icon('<path d="M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z"/>')}
      </button>
    </div>
  </header>`;
}

export const covers = p => [
  p.paths?.length && "Windows",
  p.macos && "macOS",
  (p.domains?.length || p.vendorDomains?.length || p.ips?.length) && "network",
].filter(Boolean).join(", ");

const plural = (count, noun) => `${count} ${noun}${count === 1 ? "" : (noun.endsWith("s") ? "es" : "s")}`;
// "a", "a and b", "a, b and c"
const sentence = parts => parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}` : parts[0];
const list = items => `<ul class="mono-list">${items.map(item => `<li>${escape(item)}</li>`).join("")}</ul>`;

const author = { "@type": "Person", "@id": "https://conditionalaccess.uk/#author", name: "Lewis Barry", url: "https://conditionalaccess.uk/about/", jobTitle: "Principal Security Architect, Microsoft MVP for Intune", description: "Microsoft MVP for Intune. Principal Security Architect at inforcer. Specialist in Microsoft 365, Intune, Entra ID, and Conditional Access security.", image: { "@type": "ImageObject", url: "https://conditionalaccess.uk/site/assets/files/1/memvp-v1.520x0.png" }, sameAs: ["https://www.linkedin.com/in/lewis-barry/", "https://inforcer.com/"] };

// path is relative to the site root. <base> points there, so the shared scripts' ./ links keep working one folder down.
const shell = ({ path, title, description, crumbs, main }) => {
  const url = `${site}/${path.replace(/index\.html$/, "")}`;
  const graph = [author,
    { "@type": "WebSite", "@id": `${site}/#website`, name: "RMM Guard", url: `${site}/`, author: { "@id": author["@id"] } },
    { "@type": "BreadcrumbList", itemListElement: [["RMM Guard", `${site}/`], ...crumbs].map(([name, item], index) => ({ "@type": "ListItem", position: index + 1, name, item })) }];
  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <base href="../">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="${escape(description)}">
  <meta name="theme-color" content="#1b1b1f">
  <title>${escape(title)} | RMM Guard</title>
  <meta name="author" content="Lewis Barry, Microsoft MVP for Intune">
  <link rel="canonical" href="${url}">
  <meta property="og:title" content="${escape(title)} | RMM Guard">
  <meta property="og:description" content="${escape(description)}">
  <meta property="og:url" content="${url}">
  <meta property="og:type" content="website">
  <meta property="og:image" content="${site}/social-card.png">
  <meta property="og:site_name" content="RMM Guard">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="${escape(title)} | RMM Guard">
  <meta name="twitter:description" content="${escape(description)}">
  <meta name="twitter:image" content="${site}/social-card.png">
  <script type="application/ld+json">${JSON.stringify({ "@context": "https://schema.org", "@graph": graph }).replaceAll("<", "\\u003c")}</script>
  <link rel="icon" type="image/png" href="./RMMBlocker.png">
  <link rel="stylesheet" href="./styles.css?v=4">
  <script type="module" src="./theme.js"></script>
  <script type="module" src="./nav.js?v=2"></script>${path === "tools/index.html" ? '\n  <script type="module" src="./directory.js?v=2"></script>' : ""}
  <script type="module" src="./credits.js"></script>
  <script async src="./analytics.js"></script>
</head>
<body class="help-page">
  <a class="skip-link" href="./${path}#main">Skip to content</a>
${siteHeader("./tools/index.html")}
  <main id="main" class="container tool-main${path === "tools/index.html" ? " directory" : ""}" tabindex="-1">
${main}
  </main>
${footer(path)}
</body>
</html>
`;
};

const toolPage = (name, tool, version) => {
  const n = escape(name);
  const domains = [...(tool.domains || []), ...(tool.vendorDomains || [])];
  const ips = tool.ips || [];
  const network = [domains.length && plural(domains.length, "domain"), ips.length && plural(ips.length, "IP address")].filter(Boolean);
  const mac = tool.macos;
  const teamIds = mac ? [...new Set(mac.rules.map(rule => rule.teamId))] : [];
  const signingIds = mac ? mac.rules.map(rule => rule.signingId).filter(Boolean) : [];
  const windows = tool.paths?.length;
  const appRules = [
    windows && plural(windows, "Windows rule"),
    mac && plural(mac.rules.length, "macOS rule"),
  ].filter(Boolean);
  const defender = network.length
    ? `The Defender CSVs cover ${sentence(network)}.`
    : "RMM Guard has no Defender indicators for this tool.";
  const lead = appRules.length
    ? `Policy ${version} includes ${sentence(appRules)} by default. ${defender}`
    : `The Defender export for policy ${version} includes ${sentence(network)}. RMM Guard has no app control rules for this tool.`;
  const summary = [...appRules];
  if (network.length) summary.push(plural(domains.length + ips.length, "Defender indicator"));
  // The builder lists tools from the Windows policy. Other indicators are selectable at download.
  const exclusions = windows
    ? `Tick <strong>Exclude</strong> next to ${n} in the <a href="./index.html">policy builder</a> to leave its rules out of new downloads.`
    : [
        network.length && `When you download the CSV files, the <a href="./index.html">policy builder</a> opens <strong>Unmatched indicators</strong>. Tick each address you want to leave out of the files.`,
        mac && "The builder includes the macOS rules in every macOS download.",
      ].filter(Boolean).join(" ");
  return shell({
    path: `tools/${slug(name)}.html`,
    title: `How to Block ${name} with Intune and Defender`,
    description: `Review ${sentence(summary)} for ${name}. Download the files for free with RMM Guard.`,
    crumbs: [["Tools", `${site}/tools/`], [name, `${site}/tools/${slug(name)}.html`]],
    main: `    <p class="crumbs"><a href="./index.html">RMM Guard</a> / <a href="./tools/index.html">Tool directory</a> / ${n}</p>
    <h1>How to block ${n} with Intune and Defender</h1>
    <p class="lead">${lead}</p>
    <div class="cta-row"><a class="button primary" href="./index.html">Open policy builder</a></div>${windows ? `
    <section class="help-step">
      <h2>Windows file rules</h2>
      <p>In Intune, open <strong>Endpoint security → App Control for Business</strong>. Create a policy and upload the WDAC XML file from the builder. <a href="./help.html">Windows deployment guide</a></p>
      ${list(tool.paths)}
    </section>` : ""}${network.length ? `
    <section class="help-step">
      <h2>Defender network indicators</h2>
      <p>In the builder, download the CSV files under <strong>Defender IOCs</strong>. In Microsoft Defender, import each file under <strong>Settings → Endpoints → Indicators</strong>.</p>
      <p>Set network protection to block mode on Windows and macOS devices. <a href="./help-ioc.html">Defender import guide</a></p>
      ${list([...domains, ...ips])}
    </section>` : ""}${mac ? `
    <section class="help-step">
      <h2>macOS app control</h2>
      <p>On supervised Macs running macOS 27 or later, use <strong>App Settings → Denied Binaries</strong> in the Intune settings catalog. <a href="./help-macos.html">macOS deployment guide</a></p>
      <p>${signingIds.length
        ? `To block only ${n}, deny its ${plural(signingIds.length, "Signing ID")} under Apple Team ID <strong>${teamIds.join(", ")}</strong>. Include both the Team ID and each Signing ID as a pair, one pair per entry.`
        : "A Team ID on its own blocks every app signed with that ID."}</p>
      <table class="facts"><tr><th>Apple Team ID</th><td><code>${teamIds.join("</code><br><code>")}</code></td></tr>${signingIds.length ? `<tr><th>Signing ID</th><td><code>${signingIds.map(escape).join("</code><br><code>")}</code></td></tr>` : ""}<tr><th>Read from</th><td>${escape(mac.source)}</td></tr><tr><th>Last verified</th><td>${mac.verified}</td></tr></table>
    </section>` : ""}
    <section class="help-step">
      <h2>Exclusions</h2>
      <p>${exclusions}</p>${name === screenConnect ? `
      <p>To allow one instance, find the folder named <code>ScreenConnect Client (ID)</code>. Copy the 16 characters between the parentheses into <strong>ScreenConnect instance ID</strong>. Leave it blank to exclude all instances.</p>
      <p>The Windows rules check the installation folder. They don’t cover one-time support sessions.</p>` : ""}
    </section>${windows ? `
    <section class="help-step">
      <h2>Windows policy limits</h2>
      <p>A renamed copy may run if it no longer matches a file name or path rule. The policy doesn’t check file hashes or publisher signatures.${network.length ? " Defender can block connections to the listed addresses even if the app starts." : " Test the policy on a pilot device before a wider rollout."}</p>
    </section>` : ""}`,
  });
};

// Returns { "tools/<slug>.html": html, "tools/index.html": html, "sitemap.xml": xml }.
export const toolPages = (products, version) => {
  const names = Object.keys(products);
  const files = {};
  names.forEach(name => {
    const path = `tools/${slug(name)}.html`;
    if (path === "tools/index.html" || files[path]) throw new Error(`products.json: ${name} needs a name that gives a unique page address (${path})`);
    files[path] = toolPage(name, products[name], version);
  });
  const pages = Object.keys(files);
  files["tools/index.html"] = shell({
    path: "tools/index.html",
    title: `${names.length} RMM and Remote Access Tools You Can Block`,
    description: `Search ${names.length} remote access tools by name, Windows file path, domain, IP address or macOS signing identifier.`,
    crumbs: [["Tools", `${site}/tools/`]],
    main: `    <div class="directory-heading"><h1>Tool directory</h1><a href="./index.html">Open policy builder →</a></div>
    <p class="lead">Search by tool name, Windows file path, domain, IP address, Team ID or Signing ID. Policy ${version} covers ${names.length} tools. RMM Guard checks <a href="https://lolrmm.io" target="_blank" rel="noopener noreferrer">lolRMM</a> for updates each month.</p>
    <div class="directory-layout">
      <section aria-label="Tools">
        <div id="directory-controls" hidden>
          <label class="search-field"><span class="visually-hidden">Search tools and rules</span><input type="search" id="search" placeholder="Search tools or rules" autocomplete="off"></label>
          <div class="list-status"><span id="results" role="status"></span><button class="text-button" id="clear" hidden>Clear search</button></div>
          <div class="list-heading"><button id="sort">Tool</button><span>Entries</span><span>Guide</span></div>
        </div>
        <ul class="tool-index" id="tool-list">
${names.map(name => `          <li><a href="./tools/${slug(name)}.html">${escape(name)}</a> <span class="muted">${covers(products[name])}</span></li>`).join("\n")}
        </ul>
        <p class="empty-state" id="empty" hidden>No tools match your search. Try a shorter name or clear the search.</p>
      </section>
      <aside id="tool-detail" aria-label="Tool details" hidden></aside>
    </div>`,
  });
  files["sitemap.xml"] = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${["", "browsers.html", "help.html", "help-ioc.html", "help-macos.html", "help-automation.html", "changelog.html", "tools/", ...pages].map(path => `  <url><loc>${site}/${path}</loc></url>`).join("\n")}
</urlset>
`;
  return files;
};
