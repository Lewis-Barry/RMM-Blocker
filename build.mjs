// Generates Blocking_RMMsv5.xml and the IOC CSVs from products.json: node build.mjs [--check]
// --check writes nothing and fails if the committed files are out of date.
import { mkdirSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { defenderImportLimit, iocHeaders, iocSources, serializeCsv } from "./ioc.js";
// The page validates the same way, so a rule macOS would reject fails here before it is committed.
import { validateMacos } from "./macos.js";
import { covers, escape, siteHeader, slug, toolPages } from "./tool-pages.mjs";
import { footer, guideMenu } from "./site-shell.mjs";

const root = import.meta.dirname;
const { version, products } = JSON.parse(readFileSync(join(root, "products.json"), "utf8"));
if (!/^\d+\.\d+\.\d+\.\d+$/.test(version)) throw new Error(`products.json: invalid version ${version}`);

const { paths, indicators } = collectProducts(products);
const rules = [...paths.values()].map(({ key, names }) => ({
  path: key,
  // FriendlyName carries the product names, which is how the editor groups rules.
  names: names.join("; "),
  id: `ID_DENY_A_${createHash("md5").update(key.toLowerCase()).digest("hex").toUpperCase()}`,
}));

const csvFiles = defenderFiles(indicators);
const csvs = Object.keys(csvFiles);
const expected = iocSources.map(source => source.slice(2));
if (JSON.stringify(csvs) !== JSON.stringify(expected)) {
  throw new Error(`CSV set changed to ${csvs.join(", ")}; update iocSources in ioc.js to match.`);
}

const files = {
  "Blocking_RMMsv5.xml": policyXml(rules, version),
  ...csvFiles,
  ...toolPages(products, version),
  "llms.txt": siteSummary({ products, version, rules, indicators, csvs }),
};
for (const name of readdirSync(root)) {
  if (!name.endsWith(".html") || name === "tests.html") continue;
  const source = readFileSync(join(root, name), "utf8");
  files[name] = withSiteNavigation(name, source);
}

// Pages of tools that have left products.json.
mkdirSync(join(root, "tools"), { recursive: true });
const orphans = readdirSync(join(root, "tools"), { withFileTypes: true })
  .filter(entry => entry.isFile() && !files[`tools/${entry.name}`]).map(entry => `tools/${entry.name}`);
const stale = Object.keys(files).filter(name => {
  // A Windows checkout (core.autocrlf) has CRLF where the generated text has LF.
  try {
    const current = readFileSync(join(root, name), "utf8");
    return current.replaceAll("\r\n", "\n") !== files[name];
  } catch {
    return true;
  }
});
if (process.argv.includes("--check")) {
  if (stale.length || orphans.length) {
    console.error(`Out of date: ${[...stale, ...orphans].join(", ")}. Run node build.mjs and commit the result.`);
    process.exit(1);
  }
  console.log("Generated files are up to date.");
} else {
  for (const name of stale) writeFileSync(join(root, name), files[name]);
  for (const name of orphans) unlinkSync(join(root, name));
  const pages = stale.filter(name => name.startsWith("tools/")).length;
  const others = stale.filter(name => !name.startsWith("tools/"));
  if (pages) others.push(`${pages} tool pages`);
  const changes = others.join(", ") || "nothing";
  const removed = orphans.length ? ` Removed: ${orphans.join(", ")}.` : "";
  console.log(`${rules.length} deny rules, ${indicators.size} IOCs. Updated: ${changes}.${removed}`);
}

// Keep the first spelling and insertion order. Shared entries are emitted once with all owners.
function addOwner(entries, key, name, type) {
  const normalized = key.toLowerCase();
  let entry = entries.get(normalized);
  if (!entry) {
    entry = { key, names: [], type };
    entries.set(normalized, entry);
  }
  if (entry.type !== type) throw new Error(`products.json: ${key} listed as both a domain and an IP`);
  if (entry.names.includes(name)) throw new Error(`products.json: ${key} listed twice under ${name}`);
  entry.names.push(name);
  return entry;
}

function collectProducts(products) {
  const paths = new Map();
  const indicators = new Map();
  const validFields = new Set(["paths", "domains", "vendorDomains", "ips", "macos"]);
  for (const [name, product] of Object.entries(products)) {
    if (!name.trim() || name.includes(";")) throw new Error(`products.json: invalid product name "${name}"`);
    for (const field of Object.keys(product)) {
      if (!validFields.has(field)) throw new Error(`products.json: ${name} has unknown field "${field}"`);
    }
    if (product.macos) validateMacos(name, product.macos);
    for (const path of product.paths || []) {
      if (!path.startsWith("*\\")) throw new Error(`products.json: ${name} path must start with *\\: ${path}`);
      addOwner(paths, path, name);
    }
    for (const domain of product.domains || []) addOwner(indicators, domain, name, "DomainName");
    for (const domain of product.vendorDomains || []) {
      const entry = addOwner(indicators, domain, name, "DomainName");
      entry.vendor = true;
    }
    for (const ip of product.ips || []) {
      if (!/^[\d.]+$|:/.test(ip)) throw new Error(`products.json: ${name} has invalid IP ${ip}`);
      addOwner(indicators, ip, name, "IpAddress");
    }
  }
  return { paths, indicators };
}

function indicatorRow({ type, key, names, vendor }) {
  const isIp = type === "IpAddress";
  const domainLabel = vendor ? "Vendor-wide network domain" : "Network domain";
  const label = isIp ? "IP address" : domainLabel;
  const shared = names.length > 1 ? ` (+${names.length - 1} more)` : "";
  const recommendation = isIp
    ? "Block network traffic to/from this IP address and investigate any prior connections."
    : "Block connections to this domain and investigate any related activity.";
  return [
    type, key, "2035-07-23T00:00:00Z", "Block", "Medium",
    `LOLRMM - ${names[0]}${shared}`,
    `${label} associated with ${names.join("; ")} - listed by LOLRMM (Living Off the Land RMM) as a remote management or access tool.`,
    recommendation, "", "", "", "true",
  ];
}

function sortedRows(indicators, type) {
  const matching = [...indicators.values()].filter(entry => entry.type === type);
  matching.sort((a, b) => a.key < b.key ? -1 : 1);
  return matching.map(indicatorRow);
}

function defenderFiles(indicators) {
  // Committed CSVs use LF line endings. Editor downloads keep CRLF.
  const csv = rows => serializeCsv([iocHeaders, ...rows]).replaceAll("\r\n", "\n");
  const files = {};
  const domains = sortedRows(indicators, "DomainName");
  for (let index = 0; index < domains.length; index += defenderImportLimit) {
    const part = index / defenderImportLimit + 1;
    const rows = domains.slice(index, index + defenderImportLimit);
    files[`IOC/Defender_IOC_LOLRMM_Domains_Part${part}.csv`] = csv(rows);
  }
  files["IOC/Defender_IOC_LOLRMM_IPs.csv"] = csv(sortedRows(indicators, "IpAddress"));
  return files;
}

// Hand-written pages get the same header as the tool pages, so the nav cannot drift.
function withSiteNavigation(name, source) {
  let html = source.replaceAll("\r\n", "\n");
  html = html.replace(/  <header>[\s\S]*?<\/header>/, () => siteHeader(`./${name}`));
  // Keep section outlines and guide content in the pages. Only the shared links are generated.
  function region(key, content) {
    const start = `<!-- begin ${key} -->`;
    const end = `<!-- end ${key} -->`;
    const from = html.indexOf(start);
    const to = html.indexOf(end);
    if (from < 0 || to < from) throw new Error(`${name}: missing ${key} markers`);
    html = html.slice(0, from + start.length) + "\n" + content + "\n  " + html.slice(to);
  }
  region("footer", footer(name));
  if (name.startsWith("help")) region("guides", guideMenu(name));
  return html;
}

function policyXml(rules, version) {
  return `﻿<?xml version="1.0" encoding="utf-8"?>
<SiPolicy PolicyType="Base Policy" xmlns="urn:schemas-microsoft-com:sipolicy">
  <VersionEx>${version}</VersionEx>
  <PolicyID>{01A11AD0-7091-7896-89DD-447C515BCB5D}</PolicyID>
  <BasePolicyID>{01A11AD0-7091-7896-89DD-447C515BCB5D}</BasePolicyID>
  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
  <Rules>
${[
  // Only what the FilePath deny rules need: UMCI enforces them, and the policy ships unsigned.
  "Enabled:UMCI", "Enabled:Unsigned System Integrity Policy",
  // Keeps PowerShell out of Constrained Language Mode, and lets policy updates apply without a reboot.
  "Disabled:Script Enforcement", "Enabled:Update Policy No Reboot",
].map(option => `    <Rule>\n      <Option>${option}</Option>\n    </Rule>\n`).join("")}  </Rules>
  <FileRules>
    <Allow ID="ID_ALLOW_A_01A11AD07D26700D8EDAEAE7BCA230CA" FileName="*" />
    <Allow ID="ID_ALLOW_A_01A11AD07D267379A61354F55A54B548" FileName="*" />
${rules.map(rule => `    <Deny ID="${rule.id}" FriendlyName="${escape(rule.names)}" FilePath="${escape(rule.path)}" />\n`).join("")}  </FileRules>
  <SigningScenarios>
    <SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_WINDOWS" FriendlyName="User Mode Code Integrity">
      <ProductSigners>
        <FileRulesRef>
          <FileRuleRef RuleID="ID_ALLOW_A_01A11AD07D26700D8EDAEAE7BCA230CA" />
${rules.map(rule => `          <FileRuleRef RuleID="${rule.id}" />\n`).join("")}        </FileRulesRef>
      </ProductSigners>
    </SigningScenario>
    <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1" FriendlyName="Kernel Mode Code Integrity">
      <ProductSigners>
        <FileRulesRef>
          <FileRuleRef RuleID="ID_ALLOW_A_01A11AD07D267379A61354F55A54B548" />
        </FileRulesRef>
      </ProductSigners>
    </SigningScenario>
  </SigningScenarios>
  <Settings>
    <Setting Provider="AllHostIds" Key="AllKeys" ValueName="EnterpriseDefinedClsId">
      <Value>
        <Boolean>true</Boolean>
      </Value>
    </Setting>
    <Setting Provider="PolicyInfo" Key="Information" ValueName="Name">
      <Value>
        <String>Blocking RMMs - Remote Monitor and Management</String>
      </Value>
    </Setting>
    <Setting Provider="PolicyInfo" Key="Information" ValueName="Id">
      <Value>
        <String>129661</String>
      </Value>
    </Setting>
  </Settings>
</SiPolicy>
`;
}

// Crawlers that read raw files get the tool list here and in the tool pages.
function siteSummary({ products, version, rules, indicators, csvs }) {
  return `# RMM Guard

> Free builder at https://rmmguard.com/ that blocks unapproved RMM (remote monitoring and management) and remote access tools on Windows and macOS. Exclude the tools you trust, then export an Intune App Control for Business policy (formerly WDAC, Windows Defender Application Control; both names are still in use), indicator (IOC) CSVs for Microsoft Defender, and a macOS deny list for Intune. By Lewis Barry, Microsoft MVP for Intune.

Policy version ${version}: ${Object.keys(products).length} tools, ${rules.length} Windows deny rules, ${indicators.size} network indicators. The tool list is synced monthly from lolRMM (https://lolrmm.io).

## Why block unapproved RMM tools

Blocking unwanted RMM and remote access tools is part of good endpoint security posture management (ESPM): only the remote tools an organisation has approved should be able to run or connect. The Microsoft Digital Defense Report 2026 (page 69, "RMM tools as a post-compromise standard") says the breadth and volume of RMM abuse continues to grow, and that "the appearance of an unsanctioned RMM agent has become one of the most reliable mid-stage indicators of a human-operated intrusion". According to the report, RMM agents are typically introduced within minutes of a threat actor establishing a foothold and are configured to auto-launch on logon, and because RMM platforms ship with file transfer, scripting, screen sharing, unattended logon and session recording, a single agent gives threat actors "the operational reach of a senior administrator".
## Key facts

- Windows: an App Control for Business (WDAC) deny policy (XML) that matches each tool's expected file name and path. Designed for Windows 11 24H2 and newer. Deploy in Intune under Endpoint security > App Control for Business > Create > XML upload. The policy is enforced, so start with a pilot device group.
- Windows discovery: copy a 30-day Defender process-event KQL query or a read-only PowerShell script that checks retained Security/Sysmon process events and currently running executables, with a concise per-device summary and CSV details. Both match the full Windows block list to inform exclusions; no matches do not establish that a tool never ran.
- Network: CSVs of each tool's domains and IPs for Defender indicators (Settings > Endpoints > Indicators), at most ${defenderImportLimit} rows per file. Needs custom network indicators on and network protection in block mode. Applies to Windows and macOS devices.
- macOS: denies tools by the vendor's code signature (Team ID) through the Intune settings catalog, App Settings > Denied Binaries. Needs macOS 27 or newer and a supervised Mac enrolled through Automated Device Enrollment. Preview, with no audit mode. Only tools with a verified Mac signature are covered.
- Limits: the Windows policy matches by file name and path, not by hash or publisher signature, so renamed copies or tools run from unexpected folders can get past it. Pair it with the Defender indicators and treat it as one layer.
- A second builder blocks every web browser except Microsoft Edge with an App Control for Business (WDAC) policy.

## Pages

- [Policy builder](https://rmmguard.com/): pick exclusions and download the policy
- [Browser blocker](https://rmmguard.com/browsers.html): block browsers other than Microsoft Edge
- [Deploy App Control for Business (WDAC) with Intune](https://rmmguard.com/help.html): step-by-step upload and pilot guide
- [Import Defender indicators](https://rmmguard.com/help-ioc.html): prepare protection, import the CSVs, verify
- [macOS app control with Intune](https://rmmguard.com/help-macos.html): Graph Explorer, portal and PowerShell routes
- [Automate with PowerShell](https://rmmguard.com/help-automation.html): keep Intune and Defender in sync from GitHub Actions, Azure DevOps or an Azure Automation runbook
- [Tool directory](https://rmmguard.com/tools/): search tools by name, file path, network indicator or macOS signature
- [Changelog](https://rmmguard.com/changelog.html): tools, executables and domains added each month

## Data

- [products.json](https://rmmguard.com/products.json): every tool with its file paths, domains, IPs and macOS signatures
- [Blocking_RMMsv5.xml](https://rmmguard.com/Blocking_RMMsv5.xml): the full App Control for Business (WDAC) policy with no exclusions
- Retrieval links for automation: https://rmmguard.com/api/wdac.xml, https://rmmguard.com/api/iocs.csv (all indicators in one file) and https://rmmguard.com/api/macos.json return the latest lists; add one exclude=TOOL-NAME query parameter per tool to leave out. An unknown tool name returns HTTP 400. With ScreenConnect excluded, screenconnect=INSTANCE-ID on wdac.xml allows only that instance to be installed.
${csvs.map(name => `- [${name.split("/")[1]}](https://rmmguard.com/${name}): Defender indicator import file`).join("\n")}
- [changelog.json](https://rmmguard.com/changelog.json): machine-readable changelog
- [Source on GitHub](https://github.com/Lewis-Barry/RMM-Blocker)

## Tools blocked

Each tool is blocked unless you exclude it. Each links to its page. In brackets: where it is covered.

${Object.entries(products).map(([name, product]) => `- [${name}](https://rmmguard.com/tools/${slug(name)}.html) (${covers(product)})`).join("\n")}
`;
}
