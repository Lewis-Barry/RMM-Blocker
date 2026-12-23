import { executionRules } from "./execution.js";

// Only the keywords the generated query uses.
const KEYWORDS = new Set(["let", "dynamic", "where", "has_any", "or", "in", "project", "order", "by", "desc", "extend", "summarize", "endswith", "matches", "regex", "and"]);

const escapeHtml = text => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export function buildNetworkDiscoveryKql(indicators) {
  const domains = indicators.filter(indicator => indicator.type === "DomainName").map(indicator => indicator.value);
  const ips = indicators.filter(indicator => indicator.type === "IpAddress").map(indicator => indicator.value);
  const quote = value => `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  const list = values => `dynamic([\n${values.map(value => `    ${quote(value)}`).join(",\n")}\n])`;
  return [
    "// RMM and Remote Access Tool Blocker - network discovery",
    "// Matches LOLRMM domains and IPs (Defender IOCs) against endpoint network connections.",
    "// Run in Microsoft Defender > Advanced hunting. Lists include every indicator from the bundled IOC CSVs.",
    "// Domains match the hostname in RemoteUrl; a domain resolved to an IP not listed in RMMIPs is",
    "// only found when RemoteUrl carries the hostname.",
    `let RMMDomains = ${list(domains)};`,
    `let RMMIPs = ${list(ips)};`,
    "DeviceNetworkEvents",
    "| where RemoteUrl has_any (RMMDomains) or RemoteIP in~ (RMMIPs)",
    "| project Timestamp, DeviceName, ActionType, RemoteUrl, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessFolderPath",
    "| order by Timestamp desc",
  ].join("\n");
}

// Exact executable names are cheap to match. Batch the other path wildcards
// into small constant regexes to avoid thousands of per-event comparisons.
export function buildExecutionDiscoveryKql(rules) {
  const matches = executionRules(rules);
  const names = [...new Set(matches.filter(rule => rule.exact).map(rule => rule.exact))].sort();
  const patterns = matches.filter(rule => !rule.exact).map(rule => rule.regex);
  const batches = [];
  for (let i = 0; i < patterns.length; i += 25) {
    batches.push(`ImagePathLower matches regex ${JSON.stringify(`(?:${patterns.slice(i, i + 25).join("|")})`)}`);
  }
  const predicate = ["tolower(FileName) in (RMMExecutables)", ...batches].join("\n    or ");
  return [
    "// RMM Guard - Windows process creation in the last 30 days",
    "// Full current block list, including folder/path wildcards; ignores exclusions.",
    "// Process telemetry must exist in Defender. No results are not proof of no execution.",
    `let RMMExecutables = dynamic([\n${names.map(name => `    ${JSON.stringify(name)}`).join(",\n")}\n]);`,
    "DeviceProcessEvents",
    '| where Timestamp >= ago(30d) and ActionType == "ProcessCreated"',
    '| where FileName endswith ".exe"',
    // Defender FolderPath can contain either the folder or the full image path.
    String.raw`| extend ImagePath = iff(isempty(FolderPath), FileName, iff(FolderPath endswith strcat("\\", FileName), FolderPath, strcat(trim_end(@"\\+", FolderPath), "\\", FileName)))`,
    "| extend ImagePathLower = tolower(ImagePath)",
    `| where ${predicate}`,
    "| summarize Executions=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp) by DeviceName, DeviceId, FileName, ImagePath, ProcessVersionInfoProductName",
    "| order by LastSeen desc",
  ].join("\n");
}

const TOKEN = /(\/\/[^\n]*)|("(?:\\.|[^"\\])*")|(\b\d+(?:\.\d+)?\b)|([A-Za-z_][A-Za-z0-9_]*)|([^\sA-Za-z0-9_"]+)/g;

function lineStart(code, index) {
  const newline = code.lastIndexOf("\n", index - 1);
  return code.slice(newline + 1, index).trim() === "";
}

function isLetVariable(code, index) {
  return /\blet\s+$/.test(code.slice(0, index));
}

export function highlightKql(code) {
  let html = "";
  let last = 0;
  for (const match of code.matchAll(TOKEN)) {
    html += escapeHtml(code.slice(last, match.index));
    const [, comment, string, number, word, punct] = match;
    if (comment) html += `<span class="tok-comment">${escapeHtml(comment)}</span>`;
    else if (string) html += `<span class="tok-string">${escapeHtml(string)}</span>`;
    else if (number) html += `<span class="tok-num">${number}</span>`;
    else if (word) {
      const token = KEYWORDS.has(word) ? "tok-keyword"
        : isLetVariable(code, match.index) ? "tok-var"
        : /^[A-Z]/.test(word) && lineStart(code, match.index) ? "tok-table"
        : "";
      html += token ? `<span class="${token}">${escapeHtml(word)}</span>` : escapeHtml(word);
    } else html += `<span class="tok-op">${escapeHtml(punct)}</span>`;
    last = match.index + match[0].length;
  }
  return html + escapeHtml(code.slice(last));
}
