import { parsePolicy, excludedRuleIds, exportPolicy } from "./policy.js?v=2";
import { loadIocs, filterIocs, exportIocBatches, serializeCsv, iocHeaders } from "./ioc.js";
import { buildExecutionDiscoveryKql, buildNetworkDiscoveryKql, highlightKql } from "./kql.js?v=2";
import { loadMacProducts, filterMacRules, buildIntunePolicy, buildPowerShellScript, reportMissingUrl } from "./macos.js";
import { buildExecutionPowerShell } from "./execution.js";
import { buildSyncCommand } from "./automation.js?v=2";
import { screenConnect, isInstanceId, instanceRules } from "./screenconnect.js";
import { collection, rememberView } from "./collection.js";

const byId = id => document.getElementById(id);
const excluded = new Set();
const itemName = document.body.classList.contains("browser-builder") ? "browsers" : "tools";
// The browser page shares this script without the IOC panel; each page's body names the XML to load.
const hasIocs = !!byId("ioc-output");
// Platform choice: both on by default, macOS loads products.json when ticked. Both share the one selection.
const hasMac = !!byId("link-macos");
const windowsOn = () => !byId("link-windows") || byId("link-windows").checked;
const macOn = () => hasMac && byId("link-macos").checked;
const policyFile = document.body.dataset.policy;
let policy;
let tools = [];
let controls;
let resetSelection;
let visibleRows = [];
let iocData;
let iocLoading = false;
let iocError;
let iocExportKey;
let iocBatches = [];
let iocPromise;
let kqlText = "";
let pendingCsv;
let macData;
let macLoading = false;
let macError;
// One shared load for CSV downloads and the KQL popup; a failure clears it so the next try refetches.
function loadIocsOnce() {
  return iocPromise ||= loadIocs(policy.tools.map(tool => tool.name)).catch(error => {
    iocPromise = undefined;
    throw error;
  });
}

function releaseIocDownloads() {
  iocBatches = [];
  iocExportKey = undefined;
  byId("ioc-download").hidden = true;
}

function showIocError(error) {
  console.error(error);
  iocError = error;
  releaseIocDownloads();
  byId("ioc-error").textContent = `${error.message} Reload to retry the CSV download. The XML is still available.`;
  byId("ioc-error").hidden = false;
}

function saveFile(text, name, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// One titled, copyable list in a tool's expanded panel: a heading with a count and Copy, then one value per line.
function makeGroup(title, toolName, listClass) {
  const group = document.createElement("section");
  group.className = "detail-group";
  const heading = document.createElement("h4");
  const count = document.createElement("span");
  count.className = "detail-count";
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "copy-button";
  copy.textContent = "Copy";
  copy.setAttribute("aria-label", `${title}: copy list for ${toolName}`);
  const list = document.createElement("pre");
  list.className = `detail-list ${listClass}`;
  const code = document.createElement("code");
  list.append(code);
  copy.addEventListener("click", () => copyWith(copy, code.textContent, "Copy"));
  heading.append(`${title} `, count, copy);
  group.append(heading, list);
  return { group, set(values) { code.textContent = values.join("\n"); count.textContent = values.length; } };
}

function attachIocDetails() {
  for (const entry of tools) {
    entry.iocs = iocData.indicators.filter(indicator => indicator.tools.includes(entry.tool.name));
    entry.iocSearchText = entry.iocs.map(indicator => indicator.value).join(" ").toLowerCase();
    entry.iocGroup.set(entry.iocs.map(indicator => indicator.value));
    entry.counts.textContent = [entry.ruleSummary, entry.iocs.length ? `${entry.iocs.length} IOC${entry.iocs.length === 1 ? "" : "s"}` : ""].filter(Boolean).join(" · ");
  }
}

function csvText(indicators) {
  return serializeCsv([iocHeaders, ...indicators.map(indicator => indicator.values)]);
}

function updateCsvChoice() {
  const total = iocBatches.reduce((sum, batch) => sum + batch.count, 0);
  const skipped = pendingCsv.skipped.size;
  const files = `${iocBatches.length} CSV${iocBatches.length === 1 ? "" : "s"}`;
  byId("csv-download").disabled = skipped === total;
  byId("csv-download").textContent = skipped ? `Download without ${skipped}` : `Download ${files}`;
}

// Saves every batch, leaving out the skipped indicators. Staggered so browsers don't drop the extra files.
function downloadCsvs(skipped) {
  iocBatches.forEach((batch, index) => {
    const rows = batch.indicators.filter(indicator => !skipped.has(indicator));
    if (!rows.length) return;
    const name = skipped.size ? batch.name.replace(/\.csv$/, "_excluded.csv") : batch.name;
    setTimeout(() => saveFile(csvText(rows), name, "text/csv;charset=utf-8"), index * 500);
  });
}

function openCsvChoice(unmatched) {
  pendingCsv = { skipped: new Set() };
  byId("csv-modal-desc").textContent = "These domains and IPs belong to remote tools that have no WDAC entry. Tick each one your business uses to leave it out of every CSV.";
  byId("csv-modal-list").replaceChildren(...unmatched.map(({ indicator, part }) => {
    const item = document.createElement("li");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.setAttribute("aria-label", `Leave ${indicator.value} out of every CSV`);
    box.addEventListener("change", () => {
      if (box.checked) pendingCsv.skipped.add(indicator);
      else pendingCsv.skipped.delete(indicator);
      updateCsvChoice();
    });
    const code = document.createElement("code");
    code.textContent = indicator.value;
    const type = document.createElement("span");
    type.className = "rule-type";
    type.textContent = `${indicator.type === "IpAddress" ? "IP" : "Domain"} · CSV ${part}`;
    item.append(box, code, type);
    return item;
  }));
  updateCsvChoice();
  byId("csv-modal").showModal();
}

function updateIocs() {
  if (hasIocs) {
    byId("ioc-status").hidden = !!iocError;
    byId("tools").setAttribute("aria-busy", String(iocLoading));
  }
  for (const entry of tools) {
    entry.iocCount.hidden = !hasIocs || !iocData || !!entry.iocs.length || !excluded.has(entry.tool.name);
    entry.iocGroup.group.hidden = !entry.iocs.length;
    entry.iocCount.classList.toggle("unclassified-warning", hasIocs && excluded.has(entry.tool.name) && !entry.iocs.length);
    entry.iocCount.textContent = "No linked IOCs.";
    entry.checkbox.setAttribute("aria-describedby",
      [entry.total, entry.warning, entry.iocCount, entry.macCount]
        .filter(element => element && !element.hidden)
        .map(element => element.id).join(" "));
  }
  if (!hasIocs) return;
  if (iocLoading) {
    byId("ioc-status").textContent = "Loading IOCs...";
    return;
  }
  if (iocError) {
    byId("ioc-status").textContent = "";
    return;
  }
  if (!iocData) return;
  const key = JSON.stringify([...excluded].sort());
  if (key === iocExportKey) return;
  try {
    const { retained, sharedRemoved } = filterIocs(iocData, excluded);
    const batches = exportIocBatches(retained);
    releaseIocDownloads();
    byId("ioc-status").textContent = `${retained.length} indicators kept · ${iocData.indicators.length - retained.length} removed · ${batches.length} CSV${batches.length === 1 ? "" : "s"}`;
    iocBatches = batches.map((batch, index) => ({
      ...batch,
      name: `Defender_IOCs${excluded.size ? "_custom" : ""}_Part${index + 1}_of${batches.length}.csv`,
    }));
    byId("ioc-download").textContent = `Download ${batches.length === 1 ? "1 CSV" : `${batches.length} CSVs`}`;
    byId("ioc-download").hidden = !batches.length;
    byId("ioc-shared").hidden = !sharedRemoved.length;
    byId("ioc-shared-summary").textContent = `${sharedRemoved.length} shared indicator${sharedRemoved.length === 1 ? "" : "s"} removed for other tools`;
    const list = document.createDocumentFragment();
    for (const indicator of sharedRemoved) {
      const item = document.createElement("li");
      item.textContent = `${indicator.value}: ${indicator.owners.map(owner => owner.name).join("; ")}`;
      list.append(item);
    }
    byId("ioc-shared-list").replaceChildren(list);
    iocExportKey = key;
  } catch (error) {
    showIocError(error);
    byId("ioc-status").textContent = "";
    byId("ioc-status").hidden = true;
  }
}

async function enableIocs() {
  if (iocLoading) { update(); return; }
  iocError = undefined;
  byId("ioc-error").hidden = true;
  if (iocData) { update(); return; }
  iocLoading = true;
  update();
  try {
    iocData = await loadIocsOnce();
    attachIocDetails();
  } catch (error) {
    iocData = undefined;
    showIocError(error);
  } finally {
    iocLoading = false;
    update();
  }
}

// The one ScreenConnect instance to allow. The field is the only state; it counts only while ScreenConnect is excluded.
const instanceId = () => excluded.has(screenConnect) ? byId("instance-id").value.trim().toLowerCase() : "";

function makeInstanceField() {
  const box = document.createElement("div");
  box.className = "tool-option";
  box.hidden = true;
  box.innerHTML = `<label for="instance-id">ScreenConnect instance ID (optional)</label>
    <input id="instance-id" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" aria-describedby="instance-hint">
    <p id="instance-hint" class="rule-count"></p>`;
  box.querySelector("input").addEventListener("input", updateInstance);
  return box;
}

function updateInstance() {
  if (!byId("instance-id")) return;
  byId("instance-edit").hidden = !excluded.has(screenConnect);
  const id = instanceId();
  const invalid = !!id && !isInstanceId(id);
  const hint = byId("instance-hint");
  byId("instance-id").closest(".tool-option").hidden = !excluded.has(screenConnect);
  byId("instance-id").setAttribute("aria-invalid", String(invalid));
  hint.classList.toggle("invalid", invalid);
  hint.textContent = invalid
    ? "Enter all 16 characters from the folder name, 0-9 and a-f."
    : id ? "Windows blocks installed clients from other instances. This rule doesn’t cover one-time support sessions."
      : "Leave blank to allow all instances. Find the 16-character ID in the folder name C:\\Program Files (x86)\\ScreenConnect Client (ID).";
  // Repeated next to the exports, because a search can hide the row while the ID still changes the file.
  const note = byId("instance-note");
  note.hidden = !id;
  note.classList.toggle("invalid", invalid);
  note.textContent = invalid
    ? "Correct the ScreenConnect instance ID to export the WDAC policy."
    : id ? `ScreenConnect instance ${id} only · ${instanceRules(id).length} rules added` : "";
  byId("download").disabled = byId("links-open").disabled = invalid;
}

// A filter or page change can hide the input even while it affects the XML.
byId("instance-edit")?.addEventListener("click", () => {
  const field = byId("instance-id");
  if (!field.getClientRects().length) {
    byId("link-windows").checked = true;
    byId("filter").value = "all";
    byId("search").value = screenConnect;
    controls.restart();
  }
  field.focus();
});

function showError(error) {
  console.error(error);
  byId("error").textContent = `${error.message} No policy was downloaded. Reload the page to retry.`;
  byId("error").hidden = false;
}

function makeTool(tool, index) {
  const row = document.createElement("li");
  row.className = "tool";
  const top = document.createElement("div");
  top.className = "tool-top";
  const name = document.createElement("h3");
  name.className = "tool-title";
  const disclosure = document.createElement("button");
  disclosure.className = "row-button tool-expand";
  disclosure.id = `tool-${index}`;
  disclosure.type = "button";
  disclosure.textContent = tool.name;
  name.append(disclosure);
  const info = document.createElement("div");
  info.className = "tool-info";
  info.id = `tool-info-${index}`;
  info.hidden = true;
  disclosure.setAttribute("aria-expanded", "false");
  disclosure.setAttribute("aria-controls", info.id);
  disclosure.addEventListener("click", () => {
    info.hidden = !info.hidden;
    disclosure.setAttribute("aria-expanded", String(!info.hidden));
  });
  const total = document.createElement("span");
  total.className = "rule-total";
  total.id = `rule-total-${index}`;
  disclosure.setAttribute("aria-describedby", total.id);
  const counts = document.createElement("div");
  counts.className = "rule-count";
  counts.id = `rule-count-${index}`;
  const folders = tool.rules.filter(rule => rule.kind === "Folder").length;
  const filenames = tool.rules.length - folders;
  counts.textContent = [
    filenames ? `${filenames} filename${filenames === 1 ? "" : "s"}` : "",
    folders ? `${folders} folder${folders === 1 ? "" : "s"}` : "",
  ].filter(Boolean).join(" · ");
  const label = document.createElement("label");
  label.className = "exclude-label";
  const checkbox = document.createElement("input");
  checkbox.id = `exclude-${index}`;
  checkbox.autocomplete = "off";
  checkbox.type = "checkbox";
  checkbox.setAttribute("aria-label", `Exclude ${tool.name} from block list`);
  const action = document.createElement("span");
  action.className = "visually-hidden";
  action.textContent = tool.name;
  checkbox.addEventListener("change", () => {
    const position = visibleRows.indexOf(row);
    const hadFocus = document.activeElement === checkbox;
    resetSelection = undefined;
    if (checkbox.checked) excluded.add(tool.name);
    else excluded.delete(tool.name);
    update();
    if (hadFocus && !visibleRows.includes(row)) {
      const next = visibleRows[position] || visibleRows.at(-1);
      (next?.querySelector("input") || byId("filter")).focus();
    }
  });
  label.append(checkbox, action);
  const platform = document.createElement("span");
  platform.className = "tool-platform";
  platform.hidden = true;
  top.append(name, platform, total, label);
  row.append(top);
  const warning = document.createElement("p");
  warning.className = "shared-warning";
  warning.id = `shared-warning-${index}`;
  warning.hidden = true;
  if (tool.name === screenConnect) row.append(makeInstanceField());
  row.append(warning);
  const iocCount = document.createElement("p");
  iocCount.className = "rule-count ioc-count";
  iocCount.id = `ioc-coverage-${index}`;
  iocCount.hidden = true;
  const macCount = document.createElement("p");
  macCount.className = "rule-count ioc-count";
  macCount.id = `mac-coverage-${index}`;
  macCount.hidden = true;
  const paths = makeGroup("Blocked paths", tool.name, "execution-rule-list");
  paths.set(tool.rules.map(rule => rule.path));
  const iocGroup = makeGroup("Network indicators", tool.name, "ioc-list");
  iocGroup.group.hidden = true;
  const macGroup = makeGroup("macOS denied binaries", tool.name, "mac-list");
  macGroup.group.hidden = true;
  const missing = document.createElement("p");
  missing.className = "missing-rule";
  missing.textContent = "No verified macOS rule for this tool.";
  info.append(counts, paths.group, iocGroup.group, macGroup.group, missing);
  if (tool.name === screenConnect) {
    const note = document.createElement("p");
    note.className = "muted";
    note.textContent = "To allow one installed client, tick Exclude and enter your ScreenConnect instance ID.";
    info.prepend(note);
  }
  row.append(info, iocCount, macCount);
  return {
    tool, row, checkbox, counts, ruleSummary: counts.textContent, warning, total, missing, info, disclosure,
    platform, paths, iocGroup, macGroup, iocCount, iocs: [], iocSearchText: "",
    macCount, macRules: [], macSearchText: "",
    searchText: `${tool.name} ${tool.rules.map(rule => `${rule.path} ${rule.path.replaceAll("*", "")}`).join(" ")}`.toLowerCase(),
  };
}

function update() {
  const ids = excludedRuleIds(policy, excluded);
  const query = byId("search").value.trim().toLowerCase();
  const filter = byId("filter").value;
  const windows = windowsOn();
  const mac = macOn();
  let eligible = 0;
  for (const entry of tools) {
    const selected = excluded.has(entry.tool.name);
    const sharedRemoved = entry.tool.rules.filter(rule => ids.has(rule.id) && rule.names.length > 1);
    entry.checkbox.checked = selected;
    entry.row.classList.toggle("excluded", selected);
    entry.warning.hidden = !sharedRemoved.length;
    entry.warning.textContent = selected
      ? `Also unblocks ${sharedRemoved.map(rule => rule.path).join(", ")} for ${[...new Set(sharedRemoved.flatMap(rule => rule.names).filter(name => name !== entry.tool.name))].join(", ")}.`
      : `${sharedRemoved.map(rule => rule.path).join(", ")} unblocked by another exclusion.`;
    const searchText = `${windows ? entry.searchText : entry.tool.name.toLowerCase()} ${hasIocs ? entry.iocSearchText : ""} ${mac ? entry.macSearchText : ""}`;
    // A row stays when a chosen platform covers it; with only macOS chosen, Windows-only tools drop out.
    const onPlatform = windows || (mac && entry.macRules.length > 0);
    if (onPlatform) eligible++;
    entry.row.hidden = !onPlatform || !searchText.includes(query) ||
      (filter === "excluded" && !selected) || (filter === "blocked" && selected);
    entry.paths.group.hidden = !windows;
    entry.counts.hidden = !windows;
    entry.missing.hidden = !mac || !macData || !!entry.macRules.length || selected;
    const count = (windows ? entry.tool.rules.length : 0) + (mac ? entry.macRules.length : 0) + entry.iocs.length;
    entry.total.textContent = count;
    entry.total.setAttribute("aria-label", `${count} ${count === 1 ? "rule" : "rules"} for ${entry.tool.name}`);
  }
  byId("remaining-count").textContent = policy.rules.length - ids.size;
  byId("excluded-count").textContent = excluded.size;
  byId("removed-count").textContent = ids.size;
  byId("reset").disabled = !excluded.size && !resetSelection;
  byId("reset").textContent = resetSelection ? "Undo reset" : excluded.size ? `Reset (${excluded.size})` : "Reset";
  const pending = (mac && !macData && !macError) || (hasIocs && !iocData && !iocError);
  visibleRows = controls.display(eligible, pending);
  byId("no-exclusions").hidden = !!excluded.size;
  byId("selection-details").hidden = !excluded.size;
  byId("selection-summary").textContent = `Excluded ${itemName} (${excluded.size})`;
  byId("selection-list").replaceChildren(...[...excluded].sort().map(name => {
    const item = document.createElement("li");
    item.textContent = name;
    return item;
  }));
  updateInstance();
  // macOS first: updateIocs builds each checkbox's aria-describedby from what is visible, including the macOS mark.
  updateMacs();
  updateIocs();
}

// ---- macOS app control (same selection, separate file) ----
function attachMacDetails() {
  const byName = new Map(macData.tools.map(tool => [tool.name, tool]));
  for (const entry of tools) {
    const macTool = byName.get(entry.tool.name);
    entry.macRules = macTool ? macTool.rules : [];
    entry.macSearchText = entry.macRules.map(rule => rule.label).join(" ").toLowerCase();
    if (!macTool) continue;
    entry.macGroup.set(entry.macRules.map(rule => rule.label));
    const source = document.createElement("p");
    source.className = "muted";
    const link = document.createElement("a");
    link.href = macTool.source;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = `installer checked ${macTool.verified}`;
    source.append("Source: ", link);
    entry.macGroup.group.append(source);
  }
}

function showMacError(error) {
  console.error(error);
  macError = error;
  byId("mac-error").textContent = `${error.message} macOS exports unavailable; XML unaffected. Untick and tick macOS to retry.`;
  byId("mac-error").hidden = false;
}

// Only tools in this policy can be excluded, so a tool with macOS rules but no WDAC entry stays denied.
const macRetained = () => filterMacRules(macData, new Set([...excluded].filter(name => macData.tools.some(tool => tool.name === name)))).retained;

function updateMacs() {
  if (byId("wdac-card")) byId("wdac-card").hidden = !windowsOn();
  if (!hasMac) return;
  const enabled = byId("link-macos").checked;
  const ready = enabled && macData && !macError;
  byId("mac-card").hidden = !enabled;
  byId("mac-download-intune").classList.toggle("primary", !windowsOn());
  byId("mac-status").hidden = !enabled || macError || !macData;
  // Without data the buttons would only throw, so they stay disabled until the rules are in.
  for (const id of ["mac-rules-open", "mac-download-intune", "mac-download-ps"]) byId(id).disabled = !ready;
  for (const entry of tools) {
    const covered = entry.macRules.length > 0;
    entry.macCount.hidden = !enabled || !macData || covered || !excluded.has(entry.tool.name);
    entry.macGroup.group.hidden = !enabled || !covered;
    entry.platform.hidden = false;
    entry.platform.textContent = covered ? "Win · Mac" : "Win";
    entry.macCount.classList.toggle("unclassified-warning", !entry.macCount.hidden);
    entry.macCount.textContent = "No macOS rules.";
  }
  if (!enabled) { byId("mac-status").textContent = ""; return; }
  if (macLoading) { byId("mac-status").hidden = false; byId("mac-status").textContent = "Loading macOS rules..."; return; }
  if (!ready) return;
  const retained = macRetained();
  const known = new Set(policy.tools.map(tool => tool.name));
  const macOnly = macData.tools.filter(tool => !known.has(tool.name)).map(tool => tool.name);
  byId("mac-status").textContent = `${retained.length} rules kept · ${macData.rules.length - retained.length} removed · ${macData.tools.length} tools covered${macOnly.length ? ` · macOS-only: ${macOnly.join(", ")}` : ""}`;
  for (const id of ["mac-rules-open", "mac-download-intune", "mac-download-ps"]) byId(id).disabled = !retained.length;
}

async function enableMacs() {
  if (!byId("link-macos").checked && !windowsOn()) byId("link-windows").checked = true;
  if (!byId("link-macos").checked || macLoading) { update(); return; }
  macError = undefined;
  byId("mac-error").hidden = true;
  if (macData) { update(); return; }
  macLoading = true;
  update();
  try {
    macData = await loadMacProducts();
    attachMacDetails();
    byId("mac-report-missing").href = reportMissingUrl(document.querySelector(".source-link").href.replace(/\/$/, ""));
  } catch (error) {
    macData = undefined;
    showMacError(error);
  } finally {
    macLoading = false;
    update();
  }
}

byId("link-macos")?.addEventListener("change", () => {
  enableMacs();
  controls.restart();
});
const macDownloads = { "mac-download-intune": [buildIntunePolicy, "json", "application/json;charset=utf-8"], "mac-download-ps": [buildPowerShellScript, "ps1", "text/plain;charset=utf-8"] };
for (const [id, [build, extension, type]] of Object.entries(macDownloads)) {
  byId(id)?.addEventListener("click", () => {
    try {
      saveFile(build(macRetained(), macData.version), `RMM_Denied_Binaries_Intune${excluded.size ? "_custom" : ""}.${extension}`, type);
      byId("mac-error").hidden = true;
    } catch (error) {
      showMacError(error);
    }
  });
}

// A copy button that shows what happened: Copied, or Copy failed when the clipboard is unavailable.
async function copyWith(button, text, restore) {
  let state = "copied";
  try { await navigator.clipboard.writeText(text); } catch (error) { console.error(error); state = "copy-failed"; }
  button.classList.remove("copied", "copy-failed");
  button.classList.add(state);
  if (restore) button.textContent = state === "copied" ? "Copied" : "Copy failed";
  clearTimeout(button._copyTimer);
  button._copyTimer = setTimeout(() => { button.classList.remove(state); if (restore) button.textContent = restore; }, 1500);
}

// A value shown as a button that copies itself.
function chip(value) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "copy-chip";
  button.setAttribute("aria-label", `Copy ${value}`);
  const code = document.createElement("span");
  code.textContent = value;
  button.insertAdjacentHTML("beforeend", '<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" stroke="currentColor"/><path d="M10.5 5.5v-2a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2" stroke="currentColor"/></svg>');
  button.prepend(code);
  button.addEventListener("click", () => copyWith(button, value));
  return button;
}

// One link per output to the Worker in worker/index.js, which filters the latest published files by these exclusions.
byId("links-open")?.addEventListener("click", () => {
  const query = excluded.size ? `?${new URLSearchParams([...excluded].sort().map(name => ["exclude", name]))}` : "";
  byId("links-scope").textContent = excluded.size
    ? `minus your ${excluded.size} excluded tool${excluded.size === 1 ? "" : "s"}`
    : "in full, because no tools are excluded";
  byId("links-modal-list").replaceChildren(...[
    ["WDAC policy", "XML", "wdac.xml"],
    ["Defender indicators", "one CSV with every row; split it for the portal's 500-row import limit", "iocs.csv"],
    ["macOS app control", "Intune settings catalog JSON; excluded tools without Mac rules change nothing", "macos.json"],
  ].map(([name, note, file]) => {
    const item = document.createElement("li");
    item.className = "rule-group";
    const heading = document.createElement("div");
    heading.className = "rule-group-name";
    const detail = document.createElement("span");
    detail.className = "muted";
    detail.textContent = note;
    heading.append(document.createTextNode(name), detail);
    const row = document.createElement("div");
    row.className = "chip-row link-row";
    const instance = file === "wdac.xml" && instanceId() ? `&screenconnect=${instanceId()}` : "";
    row.append(chip(`https://rmmguard.com/api/${file}${query}${instance}`));
    item.append(heading, row);
    return item;
  }));
  byId("links-command").replaceChildren(chip(buildSyncCommand(excluded, instanceId())));
  byId("links-modal").showModal();
});
byId("links-close")?.addEventListener("click", () => byId("links-modal").close());
byId("links-modal")?.addEventListener("click", event => {
  if (event.target === byId("links-modal")) byId("links-modal").close();
});

// The portal route: one block per tool with its Team ID and Signing IDs, each value a click-to-copy chip.
let macListText = "";
let macCopyLabel = "";
byId("mac-rules-open")?.addEventListener("click", () => {
  const retained = macRetained();
  macListText = ["Team ID\tSigning ID\tTools", ...retained.map(rule => `${rule.teamId}\t${rule.signingId || ""}\t${rule.names.join("; ")}`)].join("\n");
  const line =(label, values) => {
    const name = document.createElement("span");
    name.className = "rule-label";
    name.textContent = label;
    const row = document.createElement("div");
    row.className = "chip-row";
    row.append(...values.map(chip));
    return [name, row];
  };
  byId("mac-modal-list").replaceChildren(...[...Map.groupBy(retained, rule => rule.names.join("; "))].map(([name, rules]) => {
    const item = document.createElement("li");
    item.className = "rule-group";
    const heading = document.createElement("div");
    heading.className = "rule-group-name";
    const count = document.createElement("span");
    count.className = "muted";
    count.textContent = `${rules.length} ${rules.length === 1 ? "entry" : "entries"}`;
    heading.append(document.createTextNode(name), count);
    const teamIds = [...new Set(rules.map(rule => rule.teamId))];
    const signingIds = rules.map(rule => rule.signingId).filter(Boolean);
    item.append(heading, ...line(teamIds.length === 1 ? "Team ID" : "Team IDs", teamIds));
    if (signingIds.length) item.append(...line(signingIds.length === 1 ? "Signing ID" : "Signing IDs", signingIds));
    return item;
  }));
  macCopyLabel = `Copy ${retained.length} rule${retained.length === 1 ? "" : "s"}`;
  byId("mac-copy").textContent = macCopyLabel;
  byId("mac-modal").showModal();
});
byId("mac-close")?.addEventListener("click", () => byId("mac-modal").close());
byId("mac-modal")?.addEventListener("click", event => {
  if (event.target === byId("mac-modal")) byId("mac-modal").close();
});
byId("mac-copy")?.addEventListener("click", () => copyWith(byId("mac-copy"), macListText, macCopyLabel));

// At least one platform stays chosen.
byId("link-windows")?.addEventListener("change", () => {
  if (!byId("link-windows").checked && !macOn()) byId("link-windows").checked = true;
  controls.restart();
});
byId("reset").addEventListener("click", () => {
  const field = byId("instance-id");
  if (resetSelection) {
    for (const name of resetSelection.names) excluded.add(name);
    if (field) field.value = resetSelection.instance;
    resetSelection = undefined;
  } else {
    resetSelection = { names: [...excluded], instance: field?.value };
    excluded.clear();
    if (field) field.value = "";
  }
  update();
});

if (hasIocs) window.addEventListener("pagehide", releaseIocDownloads);
window.addEventListener("pageshow", () => { if (policy) update(); });
byId("download").addEventListener("click", () => {
  try {
    const xml = exportPolicy(policy, excluded, instanceId());
    const name = policyFile.split("/").pop();
    saveFile(xml, excluded.size ? name.replace(/\.xml$/, "_custom.xml") : name, "application/xml;charset=utf-8");
    byId("error").hidden = true;
  } catch (error) {
    showError(error);
  }
});

byId("ioc-download")?.addEventListener("click", () => {
  const unmatched = iocBatches.flatMap((batch, index) => batch.indicators
    .filter(indicator => !indicator.tools.length)
    .map(indicator => ({ indicator, part: index + 1 })));
  if (unmatched.length) openCsvChoice(unmatched);
  else downloadCsvs(new Set());
});
byId("csv-download")?.addEventListener("click", () => {
  downloadCsvs(pendingCsv.skipped);
  byId("csv-modal").close();
});
byId("csv-close")?.addEventListener("click", () => byId("csv-modal").close());
byId("csv-modal")?.addEventListener("click", event => {
  if (event.target === byId("csv-modal")) byId("csv-modal").close();
});

// The full list is deliberate: discovery is a pre-deployment check, not an export.
let executionText = "";
function renderExecutionDiscovery() {
  const local = document.querySelector('input[name="execution-method"]:checked').value === "powershell";
  executionText = local ? buildExecutionPowerShell(policy.rules) : buildExecutionDiscoveryKql(policy.rules);
  const instructions = byId("execution-instructions");
  instructions.textContent = local
    ? "Run in Windows PowerShell as administrator or SYSTEM. Reports available Security and Sysmon process events from the last 30 days, plus currently running processes, with a one-line RMM summary followed by CSV details. Windows may not have retained execution history. No matches does not prove a tool never ran."
    : "Run in Microsoft Defender > Advanced hunting. Reports the last 30 days of process creation by device, executable and path. Requires Defender endpoint telemetry and access to Advanced hunting. No matches does not prove a tool never ran.";
  const code = byId("execution-code");
  if (local) code.textContent = executionText;
  else code.innerHTML = highlightKql(executionText);
  const copy = byId("execution-copy");
  clearTimeout(copy._copyTimer);
  copy.classList.remove("copied", "copy-failed");
  copy.textContent = local ? "Copy script" : "Copy query";
  code.parentElement.scrollTop = 0;
}
byId("execution-open")?.addEventListener("click", () => {
  renderExecutionDiscovery();
  byId("execution-modal").showModal();
});
for (const input of document.querySelectorAll('input[name="execution-method"]')) {
  input.addEventListener("change", renderExecutionDiscovery);
}
byId("execution-close")?.addEventListener("click", () => byId("execution-modal").close());
byId("execution-modal")?.addEventListener("click", event => {
  if (event.target === byId("execution-modal")) byId("execution-modal").close();
});
byId("execution-copy")?.addEventListener("click", () => {
  const label = document.querySelector('input[name="execution-method"]:checked').value === "powershell" ? "Copy script" : "Copy query";
  copyWith(byId("execution-copy"), executionText, label);
});

byId("kql-open")?.addEventListener("click", async () => {
  const errorBox = byId("kql-error");
  errorBox.hidden = true;
  byId("kql-code").textContent = "";
  byId("kql-copy").disabled = true;
  try {
    kqlText = buildNetworkDiscoveryKql((await loadIocsOnce()).indicators);
    byId("kql-code").innerHTML = highlightKql(kqlText);
    byId("kql-copy").disabled = false;
  } catch (error) {
    console.error(error);
    errorBox.textContent = `Unable to build the KQL: ${error.message}`;
    errorBox.hidden = false;
  }
  byId("kql-modal").showModal();
});

byId("kql-close")?.addEventListener("click", () => byId("kql-modal").close());
// A click on the dialog element itself lands on the backdrop, outside the content box.
byId("kql-modal")?.addEventListener("click", event => {
  if (event.target === byId("kql-modal")) byId("kql-modal").close();
});

byId("kql-copy")?.addEventListener("click", () => copyWith(byId("kql-copy"), kqlText, "Copy query"));

function restoreBuilder() {
  const saved = rememberView(policyFile + ":" + policy.version, () => ({
    ...controls.state(),
    excluded: [...excluded], windows: windowsOn(), mac: macOn(),
    instance: instanceId(),
    expanded: tools.filter(entry => !entry.info.hidden).map(entry => entry.tool.name),
    scroll: scrollY, focus: document.activeElement.id,
  }));
  controls = collection({ rows: tools.map(entry => entry.row), noun: hasIocs ? "Tool" : "Browser", refresh: update, saved });
  if (!saved) return;
  for (const entry of tools) {
    if (saved.excluded.includes(entry.tool.name)) excluded.add(entry.tool.name);
    if (saved.expanded.includes(entry.tool.name)) entry.disclosure.click();
  }
  if (hasMac) {
    byId("link-windows").checked = saved.windows;
    byId("link-macos").checked = saved.mac;
  }
  if (byId("instance-id")) byId("instance-id").value = saved.instance || "";
  return saved;
}

async function initialize() {
  try {
    const response = await fetch(policyFile, { cache: "no-cache" });
    if (!response.ok) throw new Error(`Unable to load the bundled XML (HTTP ${response.status}).`);
    policy = parsePolicy(await response.text());
    if (!policy.rules.length) throw new Error("The bundled policy does not contain any deny rules.");
    tools = policy.tools.map(makeTool);
    const fragment = document.createDocumentFragment();
    for (const entry of tools) fragment.append(entry.row);
    byId("tool-list").append(fragment);
    byId("policy-version").textContent = `· v${policy.version}`;
    const saved = restoreBuilder();
    update();
    byId("editor").hidden = false;
    byId("loading").hidden = true;
    // Keep the list available while the additional rule files load.
    const ready = Promise.all([macOn() && enableMacs(), hasIocs && enableIocs()]);
    if (!saved && !location.hash && document.activeElement === document.body && matchMedia("(pointer: fine)").matches) {
      byId("search").focus({ preventScroll: true });
    }
    if (location.hash === "#exports") byId("exports").scrollIntoView();
    if (saved && !location.hash) {
      await ready;
      if (document.activeElement === document.body) {
        byId(saved.focus)?.focus({ preventScroll: true });
        window.scrollTo(0, saved.scroll);
      }
    }
  } catch (error) {
    showError(error);
    byId("loading").hidden = true;
  }
}

initialize();
