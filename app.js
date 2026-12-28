import { parsePolicy, excludedRuleIds, exportPolicy } from "./policy.js?v=2";
import { loadIocs, filterIocs, exportIocBatches, indicatorCsv, defenderImportLimit } from "./ioc.js?v=2";
import { buildExecutionDiscoveryKql, buildNetworkDiscoveryKql, highlightKql } from "./kql.js?v=2";
import { loadMacProducts, macRulesForSelection, buildIntunePolicy, buildPowerShellScript, reportMissingUrl } from "./macos.js?v=2";
import { buildExecutionPowerShell } from "./execution.js";
import { buildSyncCommand } from "./automation.js?v=2";
import { screenConnect, isInstanceId, instanceRules } from "./screenconnect.js";
import { collection, rememberView } from "./collection.js";
import { sharedRuleWarning, toolVisibility } from "./builder-rules.js";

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
  if (iocPromise) return iocPromise;
  const toolNames = policy.tools.map(tool => tool.name);
  iocPromise = loadIocs(toolNames).catch(error => {
    iocPromise = undefined;
    throw error;
  });
  return iocPromise;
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
  return {
    group,
    set(values) {
      code.textContent = values.join("\n");
      count.textContent = values.length;
    },
  };
}

function attachIocDetails() {
  for (const entry of tools) {
    const linked = iocData.indicators.filter(indicator => indicator.tools.includes(entry.tool.name));
    const values = linked.map(indicator => indicator.value);
    entry.coverage.iocCount = values.length;
    entry.coverage.iocText = values.join(" ").toLowerCase();
    entry.iocGroup.set(values);
    const summary = values.length ? `${values.length} IOC${values.length === 1 ? "" : "s"}` : "";
    entry.counts.textContent = [entry.ruleSummary, summary].filter(Boolean).join(" · ");
  }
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
  const delayBetweenDownloadsMs = 500;
  iocBatches.forEach((batch, index) => {
    const rows = batch.indicators.filter(indicator => !skipped.has(indicator));
    if (!rows.length) return;
    const name = skipped.size ? batch.name.replace(/\.csv$/, "_excluded.csv") : batch.name;
    setTimeout(() => saveFile(indicatorCsv(rows), name, "text/csv;charset=utf-8"), index * delayBetweenDownloadsMs);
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

function updateIocExports() {
  if (!hasIocs) return;
  byId("ioc-status").hidden = !!iocError;
  byId("tools").setAttribute("aria-busy", String(iocLoading));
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
    const { retained, removed, sharedRemoved } = filterIocs(iocData, excluded);
    const batches = exportIocBatches(retained);
    releaseIocDownloads();
    const suffix = excluded.size ? "_custom" : "";
    iocBatches = batches.map((batch, index) => ({
      ...batch,
      name: `Defender_IOCs${suffix}_Part${index + 1}_of${batches.length}.csv`,
    }));
    const files = `${batches.length} CSV${batches.length === 1 ? "" : "s"}`;
    byId("ioc-status").textContent = `${retained.length} indicators kept · ${removed.length} removed · ${files}`;
    byId("ioc-download").textContent = `Download ${files}`;
    byId("ioc-download").hidden = !batches.length;
    renderSharedIndicators(sharedRemoved);
    iocExportKey = key;
  } catch (error) {
    showIocError(error);
    byId("ioc-status").textContent = "";
    byId("ioc-status").hidden = true;
  }
}

function renderSharedIndicators(sharedRemoved) {
  const count = sharedRemoved.length;
  byId("ioc-shared").hidden = !count;
  byId("ioc-shared-summary").textContent = `${count} shared indicator${count === 1 ? "" : "s"} removed for other tools`;
  const list = document.createDocumentFragment();
  for (const indicator of sharedRemoved) {
    const item = document.createElement("li");
    const owners = indicator.owners.map(owner => owner.name).join("; ");
    item.textContent = `${indicator.value}: ${owners}`;
    list.append(item);
  }
  byId("ioc-shared-list").replaceChildren(list);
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
  const searchablePaths = tool.rules.map(rule => `${rule.path} ${rule.path.replaceAll("*", "")}`);
  return {
    tool, row, checkbox, counts, ruleSummary: counts.textContent, warning, total, missing, info, disclosure,
    platform, paths, iocGroup, macGroup, iocCount, macCount,
    coverage: {
      name: tool.name,
      windowsCount: tool.rules.length,
      windowsText: `${tool.name} ${searchablePaths.join(" ")}`.toLowerCase(),
      iocCount: 0, iocText: "",
      macCount: 0, macText: "",
    },
  };
}

function update() {
  const removedIds = excludedRuleIds(policy, excluded);
  const view = {
    query: byId("search").value.trim().toLowerCase(),
    filter: byId("filter").value,
    windows: windowsOn(),
    mac: macOn(),
  };
  let eligible = 0;
  for (const entry of tools) {
    const selected = excluded.has(entry.tool.name);
    const visibility = toolVisibility(entry.coverage, view, selected);
    const warning = sharedRuleWarning(entry.tool, removedIds, selected);
    if (visibility.eligible) eligible++;
    renderTool(entry, view, { ...visibility, selected, warning });
  }

  const waitingForMac = view.mac && !macData && !macError;
  const waitingForIocs = hasIocs && !iocData && !iocError;
  visibleRows = controls.display(eligible, waitingForMac || waitingForIocs);
  renderSelection(removedIds.size);
  updateInstance();
  updateMacExports(view);
  updateIocExports();
}

function renderTool(entry, { windows, mac }, { visible, count, selected, warning }) {
  entry.row.hidden = !visible;
  entry.checkbox.checked = selected;
  entry.row.classList.toggle("excluded", selected);
  entry.warning.hidden = !warning;
  entry.warning.textContent = warning;
  entry.paths.group.hidden = !windows;
  entry.counts.hidden = !windows;
  entry.total.textContent = count;
  entry.total.setAttribute("aria-label", `${count} ${count === 1 ? "rule" : "rules"} for ${entry.tool.name}`);

  const covered = entry.coverage.macCount > 0;
  entry.missing.hidden = !mac || !macData || covered || selected;
  if (hasMac) {
    entry.macCount.hidden = !mac || !macData || covered || !selected;
    entry.macGroup.group.hidden = !mac || !covered;
    entry.platform.hidden = false;
    entry.platform.textContent = covered ? "Win · Mac" : "Win";
    entry.macCount.classList.toggle("unclassified-warning", !entry.macCount.hidden);
    entry.macCount.textContent = "No macOS rules.";
  }

  const noLinkedIocs = hasIocs && selected && !entry.coverage.iocCount;
  entry.iocCount.hidden = !iocData || !noLinkedIocs;
  entry.iocGroup.group.hidden = !entry.coverage.iocCount;
  entry.iocCount.classList.toggle("unclassified-warning", noLinkedIocs);
  entry.iocCount.textContent = "No linked IOCs.";

  // Only describe warnings that are still visible after both coverage checks.
  const descriptions = [entry.total, entry.warning, entry.iocCount, entry.macCount]
    .filter(element => !element.hidden)
    .map(element => element.id);
  entry.checkbox.setAttribute("aria-describedby", descriptions.join(" "));
}

function renderSelection(removedCount) {
  byId("remaining-count").textContent = policy.rules.length - removedCount;
  byId("excluded-count").textContent = excluded.size;
  byId("removed-count").textContent = removedCount;
  byId("reset").disabled = !excluded.size && !resetSelection;
  byId("reset").textContent = resetSelection ? "Undo reset" : excluded.size ? `Reset (${excluded.size})` : "Reset";
  byId("no-exclusions").hidden = !!excluded.size;
  byId("selection-details").hidden = !excluded.size;
  byId("selection-summary").textContent = `Excluded ${itemName} (${excluded.size})`;
  byId("selection-list").replaceChildren(...[...excluded].sort().map(name => {
    const item = document.createElement("li");
    item.textContent = name;
    return item;
  }));
}

// ---- macOS app control (same selection, separate file) ----
function attachMacDetails() {
  const byName = new Map(macData.tools.map(tool => [tool.name, tool]));
  for (const entry of tools) {
    const macTool = byName.get(entry.tool.name);
    if (!macTool) continue;
    const labels = macTool.rules.map(rule => rule.label);
    entry.coverage.macCount = labels.length;
    entry.coverage.macText = labels.join(" ").toLowerCase();
    entry.macGroup.set(labels);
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

const macDownloads = {
  "mac-download-intune": { build: buildIntunePolicy, extension: "json", type: "application/json;charset=utf-8" },
  "mac-download-ps": { build: buildPowerShellScript, extension: "ps1", type: "text/plain;charset=utf-8" },
};

function updateMacExports({ windows, mac }) {
  if (byId("wdac-card")) byId("wdac-card").hidden = !windows;
  if (!hasMac) return;
  byId("mac-card").hidden = !mac;
  byId("mac-download-intune").classList.toggle("primary", !windows);

  const ready = mac && macData && !macError;
  const retained = ready ? macRulesForSelection(macData, excluded) : [];
  for (const id of ["mac-rules-open", ...Object.keys(macDownloads)]) {
    byId(id).disabled = !retained.length;
  }
  const status = byId("mac-status");
  status.hidden = !mac || (!macLoading && !ready);
  if (!mac) {
    status.textContent = "";
    return;
  }
  if (macLoading) {
    status.textContent = "Loading macOS rules...";
    return;
  }
  if (!ready) return;
  const known = new Set(policy.tools.map(tool => tool.name));
  const macOnly = macData.tools.filter(tool => !known.has(tool.name)).map(tool => tool.name);
  const removed = macData.rules.length - retained.length;
  const extra = macOnly.length ? ` · macOS-only: ${macOnly.join(", ")}` : "";
  status.textContent = `${retained.length} rules kept · ${removed} removed · ${macData.tools.length} tools covered${extra}`;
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
for (const [id, { build, extension, type }] of Object.entries(macDownloads)) {
  byId(id)?.addEventListener("click", () => {
    try {
      const retained = macRulesForSelection(macData, excluded);
      const contents = build(retained, macData.version);
      const name = `RMM_Denied_Binaries_Intune${excluded.size ? "_custom" : ""}.${extension}`;
      saveFile(contents, name, type);
      byId("mac-error").hidden = true;
    } catch (error) {
      showMacError(error);
    }
  });
}

// A copy button that shows what happened: Copied, or Copy failed when the clipboard is unavailable.
async function copyWith(button, text, restore) {
  let state = "copied";
  try {
    await navigator.clipboard.writeText(text);
  } catch (error) {
    console.error(error);
    state = "copy-failed";
  }
  button.classList.remove("copied", "copy-failed");
  button.classList.add(state);
  if (restore) button.textContent = state === "copied" ? "Copied" : "Copy failed";
  clearTimeout(button._copyTimer);
  button._copyTimer = setTimeout(() => {
    button.classList.remove(state);
    if (restore) button.textContent = restore;
  }, 1500);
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

// Backdrop clicks target the dialog itself. A click inside the content must leave it open.
for (const name of ["links", "mac", "csv", "execution", "kql"]) {
  const dialog = byId(`${name}-modal`);
  if (!dialog) continue;
  byId(`${name}-close`).addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", event => {
    if (event.target === dialog) dialog.close();
  });
}

// One link per output to the Worker in worker/index.js, which filters the latest published files by these exclusions.
byId("links-open")?.addEventListener("click", () => {
  const allowedInstance = instanceId();
  const query = excluded.size ? `?${new URLSearchParams([...excluded].sort().map(name => ["exclude", name]))}` : "";
  byId("links-scope").textContent = excluded.size
    ? `minus your ${excluded.size} excluded tool${excluded.size === 1 ? "" : "s"}`
    : "in full, because no tools are excluded";
  byId("links-modal-list").replaceChildren(...[
    ["WDAC policy", "XML", "wdac.xml"],
    ["Defender indicators", `one CSV with every row; split it for the portal's ${defenderImportLimit}-row import limit`, "iocs.csv"],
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
    const instance = file === "wdac.xml" && allowedInstance ? `&screenconnect=${allowedInstance}` : "";
    row.append(chip(`https://rmmguard.com/api/${file}${query}${instance}`));
    item.append(heading, row);
    return item;
  }));
  byId("links-command").replaceChildren(chip(buildSyncCommand(excluded, allowedInstance)));
  byId("links-modal").showModal();
});

// The portal route: one block per tool with its Team ID and Signing IDs, each value a click-to-copy chip.
let macListText = "";
let macCopyLabel = "";
byId("mac-rules-open")?.addEventListener("click", () => {
  const retained = macRulesForSelection(macData, excluded);
  macListText = ["Team ID\tSigning ID\tTools", ...retained.map(rule => `${rule.teamId}\t${rule.signingId || ""}\t${rule.names.join("; ")}`)].join("\n");
  const line = (label, values) => {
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

// The full list is deliberate: discovery is a pre-deployment check, not an export.
const discoveryMethods = {
  kql: {
    build: buildExecutionDiscoveryKql,
    highlight: highlightKql,
    label: "Copy query",
    instructions: "Run in Microsoft Defender > Advanced hunting. Reports the last 30 days of process creation by device, executable and path. Requires Defender endpoint telemetry and access to Advanced hunting. No matches does not prove a tool never ran.",
  },
  powershell: {
    build: buildExecutionPowerShell,
    label: "Copy script",
    instructions: "Run in Windows PowerShell as administrator or SYSTEM. Reports available Security and Sysmon process events from the last 30 days, plus currently running processes, with a one-line RMM summary followed by CSV details. Windows may not have retained execution history. No matches does not prove a tool never ran.",
  },
};
let executionText = "";
let executionCopyLabel;

function renderExecutionDiscovery() {
  const selected = document.querySelector('input[name="execution-method"]:checked').value;
  const method = Object.hasOwn(discoveryMethods, selected) ? discoveryMethods[selected] : discoveryMethods.kql;
  executionText = method.build(policy.rules);
  executionCopyLabel = method.label;
  byId("execution-instructions").textContent = method.instructions;
  const code = byId("execution-code");
  if (method.highlight) code.innerHTML = method.highlight(executionText);
  else code.textContent = executionText;
  const copy = byId("execution-copy");
  clearTimeout(copy._copyTimer);
  copy.classList.remove("copied", "copy-failed");
  copy.textContent = executionCopyLabel;
  code.parentElement.scrollTop = 0;
}
byId("execution-open")?.addEventListener("click", () => {
  renderExecutionDiscovery();
  byId("execution-modal").showModal();
});
for (const input of document.querySelectorAll('input[name="execution-method"]')) {
  input.addEventListener("change", renderExecutionDiscovery);
}
byId("execution-copy")?.addEventListener("click", () => {
  copyWith(byId("execution-copy"), executionText, executionCopyLabel);
});

byId("kql-open")?.addEventListener("click", async () => {
  const errorBox = byId("kql-error");
  errorBox.hidden = true;
  byId("kql-code").textContent = "";
  byId("kql-copy").disabled = true;
  try {
    const { indicators } = await loadIocsOnce();
    kqlText = buildNetworkDiscoveryKql(indicators);
    byId("kql-code").innerHTML = highlightKql(kqlText);
    byId("kql-copy").disabled = false;
  } catch (error) {
    console.error(error);
    errorBox.textContent = `Unable to build the KQL: ${error.message}`;
    errorBox.hidden = false;
  }
  byId("kql-modal").showModal();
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
