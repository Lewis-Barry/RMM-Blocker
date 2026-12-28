import { addInstanceRules } from "./screenconnect.js";

const namespace = "urn:schemas-microsoft-com:sipolicy";

export function parsePolicy(source) {
  const document = new DOMParser().parseFromString(source, "application/xml");
  const root = document.documentElement;
  const malformed = document.getElementsByTagName("parsererror").length > 0;
  if (malformed || root.localName !== "SiPolicy" || root.namespaceURI !== namespace) {
    throw new Error("The bundled file is not a valid WDAC SiPolicy XML document.");
  }
  const fileRules = document.getElementsByTagNameNS(namespace, "FileRules");
  if (fileRules.length !== 1) throw new Error("Expected exactly one FileRules section.");

  const nodes = Array.from(fileRules[0].children);
  const references = document.getElementsByTagNameNS(namespace, "FileRuleRef");
  const counts = countRuleReferences(nodes, references);
  const rules = nodes.filter(node => node.localName === "Deny").map(node => readDenyRule(node, counts));
  const tools = groupRulesByTool(rules);
  const version = document.getElementsByTagNameNS(namespace, "VersionEx")[0]?.textContent || "Unknown";
  return { source, document, rules, tools, version };
}

// References can point to allow rules too, so validate before selecting the denies.
function countRuleReferences(nodes, references) {
  const counts = new Map();
  for (const node of nodes) {
    const id = node.getAttribute("ID");
    if (!id || counts.has(id)) throw new Error(`Missing or duplicate file rule ID: ${id}`);
    counts.set(id, 0);
  }
  for (const reference of references) {
    const id = reference.getAttribute("RuleID");
    if (!counts.has(id)) throw new Error(`Unresolved file rule reference: ${id}`);
    counts.set(id, counts.get(id) + 1);
  }
  return counts;
}

function readDenyRule(node, counts) {
  const id = node.getAttribute("ID");
  // build.mjs writes each rule's product names into FriendlyName.
  const names = (node.getAttribute("FriendlyName") || "").split("; ").filter(Boolean);
  if (!names.length) throw new Error(`Deny rule ${id} has no product name.`);
  const filePath = node.getAttribute("FilePath") || "";
  const path = filePath || node.getAttribute("FileName") || "";
  const kind = filePath.endsWith("\\*") ? "Folder" : "Filename";
  return { id, path, kind, names, references: counts.get(id) };
}

function groupRulesByTool(rules) {
  const tools = new Map();
  for (const rule of rules) {
    for (const name of rule.names) {
      if (!tools.has(name)) tools.set(name, { name, rules: [] });
      tools.get(name).rules.push(rule);
    }
  }
  return Array.from(tools.values()).sort((a, b) => a.name.localeCompare(b.name));
}

export function excludedRuleIds(policy, excludedTools) {
  const knownTools = new Set(policy.tools.map(tool => tool.name));
  for (const name of excludedTools) {
    if (!knownTools.has(name)) throw new Error(`Unknown tool selection: ${name}`);
  }
  return new Set(policy.rules.filter(rule => rule.names.some(name => excludedTools.has(name))).map(rule => rule.id));
}

// instanceId: the one ScreenConnect instance to allow; empty allows any once ScreenConnect is excluded.
export function exportPolicy(policy, excludedTools, instanceId = "") {
  const ids = excludedRuleIds(policy, excludedTools);
  if (!ids.size) return policy.source;
  const document = policy.document.cloneNode(true);
  const removeNode = node => {
    const preceding = node.previousSibling;
    if (preceding?.nodeType === 3 && !preceding.textContent.trim()) preceding.remove();
    node.remove();
  };
  for (const node of Array.from(document.getElementsByTagNameNS(namespace, "Deny"))) {
    if (ids.has(node.getAttribute("ID"))) removeNode(node);
  }
  for (const node of Array.from(document.getElementsByTagNameNS(namespace, "FileRuleRef"))) {
    if (ids.has(node.getAttribute("RuleID"))) removeNode(node);
  }
  const declaration = policy.source.match(/^\uFEFF?(<\?xml[^?]*\?>)/)?.[1] ||
    '<?xml version="1.0" encoding="utf-8"?>';
  let result = `${declaration}\n${new XMLSerializer().serializeToString(document.documentElement)}`;
  if (instanceId) result = addInstanceRules(result, instanceId);
  parsePolicy(result);
  return result;
}
