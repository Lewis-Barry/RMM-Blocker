export const defenderImportLimit = 500;

export const iocSources = [
  "./IOC/Defender_IOC_LOLRMM_Domains_Part1.csv",
  "./IOC/Defender_IOC_LOLRMM_Domains_Part2.csv",
  "./IOC/Defender_IOC_LOLRMM_IPs.csv",
];

export const iocHeaders = [
  "IndicatorType", "IndicatorValue", "ExpirationTime", "Action", "Severity",
  "Title", "Description", "RecommendedActions", "RbacGroups", "Category",
  "MitreTechniques", "GenerateAlert",
];

export function parseCsv(source) {
  const text = source.replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;
  let closed = false;
  const finishRow = () => {
    row.push(field);
    if (row.length !== 1 || row[0] !== "") rows.push(row);
    row = [];
    field = "";
    closed = false;
  };
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (quoted) {
      if (char === '"') {
        if (text[index + 1] === '"') { field += '"'; index++; }
        else { quoted = false; closed = true; }
      } else field += char;
    } else if (char === ",") {
      row.push(field);
      field = "";
      closed = false;
    } else if (char === "\r" || char === "\n") {
      if (char === "\r" && text[index + 1] === "\n") index++;
      finishRow();
    } else if (char === '"' && field === "" && !closed) {
      quoted = true;
    } else {
      if (closed || char === '"') throw new Error("Invalid CSV quoting.");
      field += char;
    }
  }
  if (quoted) throw new Error("Unterminated quoted CSV field.");
  if (row.length || field || closed) finishRow();
  return rows;
}

export function serializeCsv(rows) {
  const encode = value => /[",\r\n]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
  return `${rows.map(row => row.map(encode).join(",")).join("\r\n")}\r\n`;
}

function readIndicatorRows({ name, text }) {
  let rows;
  try {
    rows = parseCsv(text);
  } catch (error) {
    throw new Error(`${name}: ${error.message}`, { cause: error });
  }
  const [header, ...data] = rows;
  if (JSON.stringify(header) !== JSON.stringify(iocHeaders)) {
    throw new Error(`${name}: unexpected Defender CSV header.`);
  }
  return data;
}

const titlePrefix = "LOLRMM - ";

function isBlockIndicator(values) {
  if (values.length !== iocHeaders.length) return false;
  const [type, value, , action, , title] = values;
  if (type !== "DomainName" && type !== "IpAddress") return false;
  if (!value.trim() || action !== "Block") return false;
  return title.startsWith(titlePrefix);
}

// The title names the first owner and counts the rest. Only the description lists them all.
function indicatorOwners({ title, description, value }, source) {
  const attribution = description.match(/^(?:Vendor-wide network domain|Network domain|IP address) associated with (.+) - listed by LOLRMM\b/);
  if (!attribution) throw new Error(`${source}: missing tool attribution for ${value}.`);
  const names = attribution[1].split(";").map(owner => owner.trim());
  if (names.some(owner => !owner)) throw new Error(`${source}: empty tool attribution for ${value}.`);

  const extra = title.match(/\(\+(\d+) more\)$/);
  const expectedCount = extra ? Number(extra[1]) + 1 : 1;
  if (names.length !== expectedCount) {
    throw new Error(`${source}: incomplete shared-tool attribution for ${value}.`);
  }
  const primary = title.slice(titlePrefix.length).replace(/ \(\+\d+ more\)$/, "");
  if (primary !== names[0]) {
    throw new Error(`${source}: title and description attribution disagree for ${value}.`);
  }
  return names;
}

export function combineIocs(sources, toolNames) {
  const knownTools = new Set(toolNames);
  const indicators = [];
  const keys = new Set();
  for (const source of sources) {
    const rows = readIndicatorRows(source);
    for (const [index, values] of rows.entries()) {
      if (!isBlockIndicator(values)) {
        throw new Error(`${source.name}: invalid block indicator at data row ${index + 1}.`);
      }
      const [type, value, , , , title, description] = values;
      const key = `${type}:${value.toLowerCase()}`;
      if (keys.has(key)) throw new Error(`${source.name}: duplicate indicator ${value}.`);
      keys.add(key);

      // Owners without WDAC rules still matter when explaining a shared exclusion.
      const names = indicatorOwners({ title, description, value }, source.name);
      const owners = names.map(name => ({ name, tool: knownTools.has(name) ? name : null }));
      const tools = [...new Set(names.filter(name => knownTools.has(name)))];
      indicators.push({ values, type, value, owners, tools });
    }
  }
  if (!indicators.length) throw new Error("The bundled IOC files contain no indicators.");
  return { indicators, knownTools };
}

export async function loadIocs(toolNames) {
  const sources = await Promise.all(iocSources.map(async name => {
    const response = await fetch(name);
    if (!response.ok) throw new Error(`Unable to load ${name} (HTTP ${response.status}).`);
    return { name, text: await response.text() };
  }));
  return combineIocs(sources, toolNames);
}

export function filterIocs(data, excludedTools) {
  for (const name of excludedTools) {
    if (!data.knownTools.has(name)) throw new Error(`Unknown IOC tool selection: ${name}`);
  }
  const removed = [];
  const retained = [];
  for (const indicator of data.indicators) {
    const excluded = indicator.tools.some(tool => excludedTools.has(tool));
    if (excluded) removed.push(indicator);
    else retained.push(indicator);
  }
  return {
    removed,
    retained,
    sharedRemoved: removed.filter(indicator =>
      indicator.owners.some(owner => !owner.tool || !excludedTools.has(owner.tool))),
  };
}

export function indicatorCsv(indicators) {
  return serializeCsv([iocHeaders, ...indicators.map(indicator => indicator.values)]);
}

export function exportIocBatches(indicators) {
  const batches = [];
  for (let index = 0; index < indicators.length; index += defenderImportLimit) {
    const rows = indicators.slice(index, index + defenderImportLimit);
    batches.push({ count: rows.length, indicators: rows, csv: indicatorCsv(rows) });
  }
  return batches;
}
