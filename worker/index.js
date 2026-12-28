// Cloudflare Worker on rmmguard.com/api/*: returns the latest published files minus the tools named in ?exclude=.
// Reads the live site on every request, so it never needs redeploying when products change.
import { iocSources, combineIocs, filterIocs, indicatorCsv } from "../ioc.js";
import { screenConnect, isInstanceId, addInstanceRules } from "../screenconnect.js";
import { parseMacProducts, macRulesForSelection, buildIntunePolicy } from "../macos.js";

const site = "https://rmmguard.com/";
const policyFile = "Blocking_RMMsv5.xml";

class BadRequest extends Error {}

const entities = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
const attribute = (tag, name) => tag.match(new RegExp(`\\s${name}="([^"]*)"`))?.[1]
  .replace(/&(amp|lt|gt|quot|apos);/g, (match, entity) => entities[entity]);
const ruleNames = tag => (attribute(tag, "FriendlyName") || "").split("; ").filter(Boolean);
const denyTags = /\s*<Deny\s[^>]*\/>/g;

// Tool names in the policy: the only names a link may exclude, same as the page.
export const policyTools = source => new Set((source.match(denyTags) || []).flatMap(ruleNames));

// String twin of exportPolicy in policy.js, because Workers have no DOMParser. tests.js checks the two agree.
export function filterPolicy(source, excluded, instanceId = "") {
  if (!excluded.size) return source;
  const ids = new Set();
  const result = source.replace(denyTags, tag => {
    if (!ruleNames(tag).some(name => excluded.has(name))) return tag;
    ids.add(attribute(tag, "ID"));
    return "";
  });
  const filtered = result.replace(/\s*<FileRuleRef\s[^>]*\/>/g, tag => ids.has(attribute(tag, "RuleID")) ? "" : tag);
  return instanceId ? addInstanceRules(filtered, instanceId) : filtered;
}

async function load(path) {
  const response = await fetch(new URL(path, site));
  if (!response.ok) throw new Error(`Unable to load ${path} (HTTP ${response.status}).`);
  return response.text();
}

function readSelection(params, knownTools) {
  const excluded = new Set(params.getAll("exclude"));
  const unknown = [...excluded].filter(name => !knownTools.has(name));
  // A renamed tool silently dropped from the exclusions would get blocked.
  if (unknown.length) throw new BadRequest(`Unknown tool in exclude: ${unknown.join(", ")}. Copy new links from ${site}`);

  const instanceId = (params.get("screenconnect") || "").toLowerCase();
  if (instanceId && !isInstanceId(instanceId)) {
    throw new BadRequest("screenconnect must be a 16-character instance ID, 0-9 and a-f.");
  }
  if (instanceId && !excluded.has(screenConnect)) {
    throw new BadRequest(`screenconnect needs ${screenConnect} in exclude.`);
  }
  return { excluded, instanceId };
}

async function downloadIndicators({ knownTools, excluded }) {
  const sources = await Promise.all(iocSources.map(async name => ({ name, text: await load(name) })));
  const data = combineIocs(sources, knownTools);
  const { retained } = filterIocs(data, excluded);
  // Automation consumes a single CSV regardless of the portal's import limit.
  return indicatorCsv(retained);
}

async function downloadMacPolicy({ excluded }) {
  const source = await load("products.json");
  const data = parseMacProducts(JSON.parse(source));
  const retained = macRulesForSelection(data, excluded);
  if (!retained.length) throw new BadRequest("Every macOS tool is excluded; the policy would deny nothing.");
  return buildIntunePolicy(retained, data.version);
}

const routes = {
  "/api/wdac.xml": {
    type: "application/xml",
    build: ({ policy, excluded, instanceId }) => filterPolicy(policy, excluded, instanceId),
  },
  "/api/iocs.csv": { type: "text/csv", build: downloadIndicators },
  "/api/macos.json": { type: "application/json", build: downloadMacPolicy },
};

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const route = routes[url.pathname];
    if (!route) return new Response("Not found. Use /api/wdac.xml, /api/iocs.csv or /api/macos.json.\n", { status: 404 });

    try {
      const policy = await load(policyFile);
      const knownTools = policyTools(policy);
      const selection = readSelection(url.searchParams, knownTools);
      const body = await route.build({ policy, knownTools, ...selection });
      return new Response(body, { headers: { "content-type": `${route.type};charset=utf-8` } });
    } catch (error) {
      const status = error instanceof BadRequest ? 400 : 502;
      return new Response(`${error.message}\n`, { status });
    }
  },
};
