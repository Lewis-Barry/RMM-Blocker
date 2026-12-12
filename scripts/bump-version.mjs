// Bumps the policy version when deny paths, macOS rules, domains or IPs changed since <base> but the version did not: node scripts/bump-version.mjs <base commit>
// Runs on every push to main, so merged PRs that add paths always ship under a new version.
import { readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { bumpVersion } from "./sync-lolrmm.mjs";

const winPaths = data => Object.values(data.products).flatMap(product => (product.paths || []).map(path => path.toLowerCase()));
const macRules = data => Object.entries(data.products).flatMap(([name, product]) =>
  (product.macos?.rules || []).map(rule => `${name}|${rule.teamId}|${rule.signingId || ""}`));

// Everything that blocks, per product: the indicator CSV is built from domains and IPs, and -Exclude works per product,
// so a value moving to another product changes what an excluding tenant blocks and needs its own version (and release date).
const blockSet = data => JSON.stringify(Object.entries(data.products).flatMap(([name, product]) => [
  ...(product.paths || []).map(path => `path:${path.toLowerCase()}`),
  ...(product.macos?.rules || []).map(rule => `macos:${rule.teamId}|${rule.signingId || ""}`),
  ...[...(product.domains || []), ...(product.vendorDomains || [])].map(domain => `domain:${domain.toLowerCase()}`),
  ...(product.ips || []).map(ip => `ip:${ip}`),
].map(value => `${name}|${value}`)).sort());

export function bump(before, after) {
  if (after.version !== before.version || blockSet(after) === blockSet(before)) return null;
  return { ...after, version: bumpVersion(after.version) };
}

// Domains and IPs as one lowercased list per product: they all end up as Defender indicators.
const indicators = product => [...(product?.domains || []), ...(product?.vendorDomains || []), ...(product?.ips || [])].map(value => value.toLowerCase());

// The changelog.json entry for a bump: what each product gained, plus counts of removed paths/indicators and macOS rule changes.
export function changelogEntry(before, after, version, date) {
  const lowered = (product, field) => new Set((product?.[field] || []).map(value => value.toLowerCase()));
  const products = Object.entries(after.products).map(([name, product]) => {
    const old = before.products[name];
    const added = field => (product[field] || []).filter(value => !lowered(old, field).has(value.toLowerCase()));
    // Seen holds the old values plus every value listed so far, so a value in two fields or two cases shows once.
    const seen = new Set(indicators(old));
    const domains = [...product.domains || [], ...product.vendorDomains || [], ...product.ips || []]
      .filter(value => !seen.has(value.toLowerCase()) && seen.add(value.toLowerCase()));
    return { name, new: !old, paths: added("paths"), domains };
  }).filter(change => change.paths.length || change.domains.length);
  const afterPaths = new Set(winPaths(after));
  const removed = winPaths(before).filter(path => !afterPaths.has(path)).length;
  const afterIndicators = new Set(Object.values(after.products).flatMap(indicators));
  const removedIndicators = new Set(Object.values(before.products).flatMap(indicators).filter(value => !afterIndicators.has(value))).size;
  const beforeMac = new Set(macRules(before));
  const afterMac = new Set(macRules(after));
  const addedMac = [...afterMac].filter(rule => !beforeMac.has(rule)).length;
  const removedMac = [...beforeMac].filter(rule => !afterMac.has(rule)).length;
  const note = [
    removed && `${removed} deny path${removed === 1 ? "" : "s"} removed.`,
    removedIndicators && `${removedIndicators} indicator${removedIndicators === 1 ? "" : "s"} removed.`,
    addedMac && `${addedMac} macOS rule${addedMac === 1 ? "" : "s"} added.`,
    removedMac && `${removedMac} macOS rule${removedMac === 1 ? "" : "s"} removed.`,
  ].filter(Boolean).join(" ");
  return { version, date, source: "Manual edit", ...(note && { note }), products };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const root = join(import.meta.dirname, "..");
  const productsPath = join(root, "products.json");
  const before = JSON.parse(execFileSync("git", ["show", `${process.argv[2]}:products.json`], { cwd: root, encoding: "utf8" }));
  const result = bump(before, JSON.parse(readFileSync(productsPath, "utf8")));
  if (!result) {
    console.log("No bump needed.");
  } else {
    writeFileSync(productsPath, `${JSON.stringify(result, null, 2)}\n`);
    const changelogPath = join(root, "changelog.json");
    const log = JSON.parse(readFileSync(changelogPath, "utf8"));
    log.unshift(changelogEntry(before, result, result.version, new Date().toISOString().slice(0, 10)));
    writeFileSync(changelogPath, `${JSON.stringify(log, null, 2)}\n`);
    console.log(`Bumped policy to ${result.version}.`);
  }
}
