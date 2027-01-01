// Run with: node --test scripts/
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { candidates, globToRegExp, sync } from "./sync-lolrmm.mjs";
import { reject } from "./lolrmm-reject.mjs";
import { bump, changelogEntry } from "./bump-version.mjs";

const none = new Set();
const approve = () => true;
const tool = (Name, Disk = [], Domains = []) => ({ Name, Artifacts: { Disk, Network: [{ Domains }] } });
const exe = File => ({ File, OS: "Windows" });

test("candidates keep Windows executables and skip generic names, wildcards and shared hosts", () => {
  const found = candidates(tool("Tool",
    [exe("C:\\Program Files\\Acme\\AcmeAgent.exe"), exe("C:\\Program Files\\Acme\\agent.exe"), exe("C:\\Acme\\*\\x.exe"), { File: "Acme.exe", OS: "Linux" }],
    ["acme.com", "*.acme.com", "github.com", "raw.githubusercontent.com", "app.github.com", "acme-rmm.example.io"]), none);
  assert.deepEqual([...found.paths], ["*\\AcmeAgent.exe"]);
  assert.deepEqual([...found.domains].sort(), ["acme-rmm.example.io", "acme.com"]);
});

test("candidates skip Windows and everyday app binaries and fold www. into the apex domain", () => {
  const found = candidates(tool("Tool", [exe("C:\\Windows\\System32\\tar.exe"), exe("C:\\Program Files\\Teams\\teams.exe"), exe("C:\\ProgramData\\RMMAgent\\packages\\Notepad++.exe"), exe("C:\\x\\Tool.exe")],
    ["www.tool.com", "tool.com"]), none);
  assert.deepEqual([...found.paths], ["*\\Tool.exe"]);
  assert.deepEqual([...found.domains], ["tool.com"]);
});

test("candidates honour the ignore list by tool name and indicator", () => {
  const ignore = new Set(["acme", "acmeagent.exe", "acme.com"]);
  assert.deepEqual(candidates(tool("Acme", [exe("C:\\x\\Other.exe")], ["other.com"]), ignore).paths.size, 0);
  const found = candidates(tool("Other", [exe("C:\\x\\AcmeAgent.exe")], ["acme.com", "other.com"]), ignore);
  assert.deepEqual([...found.paths], []);
  assert.deepEqual([...found.domains], ["other.com"]);
});

test("sync adds only what no product covers and bumps nothing when nothing is new", async () => {
  const data = { version: "1.0.0.9", products: { Acme: { paths: ["*\\acmeagent*.exe"], vendorDomains: ["acme.com"] } } };
  const { products, changes } = await sync(data, [tool("Acme RMM", [exe("C:\\x\\AcmeAgent.exe")], ["portal.acme.com"])], none, assert.fail);
  assert.deepEqual(changes, []);
  assert.deepEqual(products, data.products);
});

test("review covers existing and new tools before they can claim shared indicators", async () => {
  const data = { products: { Duplicati: { paths: ["*\\Duplicati.Server.exe"] } } };
  const tools = [
    tool("Duplicati", [exe("Shared.exe")], ["backup.example"]),
    tool("Unknown", [], ["unknown.example"]),
    tool("Remote", [exe("Shared.exe")]),
  ];
  const reviewed = [];
  const { products, changes } = await sync(data, tools, none, async candidate => {
    reviewed.push(candidate.product);
    return candidate.product === "Remote";
  });
  assert.deepEqual(reviewed, ["Duplicati", "Unknown", "Remote"]);
  assert.deepEqual(changes.map(change => change.name), ["Remote"]);
  assert.deepEqual(products, { ...data.products, Remote: { paths: ["*\\Shared.exe"] } });
});

test("sync adds to a matching product, creates new products and lists shared indicators once", async () => {
  const data = { version: "1.0.0.9", products: { "Acme RMM": { paths: ["*\\acme.exe"] } } };
  const tools = [
    tool("ACME-RMM", [exe("C:\\x\\AcmeRemote.exe")], ["remote.acme.com"]),
    tool("Beta", [exe("C:\\x\\AcmeRemote.exe"), exe("C:\\y\\BetaRemote.exe")], ["beta.example.com"]),
  ];
  const { products, changes } = await sync(data, tools, none, approve);
  assert.deepEqual(changes.map(({ name, isNew }) => [name, isNew]), [["Acme RMM", false], ["Beta", true]]);
  assert.deepEqual(products["Acme RMM"], { paths: ["*\\acme.exe", "*\\AcmeRemote.exe"], domains: ["remote.acme.com"] });
  assert.deepEqual(products.Beta, { paths: ["*\\BetaRemote.exe"], domains: ["beta.example.com"] });
});

test("the current products.json re-serialises unchanged, so a sync diff only shows real additions", async () => {
  const source = readFileSync(join(import.meta.dirname, "..", "products.json"), "utf8");
  const data = JSON.parse(source);
  const { products, changes } = await sync(data, [], none, approve);
  assert.deepEqual(changes, []);
  assert.equal(`${JSON.stringify({ ...data, products }, null, 2)}\n`, source);
});

test("reject removes a product's additions from the latest release and drops a release left empty", () => {
  const data = { version: "1.0.0.10", products: { "Acme RMM": { paths: ["*\\acme.exe", "*\\AcmeRemote.exe"], domains: ["remote.acme.com"] }, Beta: { paths: ["*\\Beta.exe"] } } };
  const log = [
    { version: "1.0.0.10", products: [
      { name: "Beta", new: true, paths: ["*\\Beta.exe"], domains: [] },
      { name: "Acme RMM", new: false, paths: ["*\\AcmeRemote.exe"], domains: ["remote.acme.com"] },
    ] },
    { version: "1.0.0.9", products: [] },
  ];
  const first = reject(data, log, "beta", "1.0.0.9");
  assert.equal(first.removed, 1);
  assert.deepEqual(Object.keys(first.data.products), ["Acme RMM"]);
  assert.equal(first.data.version, "1.0.0.10");
  assert.deepEqual(first.log[0].products.map(change => change.name), ["Acme RMM"]);

  // main was bumped to 1.0.0.9.1 without a changelog entry; an emptied release goes back to that, not to the changelog's 1.0.0.9.
  const second = reject(first.data, first.log, "Acme RMM", "1.0.0.9.1");
  assert.deepEqual(second.data.products["Acme RMM"], { paths: ["*\\acme.exe"] });
  assert.equal(second.log.length, 1);
  assert.equal(second.data.version, "1.0.0.9.1");
  assert.equal(reject(data, log, "Unknown", "1.0.0.9").removed, 0);
});

test("reject reports the lolRMM tool names behind a product, so the ignore list matches what the sync reads", async () => {
  const data = { version: "1.0.0.10", products: { "NinjaOne / NinjaRMM": { paths: ["*\\ninjaone\\*"], domains: ["ninja-backup.com"] } } };
  const log = [{ version: "1.0.0.10", products: [{ name: "NinjaOne / NinjaRMM", tool: "NinjaRMM", new: false, paths: [], domains: ["ninja-backup.com"] }] }, { version: "1.0.0.9", products: [] }];
  const result = reject(data, log, "NinjaOne / NinjaRMM", "1.0.0.9");
  assert.deepEqual(result.tools, ["NinjaRMM"]);
  const again = await sync(result.data, [tool("NinjaRMM", [], ["ninja-backup.com"])], new Set(result.tools.map(name => name.toLowerCase())), approve);
  assert.deepEqual(again.changes, []);
});

test("candidates keep one spelling of a file listed twice in different case", () => {
  const found = candidates(tool("Zed", [exe("C:\\x\\ZedTool.exe"), exe("C:\\x\\zedtool.exe")]), none);
  assert.deepEqual([...found.paths], ["*\\ZedTool.exe"]);
});

test("changelogEntry lists what a manual edit added and counts removed deny paths", () => {
  const before = { version: "1.0.0.9", products: { Acme: { paths: ["*\\acme.exe", "*\\old.exe"] } } };
  const after = { version: "1.0.0.10", products: { Acme: { paths: ["*\\ACME.exe", "*\\acme2.exe"] }, Beta: { vendorDomains: ["beta.com"] } } };
  assert.deepEqual(changelogEntry(before, after, "1.0.0.10", "2026-01-01"), {
    version: "1.0.0.10", date: "2026-01-01", source: "Manual edit", note: "1 deny path removed.",
    products: [{ name: "Acme", new: false, paths: ["*\\acme2.exe"], domains: [] }, { name: "Beta", new: true, paths: [], domains: ["beta.com"] }],
  });
});

test("changelogEntry lists added IPs and counts removed domains and IPs, so an indicator-only bump is not empty", () => {
  const before = { version: "1.0.0.9", products: { Acme: { domains: ["acme.com", "old.acme.com"], ips: ["203.0.113.1"] } } };
  const after = { version: "1.0.0.10", products: { Acme: { domains: ["acme.com"], ips: ["203.0.113.1", "203.0.113.7"] } } };
  assert.deepEqual(changelogEntry(before, after, "1.0.0.10", "2026-01-01"), {
    version: "1.0.0.10", date: "2026-01-01", source: "Manual edit", note: "1 indicator removed.",
    products: [{ name: "Acme", new: false, paths: [], domains: ["203.0.113.7"] }],
  });
});

test("changelogEntry lists an indicator once, whatever its case or field", () => {
  const before = { version: "1.0.0.9", products: { Acme: { domains: ["acme.com"] } } };
  const after = { version: "1.0.0.10", products: { Acme: { domains: ["acme.com", "New.com"], vendorDomains: ["new.com"] } } };
  assert.deepEqual(changelogEntry(before, after, "1.0.0.10", "2026-01-01").products[0].domains, ["New.com"]);
});

test("a tool named after one part of a combined product joins that product", async () => {
  const data = { version: "1.0.0.9", products: { "NinjaOne / NinjaRMM": { paths: ["*\\ninjaone\\*"] } } };
  const { products, changes } = await sync(data, [tool("NinjaRMM", [], ["ninja-backup.com"])], none, approve);
  assert.deepEqual(changes.map(({ name, isNew }) => [name, isNew]), [["NinjaOne / NinjaRMM", false]]);
  assert.deepEqual(products, { "NinjaOne / NinjaRMM": { paths: ["*\\ninjaone\\*"], domains: ["ninja-backup.com"] } });
});

test("a tool joins an existing product on name and domain, and only suggests one on name alone", async () => {
  const data = { version: "1.0.0.9", products: {
    Level: { paths: ["*\\levelagent*.exe"], domains: ["level.io"] },
    "Faronics Insight": { paths: ["*\\FIStudentSvc*.exe"], domains: ["faronics.com"] },
  } };
  const placed = (await sync(data, [tool("Level.io", [], ["app.level.io"])], none, approve)).changes[0];
  assert.equal(placed.name, "Level");
  assert.equal(placed.placement, "high");

  const suggested = (await sync(data, [tool("Faronics Core", [exe("C:\\x\\FaronicsCore.exe")], ["faronics.com"])], none, approve)).changes[0];
  assert.equal(suggested.name, "Faronics Core");
  assert.equal(suggested.isNew, true);
  assert.equal(suggested.placement, undefined);
  assert.deepEqual(suggested.suggested.map(match => [match.name, match.confidence]), [["Faronics Insight", "medium"]]);
});

test("candidates skip placeholder names from the API such as <random>.exe", () => {
  const found = candidates(tool("Rodex RMM", [exe("C:\\x\\<random-6-9-char>.exe"), exe("C:\\x\\<impersonated-org>Agent.exe"), exe("C:\\x\\RodexAgent.exe")]), none);
  assert.deepEqual([...found.paths], ["*\\RodexAgent.exe"]);
});

test("candidates read file names from Details.InstallationPaths as well as Artifacts.Disk", () => {
  const found = candidates({ Name: "Acme", Details: { InstallationPaths: [
    "C:\\Program Files\\Acme\\AcmeHost.exe", "acmeviewer.exe", "C:\\Program Files\\Acme\\*", "/Applications/Acme.app", "C:\\ProgramData\\Acme\\acme.log",
  ] }, Artifacts: { Disk: [exe("C:\\x\\AcmeAgent.exe"), exe("C:\\y\\acmehost.exe")] } }, none);
  assert.deepEqual([...found.paths], ["*\\AcmeAgent.exe", "*\\acmehost.exe", "*\\acmeviewer.exe"]);
});

test("candidates keep a wildcard lolRMM writes and never add one: rustdesk*.exe stays, agentu.exe stays exact", () => {
  const remoteCall = { Name: "RemoteCall", Details: { InstallationPaths: ["rcengmgru.exe", "agentu.exe"] } };
  assert.deepEqual([...candidates(remoteCall, none).paths], ["*\\rcengmgru.exe", "*\\agentu.exe"]);
  const rustDesk = tool("RustDesk", [exe("C:\\Program Files\\RustDesk\\rustdesk*.exe"), exe("C:\\x\\*agent*.exe"), exe("C:\\x\\a*b.exe")]);
  // *agent*.exe and a*b.exe are checked without their wildcards: "agent" is generic and "ab" is too short.
  assert.deepEqual([...candidates(rustDesk, none).paths], ["*\\rustdesk*.exe"]);
});

test("candidates skip regex-style and placeholder names App Control cannot express", () => {
  const found = candidates({ Name: "Wec", Details: { InstallationPaths: [
    "wec_launcher_[a-Z0-9]*_.exe", "C:\\x\\wec?.exe", "<random>.exe", "wec{1,2}.exe", "wec|tool.exe", "wec_service.exe",
  ] } }, none);
  assert.deepEqual([...found.paths], ["*\\wec_service.exe"]);
});

test("no product path blocks Aruba ClearPass OnGuard, with * matching across folders as App Control does", () => {
  const onGuard = "C:\\Program Files\\Aruba Networks\\ClearPassOnGuard\\AgentUpdate\\OnGuardAgentUpdate.exe";
  assert.ok(globToRegExp("*\\agentu*.exe").test(onGuard), "the old starter rule must match, or this test proves nothing");
  const { products } = JSON.parse(readFileSync(join(import.meta.dirname, "..", "products.json"), "utf8"));
  const hits = Object.entries(products).flatMap(([name, product]) => (product.paths || []).filter(path => globToRegExp(path).test(onGuard)).map(path => `${name}: ${path}`));
  assert.deepEqual(hits, []);
});

test("a tool decided as a separate product gets no suggestions", async () => {
  const data = { version: "1.0.0.9", products: { "Faronics Insight": { paths: ["*\\FIStudentSvc*.exe"], domains: ["faronics.com"] } } };
  const suggested = (await sync(data, [tool("Faronics Core", [exe("C:\\x\\FaronicsCore.exe")], ["faronics.com"])], none, approve, new Set(["faronics core"]))).changes[0];
  assert.deepEqual(suggested.suggested, []);
  assert.equal(suggested.name, "Faronics Core");
});

test("bump raises the version only when paths changed and the version did not", () => {
  const before = { version: "1.0.0.9", products: { Acme: { paths: ["*\acme.exe"] } } };
  assert.equal(bump(before, before), null);
  assert.equal(bump(before, { ...before, products: { Acme: { paths: ["*\ACME.exe"] } } }), null);
  const added = { ...before, products: { Acme: { paths: ["*\acme.exe", "*\acme2.exe"] } } };
  assert.equal(bump(before, added).version, "1.0.0.10");
  assert.equal(bump(before, { ...added, version: "1.0.0.10" }), null);
});

test("bump raises the version when only domains or IPs change, but not for a case change", () => {
  const before = { version: "1.0.0.9", products: { Acme: { paths: ["*\\acme.exe"], domains: ["acme.com"] } } };
  const withDomains = (domains, extra = {}) => ({ ...before, products: { Acme: { paths: ["*\\acme.exe"], domains, ...extra } } });
  assert.equal(bump(before, withDomains(["acme.com", "relay.acme.com"])).version, "1.0.0.10");
  assert.equal(bump(before, withDomains([])).version, "1.0.0.10");
  assert.equal(bump(before, withDomains(["acme.com"], { vendorDomains: ["acme-cdn.net"] })).version, "1.0.0.10");
  assert.equal(bump(before, withDomains(["acme.com"], { ips: ["203.0.113.7"] })).version, "1.0.0.10");
  assert.equal(bump(before, withDomains(["ACME.com"])), null);
});

test("bump raises the version when a path or indicator moves to another product, because -Exclude works per product", () => {
  const before = { version: "1.0.0.9", products: { Acme: { paths: ["*\\acme.exe"], domains: ["relay.example.com"] }, Beta: { paths: ["*\\beta.exe"] } } };
  const domainMoved = { ...before, products: { Acme: { paths: ["*\\acme.exe"] }, Beta: { paths: ["*\\beta.exe"], domains: ["relay.example.com"] } } };
  assert.equal(bump(before, domainMoved).version, "1.0.0.10");
  const pathMoved = { ...before, products: { Acme: { paths: [], domains: ["relay.example.com"] }, Beta: { paths: ["*\\beta.exe", "*\\acme.exe"] } } };
  assert.equal(bump(before, pathMoved).version, "1.0.0.10");
});

test("bump also raises the version when a macOS rule is added or refined without a version change", () => {
  const before = { version: "1.0.0.9", products: { Acme: { paths: ["*\\acme.exe"] } } };
  const macos = { rules: [{ teamId: "ABCDEFGHIJ" }], source: "https://example.com/acme.dmg", verified: "2026-01-01" };
  const added = { ...before, products: { Acme: { paths: ["*\\acme.exe"], macos } } };
  assert.equal(bump(before, added).version, "1.0.0.10");
  const refined = { ...added, products: { Acme: { paths: ["*\\acme.exe"], macos: { ...macos, rules: [{ teamId: "ABCDEFGHIJ", signingId: "com.acme.agent" }] } } } };
  assert.equal(bump(added, refined).version, "1.0.0.10");
});

test("reject finds the lolRMM entry behind a newer macOS sync entry and stops at mainVersion", () => {
  const data = { version: "1.0.0.11", products: { Beta: { paths: ["*\\Beta.exe"] }, Existing: { paths: ["*\\ex.exe"] } } };
  const log = [
    { version: "1.0.0.11", source: "Homebrew installers, codesign", note: "macOS rules added.", products: [] },
    { version: "1.0.0.10", source: "lolrmm.io", products: [{ name: "Beta", tool: "Beta", new: true, paths: ["*\\Beta.exe"], domains: [] }] },
    { version: "1.0.0.9", source: "lolrmm.io", products: [{ name: "Existing", tool: "Existing", new: true, paths: ["*\\ex.exe"], domains: [] }] },
  ];
  const result = reject(data, log, "Beta", "1.0.0.9");
  assert.equal(result.removed, 1);
  assert.equal(result.data.products.Beta, undefined);
  assert.equal(result.data.version, "1.0.0.11");
  assert.deepEqual(result.log.map(entry => entry.version), ["1.0.0.11", "1.0.0.9"]);
  assert.equal(reject(result.data, result.log, "Existing", "1.0.0.9").removed, 0);
});

test("reject deletes a new product once even when two sync hits share its name", () => {
  const data = { version: "1.0.0.10", products: { Dupe: { paths: ["*\\a.exe", "*\\b.exe"] } } };
  const log = [{ version: "1.0.0.10", products: [
    { name: "Dupe", tool: "Dupe1", new: true, paths: ["*\\a.exe"], domains: [] },
    { name: "Dupe", tool: "Dupe2", new: false, paths: ["*\\b.exe"], domains: [] },
  ] }];
  const result = reject(data, log, "Dupe", "1.0.0.9");
  assert.equal(result.removed, 2);
  assert.deepEqual(result.tools, ["Dupe1", "Dupe2"]);
  assert.equal("Dupe" in result.data.products, false);
});

test("changelogEntry records macOS rule additions and removals without counting them as Windows deny paths", () => {
  const macos = { rules: [{ teamId: "ABCDEFGHIJ" }], source: "https://example.com/a.dmg", verified: "2026-01-01" };
  const before = { version: "1.0.0.9", products: { Acme: { paths: ["*\\acme.exe"] } } };
  const added = { version: "1.0.0.10", products: { Acme: { paths: ["*\\acme.exe"], macos } } };
  assert.equal(changelogEntry(before, added, "1.0.0.10", "2026-01-01").note, "1 macOS rule added.");
  assert.equal(changelogEntry(added, before, "1.0.0.11", "2026-01-02").note, "1 macOS rule removed.");
});
