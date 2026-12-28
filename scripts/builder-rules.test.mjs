import test from "node:test";
import assert from "node:assert/strict";
import { sharedRuleWarning, toolVisibility } from "../builder-rules.js";
import { filterMacRules, macRulesForSelection } from "../macos.js";
import { combineIocs, exportIocBatches, iocHeaders, serializeCsv } from "../ioc.js";

const coverage = {
  name: "Remote",
  windowsText: "remote agent.exe", windowsCount: 2,
  macText: "com.example.host", macCount: 1,
  iocText: "relay.example", iocCount: 1,
};
const macOnly = { windows: false, mac: true, query: "", filter: "all" };

test("macOS coverage starts at one rule, regardless of network indicators", () => {
  const uncovered = { ...coverage, macCount: 0, macText: "" };
  assert.deepEqual(toolVisibility(uncovered, macOnly, false), { eligible: false, visible: false, count: 1 });
  assert.deepEqual(toolVisibility(coverage, macOnly, false), { eligible: true, visible: true, count: 2 });
  const both = { ...macOnly, windows: true };
  assert.deepEqual(toolVisibility(coverage, both, true), { eligible: true, visible: true, count: 4 });
});

test("search ignores disabled platforms and filters leave the platform total intact", () => {
  const windowsOnly = { ...macOnly, windows: true, mac: false };
  assert.equal(toolVisibility(coverage, { ...windowsOnly, query: "com.example" }, false).visible, false);
  assert.equal(toolVisibility(coverage, { ...macOnly, query: "agent.exe" }, false).visible, false);
  for (const view of [macOnly, windowsOnly]) {
    const filtered = { ...view, query: "relay.example", filter: "excluded" };
    assert.equal(toolVisibility(coverage, filtered, true).visible, true);
    const blocked = toolVisibility(coverage, filtered, false);
    assert.equal(blocked.eligible, true);
    assert.equal(blocked.visible, false);
    assert.equal(toolVisibility(coverage, { ...view, filter: "blocked" }, true).visible, false);
  }
});

test("warnings name other owners once and only include removed shared paths", () => {
  const tool = { name: "A", rules: [
    { id: 1, path: "first", names: ["A", "B"] },
    { id: 2, path: "second", names: ["A", "B", "C"] },
    { id: 3, path: "private", names: ["A"] },
  ] };
  assert.equal(sharedRuleWarning(tool, new Set([3]), true), "");
  assert.equal(sharedRuleWarning(tool, new Set([2]), false), "second unblocked by another exclusion.");
  assert.equal(sharedRuleWarning(tool, new Set([1, 2, 3]), true), "Also unblocks first, second for B, C.");
});

test("a Windows-only exclusion is ignored for macOS after selection validation", () => {
  const shared = { names: ["A", "B"] };
  const keep = { names: ["B"] };
  const data = { tools: [{ name: "A" }, { name: "B" }], rules: [shared, keep] };
  const excluded = new Set(["Windows only", "A"]);
  assert.deepEqual(macRulesForSelection(data, excluded), [keep]);
  assert.throws(() => filterMacRules(data, excluded), /Unknown tool selection: Windows only/);
});

test("Defender files allow exactly 500 indicators in addition to the header", () => {
  const indicators = Array.from({ length: 501 }, (_, i) => ({ values: ["DomainName", i + ".example"] }));
  assert.deepEqual(exportIocBatches([]), []);
  assert.deepEqual(exportIocBatches(indicators.slice(0, 500)).map(batch => batch.count), [500]);
  const batches = exportIocBatches(indicators);
  assert.deepEqual(batches.map(batch => batch.count), [500, 1]);
  assert.equal(batches[1].csv, iocHeaders.join(",") + "\r\nDomainName,500.example\r\n");
});

test("a bad CSV preserves its parser error and identifies the source file", () => {
  const source = { name: "sample.csv", text: serializeCsv([iocHeaders]) + '"unterminated' };
  assert.throws(() => combineIocs([source], []), {
    message: "sample.csv: Unterminated quoted CSV field.",
    cause: new Error("Unterminated quoted CSV field."),
  });
});
