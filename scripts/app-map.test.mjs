import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = path => readFileSync(new URL("../" + path, import.meta.url), "utf8");

test("app map links land on the named declarations", () => {
  const errors = [];
  for (const [, label, path, number] of read("APP_MAP.md").matchAll(/\[([^\]]+)\]\(([^)]+)#L(\d+)\)/g)) {
    const lines = read(path).split("\n");
    const line = lines[number - 1];
    if (!line?.trim()) {
      errors.push(`${path}#L${number} has no source for ${label}`);
      continue;
    }
    // Some labels describe a dialog, event handler or command instead of a declaration.
    const names = label.split(/, | and /);
    if (line.includes(`byId("${label}")`)) continue;
    const declaration = /^(?:export )?(?:async )?(?:function|const) ([\w$-]+)/;
    const matches = source => names.includes(declaration.exec(source)?.[1]);
    if (matches(line)) continue;
    const index = lines.findIndex(matches);
    if (index >= 0 || path.endsWith(".ps1") || names.every(name => /^[\w$-]+$/.test(name))) {
      errors.push(`${label} at ${path}#L${number}: ${index < 0 ? "declaration missing" : "use #L" + (index + 1)}`);
    }
  }
  assert.deepEqual(errors, []);
});
