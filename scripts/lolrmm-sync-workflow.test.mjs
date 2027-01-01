// Run with: node --test scripts/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const workflow = readFileSync(new URL("../.github/workflows/lolrmm-sync.yml", import.meta.url), "utf8");
const match = workflow.match(/- name: Work on the sync branch when it exists\n        env:\n          GH_TOKEN: .*\n        run: \|\n((?:          .*\n)+)/);
assert.ok(match, "macOS branch setup step must exist");
const setup = match[1].replace(/^          /gm, "");

test("both sync jobs run script, worker and Pester tests", () => {
  assert.equal((workflow.match(/node --test scripts\/\*\.test\.mjs worker\/\*\.test\.mjs/g) || []).length, 2);
  assert.equal(workflow.split("run: node scripts/run-automation-tests.mjs").length - 1, 2);
});

test("macOS does not run after a failed sync", () => {
  assert.match(workflow, /  macos:\n    needs: sync\n    runs-on:/);
});

test("only the two sync steps receive the DeepSeek secret", () => {
  const steps = workflow.split("      - ").filter(step => step.includes("secrets.DEEPSEEK_API_KEY"));
  assert.equal(steps.length, 2);
  for (const [index, script] of ["sync-lolrmm", "sync-macos"].entries()) {
    assert.ok(steps[index].includes("DEEPSEEK_API_KEY: ${{ secrets.DEEPSEEK_API_KEY }}"));
    assert.ok(steps[index].includes(`node scripts/${script}.mjs`));
  }
});

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "rmm-sync-workflow-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  const commit = (file, content) => {
    writeFileSync(join(dir, file), content);
    git("add", file);
    git("commit", "-m", file);
    return git("rev-parse", "HEAD");
  };
  const run = (openPr = "123", fail = false) => spawnSync("bash", ["-eo", "pipefail", "-c",
    `gh() { if [ "$GH_FAIL" = 1 ]; then return 1; fi; printf '%s\\n' "$OPEN_PR"; }\n${setup}`],
  { cwd: dir, encoding: "utf8", env: { ...process.env, GITHUB_ENV: join(dir, "env"), OPEN_PR: openPr, GH_FAIL: fail ? "1" : "0" } });
  return { dir, git, commit, run };
}

test("macOS starts a new sync branch from the triggering revision", t => {
  const { git, commit, run } = fixture(t);
  const base = commit("base", "base");
  git("checkout", "--detach", base);
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(git("branch", "--show-current"), "lolrmm-sync");
  assert.equal(git("rev-parse", "HEAD"), base);
});

test("macOS cannot extend an open proposal from before candidate review", t => {
  const { dir, git, commit, run } = fixture(t);
  const common = commit("common", "common");
  git("update-ref", "refs/remotes/origin/lolrmm-sync", commit("products.json", "unreviewed rules"));
  git("checkout", "--detach", common);
  mkdirSync(join(dir, "scripts"));
  const base = commit("scripts/review-candidate.mjs", "review");
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(git("rev-parse", "HEAD"), base);
  assert.equal(readFileSync(join(dir, "env"), "utf8").trim(), "MACOS_SYNC_MODE=--dry-run");
  assert.ok(workflow.includes('node scripts/sync-macos.mjs "$MACOS_SYNC_MODE"'));
});

test("macOS incorporates the triggering revision without losing sync branch work", t => {
  const { dir, git, commit, run } = fixture(t);
  const common = commit("common", "common");
  const sync = commit("review", "preserve review");
  git("update-ref", "refs/remotes/origin/lolrmm-sync", sync);
  git("checkout", "--detach", common);
  const base = commit("macos-script", "current script");
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  git("merge-base", "--is-ancestor", base, "HEAD");
  git("merge-base", "--is-ancestor", sync, "HEAD");
  assert.equal(readFileSync(join(dir, "review"), "utf8"), "preserve review");
  assert.equal(readFileSync(join(dir, "macos-script"), "utf8"), "current script");
});

test("macOS fast-forwards a stale branch to the triggering revision", t => {
  const { dir, git, commit, run } = fixture(t);
  const stale = commit("common", "common");
  git("update-ref", "refs/remotes/origin/lolrmm-sync", stale);
  const base = commit("macos-script", "current script");
  git("checkout", "--detach", base);
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(git("rev-parse", "HEAD"), base);
  assert.equal(readFileSync(join(dir, "macos-script"), "utf8"), "current script");
});

test("macOS keeps a sync branch already ahead of the triggering revision", t => {
  const { git, commit, run } = fixture(t);
  const base = commit("common", "common");
  const sync = commit("review", "preserve review");
  git("update-ref", "refs/remotes/origin/lolrmm-sync", sync);
  git("checkout", "--detach", base);
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(git("rev-parse", "HEAD"), sync);
});

test("macOS stops rather than discarding conflicting branch work", t => {
  const { git, commit, run } = fixture(t);
  const common = commit("conflict", "common");
  const sync = commit("conflict", "review");
  git("update-ref", "refs/remotes/origin/lolrmm-sync", sync);
  git("checkout", "--detach", common);
  commit("conflict", "current");
  const result = run();
  assert.notEqual(result.status, 0);
  assert.match(result.stdout, /CONFLICT/);
});

test("macOS starts from the current revision when a closed sync branch conflicts", t => {
  const { dir, git, commit, run } = fixture(t);
  const common = commit("conflict", "common");
  const stale = commit("conflict", "old proposal");
  git("update-ref", "refs/remotes/origin/lolrmm-sync", stale);
  git("checkout", "--detach", common);
  const base = commit("conflict", "current");
  const result = run("");
  assert.equal(result.status, 0, result.stderr);
  git("merge-base", "--is-ancestor", base, "HEAD");
  git("merge-base", "--is-ancestor", stale, "HEAD");
  assert.equal(readFileSync(join(dir, "conflict"), "utf8"), "current");
});

test("macOS does not fast-forward to an unreviewed stale branch", t => {
  const { dir, git, commit, run } = fixture(t);
  const base = commit("conflict", "current");
  const stale = commit("conflict", "old proposal");
  git("update-ref", "refs/remotes/origin/lolrmm-sync", stale);
  git("checkout", "--detach", base);
  const result = run("");
  assert.equal(result.status, 0, result.stderr);
  git("merge-base", "--is-ancestor", stale, "HEAD");
  assert.equal(readFileSync(join(dir, "conflict"), "utf8"), "current");
});

test("macOS stops if the pull request lookup fails", t => {
  const { git, commit, run } = fixture(t);
  const base = commit("common", "common");
  git("update-ref", "refs/remotes/origin/lolrmm-sync", base);
  git("checkout", "--detach", base);
  const result = run("", true);
  assert.notEqual(result.status, 0);
  assert.equal(git("rev-parse", "HEAD"), base);
});
