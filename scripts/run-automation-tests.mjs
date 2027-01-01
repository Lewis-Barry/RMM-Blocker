import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const cache = join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "rmm-guard");
mkdirSync(cache, { recursive: true });
const releases = {
  "osx-arm64": "3f52dfa9246041c054f5014f43662e0823c25ad4a0e61401c878ad15b7863e27",
  "osx-x64": "d81d48109194f69b072c2bb518d6adabb5d9b5e7e29df81f1356ab426fb84d90",
  "linux-arm64": "e406d329edfec0a7c14b97acfce69c58365a4c709c8b682f1b4f71c0988d8ea1",
  "linux-x64": "a65a8c81e51dbc4d4f492c737b0a0c635444107748bfb470b04819932dde79eb",
};

function install(directory, url, sha256, extract) {
  if (existsSync(directory)) return;
  const temp = mkdtempSync(join(cache, "download-"));
  try {
    const archive = join(temp, "archive");
    execFileSync("curl", ["-fsSL", "--retry", "2", "-o", archive, url], { stdio: "inherit" });
    if (createHash("sha256").update(readFileSync(archive)).digest("hex") !== sha256) {
      throw new Error(`Checksum mismatch for ${url}`);
    }
    const files = join(temp, "files");
    mkdirSync(files);
    extract(archive, files);
    mkdirSync(dirname(directory), { recursive: true });
    renameSync(files, directory);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

let shell = process.env.RMM_PWSH || "pwsh";
const args = ["-NoProfile", "-NonInteractive", "-Command"];
if (spawnSync(shell, [...args, "exit [int]($PSVersionTable.PSVersion -lt [version]'7.4')"]).status !== 0) {
  const platform = `${process.platform === "darwin" ? "osx" : process.platform}-${process.arch}`;
  if (!releases[platform]) throw new Error("Install PowerShell 7.4+ and put pwsh on PATH.");
  const name = `powershell-7.7.1-${platform}`;
  const directory = join(cache, name);
  install(directory, `https://github.com/PowerShell/PowerShell/releases/download/v7.7.1/${name}.tar.gz`, releases[platform], (archive, files) => {
    execFileSync("tar", ["-xzf", archive, "-C", files]);
    chmodSync(join(files, "pwsh"), 0o755);
  });
  shell = join(directory, "pwsh");
  console.log(`For Node discovery tests, set RMM_PWSH to ${shell}`);
}

const modules = join(cache, "modules");
for (const [name, version, hash] of [
  ["Pester", "5.7.1", "4a27904c6814a5fbe4758f8e49861f6a1994aee77b71165a5c43c0371ba6c580"],
  ["Microsoft.Graph.Authentication", "2.42.0", "25b730d422c9fd41e10543ed524794a16a501ad47d300dfbb8ea861c30f3b802"],
]) {
  install(join(modules, name, version), `https://www.powershellgallery.com/api/v2/package/${name}/${version}`, hash, (archive, files) => {
    execFileSync(shell, [...args, "[IO.Compression.ZipFile]::ExtractToDirectory($env:ARCHIVE, $env:FILES)"],
      { env: { ...process.env, ARCHIVE: archive, FILES: files } });
  });
}

// Pester -CI writes TestResults.xml in the working directory. Sync jobs stage the entire checkout.
const result = spawnSync(shell, [...args, `
  $ErrorActionPreference = 'Stop'
  Import-Module Pester -RequiredVersion 5.7.1
  Invoke-Pester -Path $env:AUTOMATION_TESTS -CI
`], {
  cwd: cache, stdio: "inherit",
  env: { ...process.env, AUTOMATION_TESTS: fileURLToPath(new URL("../automation", import.meta.url)),
    PSModulePath: [modules, process.env.PSModulePath].filter(Boolean).join(delimiter) },
});
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
