import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildExecutionPowerShell, executionRules } from "../execution.js";
import { buildExecutionDiscoveryKql } from "../kql.js";

const rules = [
  { path: "*\\remote.exe", names: ["Remote"] },
  { path: "*\\remote-*.exe", names: ["Remote"] },
  { path: "*\\vendor (test)\\*", names: ["Vendor", "Shared"] },
  { path: "*\\specific\\service.exe", names: ["Specific"] },
  { path: "*\\excluded.dll", names: ["DLL"] },
];

test("execution discovery keeps only executable and folder rules, with literal punctuation", () => {
  const result = executionRules(rules);
  assert.equal(result.length, 4);
  assert.equal(result[0].exact, "remote.exe");
  assert.equal(result[2].tools, "Vendor; Shared");
  const folder = new RegExp(result[2].regex, "i");
  assert.ok(folder.test("C:\\Program Files\\Vendor (Test)\\sub\\app.exe"));
  assert.ok(!folder.test("C:\\Program Files\\Vendor Test\\app.exe"));
  const specific = new RegExp(result[3].regex, "i");
  assert.ok(specific.test("C:\\specific\\service.exe"));
  assert.ok(!specific.test("C:\\other\\service.exe"));
  const kql = buildExecutionDiscoveryKql(rules);
  assert.match(kql, /DeviceProcessEvents\n\| where Timestamp >= ago\(30d\) and ActionType == "ProcessCreated"/);
  assert.match(kql, /"remote.exe"/);
  assert.doesNotMatch(kql, /excluded\.dll/);
  assert.match(kql, /summarize Executions=count\(\), FirstSeen=min\(Timestamp\), LastSeen=max\(Timestamp\)/);
});

// Model the generated summarize keys against synthetic events (not a live Kusto execution).
test("execution KQL keeps reused device names distinct by Defender device ID", () => {
  const kql = buildExecutionDiscoveryKql(rules);
  const groupKeys = kql.match(/^\| summarize .* by (.*)$/m)[1].split(", ");
  const image = { DeviceName: "fixture.example", FileName: "remote.exe", ImagePath: "C:\\remote.exe", ProcessVersionInfoProductName: "Fixture Remote" };
  const rows = [
    { ...image, DeviceId: "device-a" },
    { ...image, DeviceId: "device-a" },
    { ...image, DeviceId: "device-b" },
  ];
  const counts = new Map();
  for (const row of rows) {
    const key = JSON.stringify(groupKeys.map(field => row[field]));
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  assert.deepEqual(groupKeys, ["DeviceName", "DeviceId", "FileName", "ImagePath", "ProcessVersionInfoProductName"]);
  assert.deepEqual([...counts.values()].sort(), [1, 2]);
});

const pwsh = process.env.RMM_PWSH || "pwsh";
const available = spawnSync(pwsh, ["-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()"], { encoding: "utf8" }).status === 0;

test("PowerShell discovery runs against synthetic process history and a current snapshot", { skip: !available && "PowerShell unavailable" }, () => {
  const scratch = mkdtempSync(join(tmpdir(), "rmm-execution-test-"));
  try {
    const script = join(scratch, "test.ps1");
    const fixture = String.raw`
$ErrorActionPreference = 'Stop'
$env:COMPUTERNAME = 'FixturePC'
function New-TestEvent($field, $image, $age) {
    $escaped = [Security.SecurityElement]::Escape($image)
    $event = [pscustomobject]@{ TimeCreated = (Get-Date).AddDays(-$age); RawXml = "<Event><EventData><Data Name='$field'>$escaped</Data></EventData></Event>" }
    $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.RawXml } -PassThru
}
function Get-WinEvent {
    [CmdletBinding()] param($ListLog, $LogName, [switch]$Oldest, $MaxEvents, $FilterHashtable)
    if ($ListLog) { return [pscustomobject]@{ IsEnabled=$true; RecordCount=100 } }
    if ($Oldest) { return [pscustomobject]@{ TimeCreated=(Get-Date).AddDays(-2) } }
    if ($FilterHashtable.LogName -eq 'Security') {
        if ($FilterHashtable.Id -ne 4688) { throw 'Wrong Security event ID' }
        New-TestEvent 'NewProcessName' 'C:\Remote.EXE' 1
        New-TestEvent 'NewProcessName' 'C:\Remote.EXE' 2
        New-TestEvent 'NewProcessName' 'C:\remote-setup.exe' 1
        New-TestEvent 'NewProcessName' 'C:\vendor (test)\child\app.exe' 1
        New-TestEvent 'NewProcessName' 'C:\other\service.exe' 1
        New-TestEvent 'NewProcessName' 'C:\excluded.dll' 1
    } else {
        if ($FilterHashtable.Id -ne 1) { throw 'Wrong Sysmon event ID' }
        New-TestEvent 'Image' 'C:\Remote.EXE' 1
        New-TestEvent 'Image' 'C:\specific\service.exe' 1
    }
}
function Get-CimInstance {
    [CmdletBinding()] param($ClassName)
    [pscustomobject]@{ ExecutablePath = 'C:\vendor (test)\other.exe' }
    [pscustomobject]@{ ExecutablePath = $null }
}
`;
    writeFileSync(script, fixture + "\n$csv = @(\n" + buildExecutionPowerShell(rules) + "\n)\nWrite-Host ('CSV lines: ' + $csv.Count)\n$csv");
    const run = spawnSync(pwsh, ["-NoProfile", "-NonInteractive", "-File", script], { encoding: "utf8", timeout: 30000 });
    assert.equal(run.status, 0, run.stderr || run.stdout);
    const output = run.stdout;
    assert.equal(output.split(/\r?\n/)[0], "MATCH | FixturePC | 4 tool(s): Remote, Shared, Specific, Vendor | Security 4688: match, <30d | Sysmon 1: match, <30d | Running now: match, partial paths");
    assert.match(output, /retains less than 30 days/);
    assert.match(output, /scanned 6 process events/);
    assert.match(output, /scanned 2 process events/);
    assert.match(output, /2 processes, 1 without an accessible path/);
    const rows = output.split(/\r?\n/).filter(line => line.startsWith('"FixturePC"'));
    assert.equal(rows.length, 6, output);
    assert.match(output, /CSV lines: 7/);
    assert.ok(rows.some(row => row.includes('"Remote","C:\\Remote.EXE"') && row.includes('"Security 4688"') && row.endsWith(',"2"')), output);
    assert.ok(rows.some(row => row.includes('"Sysmon 1"') && row.includes('C:\\Remote.EXE') && row.endsWith(',"1"')), output);
    assert.ok(rows.some(row => row.includes('Shared; Vendor') && row.includes('"Running now"')), output);
    assert.ok(rows.some(row => row.includes('C:\\specific\\service.exe')), output);
    assert.ok(!rows.some(row => /other\\service\.exe|excluded\.dll/i.test(row)), output);
  } finally { rmSync(scratch, { recursive: true, force: true }); }
});

test("PowerShell discovery distinguishes unavailable history from a clean result", { skip: !available && "PowerShell unavailable" }, () => {
  const scratch = mkdtempSync(join(tmpdir(), "rmm-execution-empty-"));
  try {
    const script = join(scratch, "test.ps1");
    const fixture = String.raw`
$ErrorActionPreference = 'Stop'
$env:COMPUTERNAME = 'NoHistoryPC'
function Get-WinEvent {
    [CmdletBinding()] param($ListLog, $LogName, [switch]$Oldest, $MaxEvents, $FilterHashtable)
    if ($ListLog -like '*Sysmon*') { throw 'Channel unavailable' }
    if ($ListLog) { return [pscustomobject]@{ IsEnabled=$true; RecordCount=0 } }
    Write-Error -Message 'No events' -ErrorId 'NoMatchingEventsFound' -ErrorAction Stop
}
function Get-CimInstance {
    [CmdletBinding()] param($ClassName)
    throw 'Snapshot unavailable'
}
`;
    writeFileSync(script, fixture + buildExecutionPowerShell(rules));
    const run = spawnSync(pwsh, ["-NoProfile", "-NonInteractive", "-File", script], { encoding: "utf8", timeout: 30000 });
    assert.equal(run.status, 0, run.stderr || run.stdout);
    assert.equal(run.stdout.split(/\r?\n/)[0], "INCONCLUSIVE | NoHistoryPC | 0 tools observed | Security 4688: empty log, no process events | Sysmon 1: unavailable | Running now: unavailable");
    assert.match(run.stdout, /Security has no matching process creation events/);
    assert.match(run.stdout, /Could not completely read Microsoft-Windows-Sysmon\/Operational/);
    assert.match(run.stdout, /Current process snapshot unavailable/);
    assert.match(run.stdout, /No matching executable observations in the available data/);
    assert.match(run.stdout, /No matches does not prove a tool never ran/);
  } finally { rmSync(scratch, { recursive: true, force: true }); }
});

test("PowerShell discovery reports no match when a nonmatching snapshot is available and keeps CSV stream separate", { skip: !available && "PowerShell unavailable" }, () => {
  const scratch = mkdtempSync(join(tmpdir(), "rmm-execution-nomatch-"));
  try {
    const script = join(scratch, "test.ps1");
    const fixture = String.raw`
$ErrorActionPreference = 'Stop'
$env:COMPUTERNAME = 'NoMatchPC'
function Get-WinEvent {
    [CmdletBinding()] param($ListLog, $LogName, [switch]$Oldest, $MaxEvents, $FilterHashtable)
    throw 'Channel unavailable'
}
function Get-CimInstance {
    [CmdletBinding()] param($ClassName)
    [pscustomobject]@{ ExecutablePath = 'C:\Windows\explorer.exe' }
}
`;
    writeFileSync(script, fixture + "\n$csv = @(\n" + buildExecutionPowerShell(rules) + "\n)\nWrite-Host ('CSV lines: ' + $csv.Count)");
    const run = spawnSync(pwsh, ["-NoProfile", "-NonInteractive", "-File", script], { encoding: "utf8", timeout: 30000 });
    assert.equal(run.status, 0, run.stderr || run.stdout);
    assert.equal(run.stdout.split(/\r?\n/)[0], "NO MATCH (available data) | NoMatchPC | 0 tools observed | Security 4688: unavailable | Sysmon 1: unavailable | Running now: read");
    assert.match(run.stdout, /CSV lines: 0/);
  } finally { rmSync(scratch, { recursive: true, force: true }); }
});
