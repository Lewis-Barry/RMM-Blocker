// Discover the Windows executable paths covered by the unmodified WDAC list.
// The catalog uses * wildcards, including folder rules. These are observations,
// not an App Control evaluation (DLLs, signers and renamed files are out of scope).
export function executionRules(rules) {
  return rules.filter(rule => /(?:\.exe|\\\*)$/i.test(rule.path)).map(rule => {
    const path = rule.path;
    const exact = /^\*\\([^\\*?]+\.exe)$/i.exec(path)?.[1];
    const regex = `^${path.toLowerCase().replace(/[.+^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*").replaceAll("?", ".")}$`;
    return { path, tools: rule.names.join("; "), exact: exact?.toLowerCase() || "", regex };
  });
}

export function buildExecutionPowerShell(rules) {
  const data = `[\n${executionRules(rules).map(({ path, tools, exact, regex }) => JSON.stringify({ path, tools, ...(!exact && { regex }) })).join(",\n")}\n]`;
  return String.raw`# RMM Guard - Windows executable discovery (read-only)
# Run in Windows PowerShell 5.1 or later, as administrator or SYSTEM.
# All results stay local. No files, policy changes, network calls or logging changes.
# Matches the full block list, regardless of your current exclusions.
& {
    $cutoff = (Get-Date).AddDays(-30)
    $rules = ConvertFrom-Json -InputObject @'
${data}
'@
    $exact = @{}
    $wild = @()
    foreach ($rule in $rules) {
        if ($rule.regex) {
            $wild += $rule
        } else {
            # An exact name is always the portion after the leading *\.
            $name = $rule.path.Substring(2)
            $exact[$name] = @($exact[$name]) + $rule | Where-Object { $_ }
        }
    }
    $cache = @{}
    $results = @{}
    $diagnostics = New-Object 'System.Collections.Generic.List[object]'
    $coverage = @{}
    $usable = @{}
    function Add-Diagnostic($message, [switch]$warning) {
        $diagnostics.Add([pscustomobject]@{ Message = $message; Warning = $warning.IsPresent })
    }
    function Add-Observation($image, $seen, $source) {
        if (-not $image -or $image -notmatch '\.exe$') { return }
        $image = $image.Replace('/', '\')
        if (-not $cache.ContainsKey($image)) {
            $name = ($image -split '\\')[-1]
            $matchesForImage = @($exact[$name] | Where-Object { $_ })
            $lower = $image.ToLowerInvariant()
            foreach ($rule in $wild) {
                if ($lower -cmatch $rule.regex) { $matchesForImage += $rule }
            }
            $cache[$image] = $matchesForImage
        }
        $matched = @($cache[$image])
        if (-not $matched.Count) { return }
        $key = "$source|$image"
        if (-not $results.ContainsKey($key)) {
            $toolNames = @($matched | ForEach-Object { $_.tools -split '; ' } | Sort-Object -Unique)
            $results[$key] = [pscustomobject]@{
                Computer = $env:COMPUTERNAME
                Tools = $toolNames -join '; '
                ImagePath = $image
                MatchedRules = ($matched.path | Sort-Object -Unique) -join '; '
                Source = $source
                FirstSeen = $seen
                LastSeen = $seen
                Observations = 0
            }
        }
        $result = $results[$key]
        $result.Observations++
        if ($seen -lt $result.FirstSeen) { $result.FirstSeen = $seen }
        if ($seen -gt $result.LastSeen) { $result.LastSeen = $seen }
    }
    function Read-ProcessLog($logName, $eventId, $field, $source) {
        $scanned = 0
        $unreadable = 0
        $usable[$source] = 0
        $notes = @()
        try {
            $log = Get-WinEvent -ListLog $logName -ErrorAction Stop
            if (-not $log.IsEnabled) {
                $notes += 'disabled'
                Add-Diagnostic "$logName is disabled; retained records only." -Warning
            }
            if ($log.RecordCount -gt 0) {
                $oldest = Get-WinEvent -LogName $logName -Oldest -MaxEvents 1 -ErrorAction Stop
                Add-Diagnostic "$logName oldest retained event: $($oldest.TimeCreated)"
                if ($oldest.TimeCreated -gt $cutoff) {
                    $notes += '<30d'
                    Add-Diagnostic "$logName retains less than 30 days of history." -Warning
                }
            } else {
                $notes += 'empty log'
                Add-Diagnostic "$logName has no retained events." -Warning
            }
            Get-WinEvent -FilterHashtable @{LogName=$logName; Id=$eventId; StartTime=$cutoff} -ErrorAction Stop | ForEach-Object {
                $scanned++
                try {
                    $xml = [xml]$_.ToXml()
                    $image = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq $field } | Select-Object -First 1).'#text'
                    if ($image) {
                        Add-Observation $image $_.TimeCreated $source
                        $usable[$source]++
                    } else { $unreadable++ }
                } catch { $unreadable++ }
            }
            Add-Diagnostic "$logName - scanned $scanned process events."
            if ($unreadable) {
                $notes += 'unreadable events'
                Add-Diagnostic "$logName - $unreadable process events could not be read." -Warning
            }
            if (-not $scanned) { $notes += 'no process events' }
            $coverage[$source] = if ($notes.Count) { $notes -join ', ' } else { 'read' }
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                $coverage[$source] = (@($notes) + 'no process events') -join ', '
                Add-Diagnostic "$logName has no matching process creation events in this period; auditing may not have been enabled." -Warning
            } else {
                $coverage[$source] = if ($usable[$source]) { 'partial read' } else { 'unavailable' }
                Add-Diagnostic "Could not completely read $($logName): $($_.Exception.Message)" -Warning
            }
        }
    }
    Read-ProcessLog 'Security' 4688 'NewProcessName' 'Security 4688'
    Read-ProcessLog 'Microsoft-Windows-Sysmon/Operational' 1 'Image' 'Sysmon 1'
    # Snapshot currently running executables as separate evidence, even without historic logs.
    $usable['Running now'] = 0
    try {
        $now = Get-Date
        $processes = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
        $unknown = 0
        foreach ($process in $processes) {
            if ($process.ExecutablePath) {
                Add-Observation $process.ExecutablePath $now 'Running now'
                $usable['Running now']++
            } else { $unknown++ }
        }
        $coverage['Running now'] = if ($unknown) { 'partial paths' } elseif ($processes.Count) { 'read' } else { 'no processes' }
        Add-Diagnostic "Current snapshot: $($processes.Count) processes, $unknown without an accessible path."
    } catch {
        $coverage['Running now'] = if ($usable['Running now']) { 'partial read' } else { 'unavailable' }
        Add-Diagnostic "Current process snapshot unavailable: $($_.Exception.Message)" -Warning
    }
    # Keep the first visible line useful in bulk RMM jobs. Host/warning streams
    # carry context; the success stream is still CSV-only.
    $toolNames = @($results.Values | ForEach-Object { $_.Tools -split '; ' } | Sort-Object -Unique)
    $status = if ($results.Count) { 'MATCH' } elseif ($usable.Values | Where-Object { $_ -gt 0 }) { 'NO MATCH (available data)' } else { 'INCONCLUSIVE' }
    $sources = @(
        foreach ($source in @('Security 4688', 'Sysmon 1', 'Running now')) {
            $matchLabel = if ($results.Values | Where-Object { $_.Source -eq $source } | Select-Object -First 1) { 'match, ' } else { '' }
            "$($source): $matchLabel$($coverage[$source])"
        }
    )
    $toolSummary = if ($toolNames.Count) { "$($toolNames.Count) tool(s): $($toolNames -join ', ')" } else { '0 tools observed' }
    Write-Host "$status | $env:COMPUTERNAME | $toolSummary | $($sources -join ' | ')"
    Write-Host "RMM Guard - $env:COMPUTERNAME - historical window starts $cutoff"
    Write-Host "Security 4688 requires process creation auditing; Sysmon 1 requires Sysmon configured to capture it."
    foreach ($diagnostic in $diagnostics) {
        if ($diagnostic.Warning) { Write-Warning $diagnostic.Message } else { Write-Host $diagnostic.Message }
    }
    if ($results.Count) {
        # CSV output can be captured by your RMM. Sources are separate: do not sum their counts.
        $results.Values | Sort-Object Tools, ImagePath, Source | ConvertTo-Csv -NoTypeInformation
    } else { Write-Host 'No matching executable observations in the available data.' }
    Write-Host 'Review matches before excluding tools. No matches does not prove a tool never ran.'
    Write-Host 'Retained logs may be incomplete; DLL loads, renamed executables and unexpected paths are not covered.'
}
`;
}
