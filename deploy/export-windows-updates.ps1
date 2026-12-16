# Run locally on the Windows origin after the normal update inventory refresh.
# Read cached Windows Update metadata only. No online search, download or installation.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputPath)

$ErrorActionPreference = 'Stop'
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ($path -notmatch '\.sarif(\.json)?$') { throw 'Choose a .sarif or .sarif.json output file.' }

$wanted = @('CVE-2026-142748', 'CVE-2026-145705', 'CVE-2026-105519')
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$searcher.Online = $false
$inventory = $searcher.Search('IsInstalled=0 or RebootRequired=1')
if ($inventory.ResultCode -ne 2) { throw 'Incomplete Windows Update inventory. No report written.' }

$pending = @{}
foreach ($update in $inventory.Updates) {
    if ($update.IsInstalled -and -not $update.RebootRequired) { continue }
    foreach ($id in $update.CveIDs) {
        if ($id -notin $wanted) { continue }
        # A missing update takes precedence over one awaiting a restart.
        $restartOnly = [bool]$update.IsInstalled -and [bool]$update.RebootRequired
        if (-not $pending.ContainsKey($id) -or -not $restartOnly) {
            $pending[$id] = $restartOnly
        }
    }
}
$results = @(
    foreach ($id in $wanted) {
        if (-not $pending.ContainsKey($id)) { continue }
        $message = if ($pending[$id]) { 'Windows reports a pending restart.' } else { 'Windows lists an outstanding update.' }
        @{
            ruleId = $id
            kind = 'fail'
            level = 'error'
            message = @{ text = $message }
            properties = @{ restartRequired = $pending[$id] }
        }
    }
)
$report = @{
    version = '2.1.0'
    runs = @(@{
        tool = @{ driver = @{ name = 'Aegis Windows Update inventory' } }
        invocations = @(@{ executionSuccessful = $true; endTimeUtc = [DateTime]::UtcNow.ToString('o') })
        results = $results
    })
}
# Publish only complete UTF-8 JSON, without a BOM, including on Windows PowerShell 5.1.
$json = $report | ConvertTo-Json -Depth 10
$tmp = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
try {
    [IO.File]::WriteAllText($tmp, $json, [Text.UTF8Encoding]::new($false))
    if ([IO.File]::Exists($path)) {
        [IO.File]::Replace($tmp, $path, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [IO.File]::Move($tmp, $path)
    }
} finally {
    if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
}
