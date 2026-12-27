# Follow new logon events. Supply an existing, access-controlled local file.
# Only the event number, numeric logon type and optional IP leave this reader.
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$OutputFile)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$utf8 = [System.Text.UTF8Encoding]::new($false)
$destination = Get-Item -LiteralPath $OutputFile
if ($destination -isnot [System.IO.FileInfo] -or
    ($destination.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
    throw "Supply a private regular file for the logon feed."
}

# Start at the current end of Security. Do not replay earlier logons.
$cursor = [long](Get-WinEvent -LogName Security -MaxEvents 1).RecordId
while ($true) {
    $filter = "*[System[(EventID=4624 or EventID=4625) and EventRecordID > $cursor]]"
    try {
        $batch = @(Get-WinEvent -LogName Security -FilterXPath $filter -Oldest -MaxEvents 512)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        $batch = @()
    }
    foreach ($record in $batch) {
        $doc = [xml]$record.ToXml()
        $address = ""
        $kind = 0
        foreach ($field in $doc.Event.EventData.Data) {
            if ($field.Name -eq "IpAddress") {
                $parsed = $null
                if ([System.Net.IPAddress]::TryParse($field.InnerText, [ref]$parsed)) {
                    $address = $parsed.ToString()
                }
            }
            if ($field.Name -eq "LogonType") { $kind = [int]$field.InnerText }
        }
        $line = @{ EventID = [int]$record.Id; IPAddress = $address; LogonType = $kind } |
            ConvertTo-Json -Compress
        [System.IO.File]::AppendAllText($destination.FullName, $line + "`n", $utf8)
        $cursor = [long]$record.RecordId
    }
    if ($batch.Count -lt 512) {
        Start-Sleep -Seconds 2
        if ([long](Get-WinEvent -LogName Security -MaxEvents 1).RecordId -lt $cursor) {
            throw "Security log reset. Check the audit trail and restart the reader."
        }
    }
}
