[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][int]$AlphaPid,
    [Parameter(Mandatory = $true)][int]$BetaPid,
    [int]$Seconds = 300,
    [string]$OutFile = 'out/client-fps.csv',
    [int]$IntervalMs = 1000
)

$ErrorActionPreference = 'Stop'
$clients = @(
    [pscustomobject]@{ Name = 'Alpha'; Id = $AlphaPid },
    [pscustomobject]@{ Name = 'Beta';  Id = $BetaPid }
)
$rowCount = 0
$headerWritten = $false
$parent = Split-Path -Parent $OutFile
if ($parent -and -not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
}
$start = Get-Date
$end = $start.AddSeconds($Seconds)

while ((Get-Date) -lt $end) {
    $now = Get-Date
    $elapsed = [math]::Round(($now - $start).TotalSeconds, 3)
    $batch = @()
    foreach ($client in $clients) {
        $clientPid = [int]$client.Id
        $proc = Get-Process -Id $clientPid -ErrorAction SilentlyContinue
        $title = ''
        if ($proc) {
            try {
                $proc.Refresh()
                $title = [string]$proc.MainWindowTitle
            } catch {
                $title = ''
            }
        }
        $fps = $null
        $msPerFrame = $null
        $draws = $null
        $match = [regex]::Match(
            $title,
            '(?<fps>\d+(?:\.\d+)?)\s*fps\s+(?<ms>\d+(?:\.\d+)?)\s*ms/frame\s+(?<draws>\d+)\s*draws/frame'
        )
        if ($match.Success) {
            $fps = [double]$match.Groups['fps'].Value
            $msPerFrame = [double]$match.Groups['ms'].Value
            $draws = [int]$match.Groups['draws'].Value
        }
        $batch += [pscustomobject][ordered]@{
            utc = $now.ToUniversalTime().ToString('o')
            elapsed_s = $elapsed
            client = $client.Name
            pid = $clientPid
            fps = $fps
            ms_per_frame = $msPerFrame
            draws_per_frame = $draws
            window_title = $title
        }
    }
    if ($batch.Count -gt 0) {
        if ($headerWritten) {
            $batch | Export-Csv -LiteralPath $OutFile -NoTypeInformation -Encoding UTF8 -Append
        } else {
            $batch | Export-Csv -LiteralPath $OutFile -NoTypeInformation -Encoding UTF8
            $headerWritten = $true
        }
        $rowCount += $batch.Count
    }
    Start-Sleep -Milliseconds $IntervalMs
}

Write-Output "wrote $rowCount rows to $OutFile"
