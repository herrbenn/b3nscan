<#
    Import-B3nIoc.ps1 - uebernimmt SHA256-Hashes in config\ioc-hashes.txt.

    Quelle: eine heruntergeladene Datei, z. B. MalwareBazaar-CSV (https://bazaar.abuse.ch/export/),
    eine reine Hashliste (eine SHA256 je Zeile) oder eine beliebige Textdatei mit SHA256-Werten.
    Bei MalwareBazaar-CSV wird die Spalte "signature" (Malware-Familie) als Bezeichnung uebernommen.
    Das Skript laedt nichts aus dem Internet und fuehrt nichts aus; vorhandene Eintraege bleiben erhalten.

    Beispiel:  .\tools\Import-B3nIoc.ps1 -Path C:\Downloads\full.csv -Label 'MalwareBazaar'
#>
param(
    [Parameter(Mandatory)][string]$Path,
    [string]$Label = '',
    [string]$IocFile = (Join-Path $PSScriptRoot '..\config\ioc-hashes.txt')
)
$ErrorActionPreference = 'Stop'

$existing = @{}
if (Test-Path -LiteralPath $IocFile) {
    foreach ($l in Get-Content -LiteralPath $IocFile -Encoding UTF8) {
        if ($l -match '^\s*([0-9A-Fa-f]{64})') { $existing[$Matches[1].ToUpperInvariant()] = $true }
    }
}

$new = New-Object System.Collections.Generic.List[string]
$lines = Get-Content -LiteralPath $Path -Encoding UTF8
$header = $lines | Where-Object { $_ -match '"?sha256_hash"?' } | Select-Object -First 1
if ($header) {
    # MalwareBazaar-CSV: Kopfzeile beginnt mit '#', Daten sind CSV mit Anfuehrungszeichen.
    $csv = @($lines | Where-Object { $_ -and $_ -notmatch '^\s*#' -and $_ -notmatch 'sha256_hash' }) | ConvertFrom-Csv -Header (($header -replace '^\s*#\s*', '') -split ',' | ForEach-Object { $_.Trim().Trim('"') })
    foreach ($r in $csv) {
        $h = ([string]$r.sha256_hash).Trim().ToUpperInvariant()
        if ($h -notmatch '^[0-9A-F]{64}$' -or $existing.ContainsKey($h)) { continue }
        $existing[$h] = $true
        $name = @($Label, ([string]$r.signature).Trim()) | Where-Object { $_ -and $_ -ne 'n/a' }
        $new.Add("$h$(if ($name) { ';' + ($name -join ' ') })")
    }
}
else {
    foreach ($m in [regex]::Matches(($lines -join "`n"), '(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])')) {
        $h = $m.Value.ToUpperInvariant()
        if ($existing.ContainsKey($h)) { continue }
        $existing[$h] = $true
        $new.Add("$h$(if ($Label) { ";$Label" })")
    }
}

if ($new.Count) { [IO.File]::AppendAllLines([IO.Path]::GetFullPath($IocFile), [string[]]$new, (New-Object Text.UTF8Encoding $false)) }
Write-Host "$($new.Count) neue Hashes uebernommen, $($existing.Count) insgesamt in $IocFile"
