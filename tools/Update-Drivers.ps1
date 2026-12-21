<#
    Update-Drivers.ps1 - laedt die Liste bekannter boeser/angreifbarer Treiber von loldrivers.io nach config\ioc-drivers.txt.

    Eigene Zeilen (ohne "LOLDrivers" in der Bezeichnung) bleiben erhalten. Nichts wird ausgefuehrt.
    Beispiel:  .\tools\Update-Drivers.ps1          offline:  .\tools\Update-Drivers.ps1 -JsonPath .\drivers.json
#>
param(
    [string]$JsonPath = '',
    [string]$ListFile = (Join-Path $PSScriptRoot '..\config\ioc-drivers.txt'),
    [int]$MinHashes = 500        # weniger = Download unvollstaendig oder Format geaendert: Liste bleibt unveraendert
)
$ErrorActionPreference = 'Stop'

$download = $null
try {
    if (-not $JsonPath) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $download = Join-Path $env:TEMP ("lold_" + [IO.Path]::GetRandomFileName())
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri 'https://www.loldrivers.io/api/drivers.json' -OutFile $download -UseBasicParsing -TimeoutSec 300
        $JsonPath = $download
    }
    # ConvertFrom-Json begrenzt unter PS 5.1 die Groesse; die Liste hat ueber 30 MB.
    Add-Type -AssemblyName System.Web.Extensions
    $json = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $json.MaxJsonLength = [int]::MaxValue
    $data = $json.DeserializeObject([IO.File]::ReadAllText((Resolve-Path -LiteralPath $JsonPath).ProviderPath))
}
finally { if ($download) { Remove-Item -LiteralPath $download -Force -ErrorAction SilentlyContinue } }

$hashes = [ordered]@{}
foreach ($entry in $data) {
    $category = if ([string]$entry['Category'] -eq 'malicious') { 'malicious' } else { 'vulnerable' }
    $name = (([string](@($entry['Tags'])[0])) -replace '[;#\r\n]', ' ').Trim()
    foreach ($sample in @($entry['KnownVulnerableSamples'])) {
        $h = ([string]$sample['SHA256']).Trim().ToUpperInvariant()
        if ($h -match '^[0-9A-F]{64}$' -and ($category -eq 'malicious' -or -not $hashes.Contains($h))) { $hashes[$h] = "$h;LOLDrivers $name;$category" }
    }
}
if ($hashes.Count -lt $MinHashes) { throw "Nur $($hashes.Count) Hashes gelesen - $ListFile bleibt unveraendert." }

$own = @()
if (Test-Path -LiteralPath $ListFile) { $own = @(Get-Content -LiteralPath $ListFile -Encoding UTF8 | Where-Object { $_ -match '^\s*[0-9A-Fa-f]{64}' -and $_ -notmatch ';\s*LOLDrivers' }) }
$head = @(('# Treiber-Liste (SHA256;Bezeichnung;malicious|vulnerable). Quelle: loldrivers.io (Apache-2.0), Stand ' + (Get-Date -Format 'yyyy-MM-dd')),
    '# Aktualisieren: tools\Update-Drivers.ps1. Eigene Zeilen ohne "LOLDrivers" bleiben dabei erhalten.')
[IO.File]::WriteAllLines([IO.Path]::GetFullPath($ListFile), [string[]]($head + $own + @($hashes.Values)), (New-Object Text.UTF8Encoding $false))
Write-Host "$($hashes.Count) Treiber-Hashes von LOLDrivers, $($own.Count) eigene -> $ListFile"
