<#
    Build-Release.ps1 - baut das Release-Paket CleanerFish-<Version>.zip und CleanerFish-<Version>.zip.sha256.

    Enthaelt nur, was zum Ausfuehren noetig ist (kein Reports\, keine .exe aus tools\).
    YARA-Regeln werden NICHT ins Grundpaket gepackt (AV-Fehlalarme); sie liegen als eigenes Paket
    CleanerFish-YARA-<Version>.zip daneben und werden vom Installer nur auf Wunsch geladen.
    Die Dateien anschliessend als Assets an ein GitHub-Release (Tag v<Version>) haengen.

    Beispiel:  .\tools\Build-Release.ps1 -Version 1.0.0
#>
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [string]$OutDir = (Join-Path $PSScriptRoot '..\dist')
)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$OutDir = [IO.Path]::GetFullPath($OutDir)
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

function New-B3nZip {
    param([string]$Name, [string[]]$Items)
    $stage = Join-Path ([IO.Path]::GetTempPath()) ("b3nrel_" + [IO.Path]::GetRandomFileName())
    try {
        foreach ($i in $Items) {
            $src = Join-Path $root $i
            $dst = Join-Path $stage $i
            New-Item -ItemType Directory -Path (Split-Path -Parent $dst) -Force | Out-Null
            Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
        }
        # Lokale Werkzeugdaten (.claude-flow, .swarm ...) nie mit ausliefern.
        Get-ChildItem -LiteralPath $stage -Recurse -Directory -Force | Where-Object { $_.Name -like '.*' -and (Test-Path -LiteralPath $_.FullName) } | Remove-Item -Recurse -Force
        $zip = Join-Path $OutDir $Name
        if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
        $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        # Format wie sha256sum: "<hash>  <datei>"
        Set-Content -LiteralPath "$zip.sha256" -Value "$hash  $Name" -Encoding ASCII
        Write-Host "$Name  $hash"
    }
    finally { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
}

$core = @('CleanerFish.ps1', 'README.md', 'README.en.md', 'ToDos.md', 'lib', 'tests', 'tools\Import-B3nIoc.ps1', 'tools\Install-CleanerFish.ps1', 'tools\Install-Sysmon.ps1',
    'config\allowlist.json', 'config\patterns.json', 'config\ioc-hashes.txt', 'config\ioc-domains.txt', 'config\remote-tools.json', 'config\ioc-drivers.txt', 'tools\Update-Drivers.ps1', 'config\sysmon.xml', 'config\yara\README.txt')
New-B3nZip -Name "CleanerFish-$Version.zip" -Items $core
New-B3nZip -Name "CleanerFish-YARA-$Version.zip" -Items @('config\yara\signature-base')
