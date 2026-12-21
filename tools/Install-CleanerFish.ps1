<#
    Install-CleanerFish.ps1 - laedt CleanerFish aus den GitHub-Releases, prueft die SHA256 und installiert es.

    Standard-Ziel ist %ProgramFiles%\CleanerFish (braucht Admin): CleanerFish laeuft selbst als Admin, ein fuer Benutzer
    beschreibbarer Installationsordner wuerde das Unterschieben von Code erlauben.
    Bei einem Update bleiben eigene Daten erhalten: config\allowlist.json, config\ioc-hashes.txt, config\ioc-domains.txt, config\ioc-drivers.txt, Reports\ sowie
    eigene YARA-Regeln; die bisherige CleanerFish.ps1 (mit eigenen Einstellungen oben) wird als CleanerFish.ps1.bak gesichert.

    -WithYara laedt zusaetzlich das YARA-Regelpaket und yara64.exe (offizielles VirusTotal-Release, Pruefung ueber den
    von GitHub veroeffentlichten SHA256-Digest). YARA-Regeln koennen AV-Fehlalarme ausloesen, daher nur auf Wunsch.

    Beispiele:
      .\Install-CleanerFish.ps1                      neueste Version
      .\Install-CleanerFish.ps1 -Version 1.0.0 -WithYara
      .\Install-CleanerFish.ps1 -ZipPath .\CleanerFish-1.0.0.zip -InstallDir D:\Tools\CleanerFish   (offline, .sha256 daneben)
#>
param(
    [string]$Version = 'latest',
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'CleanerFish'),
    [switch]$WithYara,
    [string]$ZipPath,
    [string]$Repo = 'herrbenn/cleanerfish'
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

function Get-B3nFirstValue { foreach ($v in $args) { if ($v) { return $v } } }

function Get-B3nRelease {
    param([string]$Repository, [string]$Tag)
    $u = if ($Tag -eq 'latest') { "https://api.github.com/repos/$Repository/releases/latest" } else { "https://api.github.com/repos/$Repository/releases/tags/v$Tag" }
    try { Invoke-RestMethod -Uri $u -Headers @{ 'User-Agent' = 'CleanerFish-Installer' } }
    catch {
        if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) {
            $what = if ($Tag -eq 'latest') { 'noch kein Release' } else { "kein Release mit Tag v$Tag" }
            throw "https://github.com/$Repository hat $what. Offline installieren: .\tools\Build-Release.ps1 -Version x.y.z, dann -ZipPath .\dist\CleanerFish-x.y.z.zip"
        }
        throw
    }
}

function Save-B3nAsset {
    param($Release, [string]$Pattern, [string]$Dir)
    $a = @($Release.assets | Where-Object { $_.name -match $Pattern }) | Select-Object -First 1
    if (-not $a) { throw "Release $($Release.tag_name): keine Datei passend zu '$Pattern'" }
    $p = Join-Path $Dir $a.name
    Invoke-WebRequest -Uri $a.browser_download_url -OutFile $p -UseBasicParsing -Headers @{ 'User-Agent' = 'CleanerFish-Installer' }
    [pscustomobject]@{ Path = $p; Digest = $(if ([string]$a.digest -match '^sha256:([0-9a-fA-F]{64})$') { $Matches[1].ToUpperInvariant() }) }
}

# Erwarteter Hash: aus <zip>.sha256 (Format "<hash>  <datei>"), sonst aus dem GitHub-Digest. Ohne Hash keine Installation.
function Assert-B3nHash {
    param([string]$File, [string]$Expected)
    if ($Expected -notmatch '^[0-9A-Fa-f]{64}$') { throw "Keine pruefbare SHA256 fuer $([IO.Path]::GetFileName($File)) - Abbruch" }
    $h = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
    if ($h -ne $Expected.ToUpperInvariant()) { throw "SHA256 von $([IO.Path]::GetFileName($File)) stimmt nicht (erwartet $Expected, ist $h) - Abbruch" }
    Write-Host "SHA256 ok: $([IO.Path]::GetFileName($File))"
}

function Read-B3nShaFile { param([string]$Path) if (Test-Path -LiteralPath $Path) { ((Get-Content -LiteralPath $Path -TotalCount 1) -split '\s+')[0] } }

function Install-B3nZip {
    param([string]$Zip, [string]$Target, [string[]]$Keep)
    $stage = Join-Path $work 'stage'
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    Expand-Archive -LiteralPath $Zip -DestinationPath $stage
    foreach ($f in Get-ChildItem -LiteralPath $stage -Recurse -File) {
        $rel = $f.FullName.Substring($stage.Length).TrimStart('\')
        $dst = Join-Path $Target $rel
        if ($Keep -contains $rel -and (Test-Path -LiteralPath $dst)) { Write-Host "Behalten: $rel"; continue }
        if ($rel -eq 'CleanerFish.ps1' -and (Test-Path -LiteralPath $dst)) { Copy-Item -LiteralPath $dst -Destination "$dst.bak" -Force; Write-Host 'Gesichert: CleanerFish.ps1.bak (eigene Einstellungen ggf. uebernehmen)' }
        New-Item -ItemType Directory -Path (Split-Path -Parent $dst) -Force | Out-Null
        Copy-Item -LiteralPath $f.FullName -Destination $dst -Force
    }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($InstallDir.StartsWith($env:ProgramFiles, [StringComparison]::OrdinalIgnoreCase) -and -not $isAdmin) { throw "Fuer $InstallDir sind Administratorrechte noetig (PowerShell als Administrator starten)." }

$work = Join-Path ([IO.Path]::GetTempPath()) ("b3ninst_" + [IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $release = $null
    if ($ZipPath) {
        $zip = (Resolve-Path -LiteralPath $ZipPath).Path
        Assert-B3nHash $zip (Read-B3nShaFile "$zip.sha256")
    }
    else {
        $release = Get-B3nRelease $Repo $Version
        Write-Host "Release: $($release.tag_name)"
        $z = Save-B3nAsset $release '^CleanerFish-\d+\.\d+\.\d+\.zip$' $work
        $s = Save-B3nAsset $release '^CleanerFish-\d+\.\d+\.\d+\.zip\.sha256$' $work
        $zip = $z.Path
        Assert-B3nHash $zip (Get-B3nFirstValue (Read-B3nShaFile $s.Path) $z.Digest)
    }
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Install-B3nZip -Zip $zip -Target $InstallDir -Keep @('config\allowlist.json', 'config\ioc-hashes.txt', 'config\ioc-domains.txt', 'config\ioc-drivers.txt')

    if ($WithYara) {
        if ($ZipPath) {
            $yz = Join-Path (Split-Path -Parent $zip) ([IO.Path]::GetFileName($zip) -replace '^CleanerFish-', 'CleanerFish-YARA-')
            Assert-B3nHash $yz (Read-B3nShaFile "$yz.sha256")
        }
        else {
            $y = Save-B3nAsset $release '^CleanerFish-YARA-\d+\.\d+\.\d+\.zip$' $work
            $ys = Save-B3nAsset $release '^CleanerFish-YARA-\d+\.\d+\.\d+\.zip\.sha256$' $work
            $yz = $y.Path
            Assert-B3nHash $yz (Get-B3nFirstValue (Read-B3nShaFile $ys.Path) $y.Digest)
        }
        Install-B3nZip -Zip $yz -Target $InstallDir -Keep @()

        $vt = Get-B3nRelease 'VirusTotal/yara' 'latest'
        $bin = Save-B3nAsset $vt '^yara-.*-win64\.zip$' $work
        Assert-B3nHash $bin.Path $bin.Digest
        $ex = Join-Path $work 'yara'
        Expand-Archive -LiteralPath $bin.Path -DestinationPath $ex
        New-Item -ItemType Directory -Path (Join-Path $InstallDir 'tools') -Force | Out-Null
        Copy-Item -LiteralPath (Get-ChildItem -LiteralPath $ex -Recurse -Filter yara64.exe | Select-Object -First 1).FullName -Destination (Join-Path $InstallDir 'tools\yara64.exe') -Force
        Write-Host "YARA $($vt.tag_name) installiert."
    }

    Get-ChildItem -LiteralPath $InstallDir -Recurse -File | Unblock-File
    Write-Host "`nCleanerFish installiert in $InstallDir"
    Write-Host "Start (als Administrator):  powershell -ExecutionPolicy Bypass -File `"$(Join-Path $InstallDir 'CleanerFish.ps1')`""
}
finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
