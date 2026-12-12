
[OK] Command outcome recorded
﻿<#
    Install-Sysmon.ps1 - installiert Microsoft Sysmon mit der B3nHunt-Konfiguration (config\sysmon.xml) oder einer eigenen.

    Wozu: Sysmon protokolliert Prozessstarts mit Befehlszeile und SHA256, Netzwerk, DNS, LSASS-Zugriffe und
    Autostart-Aenderungen. B3nHunt wertet diese Ereignisse aus (Sysmon 1/3/8/10/11/13/15/22).
    Sysmon wirkt nur fuer die ZUKUNFT: Was vor der Installation geschah, zeichnet es nicht auf. Am besten vorab auf
    allen Rechnern einrichten, nicht erst nach dem Alarm.

    Auf einem Rechner, der gerade untersucht wird, ERST B3nHunt laufen lassen: Die Installation erzeugt selbst
    Dienst-, Treiber- und Registry-Spuren (7045, Sysmon-Dienst) im Untersuchungszeitraum.

    Ablauf: Sysmon.zip von download.sysinternals.com laden (oder -ZipPath offline), Authenticode-Signatur von
    Sysmon pruefen (gueltig, Microsoft Corporation), Konfiguration pruefen, installieren. Ist Sysmon schon
    installiert, wird nur die Konfiguration aktualisiert. Das Sysmon-Protokoll wird auf -LogSizeMB vergroessert
    (Standard 64 MB laeuft auf aktiven Rechnern in Tagen ueber).
    Mit der Installation wird die Sysinternals-Lizenz akzeptiert (-accepteula).
    Deinstallation: Sysmon64.exe -u (liegt nach der Installation in %windir%).

    Beispiele (PowerShell als Administrator):
      .\tools\Install-Sysmon.ps1
      .\tools\Install-Sysmon.ps1 -ConfigFile D:\sysmonconfig-export.xml -LogSizeMB 1024
      .\tools\Install-Sysmon.ps1 -ZipPath .\Sysmon.zip                 (offline)
#>
param(
    [string]$ConfigFile = '',                      # leer = config\sysmon.xml von B3nHunt
    [string]$ZipPath = '',                         # leer = von download.sysinternals.com laden
    [ValidateRange(64, 4096)][int]$LogSizeMB = 256
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

# Sysinternals veroeffentlicht keine Hashes; geprueft wird daher die Authenticode-Signatur der EXE.
function Assert-B3nMicrosoftSignature {
    param([string]$File)
    $s = Get-AuthenticodeSignature -LiteralPath $File
    $subject = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '(keine Signatur)' }
    if ($s.Status -ne 'Valid' -or $subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
        throw "Signatur von $([IO.Path]::GetFileName($File)) ungueltig oder nicht von Microsoft ($($s.Status); $subject) - Abbruch"
    }
    Write-Host "Signatur ok: $([IO.Path]::GetFileName($File)) ($subject)"
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Administratorrechte erforderlich (PowerShell als Administrator starten).' }
if (-not [Environment]::Is64BitOperatingSystem) { throw 'Nur fuer 64-Bit-Windows (wie B3nHunt).' }

# Arbeitsordner nur fuer Administratoren/SYSTEM, mit diesen Rechten angelegt (keine Luecke zwischen Anlegen und ACL).
# %TEMP% gehoert dem Benutzer: Ein nicht erhoehter Prozess desselben Kontos koennte dort die EXE zwischen
# Signaturpruefung und Start austauschen und so mit Adminrechten Code ausfuehren.
function New-B3nAdminOnlyDir {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) { throw "Arbeitsordner existiert bereits: $Path - Abbruch" }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    $null = [IO.Directory]::CreateDirectory($Path, $acl)
}

if (-not $ConfigFile) { $ConfigFile = Join-Path $PSScriptRoot '..\config\sysmon.xml' }
if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) { throw "Konfiguration nicht gefunden: $ConfigFile" }
$ConfigSource = (Resolve-Path -LiteralPath $ConfigFile).Path

$exeName = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'Sysmon64a.exe' } else { 'Sysmon64.exe' }
$work = Join-Path $env:ProgramData ('B3nHunt_sysmon_' + [IO.Path]::GetRandomFileName())
New-B3nAdminOnlyDir $work
try {
    # Konfiguration erst im geschuetzten Ordner pruefen und genau diese Kopie an Sysmon uebergeben.
    $ConfigFile = Join-Path $work 'sysmon.xml'
    Copy-Item -LiteralPath $ConfigSource -Destination $ConfigFile
    try { $xml = [xml][IO.File]::ReadAllText($ConfigFile) } catch { throw "Konfiguration ist kein gueltiges XML: $ConfigSource - $($_.Exception.Message)" }
    if (-not $xml.Sysmon) { throw "Konfiguration enthaelt kein <Sysmon>-Element: $ConfigSource" }

    $svc = Get-CimInstance Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon64a' OR Name='Sysmon'" | Select-Object -First 1
    if ($svc) {
        # Bereits installiert: nur Konfiguration aktualisieren, mit der installierten (ebenfalls geprueften) EXE.
        $exe = ($svc.PathName -replace '^"([^"]+)".*$', '$1' -replace '^(\S+\.exe).*$', '$1')
        Assert-B3nMicrosoftSignature $exe
        Write-Host "Sysmon ist bereits installiert (Dienst $($svc.Name), $($svc.State)) - aktualisiere die Konfiguration ..."
        & $exe -c $ConfigFile
        if ($LASTEXITCODE -ne 0) { throw "Sysmon -c meldet Fehlercode $LASTEXITCODE (Konfiguration ungueltig oder Schema zu neu?)" }
    }
    else {
        if ($ZipPath) { $zip = (Resolve-Path -LiteralPath $ZipPath).Path }
        else {
            $zip = Join-Path $work 'Sysmon.zip'
            Write-Host 'Lade Sysmon von https://download.sysinternals.com/files/Sysmon.zip ...'
            Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
        }
        $ex = Join-Path $work 'sysmon'
        Expand-Archive -LiteralPath $zip -DestinationPath $ex
        $exe = Join-Path $ex $exeName
        if (-not (Test-Path -LiteralPath $exe)) { throw "$exeName fehlt im Archiv $zip" }
        Assert-B3nMicrosoftSignature $exe
        Write-Host 'Installiere Sysmon ...'
        & $exe -accepteula -i $ConfigFile
        if ($LASTEXITCODE -ne 0) { throw "Sysmon -i meldet Fehlercode $LASTEXITCODE" }
    }

    & wevtutil.exe sl 'Microsoft-Windows-Sysmon/Operational' "/ms:$([int64]$LogSizeMB * 1MB)"
    if ($LASTEXITCODE -ne 0) { Write-Warning "Protokollgroesse konnte nicht gesetzt werden (wevtutil $LASTEXITCODE)" }

    $svc = Get-CimInstance Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon64a' OR Name='Sysmon'" | Select-Object -First 1
    if (-not $svc -or $svc.State -ne 'Running') { throw 'Sysmon-Dienst laeuft nach der Installation nicht.' }
    Write-Host "Sysmon aktiv: Dienst $($svc.Name), Konfiguration $ConfigSource, Protokoll $LogSizeMB MB." -ForegroundColor Green
    Write-Host 'Hinweis: Sysmon zeichnet ab jetzt auf - fruehere Ereignisse sind nicht enthalten.'
}
finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
