<#
    CleanerFish.ps1 - Suche nach Malware-Spuren nach einem AV-Fund (DFIR-Triage fuer Windows).

    Beantwortet:
      1. Wurde die gemeldete Datei ausgefuehrt? Wenn ja: wann, durch wen, wodurch?
      2. Hat sie Persistenz oder andere schaedliche Artefakte hinterlassen?

    Bedienung: Variablen im Abschnitt KONFIGURATION anpassen und das Skript in einer
    Windows PowerShell 5.1 (64 Bit) "Als Administrator" starten:  .\CleanerFish.ps1
    Alternativ alle Werte als Parameter:  .\CleanerFish.ps1 -ComputerName PC01 -AlertTime '08.12.2026 14:30'
    Ohne Angaben wird der lokale Rechner allgemein untersucht (Rueckblick $LookbackDaysWithoutAlert Tage).

    Standardmaessig wird NICHTS veraendert. Bereinigung nur mit $RemediationMode = $true und Einzelbestaetigung.
#>

#region ===================================== KONFIGURATION =====================================
# Werte hier anpassen ODER beim Start als Parameter uebergeben (Parameter haben Vorrang), z. B.:
#   .\CleanerFish.ps1 -ComputerName PC01 -TargetFileName 'rechnung.pdf.exe' -AlertTime '08.12.2026 14:30'
# Parameter ueberleben Updates; hier geaenderte Werte ueberschreibt der Installer.
[CmdletBinding()]
param(
    # Zielrechner. Leer = dieser Rechner. Sonst Name/FQDN; Zugriff per WinRM, Administratorrechte auf dem Ziel erforderlich.
    [string]$ComputerName = '',
    # Anmeldedaten fuer WinRM. $null = aktuelles Konto. Beispiel: -Credential (Get-Credential)
    [pscredential]$Credential = $null,

    # Gemeldete Datei (mindestens eine Angabe empfohlen; Umgebungsvariablen wie %APPDATA% werden auf dem Ziel aufgeloest).
    [string]$TargetPath = '',          # z. B. 'C:\Users\max\Downloads\rechnung.pdf.exe'
    [string]$TargetSha256 = '',        # 64 Hex-Zeichen
    [string]$TargetFileName = '',      # nur Name, falls die Datei geloescht/in Quarantaene ist, z. B. 'rechnung.pdf.exe'

    # Zeitpunkt des AV-Alarms in Ortszeit DIESES Rechners (z. B. '08.12.2026 14:30') oder mit Zone ('2026-12-08T13:30:00Z'). Leer = unbekannt.
    [string]$AlertTime = '',
    [int]$WindowHours = 24,                 # Zeitfenster +/- Stunden um den Alarm
    [int]$LookbackDaysWithoutAlert = 7,     # Rueckblick in Tagen, wenn kein Alarmzeitpunkt bekannt ist
    [string]$TargetUser = '',               # optional: betroffener Benutzer (z. B. 'max' oder 'DOMAIN\max')

    # Ausgabe
    [string]$OutputDirectory = '',          # leer = Reports neben dem Skript
    $ExportCsvTimeline = $true,
    [string]$AllowlistFile = '',            # leer = config\allowlist.json neben dem Skript
    # Rohsammlung als .clixml neben dem Bericht speichern (fuer spaetere Neuanalyse mit geaenderten Regeln; enthaelt Hostdaten wie der Bericht).
    $SaveCollection = $true,
    # Offline-Neuanalyse: Pfad zu einer gespeicherten *.clixml. Dann wird NICHTS gesammelt, kein YARA, keine Bereinigung; Adminrechte nicht noetig.
    [string]$FromCollection = '',
    [string]$BaselineFile = '',              # frueherer JSON-Bericht desselben Rechners: Neues markieren, Bekanntes abstufen

    # VirusTotal: nur Hash-Abfrage (SHA256), es werden NIEMALS Dateien hochgeladen. Leer = $env:B3N_VT_KEY, sonst keine Abfrage.
    # Schluessel besser per Umgebungsvariable als per Parameter (Befehlszeilen landen in Protokollen).
    [string]$VirusTotalApiKey = '',
    [int]$VirusTotalMaxLookups = 25,
    $VirusTotalPublicApi = $true,     # Public API: max. 4 Abfragen/Minute -> 15 s Pause zwischen Abfragen

    # YARA (optional): Regeln aus config\yara\*.yar gegen auffaellige Dateien. Leer = tools\yara64.exe (kein PATH: das Skript laeuft meist als Admin).
    # Nur bei lokaler Untersuchung (Remote-Pfade sind hier nicht lesbar).
    [string]$YaraExe = '',

    # Gesperrte Dateien (z. B. Amcache.hve) per Volume-Shadow-Copy lesen (esentutl /vss, Windows-Bordmittel).
    # Erzeugt kurzzeitig einen Schattenkopie-Snapshot. $false = keinerlei Snapshot; dann fehlen u. U. Amcache und gesperrte Hives.
    $AllowVssCopy = $true,

    # Grenzen fuer Laufzeit und Speicher
    [int]$MaxHashSizeMB = 200,              # groessere Dateien werden nicht gehasht/signaturgeprueft
    [int]$FileSweepMaxFiles = 3000,         # max. auffaellige Dateien, die der Dateisystem-Sweep detailliert auswertet
    [int]$FileSweepMaxEntries = 1500000,    # max. Verzeichniseintraege, die der Sweep durchlaeuft
    [int]$MaxEventsPerQuery = 20000,        # max. Ereignisse je Protokollabfrage

    # Bereinigung (Standard: aus). Jede Aktion wird einzeln abgefragt und vorher gesichert.
    $RemediationMode = $false,
    [ValidateSet('Kritisch', 'Verdaechtig')][string]$RemediationMinSeverity = 'Kritisch'
)
#endregion =======================================================================================

# Kein globales ErrorAction 'Stop': die Sammelmodule behandeln Fehler je Pruefung selbst (Abdeckungstabelle im Bericht).
Set-StrictMode -Off

function Stop-B3nWithError { param([string]$Message) Write-Host "FEHLER: $Message" -ForegroundColor Red; exit 1 }

# ------------------------------------------------------------------------------- Voraussetzungen und Eingaben pruefen

if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5) {
    Stop-B3nWithError "Bitte mit Windows PowerShell 5.1 (powershell.exe) ausfuehren - gefunden: $($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)."
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Stop-B3nWithError '64-Bit-PowerShell erforderlich (nicht "Windows PowerShell (x86)"), sonst liefert die WOW64-Umleitung falsche Ergebnisse.'
}

# Schalter ohne [bool]-Typ: "powershell.exe -File" uebergibt Text, und [bool] lehnt dort auch "0"/"$false" ab.
# Ohne Umwandlung waere der Text "0" wahr (z. B. -RemediationMode 0 schaltete die Bereinigung EIN).
function ConvertTo-B3nSwitch {
    param($Value, [string]$Name)
    if ($Value -is [bool]) { return $Value }
    switch -Regex (([string]$Value).Trim()) {
        '^(1|true|\$true|ja|yes)$' { return $true }
        '^(0|false|\$false|nein|no)$' { return $false }
    }
    Stop-B3nWithError "$Name erwartet `$true/`$false (oder 1/0), erhalten: '$Value'"
}
$ExportCsvTimeline = ConvertTo-B3nSwitch $ExportCsvTimeline 'ExportCsvTimeline'
$SaveCollection = ConvertTo-B3nSwitch $SaveCollection 'SaveCollection'
$VirusTotalPublicApi = ConvertTo-B3nSwitch $VirusTotalPublicApi 'VirusTotalPublicApi'
$AllowVssCopy = ConvertTo-B3nSwitch $AllowVssCopy 'AllowVssCopy'
$RemediationMode = ConvertTo-B3nSwitch $RemediationMode 'RemediationMode'
# VirusTotal-Schluessel bevorzugt aus der Umgebung: als Parameter stuende er in Prozesslisten, 4688-Protokollen und der PS-History.
if (-not $VirusTotalApiKey -and $env:B3N_VT_KEY) { $VirusTotalApiKey = $env:B3N_VT_KEY }
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'Reports' }
if (-not $AllowlistFile) { $AllowlistFile = Join-Path $PSScriptRoot 'config\allowlist.json' }

$FromCollection = ([string]$FromCollection).Trim().Trim('"')
if ($FromCollection -and -not (Test-Path -LiteralPath $FromCollection -PathType Leaf)) { Stop-B3nWithError "FromCollection nicht gefunden: '$FromCollection'" }
if ($FromCollection -and $RemediationMode) { Stop-B3nWithError 'Bereinigung ist bei einer Offline-Neuanalyse (FromCollection) nicht moeglich.' }
$BaselineFile = ([string]$BaselineFile).Trim().Trim('"')
if ($BaselineFile -and -not (Test-Path -LiteralPath $BaselineFile -PathType Leaf)) { Stop-B3nWithError "BaselineFile nicht gefunden: '$BaselineFile'" }
$isRemote = -not $FromCollection -and [bool]$ComputerName -and $ComputerName -notin @('.', 'localhost', '127.0.0.1', '::1', $env:COMPUTERNAME)
if ($isRemote -and $ComputerName -notmatch '^[A-Za-z0-9]([A-Za-z0-9\-\.]{0,252}[A-Za-z0-9])?$') { Stop-B3nWithError "Ungueltiger Rechnername: '$ComputerName'" }
if (-not $isRemote -and -not $FromCollection) {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-B3nWithError 'Administratorrechte erforderlich. PowerShell per Rechtsklick "Als Administrator ausfuehren" starten.'
    }
}

$TargetSha256 = ([string]$TargetSha256).Trim()
if ($TargetSha256 -and $TargetSha256 -notmatch '^[0-9A-Fa-f]{64}$') { Stop-B3nWithError "TargetSha256 ist kein gueltiger SHA256-Wert (64 Hex-Zeichen): '$TargetSha256'" }
$TargetPath = ([string]$TargetPath).Trim().Trim('"')
if ($TargetPath -and $TargetPath -notmatch '%' -and $TargetPath -notmatch '^([A-Za-z]:\\|\\\\)') { Stop-B3nWithError "TargetPath muss ein absoluter Pfad sein: '$TargetPath'" }
$TargetFileName = ([string]$TargetFileName).Trim().Trim('"')
if ($TargetFileName -and $TargetFileName.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0) { Stop-B3nWithError "TargetFileName enthaelt unzulaessige Zeichen: '$TargetFileName'" }
if ($WindowHours -le 0 -or $LookbackDaysWithoutAlert -le 0 -or $MaxHashSizeMB -le 0 -or $FileSweepMaxFiles -le 0 -or $FileSweepMaxEntries -le 0 -or $MaxEventsPerQuery -le 0) {
    Stop-B3nWithError 'Zeitfenster und Obergrenzen muessen groesser als 0 sein.'
}
if ($RemediationMinSeverity -notin 'Kritisch', 'Verdaechtig') { Stop-B3nWithError "RemediationMinSeverity muss 'Kritisch' oder 'Verdaechtig' sein." }

$alertUtc = $null
if ($AlertTime) {
    $dto = [DateTimeOffset]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeLocal -bor [Globalization.DateTimeStyles]::AllowWhiteSpaces
    $ok = [DateTimeOffset]::TryParse($AlertTime, [Globalization.CultureInfo]'de-DE', $styles, [ref]$dto)
    if (-not $ok) { $ok = [DateTimeOffset]::TryParse($AlertTime, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$dto) }
    if (-not $ok) { Stop-B3nWithError "AlertTime nicht lesbar: '$AlertTime' (Beispiel: '08.12.2026 14:30')" }
    $alertUtc = $dto.UtcDateTime
}
$nowUtc = [DateTime]::UtcNow
if ($alertUtc) { $winStart = $alertUtc.AddHours(-$WindowHours); $winEnd = $alertUtc.AddHours($WindowHours) }
else { $winStart = $nowUtc.AddDays(-$LookbackDaysWithoutAlert); $winEnd = $nowUtc }

$config = @{
    TargetPath          = $TargetPath
    TargetSha256        = $TargetSha256
    TargetFileName      = $TargetFileName
    TargetUser          = ([string]$TargetUser).Trim()
    AlertTimeUtc        = $alertUtc
    WindowStartUtc      = $winStart
    WindowEndUtc        = $winEnd
    AllowVssCopy        = [bool]$AllowVssCopy
    MaxHashBytes        = [long]$MaxHashSizeMB * 1MB
    MaxEventsPerQuery   = [int]$MaxEventsPerQuery
    FileSweepMaxFiles   = [int]$FileSweepMaxFiles
    FileSweepMaxEntries = [long]$FileSweepMaxEntries
    ToolRoot            = $PSScriptRoot   # eigene Skriptbloecke (4104) frueherer Laeufe ausblenden
}

# ------------------------------------------------------------------------------- Module laden

$libDir = Join-Path $PSScriptRoot 'lib'
$collectorLibs = @('Native', 'Common', 'Collector', 'Collect-Execution', 'Collect-Persistence', 'Collect-System')
foreach ($name in $collectorLibs + @('Analyze', 'Report', 'Remediate')) {
    $file = Join-Path $libDir "$name.ps1"
    if (-not (Test-Path -LiteralPath $file)) { Stop-B3nWithError "Modul fehlt: $file" }
    . $file
}
$script:B3nSecrets = @($VirusTotalApiKey)   # nur lokal: wird in allen Funden geschwaerzt, nie zum Zielrechner uebertragen

# ------------------------------------------------------------------------------- Ablauf: Sammeln -> Analysieren -> Berichten -> (Bereinigen)

$session = $null
try {
    if ($FromCollection) {
        Write-Host "Offline-Neuanalyse von $FromCollection ..." -ForegroundColor Cyan
        $script:B3nCfg = $config
        $collection = [System.Management.Automation.PSSerializer]::Deserialize([IO.File]::ReadAllText($FromCollection, [Text.Encoding]::UTF8))
    }
    elseif ($isRemote) {
        Write-Host "Verbinde per WinRM mit $ComputerName ..." -ForegroundColor Cyan
        # Beide Werte sind Int32: 2GB waere 1 Byte zu viel und liess den Remote-Modus bis v1.0.1 sofort scheitern.
        $opt = New-PSSessionOption -MaximumReceivedObjectSize 1GB -MaximumReceivedDataSizePerCommand ([int]::MaxValue)
        $sp = @{ ComputerName = $ComputerName; SessionOption = $opt }
        if ($Credential) { $sp.Credential = $Credential }
        $session = New-PSSession @sp -ErrorAction Stop
        # Die Sammelmodule werden als Text uebertragen; das Ergebnis kommt als CLIXML (Tiefe 20) zurueck,
        # weil die Standard-Serialisierung von Remoting verschachtelte Objekte zu Text verflacht.
        $code = (($collectorLibs | ForEach-Object { Get-Content -Raw -LiteralPath (Join-Path $libDir "$_.ps1") }) -join "`n`n") + @'

$cfg = $args[0]
foreach ($k in 'WindowStartUtc', 'WindowEndUtc', 'AlertTimeUtc') { if ($cfg[$k]) { $cfg[$k] = ([datetime]$cfg[$k]).ToUniversalTime() } }
$result = Invoke-B3nCollection -Config $cfg
[System.Management.Automation.PSSerializer]::Serialize($result, 20)
'@
        $xml = Invoke-Command -Session $session -ScriptBlock ([scriptblock]::Create($code)) -ArgumentList $config -ErrorVariable remoteErrors 2>$null
        $xml = @($xml | Where-Object { $_ -is [string] }) | Select-Object -Last 1
        if (-not $xml) { throw "Keine Daten vom Zielrechner erhalten. $(@($remoteErrors | Select-Object -Last 3 | ForEach-Object { $_.ToString() }) -join ' | ')" }
        $collection = [System.Management.Automation.PSSerializer]::Deserialize($xml)
    }
    else {
        $collection = Invoke-B3nCollection -Config $config
    }

    $allowlist = Import-B3nAllowlist -Path $AllowlistFile
    $vt = $null
    if ($VirusTotalApiKey) { $vt = @{ ApiKey = $VirusTotalApiKey; Max = [int]$VirusTotalMaxLookups; Public = [bool]$VirusTotalPublicApi } }
    $yara = $null
    if (-not $isRemote -and -not $FromCollection) {
        $yExe = Get-B3nFirst $YaraExe (Join-Path $PSScriptRoot 'tools\yara64.exe' | Where-Object { Test-Path -LiteralPath $_ })
        $yRules = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'config\yara') -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.yar', '.yara' } | ForEach-Object { $_.FullName })
        if ($yExe -and $yRules.Count) { $yara = @{ Exe = $yExe; Rules = $yRules } }
        elseif ($yRules.Count) { Write-B3nLog 'YARA-Regeln vorhanden, aber yara64.exe nicht gefunden - YARA-Scan uebersprungen' WARN }
    }
    $analysis = Invoke-B3nAnalysis -Collection $collection -Allowlist $allowlist -VirusTotal $vt -Yara $yara -BaselineFile $BaselineFile
    $paths = Export-B3nReport -Collection $collection -Analysis $analysis -OutputDirectory $OutputDirectory -Csv:$ExportCsvTimeline
    $clixml = $null
    if ($SaveCollection -and -not $FromCollection) {
        $clixml = [IO.Path]::ChangeExtension($paths.Json, '.clixml')
        [IO.File]::WriteAllText($clixml, [System.Management.Automation.PSSerializer]::Serialize($collection, 20), [Text.Encoding]::UTF8)
    }

    $v = $analysis.Verdict
    $execColor = if ($v.ExecutedLevel -eq 'Strong') { 'Red' } elseif ($v.ExecutedLevel -eq 'Medium') { 'Yellow' } else { 'Gray' }
    $recColor = if ($v.Recommendation.Level -eq 'Neuaufsetzen') { 'Red' } elseif ($v.Recommendation.Level -eq 'Vertiefte Analyse') { 'Yellow' } else { 'Green' }
    Write-Host ''
    Write-Host '================================ ERGEBNIS ================================'
    Write-Host "Rechner        : $($collection.Meta.ComputerName)"
    Write-Host "1. Ausgefuehrt : $($v.Executed)" -ForegroundColor $execColor
    if ($v.FirstExecutionUtc) { Write-Host "   Zeitraum    : $(([datetime]$v.FirstExecutionUtc).ToString('yyyy-MM-dd HH:mm:ss')) bis $(([datetime]$v.LastExecutionUtc).ToString('yyyy-MM-dd HH:mm:ss')) UTC" }
    if (@($v.Users).Count) { Write-Host "   Benutzer    : $(@($v.Users) -join ', ')" }
    if ($v.TargetUserNote) { Write-Host "   Hinweis     : $($v.TargetUserNote)" }
    foreach ($tr in @(@($v.Triggers) | Select-Object -First 5)) { Write-Host "   Ausloeser   : $tr" }
    Write-Host "2. Persistenz  : $(@($v.LinkedFindings).Count) Fund(e) mit Bezug zur Datei, $(@($v.OtherPersistence).Count) weitere auffaellige Persistenz"
    Write-Host "Befunde        : Kritisch $($analysis.Counts.Kritisch) | Verdaechtig $($analysis.Counts.Verdaechtig) | Info $($analysis.Counts.Info) (+ $($analysis.Counts.Inventar) unauffaellige Inventareintraege, nur im JSON)"
    Write-Host "Empfehlung     : $($v.Recommendation.Level)" -ForegroundColor $recColor
    Write-Host "Kurzfazit      : $($analysis.Summary.Headline)" -ForegroundColor $recColor
    Write-Host "Bericht (HTML) : $($paths.Html)"
    Write-Host "Rohdaten (JSON): $($paths.Json)"
    if ($paths.Csv) { Write-Host "Timeline (CSV) : $($paths.Csv)" }
    if ($paths.Ioc) { Write-Host "IOC (CSV)      : $($paths.Ioc)" }
    if ($paths.IocHashes) { Write-Host "IOC-Hashes     : $($paths.IocHashes)" }
    if ($clixml) { Write-Host "Sammlung       : $clixml (Neuanalyse: `$FromCollection)" }
    Write-Host '=========================================================================='

    if ($RemediationMode) {
        $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd_HHmmss')
        $backupDir = if ($isRemote) { Join-Path (Invoke-Command -Session $session -ScriptBlock { $env:ProgramData }) "CleanerFish\Backup_$stamp" } else { Join-Path $OutputDirectory "Backup_$stamp" }
        $remLog = Invoke-B3nRemediation -Analysis $analysis -MinSeverity $RemediationMinSeverity -BackupDir $backupDir -Session $session
        if (@($remLog).Count) {
            $paths = Export-B3nReport -Collection $collection -Analysis $analysis -RemediationLog $remLog -OutputDirectory $OutputDirectory -Csv:$ExportCsvTimeline
            Write-Host "Bericht mit Bereinigungsprotokoll aktualisiert: $($paths.Html)" -ForegroundColor Cyan
        }
    }
}
catch {
    Stop-B3nWithError "$($_.Exception.Message)`n$($_.InvocationInfo.PositionMessage)"
}
finally {
    if ($session) { Remove-PSSession -Session $session }
}
# Exit-Code fuer RMM, geplante Aufgaben und Sammelskripte: 0 = unauffaellig, 2 = Vertiefte Analyse, 3 = Neuaufsetzen (1 = Fehler, s. o.).
exit $(switch ($analysis.Verdict.Recommendation.Level) { 'Neuaufsetzen' { 3 } 'Vertiefte Analyse' { 2 } default { 0 } })
