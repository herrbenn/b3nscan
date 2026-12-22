<#
    Analyze.ps1 - Bewertung der gesammelten Artefakte.

    Laeuft immer lokal (auch bei Remote-Sammlung) und veraendert nichts am untersuchten System.
    Jeder Fund erhaelt Score, Schweregrad (Info/Verdaechtig/Kritisch) und eine Liste nachvollziehbarer Gruende.
#>

# Punkte und Begruendung je Flag. 0 = nur informativ. Negative Werte senken den Score.
$script:B3nFlagRules = @{
    # Ausfuehrung / Erkennung
    OfficeChildProcess            = @(50, 'Von einer Office-Anwendung gestartetes Skript-/Systemwerkzeug')
    NetworkConnection             = @(10, 'Netzwerkverbindung des Prozesses')
    RegistryPersistenceEvent      = @(30, 'Autostart-Registrywert wurde gesetzt (Sysmon 13)')
    RemoteThreadInjection         = @(50, 'Programm aus Benutzer-/Fremdpfad startet Thread in anderem Prozess (Code-Injektion, Sysmon 8)')
    DllSideloadSystemName         = @(50, 'Unsignierte DLL mit Namen einer Windows-Systembibliothek neben signierter EXE (DLL-Sideloading)')
    DllNextToSignedExe            = @(15, 'Unsignierte DLL neben signierter EXE in Benutzerpfad')
    UnsignedModuleUserPath        = @(25, 'Prozess aus Windows/Programme hat eine unsignierte DLL aus Benutzer-/Fremdpfad geladen')
    RunDialogInterpreterUrl       = @(35, 'Win+R-Befehl startet Interpreter/Systemwerkzeug mit Internetadresse (typisch ClickFix/Fake-CAPTCHA)')
    LsassAccess                   = @(60, 'Programm aus Benutzer-/Fremdpfad greift auf LSASS zu (Passwort-Diebstahl, Sysmon 10)')
    PsSuspiciousBlock             = @(15, 'PowerShell hat den Skriptblock selbst als verdaechtig protokolliert')
    PsDowngrade                   = @(40, 'PowerShell 2.0 gestartet (umgeht Logging und AMSI)')
    DefenderActionFailed          = @(70, 'Defender-Aktion fehlgeschlagen - Bedrohung moeglicherweise noch aktiv')
    AsrEvent                      = @(30, 'Angriffsflaechenreduzierung (ASR) hat ausgeloest')
    DefenderDetection             = @(40, 'Defender-Erkennung')
    DefenderPua                   = @(10, 'Defender: potenziell unerwuenschte Software/Adware, erfolgreich behandelt')
    DefenderDetectionOld          = @(10, 'Defender-Erkennung vor dem Untersuchungszeitraum, erfolgreich behandelt')
    RunningProcess                = @(0, 'Prozess laeuft aktuell')
    SelfInvocation                = @(0, 'Aufruf von CleanerFish selbst - nicht mit der gemeldeten Datei abgeglichen')
    ProcessImageDeleted           = @(50, 'Programmdatei des laufenden Prozesses existiert nicht mehr (Selbstloeschung/Hollowing)')
    ParentExited                  = @(0, 'Elternprozess beendet')
    TaskActionStarted             = @(10, 'Von geplanter Aufgabe gestartet')
    # Registry-Autostarts und andere Persistenz
    LegacyLoadValue               = @(40, 'Veralteter Autostartwert Windows\Load/Run (selten legitim)')
    WinlogonUserShell             = @(50, 'Benutzerspezifische Winlogon-Shell')
    LogonScriptEnv                = @(40, 'Logon-Skript ueber UserInitMprLogonScript')
    WinlogonShellModified         = @(70, 'Winlogon-Shell weicht von explorer.exe ab')
    WinlogonUserinitModified      = @(70, 'Winlogon-Userinit enthaelt zusaetzliche Programme')
    WinlogonExtraValue            = @(40, 'Ungewoehnlicher Winlogon-Wert (Taskman/AppSetup/GinaDLL)')
    WinlogonNotify                = @(40, 'Winlogon-Notify-DLL')
    SensitiveLoadPoint            = @(30, 'DLL wird in einen privilegierten Prozess geladen (LSA/Netsh/Spooler/AppInit) und ist nicht von Microsoft signiert')
    IFEODebugger                  = @(50, 'IFEO-Debugger leitet Programmstarts um')
    IFEOAccessibility             = @(80, 'IFEO-Debugger auf Bedienungshilfe (Hintertuer am Anmeldebildschirm)')
    IFEOVerifierDll               = @(60, 'IFEO-VerifierDlls (DLL-Injektion)')
    SilentProcessExitMonitor      = @(60, 'SilentProcessExit-Monitorprozess (Persistenztechnik)')
    AppInitDlls                   = @(40, 'AppInit_DLLs gesetzt')
    AppInitEnabled                = @(20, 'AppInit_DLLs ist aktiv (LoadAppInit_DLLs = 1)')
    AppCertDll                    = @(50, 'AppCertDlls gesetzt (Injektion in Prozesserzeugung)')
    ComHijackShadowsHKLM          = @(40, 'Benutzer-COM-Registrierung ueberdeckt systemweite Klasse (COM-Hijacking)')
    ComUserClsid                  = @(10, 'COM-Klasse nur im Benutzerprofil registriert')
    ComScriptlet                  = @(60, 'COM-Scriptlet (scrobj.dll) - typisch fuer Squiblydoo/COM-Hijacking')
    StartupFolderRedirected       = @(50, 'Autostart-Ordner wurde umgeleitet')
    StartupFolderItem             = @(10, 'Eintrag im Autostart-Ordner')
    TaskNoRegistry                = @(10, 'Aufgaben-XML ohne Registry-Eintrag (dem Dienst unbekannt, wird nicht ausgefuehrt - meist Rest)')
    TaskHiddenNoSD                = @(70, 'Versteckte Aufgabe: Security Descriptor entfernt (Tarrask-Technik)')
    TaskHiddenSetting             = @(20, 'Aufgabe als versteckt markiert')
    TaskDisabled                  = @(-10, 'Aufgabe ist deaktiviert')
    TaskXmlInvalid                = @(30, 'Aufgaben-XML ungueltig')
    TaskNoXml                     = @(50, 'Aufgabe nur in der Registry (XML geloescht)')
    KernelDriver                  = @(0, 'Kerneltreiber')
    ServiceDisabled               = @(-10, 'Dienst ist deaktiviert')
    ServiceUnquotedPath           = @(15, 'Dienstpfad mit Leerzeichen ohne Anfuehrungszeichen')
    ServiceFailureCommand         = @(20, 'Wiederherstellungsbefehl des Dienstes startet ein Programm')
    WmiCommandLineConsumer        = @(60, 'WMI-Subscription startet eine Befehlszeile')
    WmiScriptConsumer             = @(60, 'WMI-Subscription fuehrt ein Skript aus')
    WmiUnbound                    = @(10, 'WMI-Consumer ohne Bindung')
    ExtUnpacked                   = @(35, 'Browser-Erweiterung entpackt/per Kommandozeile geladen')
    ExtExternal                   = @(20, 'Browser-Erweiterung von aussen installiert (nicht ueber Store)')
    ExtRiskyPermissions           = @(15, 'Browser-Erweiterung mit weitreichenden Rechten auf allen Seiten')
    ExtUnsigned                   = @(30, 'Unsignierte Firefox-Erweiterung')
    ExtForceInstalled             = @(10, 'Per Richtlinie zwangsinstallierte Erweiterung')
    ExtForceInstalledCustomUrl    = @(40, 'Zwangsinstallation aus fremder Update-Quelle')
    GpoScript                     = @(10, 'Start-/Anmeldeskript per Richtlinie')
    BitsJob                       = @(10, 'BITS-Job vorhanden')
    BitsNotifyCmd                 = @(50, 'BITS-Job startet nach Abschluss ein Programm')
    OfficeTestKey                 = @(70, 'Office-test-Schluessel (DLL bei jedem Office-Start)')
    OfficeXll                     = @(30, 'Excel laedt beim Start ein Add-in (XLL/OPEN)')
    OfficeStartupFile             = @(30, 'Datei im Office-Startordner')
    # Dateisystem
    TargetHashCopy                = @(80, 'Identische Kopie (gleicher SHA256) der gemeldeten Datei an anderem Ort')
    PeTempFile                    = @(10, 'Ausfuehrbare Datei mit .tmp-Endung')
    ExtensionMismatchPE           = @(40, 'Ausfuehrbare Datei (MZ) mit fremder Endung')
    DoubleExtension               = @(50, 'Doppelte Dateiendung (Tarnung)')
    HiddenFile                    = @(15, 'Versteckte ausfuehrbare Datei')
    AdsNonStandard                = @(20, 'Ungewoehnlicher Alternate Data Stream')
    AdsExecutable                 = @(50, 'Ausfuehrbarer Code in einem Alternate Data Stream')
    MarkOfTheWeb                  = @(5, 'Aus dem Internet heruntergeladen (Mark of the Web)')
    # Konten, Netzwerk, Sicherheitseinstellungen
    LocalUser                     = @(0, 'Aktives lokales Konto')
    LocalUserNewInWindow          = @(35, 'Kennwort des lokalen Kontos im Zeitfenster gesetzt (neues Konto?)')
    LocalUserDollar               = @(40, 'Lokales Konto mit $ am Ende (Tarnung als Computerkonto)')
    LocalAdminMember              = @(0, 'Mitglied der lokalen Administratoren')
    NewLocalUser                  = @(40, 'Benutzerkonto angelegt')
    UserEnabled                   = @(20, 'Benutzerkonto aktiviert')
    UserDeleted                   = @(10, 'Benutzerkonto geloescht')
    AdminGroupAdd                 = @(50, 'Konto zu einer Administratorgruppe hinzugefuegt')
    GroupAdd                      = @(10, 'Konto zu einer Gruppe hinzugefuegt')
    RdpLogon                      = @(10, 'RDP-Anmeldung')
    RdpLogonViaLoopback           = @(40, 'RDP-Anmeldung von 127.0.0.1/::1 - RDP laeuft durch einen Tunnel (ngrok, ssh -R, Reverse Proxy)')
    NetworkLogon                  = @(0, 'Netzwerk-Anmeldung')
    NetworkLogonLocalAccount      = @(20, 'Netzwerk-Anmeldung mit lokalem Konto (typisch fuer Lateral Movement mit gestohlenem Hash)')
    LogonFromPublicIp             = @(30, 'Erfolgreiche Anmeldung von einer oeffentlichen IP-Adresse (Zugang aus dem Internet)')
    FailedLogonsFromPublicIp      = @(15, 'Fehlversuche kommen aus dem Internet (Anmeldedienst ist von aussen erreichbar)')
    LogonBruteForce               = @(25, 'Viele fehlgeschlagene Anmeldungen von einer Quelle (Brute Force/Password Spraying)')
    LogonAfterBruteForce          = @(60, 'Erfolgreiche Anmeldung von einer Quelle, die vorher massenhaft Kennwoerter durchprobiert hat')
    LogCleared                    = @(60,'Ereignisprotokoll wurde geloescht (Anti-Forensik)')
    LogClearedApp                 = @(20, 'Anwendungsprotokoll wurde geloescht')
    HostsPathRedirected           = @(50, 'Pfad der hosts-Datei umgeleitet')
    HostsEntry                    = @(10, 'Eintrag in der hosts-Datei')
    HostsSecurityDomain           = @(50, 'hosts-Datei blockiert/leitet Sicherheits- oder Update-Domain um')
    ProxyEnabled                  = @(15, 'Proxy aktiv')
    ProxyLocal                    = @(35, 'Proxy zeigt auf den eigenen Rechner (Mitschneiden von Datenverkehr)')
    ProxyAutoConfig               = @(25, 'Proxy-Autokonfiguration (PAC) gesetzt')
    WinHttpProxy                  = @(20, 'WinHTTP-Proxy gesetzt')
    DnsStatic                     = @(10, 'DNS-Server statisch eingetragen')
    DefenderRtpOff                = @(50, 'Defender-Echtzeitschutz aus')
    DefenderOffThirdPartyAv       = @(0, 'Defender inaktiv wegen Drittanbieter-AV (normal)')
    DefenderPassive               = @(20, 'Defender im passiven Modus ohne erkannten Drittanbieter-AV')
    TamperProtectionOff           = @(20, 'Defender-Manipulationsschutz aus')
    DefenderExclusion             = @(30, 'Defender-Ausnahme')
    DefenderExclusionBroad        = @(30, 'Sehr weit gefasste Defender-Ausnahme')
    DefenderExclusionCoversTarget = @(50, 'Defender-Ausnahme deckt die gemeldete Datei ab')
    DefenderFeatureDisabled       = @(35, 'Defender-Schutzfunktion deaktiviert')
    DefenderDisabledByPolicy      = @(50, 'Defender per Richtlinie deaktiviert')
    FirewallProfileOff            = @(30, 'Windows-Firewall-Profil aus')
    FirewallOffThirdParty         = @(0, 'Firewall aus, Drittanbieter-Firewall vorhanden')
    UacDisabled                   = @(50, 'Benutzerkontensteuerung deaktiviert')
    UacNoPrompt                   = @(30, 'UAC erhoeht ohne Rueckfrage')
    LocalAccountTokenFilter       = @(30, 'Remote-UAC-Filter fuer lokale Konten aus (Lateral Movement)')
    WDigestEnabled                = @(60, 'WDigest-Klartextkennwoerter aktiviert (Credential Theft)')
    # Fernwartung
    RemoteIncoming                = @(15, 'Eingehende Fernwartungsverbindung')
    RemoteRejected                = @(5, 'Abgelehnte Fernwartungsanfrage')
    RemoteOutgoing                = @(0, 'Ausgehende Fernwartungsverbindung')
    # Stammzertifikate, Ransomware
    RootCertForeign               = @(10, 'Stammzertifikat ausserhalb der Microsoft-Liste')
    RootCertNew                   = @(25, 'Stammzertifikat im Untersuchungszeitraum eingetragen')
    RootCertPrivateKey            = @(25, 'Privater Schluessel des Stammzertifikats liegt auf diesem Rechner (kann HTTPS mitlesen und Signaturen faelschen)')
    RansomNote                    = @(35, 'Dateiname wie eine Loesegeldnotiz')
    RansomExtensions              = @(70, 'Viele Dokumente im Zeitraum mit derselben angehaengten Endung')
    NoShadowCopies                = @(10, 'Keine Schattenkopien (Ransomware loescht sie; auf vielen Rechnern gab es aber nie welche)')
    # USB, gespeicherte Zugangsdaten
    UsbStorage                    = @(10, 'USB-Speicher war angeschlossen')
    StoredLogins                  = @(10, 'Im Browser gespeicherte Zugangsdaten (Ziel von Infostealern)')
    # Ereignisse
    ServiceInstalledEvent         = @(20, 'Dienst wurde installiert')
    TaskCreatedEvent              = @(20, 'Geplante Aufgabe wurde angelegt')
    TaskDeletedEvent              = @(15, 'Geplante Aufgabe wurde geloescht')
    TaskUpdatedEvent              = @(15, 'Geplante Aufgabe wurde geaendert')
    WmiSubscriptionEvent          = @(30, 'WMI-Subscription wurde registriert')
    BitsTransferEvent             = @(10, 'BITS-Uebertragung')
    DefenderRtpOffEvent           = @(50, 'Defender-Echtzeitschutz wurde abgeschaltet')
    DefenderFeatureOffEvent       = @(40, 'Defender-Scan wurde abgeschaltet')
    TamperBlockedEvent            = @(50, 'Versuch, Defender zu manipulieren (von Tamper Protection blockiert)')
    DefenderExclusionAddedEvent   = @(50, 'Defender-Ausnahme wurde hinzugefuegt')
    DefenderConfigChange          = @(15, 'Defender-Konfiguration geaendert')
}

# Punkte fuer einen Treffer auf die gemeldete Datei: [Hash/Pfad, nur Name].
$script:B3nTargetPoints = @{ Execution = @(60, 40); Persistence = @(80, 50); System = @(40, 20); FileSystem = @(50, 30); Detection = @(0, 0) }
# Punkte fuer die Pfadklasse je Kategorie.
$script:B3nPathClassPoints = @{
    UserWritable = @{ Persistence = 25; System = 25; Execution = 15; FileSystem = 5 }
    Network      = @{ Persistence = 30; System = 30; Execution = 30; FileSystem = 30 }
    Other        = @{ Persistence = 10; System = 10; Execution = 10; FileSystem = 5 }
}
# Flags, die bei Schweregrad "Kritisch" fuer eine tiefgreifende Kompromittierung sprechen.
$script:B3nCompromiseFlags = @(
    'LogCleared', 'IFEOAccessibility', 'WDigestEnabled', 'AdminGroupAdd', 'NewLocalUser', 'LocalUserDollar', 'TaskHiddenNoSD', 'TaskNoXml',
    'DefenderDisabledByPolicy', 'DefenderRtpOffEvent', 'DefenderExclusionAddedEvent', 'TamperBlockedEvent', 'WmiCommandLineConsumer', 'WmiScriptConsumer',
    'ComHijackShadowsHKLM', 'SilentProcessExitMonitor', 'WinlogonShellModified', 'WinlogonUserinitModified', 'OfficeTestKey', 'HostsSecurityDomain',
    'PsDowngrade', 'DefenderActionFailed', 'SensitiveLoadPoint', 'AppCertDll', 'IFEOVerifierDll', 'AdsExecutable', 'ProxyLocal', 'LogonAfterBruteForce', 'RansomExtensions')
$script:B3nScriptExtensions = @('.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.bat', '.cmd', '.sct', '.py', '.pyw')

# Fernwartungstools als Daten (config\remote-tools.json), damit AV/AMSI das Skript nicht an den Namen festmacht.
$script:B3nRemoteTools = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\config\remote-tools.json') -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ })

function Get-B3nRemoteTool {
    param($Artifact)
    $fields = @($Artifact.Path, $Artifact.Name, $(if ($Artifact.FileInfo) { $Artifact.FileInfo.Path })) | Where-Object { $_ }
    foreach ($t in $script:B3nRemoteTools) { foreach ($f in $fields) { if (([string]$f).Trim('"') -match $t.Regex) { return $t.Name } } }
}

# ------------------------------------------------------------------------------------------- Allowlist

function Import-B3nAllowlist {
    param([string]$Path)
    $result = [pscustomobject]@{ TrustedPublishers = @(); Entries = @() }
    if (-not $Path) { return $result }
    if (-not ([IO.File]::Exists($Path))) { Write-B3nLog "Allowlist nicht gefunden: $Path" 'WARN'; return $result }
    $json = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
    $result.TrustedPublishers = @($json.trustedPublishers | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($e in @($json.entries)) {
        if (-not $e) { continue }
        $ok = [bool]($e.check -or $e.name -or $e.pathRegex -or $e.commandLineRegex -or $e.titleRegex -or $e.signer -or $e.sha256)
        foreach ($rx in 'pathRegex', 'commandLineRegex', 'titleRegex') {
            if ($e.$rx) { try { $null = [regex]::new($e.$rx) } catch { Write-B3nLog "Allowlist-Eintrag mit ungueltigem $rx ignoriert: $($e.$rx)" 'WARN'; $ok = $false } }
        }
        if ($ok) { $entries.Add($e) }
    }
    $result.Entries = $entries.ToArray()
    return $result
}

# Ein Eintrag passt, wenn alle angegebenen Kriterien passen (nicht angegebene Kriterien werden ignoriert).
function Find-B3nAllowlistEntry {
    param($Artifact, $Allowlist)
    foreach ($e in @($Allowlist.Entries)) {
        if (-not $e) { continue }
        if ($e.check -and $e.check -ne '*' -and $e.check -ne $Artifact.Check) { continue }
        if ($e.name -and $e.name -ne $Artifact.Name) { continue }
        if ($e.pathRegex -and -not ([string]$Artifact.Path -match $e.pathRegex)) { continue }
        if ($e.commandLineRegex -and -not ([string]$Artifact.CommandLine -match $e.commandLineRegex)) { continue }
        if ($e.titleRegex -and -not ([string]$Artifact.Title -match $e.titleRegex)) { continue }
        if ($e.signer) {
            $fi = $Artifact.FileInfo
            if (-not $fi -or $fi.SigStatus -ne 'Valid' -or $fi.SignerOrg -ne $e.signer) { continue }
        }
        if ($e.sha256) {
            $sha = Get-B3nFirst $Artifact.Sha256 $(if ($Artifact.FileInfo) { $Artifact.FileInfo.Sha256 })
            if (-not $sha -or $sha -ne $e.sha256) { continue }
        }
        return $e
    }
    return $null
}

# ------------------------------------------------------------------------------------------- Zielabgleich

# -DirectOnly: nur Pfad/Hash/Name des Fundgegenstands, Befehlszeile und Elternprozess - nicht der Inhalt ($a.Text,
# z. B. Prefetch-Dateiliste oder Skripttext). Eine blosse Erwaehnung belegt keine Ausfuehrung der Datei.
function Get-B3nArtifactTargetMatch {
    param($Artifact, $Target, [switch]$DirectOnly)
    if (-not $Target -or -not $Target.Defined) { return $null }
    $a = $Artifact
    $fileInfos = @(@($a.FileInfo) + @($a.ArgFiles) | Where-Object { $_ })
    $sha256 = @(@($a.Sha256) + @($fileInfos | ForEach-Object { $_.Sha256 }) | Where-Object { $_ })
    if (@($sha256 | Where-Object { $Target.Sha256 -contains $_ }).Count) { return 'Hash' }
    $sha1 = @(@($fileInfos | ForEach-Object { $_.Sha1 }) + @($(if ($a.Details) { $a.Details.Sha1 })) | Where-Object { $_ })
    if (@($sha1 | Where-Object { $Target.Sha1 -contains $_ }).Count) { return 'Hash' }

    $paths = @(@($a.Path) + @($fileInfos | ForEach-Object { $_.Path }) | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim('"').ToLowerInvariant() })
    if (@($paths | Where-Object { $Target.Paths -contains $_ }).Count) { return 'Path' }
    # Eigener Aufruf nennt die Datei nur als Parameter: nur diese Befehlszeile zaehlt nicht; Hash, Pfad und Name gelten weiter.
    $cmd = if (@($a.Flags) -contains 'SelfInvocation') { $null } else { $a.CommandLine }
    $texts = @(@($cmd, $(if (-not $DirectOnly) { $a.Text }), $(if ($a.Details) { $a.Details.Parent })) | Where-Object { $_ })
    foreach ($t in $texts) { if ((Test-B3nTargetText -Text $t -Target $Target) -eq 'Path') { return 'Path' } }

    if (Test-B3nTargetName -Name $a.Name -Target $Target) { return 'Name' }
    foreach ($p in $paths) { if (Test-B3nTargetName -Name (Get-B3nLeafName $p) -Target $Target) { return 'Name' } }
    foreach ($t in $texts) { if (Test-B3nTargetText -Text $t -Target $Target) { return 'Name' } }
    return $null
}

# ------------------------------------------------------------------------------------------- Bewertung

function Test-B3nTimeInRange { param($Time, $Start, $End) return ($null -ne $Time -and $null -ne $Start -and $null -ne $End -and $Time -ge $Start -and $Time -le $End) }

function Get-B3nSeverity { param([int]$Score) if ($Score -ge 60) { 'Kritisch' } elseif ($Score -ge 25) { 'Verdaechtig' } else { 'Info' } }

# Schwache Merkmale (unter $B3nIndicatorMin Punkten: Benutzerpfad, unsigniert, Zeitfenster, Bypass ...) sind fuer sich normal.
# Zusammen zaehlen sie hoechstens $B3nContextCap Punkte - "Verdaechtig" (ab 25) braucht also immer ein eigenstaendiges Merkmal.
$script:B3nIndicatorMin = 25
$script:B3nContextCap = 20

# Kind: Target (Bezug zur gemeldeten Datei), Indicator (eigenstaendiges Merkmal), Context (schwaches Merkmal), Cap (Begrenzung).
function New-B3nReason {
    param([int]$Points, [string]$Text, [string]$Kind)
    if (-not $Kind) { $Kind = if ($Points -gt 0 -and $Points -lt $script:B3nIndicatorMin) { 'Context' } else { 'Indicator' } }
    [pscustomobject]@{ Points = $Points; Text = $Text; Kind = $Kind }
}

function Measure-B3nArtifact {
    param($Artifact, $Ctx)
    $a = $Artifact
    $reasons = New-Object System.Collections.Generic.List[object]
    $cat = [string]$a.Category

    # -EncodedCommand dekodieren: Inhalt fuer Analyst sichtbar machen und in Zielabgleich/Musterpruefung einbeziehen.
    $decoded = ConvertFrom-B3nEncodedCommand $a.CommandLine
    if ($decoded -and [string]$a.Text -notlike '`[Dekodiert*') { $a.Text = "[Dekodiert aus -EncodedCommand]`n$decoded$(if ($a.Text) { "`n`n$($a.Text)" })" }

    $tm = Get-B3nArtifactTargetMatch -Artifact $a -Target $Ctx.Target
    $direct = $false
    if ($tm) {
        $direct = [bool](Get-B3nArtifactTargetMatch -Artifact $a -Target $Ctx.Target -DirectOnly)
        $pts = $script:B3nTargetPoints[$cat][$(if ($tm -eq 'Name' -or -not $direct) { 1 } else { 0 })]
        $txt = if (-not $direct) { 'Gemeldete Datei wird im Inhalt erwaehnt (Kontext, kein Ausfuehrungsbeleg der Datei)' }
        else { @{ Hash = 'Gleicher Hash wie die gemeldete Datei'; Path = 'Pfad der gemeldeten Datei'; Name = 'Dateiname wie die gemeldete Datei (nur Namensabgleich)' }[$tm] }
        $reasons.Add((New-B3nReason $pts $txt -Kind Target))
    }

    $fi = $a.FileInfo
    $isMsSigned = $fi -and $fi.SigStatus -eq 'Valid' -and [string]$fi.SignerOrg -match '^Microsoft'
    $fiExt = if ($fi) { [IO.Path]::GetExtension([string]$fi.Path).ToLowerInvariant() } else { '' }
    $unsignedCode = $fi -and $fi.Exists -and [string]$fi.SigStatus -in 'NotSigned', 'NotTrusted', 'HashMismatch' -and ($fi.IsPE -or $script:B3nScriptExtensions -contains $fiExt)
    foreach ($f in @($a.Flags)) {
        if (-not $f) { continue }
        $rule = $script:B3nFlagRules[[string]$f]
        if (-not $rule) { $reasons.Add((New-B3nReason 0 "Merkmal $f")); continue }
        if ($f -eq 'SensitiveLoadPoint' -and $isMsSigned) { continue }
        if ($rule[0] -ne 0) { $reasons.Add((New-B3nReason $rule[0] $rule[1])) }
    }

    if ($cat -ne 'Detection') {
        $tool = Get-B3nRemoteTool $a
        if ($tool) {
            # 15 Punkte: sichtbar auch bei gueltiger Signatur (-10), allein aber nie "Verdaechtig".
            $reasons.Add((New-B3nReason 15 "Fernwartungstool $tool (wird auch von Angreifern und Betruegern genutzt)" -Kind Indicator))
            if ($a.Path -and (Get-B3nPathClass $a.Path) -eq 'UserWritable') { $reasons.Add((New-B3nReason 25 'Fernwartungstool liegt in einem benutzerbeschreibbaren Ordner (portabel/ohne Installation)')) }
        }
        if (@($a.Flags) -contains 'RemoteIncoming' -and (Test-B3nTimeInRange $a.Time $Ctx.WindowStart $Ctx.WindowEnd)) {
            $reasons.Add((New-B3nReason 25 'Eingehende Fernwartung im Untersuchungszeitraum'))
        }
    }

    $isLolbin = Test-B3nLolbin $a.Path
    # Browser-Erweiterungen liegen immer im Profil - die Pfadklasse traegt dort keine Information.
    if ($a.Path -and $cat -ne 'Detection' -and $a.Check -ne 'BrowserExtension') {
        $cls = Get-B3nPathClass $a.Path
        $pc = $script:B3nPathClassPoints[$cls]
        if ($pc -and $pc[$cat]) {
            $label = @{ UserWritable = 'Pfad ist fuer Benutzer beschreibbar (Profil/ProgramData/Temp)'; Network = 'Pfad liegt auf einem Netzlaufwerk'; Other = 'Ungewoehnlicher Pfad ausserhalb von Windows/Programme' }[$cls]
            # Autostart einer NICHT signierten Datei aus Benutzer-/Netzpfad ist eigenstaendig auffaellig; signierte Apps im Profil (Teams, Discord ...) nicht.
            $kind = if ($cat -in 'Persistence', 'System' -and $cls -in 'UserWritable', 'Network' -and $unsignedCode) { 'Indicator' } else { 'Context' }
            if ($kind -eq 'Indicator') { $label += ' und Datei nicht signiert' }
            $reasons.Add((New-B3nReason $pc[$cat] $label -Kind $kind))
        }
        if ($unsignedCode -and (Get-B3nDropZone $a.Path) -eq 'Drop') {
            $reasons.Add((New-B3nReason 25 'Nicht signierte Datei in typischem Malware-Ablageort (Public, Papierkorb, Windows\Temp, Wurzel von ProgramData/AppData)'))
        }
    }

    if ($fi -and $fi.Exists -and $cat -ne 'Detection') {
        $ext = [IO.Path]::GetExtension([string]$fi.Path).ToLowerInvariant()
        $isScript = $script:B3nScriptExtensions -contains $ext
        $sig = [string]$fi.SigStatus
        if ($sig -eq 'Valid') {
            if ($isLolbin) { }
            elseif ($Ctx.TrustedPublishers -contains ([string]$fi.SignerOrg).ToLowerInvariant()) { $reasons.Add((New-B3nReason -40 "Gueltig signiert von vertrauenswuerdigem Herausgeber ($($fi.SignerOrg))")) }
            else { $reasons.Add((New-B3nReason -10 "Gueltig signiert ($(Get-B3nFirst $fi.SignerOrg $fi.Signer))")) }
        }
        elseif ($sig -eq 'NotSigned') {
            if ($fi.IsPE -or ($isScript -and $cat -ne 'FileSystem')) { $reasons.Add((New-B3nReason 15 'Nicht signiert')) }
        }
        elseif ($sig -eq 'HashMismatch') { $reasons.Add((New-B3nReason 40 'Signatur ungueltig (Datei nach dem Signieren veraendert)')) }
        elseif ($sig -eq 'NotTrusted') { $reasons.Add((New-B3nReason 25 'Signatur nicht vertrauenswuerdig (selbstsigniert/unbekannte Stelle)')) }
    }
    elseif ($fi -and -not $fi.Exists -and -not $fi.Error -and $cat -eq 'Persistence') {
        $reasons.Add((New-B3nReason 10 'Referenzierte Datei existiert nicht (geloescht oder verwaister Eintrag)'))
    }

    # LOLBins sind Microsoft-signiert; entscheidend ist, was sie laden oder ausfuehren.
    if ($isLolbin -and $cat -ne 'Detection') {
        $argInfos = @($a.ArgFiles | Where-Object { $_ })
        if (@($argInfos | Where-Object { (Get-B3nPathClass $_.Path) -in 'UserWritable', 'Network', 'Other' }).Count) {
            # Interpreter (powershell -File, node, python ...) mit Skript im Profil sind Alltag; Proxy-Lader (rundll32, regsvr32, mshta ...) nicht.
            $isProxy = $script:B3nProxyLoaders -contains (Get-B3nLeafName $a.Path).ToLowerInvariant()
            $reasons.Add((New-B3nReason 25 $(if ($isProxy) { 'Proxy-Lader (rundll32/regsvr32/mshta ...) laedt Datei aus benutzerbeschreibbarem/ungewoehnlichem Pfad' } else { 'Interpreter startet Datei aus benutzerbeschreibbarem/ungewoehnlichem Pfad' }) -Kind $(if ($isProxy -or $cat -eq 'Persistence') { 'Indicator' } else { 'Context' })))
        }
        if (@($argInfos | Where-Object { $_.Exists -and $_.SigStatus -eq 'NotSigned' -and ($_.IsPE -or $script:B3nScriptExtensions -contains [IO.Path]::GetExtension([string]$_.Path).ToLowerInvariant()) }).Count) {
            $reasons.Add((New-B3nReason 15 'Vom Systemwerkzeug geladene Datei ist nicht signiert'))
        }
        if (@($a.Urls).Count -and [string]$a.CommandLine -match '(?i)(https?|ftp)://') { $reasons.Add((New-B3nReason 25 'Systemwerkzeug mit URL in der Befehlszeile')) }
    }
    # Echte Python-/Node-Installationen liegen unter Programs\Python, WindowsApps, conda/venv/scoop; ein Interpreter direkt in AppData\<Ordner>\ ist eine mitgebrachte Kopie.
    if ($a.Path -and $cat -ne 'Detection' -and (Get-B3nLeafName $a.Path) -match '(?i)^(python|pythonw|node|autoit3|autohotkey)\.exe$' -and
        (Get-B3nPathClass $a.Path) -eq 'UserWritable' -and
        $a.Path -notmatch '(?i)\\Programs\\Python\\|\\WindowsApps\\|\\(ana|mini)conda\d?\\|\\\.?venv\\|\\scoop\\apps\\|\\nodejs\\') {
        $reasons.Add((New-B3nReason 35 'Interpreter-Kopie in unueblichem Profilordner (typisch fuer Python-/Node-Loader)' -Kind Indicator))
    }

    if ($cat -ne 'Detection') {
        $hits = @(Get-B3nPatternHits "$($a.CommandLine)`n$($a.Text)" | ForEach-Object {
                # Dekodierter -EncodedCommand wird selbst auf Muster geprueft; die Kodierung allein nutzen auch Verwaltungswerkzeuge.
                $p = if ($_.Id -eq 'EncodedCommand' -and $decoded) { 10 } else { $_.Points }
                [pscustomobject]@{ Label = $_.Label; Points = $p }
            })
        # In Autostart-Befehlen sind Download/IEX/Base64 (20) eigenstaendig auffaellig, in History/Prozessen nicht. Bypass/Hidden bleiben schwach.
        $min = if ($cat -eq 'Persistence') { 20 } else { $script:B3nIndicatorMin }
        $strong = @($hits | Where-Object { $_.Points -ge $min })
        $weak = @($hits | Where-Object { $_.Points -lt $min })
        if ($strong.Count) { $reasons.Add((New-B3nReason ([Math]::Min(60, [int](($strong | Measure-Object Points -Sum).Sum))) ('Verdaechtige Befehlsmuster: ' + (($strong | ForEach-Object { $_.Label }) -join '; ')) -Kind Indicator)) }
        if ($weak.Count) { $reasons.Add((New-B3nReason ([int](($weak | Measure-Object Points -Sum).Sum)) ('Unspezifische Befehlsmerkmale: ' + (($weak | ForEach-Object { $_.Label }) -join '; ')) -Kind Context)) }
    }

    if ($cat -in 'Persistence', 'System', 'FileSystem') {
        $times = @(@($a.Time) + @($a.ExtraTimes | Where-Object { $_ } | ForEach-Object { $_.Time }))
        if (@($times | Where-Object { Test-B3nTimeInRange $_ $Ctx.WindowStart $Ctx.WindowEnd }).Count) {
            $reasons.Add((New-B3nReason 10 'Zeitstempel im Untersuchungszeitraum'))
        }
    }

    if ($a.Path -and $Ctx.TargetDirs.Count -and $cat -ne 'Detection' -and $tm -notin 'Hash', 'Path') {
        $dir = $null
        try { $dir = [IO.Path]::GetDirectoryName(([string]$a.Path).Trim('"')) } catch { }
        if ($dir -and $Ctx.TargetDirs -contains $dir.ToLowerInvariant()) { $reasons.Add((New-B3nReason 20 'Liegt im selben Ordner wie die gemeldete Datei' -Kind Target)) }
    }

    # Ausfuehrungsspuren (Shimcache, Amcache ...) reichen Jahre zurueck: ausserhalb des Zeitraums ohne Zielbezug sind schwache Merkmale bedeutungslos.
    if ($cat -eq 'Execution' -and -not $tm) {
        $times = @(@($a.Time) + @($a.ExtraTimes | Where-Object { $_ } | ForEach-Object { $_.Time }) | Where-Object { $_ })
        if ($times.Count -and -not @($times | Where-Object { Test-B3nTimeInRange $_ $Ctx.WindowStart $Ctx.WindowEnd }).Count) {
            $reasons = [Collections.Generic.List[object]]@($reasons | Where-Object { $_.Kind -ne 'Context' })
        }
    }
    $ctxSum = [int](($reasons | Where-Object { $_.Kind -eq 'Context' -and $_.Points -gt 0 } | Measure-Object Points -Sum).Sum)
    if ($ctxSum -gt $script:B3nContextCap) {
        $reasons.Add((New-B3nReason ($script:B3nContextCap - $ctxSum) "Schwache Merkmale zusammen auf $($script:B3nContextCap) Punkte begrenzt (fuer 'Verdaechtig' ist ein eigenstaendiges Merkmal noetig)" -Kind Cap))
    }
    $score = [int](($reasons | ForEach-Object { $_.Points } | Measure-Object -Sum).Sum)
    $allow = Find-B3nAllowlistEntry -Artifact $a -Allowlist $Ctx.Allowlist
    if ($allow -and -not $tm -and $score -gt 0) {
        $reasons.Add((New-B3nReason (-$score) "Allowlist: $(Get-B3nFirst $allow.comment $allow.name $allow.check)"))
        $score = 0
    }
    $score = [Math]::Max(0, $score)
    $props = [ordered]@{ Id = $null; Score = $score; Severity = (Get-B3nSeverity $score); Reasons = $reasons.ToArray(); TargetMatch = $tm; TargetDirect = $direct; Allowlisted = [bool]$allow; VirusTotal = $null }
    foreach ($k in $props.Keys) { $a | Add-Member -NotePropertyName $k -NotePropertyValue $props[$k] -Force }
}

# ------------------------------------------------------------------------------------------- VirusTotal (nur Hash-Abfrage, niemals Upload)

function Invoke-B3nVirusTotalLookup {
    param([string[]]$Hashes, [string]$ApiKey, [int]$Max = 25, [bool]$PublicApi = $true)
    $results = @{}
    $list = @($Hashes | Where-Object { $_ -match '^[0-9A-Fa-f]{64}$' } | ForEach-Object { $_.ToUpperInvariant() } | Select-Object -Unique | Select-Object -First $Max)
    if (-not $list.Count -or -not $ApiKey) { return $results }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Write-B3nLog "VirusTotal: Hash-Abfrage fuer $($list.Count) Datei(en)$(if ($PublicApi -and $list.Count -gt 1) { ' (Public API: 15 s Pause je Abfrage)' })"
    $i = 0
    foreach ($h in $list) {
        if ($i -gt 0 -and $PublicApi) { Start-Sleep -Seconds 15 }
        $i++
        $entry = [ordered]@{ Sha256 = $h; Status = 'Error'; Malicious = $null; Suspicious = $null; Undetected = $null; Harmless = $null; Name = $null; Label = $null; Link = "https://www.virustotal.com/gui/file/$h" }
        try {
            $r = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$h" -Headers @{ 'x-apikey' = $ApiKey } -Method Get -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
            $attr = $r.data.attributes
            $s = $attr.last_analysis_stats
            $entry.Status = 'Found'; $entry.Malicious = [int]$s.malicious; $entry.Suspicious = [int]$s.suspicious
            $entry.Undetected = [int]$s.undetected; $entry.Harmless = [int]$s.harmless; $entry.Name = $attr.meaningful_name
            if ($attr.popular_threat_classification) { $entry.Label = $attr.popular_threat_classification.suggested_threat_label }
        }
        catch {
            $code = $null
            try { $code = [int]$_.Exception.Response.StatusCode } catch { }
            $entry.Status = switch ($code) { 404 { 'NotFound' } 401 { 'Unauthorized' } 403 { 'Forbidden' } 429 { 'RateLimited' } default { 'Error' } }
            if ($entry.Status -eq 'Error') { Write-B3nLog "VirusTotal-Fehler fuer $($h): $($_.Exception.Message)" 'WARN' }
        }
        $results[$h] = [pscustomobject]$entry
        if ($entry.Status -in 'Unauthorized', 'Forbidden', 'RateLimited') { Write-B3nLog "VirusTotal: $($entry.Status) - weitere Abfragen abgebrochen" 'WARN'; break }
    }
    return $results
}

# ------------------------------------------------------------------------------------------- Gesamtauswertung

function Get-B3nLimitNotes {
    param($Collection)
    $notes = New-Object System.Collections.Generic.List[string]
    $envFacts = $Collection.Environment
    $m = $Collection.Meta
    if ($envFacts) {
        if ($envFacts.EnablePrefetcher -eq 0 -or $envFacts.PrefetchFiles -eq 0 -or [string]$envFacts.SysMainStatus -notmatch '^Running') {
            $notes.Add("Prefetch nicht verfuegbar (EnablePrefetcher=$($envFacts.EnablePrefetcher), SysMain=$($envFacts.SysMainStatus), $($envFacts.PrefetchFiles) Dateien; auf Servern standardmaessig aus) - Ausfuehrungen koennen nicht ueber Prefetch belegt werden.")
        }
        if (-not $envFacts.Has4688Events) { $notes.Add('Keine Prozesserstellungs-Ereignisse (4688) vorhanden: Ueberwachung "Prozesserstellung" ist nicht aktiv.') }
        elseif (-not $envFacts.CmdLineInProcessEvents) { $notes.Add('4688-Ereignisse enthalten keine Befehlszeilen (Richtlinie "Befehlszeile in Prozesserstellungsereignisse einschliessen" ist aus).') }
        if (-not $envFacts.SysmonInstalled) { $notes.Add('Sysmon ist nicht installiert: keine Prozess-, Netzwerk-, Datei- und Registry-Telemetrie mit Hashes.') }
        if (-not $envFacts.ScriptBlockLogging) { $notes.Add('PowerShell Script Block Logging ist nicht per Richtlinie aktiv - Windows protokolliert dann nur als verdaechtig eingestufte Skriptbloecke (4104 Warnung).') }
        foreach ($l in @($envFacts.Logs)) {
            if (-not $l -or -not $l.Exists) { continue }
            if (-not $l.Enabled) { $notes.Add("Protokoll '$($l.Log)' ist deaktiviert.") }
            elseif (-not $l.CoversWindow) {
                $oldest = if ($l.OldestUtc) { ([datetime]$l.OldestUtc).ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { 'leer' }
                $notes.Add("Protokoll '$($l.Log)' deckt das Zeitfenster nicht vollstaendig ab (aeltester Eintrag: $oldest, max. $($l.MaxSizeMB) MB) - Ereignisse koennen ueberschrieben oder geloescht worden sein.")
            }
        }
        if ($envFacts.LastBootUtc) {
            $alert = Get-B3nFirst $m.AlertTimeUtc $m.WindowStart
            $since = if ($m.AlertTimeUtc) { 'dem Alarm' } else { 'Beginn des Zeitfensters' }
            if ($alert -and $envFacts.LastBootUtc -gt $alert) {
                $notes.Add("Neustart nach $since ($(([datetime]$envFacts.LastBootUtc).ToString('yyyy-MM-dd HH:mm')) UTC): Prozesse, Netzwerkverbindungen und Speicherinhalte aus dem Vorfallszeitraum sind nicht mehr sichtbar.")
            }
            else { $notes.Add("Seit $since kein Neustart: Shimcache-Eintraege seit dem letzten Start werden erst beim Herunterfahren in die Registry geschrieben und fehlen deshalb.") }
        }
    }
    foreach ($c in @($Collection.Coverage | Where-Object { $_ -and $_.Status -in 'Error', 'Partial', 'NotAvailable' })) {
        $notes.Add("Pruefung '$($c.Check)': $($c.Status)$(if ($c.Message) { " - $($c.Message)" })")
    }
    foreach ($u in @($Collection.Users | Where-Object { $_ -and $_.Mode -eq 'None' -and $_.ProfilePath -and $_.Sid -notin 'S-1-5-18', 'S-1-5-19', 'S-1-5-20' })) {
        $notes.Add("Registry des Benutzers $($u.User) konnte nicht geladen werden$(if ($u.Note) { " ($($u.Note))" }) - benutzerbezogene Pruefungen fehlen fuer dieses Konto.")
    }
    $notes.Add('Zeitstempel im Dateisystem und in der Registry koennen manipuliert sein (Timestomping); Ereignisprotokolle koennen geloescht oder die Protokollierung abgeschaltet worden sein.')
    $notes.Add('Fileless-Malware im Arbeitsspeicher, Rootkits, Bootkits/Firmware-Implantate und Manipulationen auf Kernel-Ebene werden mit Bordmitteln nicht zuverlaessig erkannt.')
    return $notes.ToArray()
}

function Get-B3nVerdict {
    param($Findings, $Collection)
    $rank = @{ Strong = 3; Medium = 2; Weak = 1 }
    $target = $Collection.Target
    $tf = @($Findings | Where-Object { $_.TargetMatch })
    # Nur Funde, deren Gegenstand die Datei ist (nicht blosse Erwaehnung im Inhalt), belegen deren Ausfuehrung.
    $exec = @($tf | Where-Object { $_.ExecEvidence -and $_.TargetDirect -ne $false })
    $best = 0
    foreach ($f in $exec) { if ($rank[[string]$f.ExecEvidence] -gt $best) { $best = $rank[[string]$f.ExecEvidence] } }
    $atBest = @($exec | Where-Object { $rank[[string]$_.ExecEvidence] -eq $best })
    $nameOnly = $atBest.Count -gt 0 -and @($atBest | Where-Object { $_.TargetMatch -ne 'Name' }).Count -eq 0

    $execText = if (-not $target.Defined) { 'Keine gemeldete Datei angegeben - nur allgemeine Suche nach Auffaelligkeiten' }
    elseif ($best -eq 3) { 'Ja - Ausfuehrung nachgewiesen' }
    elseif ($best -eq 2) { 'Wahrscheinlich - Hinweise auf Ausfuehrung/Oeffnen, aber kein harter Beleg' }
    elseif ($best -eq 1) { 'Nicht nachgewiesen - nur Vorhandensein/Download belegt' }
    else { 'Kein Nachweis einer Ausfuehrung gefunden' }
    if ($nameOnly) { $execText += ' (nur ueber den Dateinamen zugeordnet - Verwechslung moeglich)' }
    $envFacts = $Collection.Environment
    if ($target.Defined -and $best -lt 3 -and $envFacts -and -not $envFacts.Has4688Events -and -not $envFacts.SysmonInstalled) {
        $execText += '. Achtung: Prozessprotokollierung fehlt - fehlende Belege beweisen nicht, dass die Datei nicht ausgefuehrt wurde.'
    }

    $strongMed = @($exec | Where-Object { $rank[[string]$_.ExecEvidence] -ge 2 })
    $times = New-Object System.Collections.Generic.List[datetime]
    foreach ($f in $strongMed) {
        if ($f.Time) { $times.Add([datetime]$f.Time) }
        foreach ($et in @($f.ExtraTimes)) {
            if ($et -and $et.Time -and [string]$et.Kind -match '(?i)ausf|start|geoeffnet|befehl|skriptblock' -and [string]$et.Kind -notmatch '(?i)keine') { $times.Add([datetime]$et.Time) }
        }
    }
    $sorted = @($times | Sort-Object)
    $userSource = if ($strongMed.Count) { $strongMed } else { $exec }
    $users = @($userSource | ForEach-Object { $_.User } | Where-Object { $_ -and $_ -ne '-' } | Select-Object -Unique)
    $targetUserNote = $null
    $tu = [string]$Collection.Meta.TargetUser
    if ($tu) {
        $hit = @($users | Where-Object { $_ -eq $tu -or $_ -like "*\$tu" })
        $targetUserNote = if (-not $exec.Count) { "Angegebener Benutzer '$tu': keine Ausfuehrungsspuren zuzuordnen" }
        elseif ($hit.Count) { "Angegebener Benutzer '$tu' ist unter den Benutzern mit Ausfuehrungsspuren" }
        else { "Ausfuehrungsspuren stammen NICHT vom angegebenen Benutzer '$tu' - weitere Konten pruefen" }
    }

    $triggers = New-Object System.Collections.Generic.List[string]
    if ($target.Info -and $target.Info.HostUrl) { $triggers.Add("Download-Herkunft der gemeldeten Datei (Zone.Identifier): $($target.Info.HostUrl)") }
    foreach ($f in $exec) {
        $d = $f.Details
        if ($d -and $d.Parent) { $triggers.Add("Gestartet von: $($d.Parent)$(if ($d.ParentCommandLine) { " ($($d.ParentCommandLine))" })") }
        if ($f.Check -eq 'RunMRU') { $triggers.Add("Ueber den Ausfuehren-Dialog (Win+R) eingegeben: $($f.CommandLine)") }
        elseif ($f.Check -eq 'UserAssist') { $triggers.Add('Vom Benutzer ueber Explorer/Startmenue gestartet (UserAssist)') }
        elseif ($f.Check -eq 'BrowserDownload' -and @($f.Urls).Count) { $triggers.Add("Im Browser heruntergeladen von: $(@($f.Urls)[0])") }
        elseif ($f.Check -eq 'TaskEvent200' -and $d) { $triggers.Add("Durch geplante Aufgabe gestartet: $($d.TaskName)") }
        elseif ($f.Check -eq 'MsiInstaller') { $triggers.Add('Ueber Windows Installer (msiexec) installiert') }
        elseif ($f.Check -in 'LNK', 'JumpList', 'RecentDocs') { $triggers.Add('Vom Benutzer im Explorer/ueber eine Verknuepfung geoeffnet') }
        if ($f.FileInfo -and $f.FileInfo.HostUrl -and -not ($target.Info -and $target.Info.HostUrl -eq $f.FileInfo.HostUrl)) { $triggers.Add("Download-Herkunft (Zone.Identifier): $($f.FileInfo.HostUrl)") }
    }
    foreach ($f in @($tf | Where-Object { $_.Category -eq 'Persistence' })) { $triggers.Add("Autostart: $($f.Title)") }

    $linked = @($tf | Where-Object { $_.Category -in 'Persistence', 'System' })
    $otherPersist = @($Findings | Where-Object { -not $_.TargetMatch -and $_.Category -eq 'Persistence' -and $_.Severity -ne 'Info' })
    $otherArtifacts = @($Findings | Where-Object { -not $_.TargetMatch -and $_.Category -in 'System', 'FileSystem', 'Execution' -and $_.Severity -ne 'Info' })

    $recReasons = New-Object System.Collections.Generic.List[string]
    $level = $null
    $compromise = @($Findings | Where-Object { $_.Severity -eq 'Kritisch' -and @(@($_.Flags) | Where-Object { $script:B3nCompromiseFlags -contains $_ }).Count })
    if ($compromise.Count) { $level = 'Neuaufsetzen'; $recReasons.Add('Kritische Manipulationen gefunden: ' + (($compromise | Select-Object -First 5 | ForEach-Object { $_.Title }) -join '; ')) }
    if ($best -eq 3 -and @($linked | Where-Object { $_.Category -eq 'Persistence' -and $_.Severity -ne 'Info' }).Count) { $level = 'Neuaufsetzen'; $recReasons.Add('Die Datei wurde ausgefuehrt und ist als Autostart verankert.') }
    $critPersist = @($Findings | Where-Object { $_.Category -eq 'Persistence' -and $_.Severity -eq 'Kritisch' })
    if ($critPersist.Count) { $level = 'Neuaufsetzen'; $recReasons.Add('Kritischer Autostart gefunden: ' + (($critPersist | Select-Object -First 3 | ForEach-Object { $_.Title }) -join '; ')) }
    if (@($tf | Where-Object { $_.Check -eq 'Process' }).Count) { $level = 'Neuaufsetzen'; $recReasons.Add('Ein Prozess der gemeldeten Datei laeuft noch - Rechner sofort vom Netz isolieren.') }
    $critCount = @($Findings | Where-Object { $_.Severity -eq 'Kritisch' }).Count
    if (-not $level -and $critCount -ge 3 -and $best -ge 2) { $level = 'Neuaufsetzen'; $recReasons.Add("$critCount kritische Befunde zusammen mit Ausfuehrungshinweisen.") }
    if (-not $level) {
        if ($best -ge 2 -or $critCount) {
            $level = 'Vertiefte Analyse'
            if ($best -ge 2) { $recReasons.Add('Ausfuehrung nachgewiesen oder wahrscheinlich, aber keine eindeutige Persistenz/Manipulation gefunden.') }
            if ($critCount) { $recReasons.Add("$critCount kritische(r) Befund(e) ohne eindeutigen Kompromittierungsnachweis.") }
        }
        else { $level = 'Bereinigung'; $recReasons.Add('Kein Hinweis auf Ausfuehrung oder Persistenz der gemeldeten Datei.') }
    }
    $recText = if ($level -eq 'Neuaufsetzen') {
        'Rechner isolieren, Beweise sichern (Speicherabbild/Triage, z. B. KAPE), Kennwoerter aller auf diesem Geraet genutzten Konten von einem sauberen Geraet aus aendern, Rechner neu aufsetzen. Eine Bereinigung garantiert nach Ausfuehrung mit Persistenz oder Eingriffen in Sicherheitsfunktionen nicht, dass alle Komponenten entfernt sind.'
    }
    elseif ($level -eq 'Vertiefte Analyse') {
        'Befunde manuell verifizieren, Netzwerkisolation erwaegen, Triage-Daten sichern. Bestaetigt sich die Ausfuehrung von Schadcode mit Rechteausweitung, Nachladen oder Zugriff auf Zugangsdaten: neu aufsetzen.'
    }
    else { 'Datei in Quarantaene belassen bzw. loeschen, vollstaendigen AV-Scan durchfuehren, Benutzer sensibilisieren. Die Einschraenkungen der Abdeckung (siehe unten) beachten.' }

    [pscustomobject]@{
        Executed          = $execText
        ExecutedLevel     = @{ 3 = 'Strong'; 2 = 'Medium'; 1 = 'Weak'; 0 = 'None' }[$best]
        FirstExecutionUtc = $(if ($sorted.Count) { $sorted[0] } else { $null })
        LastExecutionUtc  = $(if ($sorted.Count) { $sorted[-1] } else { $null })
        Users             = $users
        TargetUserNote    = $targetUserNote
        Triggers          = @($triggers | Select-Object -Unique | Select-Object -First 15)
        ExecutionFindings = @($exec | Sort-Object @{ Expression = { $rank[[string]$_.ExecEvidence] }; Descending = $true }, Time | ForEach-Object { $_.Id })
        LinkedFindings    = @($linked | ForEach-Object { $_.Id })
        OtherPersistence  = @($otherPersist | ForEach-Object { $_.Id })
        OtherArtifacts    = @($otherArtifacts | ForEach-Object { $_.Id })
        Recommendation    = [pscustomobject]@{ Level = $level; Text = $recText; Reasons = $recReasons.ToArray() }
    }
}

function Get-B3nTimeline {
    param($Findings, $Meta, [int]$Max = 5000)
    $items = New-Object System.Collections.Generic.List[object]
    if ($Meta.AlertTimeUtc) {
        $items.Add([pscustomobject]@{ TimeUtc = $Meta.AlertTimeUtc; Kind = 'AV-Alarm'; Title = 'Zeitpunkt des AV-Alarms'; Severity = 'Alarm'; Check = 'Eingabe'; Id = $null; TargetMatch = $null; Path = $null })
    }
    foreach ($f in $Findings) {
        $include = $f.TargetMatch -or $f.Severity -ne 'Info'
        $points = @([pscustomobject]@{ Time = $f.Time; Kind = $f.TimeKind }) + @($f.ExtraTimes)
        foreach ($p in $points) {
            if (-not $p -or -not $p.Time) { continue }
            # Unauffaelliges nur bei bekanntem Alarmzeitpunkt (enges Fenster); ohne ihn ist das Fenster nur der Rueckblick.
            if (-not ($include -or ($Meta.AlertTimeUtc -and (Test-B3nTimeInRange $p.Time $Meta.WindowStart $Meta.WindowEnd)))) { continue }
            $items.Add([pscustomobject]@{ TimeUtc = $p.Time; Kind = $p.Kind; Title = $f.Title; Severity = $f.Severity; Check = $f.Check; Id = $f.Id; TargetMatch = $f.TargetMatch; Path = $f.Path })
        }
    }
    $sorted = @($items | Sort-Object TimeUtc)
    if ($sorted.Count -gt $Max) {
        # Bei Ueberlauf zuerst Info-Eintraege ohne Zielbezug verwerfen.
        $keep = @($sorted | Where-Object { $_.Severity -ne 'Info' -or $_.TargetMatch })
        $rest = @($sorted | Where-Object { $_.Severity -eq 'Info' -and -not $_.TargetMatch } | Select-Object -First ([Math]::Max(0, $Max - $keep.Count)))
        $sorted = @(@($keep) + @($rest) | Sort-Object TimeUtc)
    }
    return $sorted
}

# Fasst gleichartige Funde (gleiche Pruefung, gleicher Pfad und gleiche Befehlszeile, gleiche Bewertung) zu einem zusammen,
# z. B. 150 identische PowerShell-Starts eines Tools. Funde mit Zielbezug bleiben einzeln (Belege der Ausfuehrung).
function Merge-B3nDuplicateFindings {
    param($Findings, [int]$MaxTimes = 50)
    $groups = [ordered]@{}
    foreach ($f in $Findings) {
        $key = if ($f.TargetMatch -or -not ($f.Path -or $f.CommandLine)) { [guid]::NewGuid().ToString() }
        else { "$($f.Check)|$($f.Path)|$($f.CommandLine)|$($f.Severity)".ToLowerInvariant() }
        if (-not $groups.Contains($key)) { $groups[$key] = New-Object System.Collections.Generic.List[object] }
        $groups[$key].Add($f)
    }
    foreach ($g in $groups.Values) {
        $rep = @($g | Sort-Object Score -Descending)[0]
        $rep | Add-Member -NotePropertyName Occurrences -NotePropertyValue $g.Count -Force
        if ($g.Count -gt 1) {
            $more = @($g | Where-Object { $_ -ne $rep -and $_.Time } | Sort-Object Time -Descending | Select-Object -First $MaxTimes | ForEach-Object { New-B3nTime $_.Time $(Get-B3nFirst $_.TimeKind 'Weiteres Vorkommen') })
            $rep.ExtraTimes = @(@($rep.ExtraTimes) + $more | Where-Object { $_ })
            $rep.Title = "$($rep.Title) [$($g.Count)x]"
        }
        $rep
    }
}

function Import-B3nIocHashes {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $map }
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
        $l = ($line -replace '#.*$', '').Trim()
        if ($l -match '^([0-9A-Fa-f]{64})\s*(?:[;,\t]\s*(.*))?$') { $map[$Matches[1].ToUpperInvariant()] = [string]$Matches[2] }
        elseif ($l) { Write-B3nLog "IOC-Liste: Zeile ignoriert (keine SHA256): $l" WARN }
    }
    $map
}

# config\ioc-drivers.txt: "SHA256;Bezeichnung;malicious|vulnerable" (siehe tools\Update-Drivers.ps1).
function Import-B3nIocDrivers {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $map }
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
        $f = @(($line -replace '#.*$', '').Trim() -split ';')
        if ($f[0] -match '^[0-9A-Fa-f]{64}$') { $map[$f[0].ToUpperInvariant()] = @{ Name = [string]$f[1]; Malicious = ([string]$f[2] -eq 'malicious') } }
        elseif ($f[0]) { Write-B3nLog "Treiberliste: Zeile ignoriert: $line" WARN }
    }
    $map
}

# ------------------------------------------------------------------------------------------- Baseline (frueherer JSON-Bericht)

# Zustand darf als "bekannt" gelten; Ereignisse (Ausfuehrung, Anmeldungen, Erkennungen) nie: ein neuer Vorfall saehe sonst alt aus.
function Test-B3nBaselineState {
    param($Finding)
    [string]$Finding.Category -in 'Persistence', 'FileSystem' -or [string]$Finding.Check -in 'RootCert', 'Hosts', 'Proxy', 'DNS', 'StoredLogins', 'USB'
}

# Inhalt zaehlt mit: eine ausgetauschte Datei hinter gleichem Eintrag ist ein neuer Fund.
function Get-B3nBaselineKey {
    param($Finding)
    $hashes = @(@($Finding.Sha256) + @(@($Finding.FileInfo) + @($Finding.ArgFiles) | Where-Object { $_ } | ForEach-Object { $_.Sha256 }) | Where-Object { $_ } | Sort-Object -Unique)
    (@($Finding.Check, $Finding.Name, $Finding.Path, $Finding.CommandLine, $Finding.Location) + $hashes -join '|').ToLowerInvariant()
}

function Import-B3nBaseline {
    param([string]$Path)
    $json = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
    if ([string]$json.Tool -notlike 'CleanerFish*' -or -not $json.Findings) { throw "Keine CleanerFish-Berichtsdatei (JSON): $Path" }
    $keys = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($f in $json.Findings) { $null = $keys.Add((Get-B3nBaselineKey $f)) }
    [pscustomobject]@{ Keys = $keys; ComputerName = [string]$json.Meta.ComputerName; File = [IO.Path]::GetFileName($Path) }
}

# config\ioc-domains.txt: Domain oder IP je Zeile, optional "WERT;Bezeichnung".
function Import-B3nIocDomains {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $map }
    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
        $l = ($line -replace '#.*$', '').Trim()
        if ($l -match '^([A-Za-z0-9_\-.:]*[.:][A-Za-z0-9_\-.:]*)\s*(?:[;,\t]\s*(.*))?$') { $map[$Matches[1].TrimEnd('.').ToLowerInvariant()] = [string]$Matches[2] }
        elseif ($l) { Write-B3nLog "IOC-Domainliste: Zeile ignoriert (weder Domain noch IP): $l" WARN }
    }
    $map
}

# Trifft den Wert selbst oder eine uebergeordnete Domain; liefert den Listeneintrag.
function Find-B3nIocHost {
    param([string]$Value, [hashtable]$Ioc)
    $h = $Value.Trim().TrimEnd('.').ToLowerInvariant() -replace '^::ffff:', ''
    while ($h) {
        if ($Ioc.ContainsKey($h)) { return $h }
        if ($h -notmatch '[a-z]' -or $h.Contains(':') -or -not $h.Contains('.')) { return }
        $h = $h.Substring($h.IndexOf('.') + 1)
    }
}

# Rechnernamen und Adressen, die ein Fund nennt.
function Get-B3nFindingHosts {
    param($Artifact)
    $d = $Artifact.Details
    if ($d) { @($d.QueryName, $d.DestinationHost, $d.DestinationIp) + @(([string]$d.QueryResults) -split ';') | Where-Object { $_ } }
    foreach ($u in @($Artifact.Urls)) { $uri = $null; if ([Uri]::TryCreate([string]$u, [UriKind]::Absolute, [ref]$uri) -and $uri.DnsSafeHost) { $uri.DnsSafeHost } }
}

# YARA-Ausgabe ("Regel Pfad" je Zeile) -> @{ pfad(lower) = @(Regeln) }. Ein Aufruf fuer alle Dateien (--scan-list).
function ConvertFrom-B3nYaraOutput {
    param([string[]]$Lines)
    $map = @{}
    foreach ($l in $Lines) {
        if ($l -match '^(\S+)\s+(.+)$') {
            $k = $Matches[2].Trim().ToLowerInvariant()
            if (-not $map.ContainsKey($k)) { $map[$k] = New-Object System.Collections.Generic.List[string] }
            if (-not $map[$k].Contains($Matches[1])) { $map[$k].Add($Matches[1]) }
        }
    }
    $map
}

function Invoke-B3nYaraScan {
    param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string[]]$Rules, [string[]]$Paths)
    if (-not $Paths) { return @{} }
    $list = Join-Path $env:TEMP ("b3n_yara_" + [IO.Path]::GetRandomFileName())
    try {
        # CreateNew + Zufallsname: keine vorab angelegte/fremde Datei uebernehmen.
        # yara64 (Windows) liest --scan-list als UTF-16LE ohne BOM; UTF-8/ASCII ergibt "could not open file" (getestet mit 4.6.0).
        $w = New-Object IO.StreamWriter((New-Object IO.FileStream($list, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)), (New-Object Text.UnicodeEncoding $false, $false))
        try { foreach ($p in $Paths) { $w.WriteLine($p) } } finally { $w.Dispose() }
        # -w: Warnungen aus. Regel-/Lesefehler kommen ueber stderr und werden nur protokolliert.
        # Viele Regeldateien sprengen die Befehlszeile (32k Zeichen): eine Index-Datei bindet alle per include ein.
        $index = "$list.yar"
        $iw = New-Object IO.StreamWriter((New-Object IO.FileStream($index, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)), (New-Object Text.UTF8Encoding $false))
        try { foreach ($r in $Rules) { $iw.WriteLine('include "' + ([IO.Path]::GetFullPath($r) -replace '\\', '/' -replace '"', '') + '"') } } finally { $iw.Dispose() }
        $out = & $Exe -w --scan-list $index $list 2>&1
        $err = @($out | Where-Object { $_ -is [Management.Automation.ErrorRecord] })
        if ($err.Count) { Write-B3nLog "YARA: $($err[0])" WARN }
        ConvertFrom-B3nYaraOutput -Lines @($out | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] } | ForEach-Object { [string]$_ })
    }
    catch { Write-B3nLog "YARA-Scan fehlgeschlagen: $($_.Exception.Message)" WARN; @{} }
    finally { Remove-Item -LiteralPath $list, "$list.yar" -Force -ErrorAction SilentlyContinue }
}

# ------------------------------------------------------------------------------------------- Angriffsablauf, Kurzfazit, IOC

$script:B3nChainStages = @('Herkunft', 'Dateien', 'Ausfuehrung', 'Persistenz', 'Abwehr geschwaecht', 'Weitere Manipulation')
$script:B3nDefenseFlags = @('DefenderRtpOff', 'DefenderRtpOffEvent', 'DefenderExclusionAddedEvent', 'DefenderExclusionCoversTarget', 'DefenderDisabledByPolicy', 'DefenderFeatureDisabled',
    'DefenderFeatureOffEvent', 'TamperBlockedEvent', 'TamperProtectionOff', 'LogCleared', 'UacDisabled', 'FirewallProfileOff')

function Get-B3nChainStage {
    param($F)
    $why = (@($F.Reasons | Where-Object { $_ -and $_.Points -gt 0 } | ForEach-Object { $_.Text }) -join ' ')
    if (@(@($F.Flags) | Where-Object { $script:B3nDefenseFlags -contains $_ }).Count -or $why -match '(?i)Defender-(Ausnahme|Konfiguration)|AMSI-Umgehung|Anti-Forensik|Schattenkopien') { return 'Abwehr geschwaecht' }
    if ([string]$F.Check -in 'BrowserDownload', 'RunMRU', 'MsiInstaller') { return 'Herkunft' }
    switch ([string]$F.Category) { 'Persistence' { 'Persistenz' } 'Execution' { 'Ausfuehrung' } 'FileSystem' { 'Dateien' } default { 'Weitere Manipulation' } }
}

# Verknuepft kritische/verdaechtige Funde ueber gemeinsame Dateien, Hashes und Dateinamen aus Befehlszeilen (nur Pfade ausserhalb von Windows/Programme)
# und ordnet sie nach Stufen. shortcut: Verknuepfung nur ueber Datei-/Namensgleichheit, keine Prozessbaeume - bei Bedarf um Eltern-/Kindprozess erweitern.
function Get-B3nAttackChain {
    param($Findings)
    $cand = @($Findings | Where-Object { $_.Severity -in 'Kritisch', 'Verdaechtig' })
    $n = $cand.Count
    if (-not $n) { return [pscustomobject]@{ Steps = @(); Groups = @() } }
    $parent = New-Object 'int[]' $n
    for ($i = 0; $i -lt $n; $i++) { $parent[$i] = $i }
    function Get-B3nRoot { param([int]$i) while ($parent[$i] -ne $i) { $i = $parent[$i] }; return $i }
    function Join-B3nNodes { param([int]$a, [int]$b) $ra = Get-B3nRoot $a; $rb = Get-B3nRoot $b; if ($ra -ne $rb) { $parent[$ra] = $rb } }

    $userCls = 'UserWritable', 'Network', 'Other'
    $byKey = @{}; $byLeaf = @{}; $toks = @{}
    for ($i = 0; $i -lt $n; $i++) {
        $f = $cand[$i]
        $keys = New-Object System.Collections.Generic.List[string]
        $leafs = New-Object System.Collections.Generic.List[string]
        $fis = @(@($f.FileInfo) + @($f.ArgFiles) | Where-Object { $_ -and $_.Path })
        $ownPath = [string]$f.Path
        if ($ownPath -and (Get-B3nPathClass $ownPath) -in $userCls) {
            $keys.Add('p:' + $ownPath.Trim('"').ToLowerInvariant()); $leafs.Add((Get-B3nLeafName $ownPath).ToLowerInvariant())
            if ($f.Sha256) { $keys.Add('h:' + ([string]$f.Sha256).ToUpperInvariant()) }
        }
        foreach ($fi in $fis) {
            if ((Get-B3nPathClass ([string]$fi.Path)) -notin $userCls) { continue }
            $keys.Add('p:' + ([string]$fi.Path).Trim('"').ToLowerInvariant()); $leafs.Add((Get-B3nLeafName ([string]$fi.Path)).ToLowerInvariant())
            if ($fi.Sha256) { $keys.Add('h:' + ([string]$fi.Sha256).ToUpperInvariant()) }
        }
        foreach ($k in ($keys | Select-Object -Unique)) { if ($byKey.ContainsKey($k)) { Join-B3nNodes $i $byKey[$k] } else { $byKey[$k] = $i } }
        foreach ($l in ($leafs | Select-Object -Unique)) { if (-not $byLeaf.ContainsKey($l)) { $byLeaf[$l] = New-Object System.Collections.Generic.List[int] }; $byLeaf[$l].Add($i) }
        $toks[$i] = @([regex]::Matches([string]$f.CommandLine, '(?i)[\w.\-]+\.(?:exe|dll|ps1|py|pyw|bat|cmd|vbs|js|hta|scr)\b') | ForEach-Object { $_.Value.ToLowerInvariant() } | Select-Object -Unique)
    }
    for ($i = 0; $i -lt $n; $i++) {
        foreach ($t in $toks[$i]) { if ($byLeaf.ContainsKey($t)) { foreach ($j in $byLeaf[$t]) { if ($j -ne $i) { Join-B3nNodes $i $j } } } }
    }

    $comp = @{}
    for ($i = 0; $i -lt $n; $i++) { $r = Get-B3nRoot $i; if (-not $comp.ContainsKey($r)) { $comp[$r] = New-Object System.Collections.Generic.List[int] }; $comp[$r].Add($i) }
    # Verknuepfte Gruppen (mind. 2 Funde, davon einer kritisch) bekommen Buchstaben, staerkste zuerst.
    $linked = @($comp.Values | Where-Object { $_.Count -ge 2 -and @($_ | Where-Object { $cand[$_].Severity -eq 'Kritisch' }).Count } |
            Sort-Object @{ Expression = { ($_ | ForEach-Object { $cand[$_].Score } | Measure-Object -Maximum).Maximum }; Descending = $true })
    $groupOf = @{}; $groups = New-Object System.Collections.Generic.List[object]; $letter = 65
    foreach ($g in $linked) {
        if ($letter -gt 90) { break }
        $name = [string][char]$letter; $letter++
        foreach ($i in $g) { $groupOf[$i] = $name }
        $groups.Add([pscustomobject]@{ Group = $name; Ids = @($g | ForEach-Object { $cand[$_].Id } | Sort-Object) })
    }

    $steps = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $n; $i++) {
        $f = $cand[$i]
        if ($f.Severity -ne 'Kritisch' -and -not $f.TargetMatch -and -not $groupOf.ContainsKey($i)) { continue }
        $top = @($f.Reasons | Where-Object { $_ -and $_.Points -gt 0 } | Sort-Object Points -Descending | Select-Object -First 1)
        $steps.Add([pscustomobject]@{
                Stage = (Get-B3nChainStage $f); Time = $f.Time; Id = $f.Id; Severity = $f.Severity; Title = $f.Title; Score = $f.Score
                Group = $(if ($groupOf.ContainsKey($i)) { $groupOf[$i] } else { '' }); Why = $(if ($top.Count) { [string]$top[0].Text } else { '' })
            })
    }
    $stageIdx = @{}; for ($s = 0; $s -lt $script:B3nChainStages.Count; $s++) { $stageIdx[$script:B3nChainStages[$s]] = $s }
    $ordered = @($steps | Sort-Object @{ Expression = { $stageIdx[$_.Stage] } }, @{ Expression = { if ($_.Time) { [datetime]$_.Time } else { [datetime]::MaxValue } } } | Select-Object -First 40)
    [pscustomobject]@{ Steps = $ordered; Groups = $groups.ToArray() }
}

# Kurzfazit in Klartext: Urteil, wichtigste Funde, naechste Schritte.
function Get-B3nSummary {
    param($Findings, $Verdict, $Chain, $Limits)
    $crit = @($Findings | Where-Object { $_.Severity -eq 'Kritisch' })
    $susp = @($Findings | Where-Object { $_.Severity -eq 'Verdaechtig' })
    $level = [string]$Verdict.Recommendation.Level
    $headline = switch ($level) {
        'Neuaufsetzen' { 'Der Rechner ist mit hoher Wahrscheinlichkeit kompromittiert.' }
        'Vertiefte Analyse' { 'Es gibt Hinweise, die eine manuelle Pruefung erfordern. Eine Kompromittierung ist weder bestaetigt noch ausgeschlossen.' }
        default { 'Es wurde kein Hinweis auf Ausfuehrung oder Persistenz gefunden. Die Aussage gilt nur im Rahmen der abgedeckten Quellen.' }
    }
    $sentences = New-Object System.Collections.Generic.List[string]
    $why = @($Verdict.Recommendation.Reasons | Where-Object { $_ } | Select-Object -First 2)
    if ($why.Count) { $sentences.Add('Begruendung: ' + ($why -join ' ')) }
    if ($Verdict.Executed) { $sentences.Add("Ausfuehrung der gemeldeten Datei: $($Verdict.Executed)") }
    $stages = @($Chain.Steps | ForEach-Object { $_.Stage } | Select-Object -Unique)
    if ($crit.Count -or $susp.Count) {
        $sentences.Add("$($crit.Count) kritische und $($susp.Count) verdaechtige Befunde$(if ($stages.Count) { '; betroffene Stufen: ' + ($stages -join ', ') }).")
    }
    if (@($Chain.Groups).Count) { $sentences.Add("$(@($Chain.Groups).Count) zusammenhaengende Befundgruppe(n) erkannt (siehe Angriffsablauf).") }
    if (@($Limits).Count) { $sentences.Add("$(@($Limits).Count) Einschraenkung(en) der Abdeckung beachten (Abschnitt Abdeckung und Grenzen).") }

    $top = @($Findings | Where-Object { $_.Severity -in 'Kritisch', 'Verdaechtig' } | Sort-Object @{ Expression = { if ($_.Severity -eq 'Kritisch') { 0 } else { 1 } } }, @{ Expression = { $_.Score }; Descending = $true } |
            Select-Object -First 5 | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Severity = $_.Severity; Score = $_.Score; Title = $_.Title } })

    $next = New-Object System.Collections.Generic.List[string]
    if ($level -eq 'Neuaufsetzen') {
        $next.Add('Rechner vom Netz trennen (LAN/WLAN) und vom Netz getrennt lassen; nicht weiterarbeiten.')
        $next.Add('Beweise sichern: diesen Bericht, die JSON- und CLIXML-Datei sowie bei Bedarf ein Speicherabbild/Triage (z. B. KAPE) auf ein externes Medium.')
        $next.Add('Kennwoerter, Sitzungen und Tokens aller auf diesem Geraet genutzten Konten (Browser, E-Mail, VPN, Cloud) von einem sauberen Geraet aus aendern.')
        $next.Add('Mit der IOC-Datei (*_iocs.csv) weitere Rechner im Netz auf dieselben Spuren pruefen.')
        $next.Add('Rechner neu aufsetzen. Eine Bereinigung ersetzt das nicht.')
    }
    elseif ($level -eq 'Vertiefte Analyse') {
        $next.Add('Kritische und verdaechtige Befunde manuell verifizieren (Befehlszeilen, Dateien, Zeitpunkte).')
        $next.Add('Netzwerkisolation erwaegen und Triage-Daten sichern, bevor etwas veraendert wird.')
        $next.Add('Mit der IOC-Datei (*_iocs.csv) weitere Rechner pruefen.')
        $next.Add('Bestaetigt sich Schadcode mit Persistenz oder Zugriff auf Zugangsdaten: neu aufsetzen.')
    }
    else {
        $next.Add('Gemeldete Datei in Quarantaene belassen bzw. loeschen und einen vollstaendigen AV-Scan durchfuehren.')
        $next.Add('Benutzer zum Vorfall befragen (Herkunft der Datei, Zeitpunkt).')
    }
    if (@($Findings | Where-Object { $_.Severity -eq 'Kritisch' -and $_.Check -eq 'Process' }).Count) { $next.Insert(0, 'Es laufen noch kritische Prozesse: sofort vom Netz trennen.') }
    [pscustomobject]@{ Level = $level; Headline = $headline; Sentences = $sentences.ToArray(); TopFindings = $top; NextSteps = $next.ToArray() }
}

# Indikatoren (IOC) aus kritischen und verdaechtigen Funden fuer die Suche auf weiteren Rechnern.
# Hashes gueltig signierter Dateien (z. B. echtes python.exe) werden NICHT aufgenommen, sonst traefe die Suche jede Installation.
function Get-B3nIocs {
    param($Findings)
    $rows = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    function Add-B3nIoc {
        param([string]$Type, [string]$Value, $F, [string]$Hint)
        $Value = $Value.Trim().Trim('"')
        if (-not $Value) { return }
        $k = "$Type|$($Value.ToLowerInvariant())"
        if ($seen.ContainsKey($k)) { return }
        $seen[$k] = $true
        $ctx = (@([string]$F.Check, [string]$F.Location, $Hint) | Where-Object { $_ }) -join ' | '
        $rows.Add([pscustomobject][ordered]@{ Typ = $Type; Wert = $Value; Bewertung = [string]$F.Severity; Fund = [string]$F.Id; Titel = [string]$F.Title; Kontext = $ctx })
    }
    $userCls = 'UserWritable', 'Network', 'Other'
    foreach ($f in @($Findings | Where-Object { $_.Severity -in 'Kritisch', 'Verdaechtig' })) {
        $fis = @(@($f.FileInfo) + @($f.ArgFiles) | Where-Object { $_ -and $_.Path })
        if ($f.Sha256 -and -not $fis.Count) { Add-B3nIoc 'SHA256' ([string]$f.Sha256).ToUpperInvariant() $f '' }
        foreach ($fi in $fis) {
            if ($fi.Sha256 -and [string]$fi.SigStatus -ne 'Valid') { Add-B3nIoc 'SHA256' ([string]$fi.Sha256).ToUpperInvariant() $f (Get-B3nLeafName ([string]$fi.Path)) }
            if ((Get-B3nPathClass ([string]$fi.Path)) -in $userCls) {
                Add-B3nIoc 'Pfad' ([string]$fi.Path) $f ''
                Add-B3nIoc 'Dateiname' (Get-B3nLeafName ([string]$fi.Path)) $f ''
            }
        }
        foreach ($u in @($f.Urls | Where-Object { $_ })) {
            $uri = $null
            if (-not [Uri]::TryCreate([string]$u, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -notin 'http', 'https', 'ftp') { continue }
            $h = $uri.DnsSafeHost
            if (-not $h -or $h -in 'localhost', '127.0.0.1', '::1') { continue }
            Add-B3nIoc 'URL' ([string]$u) $f ''
            Add-B3nIoc $(if ($uri.HostNameType -in 'IPv4', 'IPv6') { 'IP' } else { 'Domain' }) $h $f ''
        }
        if ([string]$f.Category -eq 'Persistence' -and $f.Name) { Add-B3nIoc 'Persistenz-Name' ([string]$f.Name) $f ([string]$f.Location) }
    }
    return $rows.ToArray()
}

function Invoke-B3nAnalysis {
    param([Parameter(Mandatory)]$Collection, $Allowlist, [hashtable]$VirusTotal, [hashtable]$Yara,
        [string]$IocDomainFile = (Join-Path $PSScriptRoot '..\config\ioc-domains.txt'),
        [string]$IocDriverFile = (Join-Path $PSScriptRoot '..\config\ioc-drivers.txt'),
        [string]$BaselineFile)
    if (-not $Allowlist) { $Allowlist = [pscustomobject]@{ TrustedPublishers = @(); Entries = @() } }
    $target = $Collection.Target
    $ctx = [pscustomobject]@{
        Target            = $target
        Allowlist         = $Allowlist
        TrustedPublishers = @($Allowlist.TrustedPublishers)
        WindowStart       = $Collection.Meta.WindowStart
        WindowEnd         = $Collection.Meta.WindowEnd
        TargetDirs        = @(@($target.Paths) | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetDirectoryName([string]$_) } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    }
    $findings = @($Collection.Artifacts | Where-Object { $_ })
    # DNS-Cache/Verbindungen werden erst bei einem IOC-Treffer zu Funden.
    $domIoc = Import-B3nIocDomains $IocDomainFile
    if ($domIoc.Count) {
        $findings += @(foreach ($n in @($Collection.NetCache | Where-Object { $_ })) {
                $hit = @($n.Host, $n.Address | Where-Object { $_ } | Where-Object { Find-B3nIocHost $_ $domIoc }) | Select-Object -First 1
                if (-not $hit) { continue }
                $what = @($n.Host, $n.Address | Where-Object { $_ }) -join ' -> '
                New-B3nArtifact -Check 'NetCache' -Category System -Title "$($n.Source): $what" -Name $what -CommandLine $what -Location $n.Source `
                    -Details @{ DestinationHost = $n.Host; DestinationIp = $n.Address }
            })
    }
    Write-B3nLog "Analyse: $($findings.Count) Artefakte werden bewertet"
    foreach ($a in $findings) { Measure-B3nArtifact -Artifact $a -Ctx $ctx }

    # Lokale IOC-Liste (offline): eine SHA256 je Zeile, optional "HASH;Bezeichnung", '#' = Kommentar.
    $ioc = Import-B3nIocHashes (Join-Path $PSScriptRoot '..\config\ioc-hashes.txt')
    if ($ioc.Count) {
        $iocHits = 0
        foreach ($f in $findings) {
            $hs = @(@($f.Sha256) + @(@($f.FileInfo) + @($f.ArgFiles) | Where-Object { $_ } | ForEach-Object { $_.Sha256 }) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToUpperInvariant() } | Select-Object -Unique)
            $hit = @($hs | Where-Object { $ioc.ContainsKey($_) }) | Select-Object -First 1
            if (-not $hit) { continue }
            $iocHits++
            $f.Reasons = @($f.Reasons) + @(New-B3nReason 80 "Hash steht auf der lokalen IOC-Liste$(if ($ioc[$hit]) { " ($($ioc[$hit]))" })")
            $f.Score = [int]$f.Score + 80
            $f.Severity = Get-B3nSeverity $f.Score
        }
        Write-B3nLog "IOC-Abgleich: $($ioc.Count) Hashes geladen, $iocHits Treffer"
    }

    $drvIoc = Import-B3nIocDrivers $IocDriverFile
    if ($drvIoc.Count) {
        $drvHits = 0
        foreach ($f in $findings) {
            $hs = @(@($f.Sha256) + @(@($f.FileInfo) + @($f.ArgFiles) | Where-Object { $_ } | ForEach-Object { $_.Sha256 }) | Where-Object { $_ })
            $hit = @($hs | Where-Object { $drvIoc.ContainsKey(([string]$_).ToUpperInvariant()) }) | Select-Object -First 1
            if (-not $hit) { continue }
            $d = $drvIoc[([string]$hit).ToUpperInvariant()]
            $drvHits++
            $pts = if ($d.Malicious) { 80 } else { 30 }
            $f.Reasons = @($f.Reasons) + @(New-B3nReason $pts "$(if ($d.Malicious) { 'Bekannt schaedlicher Treiber' } else { 'Bekannt angreifbarer Treiber (oft Teil normaler Hardware-Software, kann aber den Virenschutz aushebeln)' }): $($d.Name)")
            $f.Score = [int]$f.Score + $pts
            $f.Severity = Get-B3nSeverity $f.Score
        }
        Write-B3nLog "Treiberliste: $($drvIoc.Count) Hashes geladen, $drvHits Treffer"
    }

    if ($domIoc.Count) {
        $domHits = 0
        foreach ($f in $findings) {
            $key = @(Get-B3nFindingHosts $f | ForEach-Object { Find-B3nIocHost ([string]$_) $domIoc }) | Select-Object -First 1
            if (-not $key) { continue }
            $domHits++
            $f.Reasons = @($f.Reasons) + @(New-B3nReason 80 "Gegenstelle steht auf der lokalen IOC-Liste: $key$(if ($domIoc[$key]) { " ($($domIoc[$key]))" })")
            $f.Score = [int]$f.Score + 80
            $f.Severity = Get-B3nSeverity $f.Score
        }
        Write-B3nLog "IOC-Domains: $($domIoc.Count) Eintraege geladen, $domHits Treffer"
    }

    # YARA nur auf auffaellige Dateien bzw. Dateien in Benutzer-/Fremdpfaden - ein Vollscan waere zu langsam.
    if ($Yara -and $Yara.Exe -and $Yara.Rules) {
        $cand = @{}
        foreach ($f in $findings) {
            foreach ($fi in @(@($f.FileInfo) + @($f.ArgFiles) | Where-Object { $_ -and $_.Exists -and $_.Path })) {
                if ($f.TargetMatch -or $f.Severity -ne 'Info' -or (Get-B3nPathClass $fi.Path) -in 'UserWritable', 'Other', 'Network') {
                    $cand[([string]$fi.Path).ToLowerInvariant()] = [string]$fi.Path
                }
            }
        }
        Write-B3nLog "YARA: $($Yara.Rules.Count) Regeldatei(en), $($cand.Count) Dateien"
        $yHits = Invoke-B3nYaraScan -Exe $Yara.Exe -Rules $Yara.Rules -Paths @($cand.Values)
        foreach ($f in $findings) {
            $rules = @(@(@($f.FileInfo) + @($f.ArgFiles) | Where-Object { $_ -and $_.Path }) | ForEach-Object { $yHits[([string]$_.Path).ToLowerInvariant()] } | Where-Object { $_ } | ForEach-Object { $_ } | Select-Object -Unique)
            if (-not $rules.Count) { continue }
            $f.Reasons = @($f.Reasons) + @(New-B3nReason 60 "YARA-Treffer: $($rules -join ', ')")
            $f.Score = [int]$f.Score + 60
            $f.Severity = Get-B3nSeverity $f.Score
        }
    }

    $vtResults = @{}
    if ($VirusTotal -and $VirusTotal.ApiKey) {
        $hashes = New-Object System.Collections.Generic.List[string]
        foreach ($h in @($target.Sha256)) { if ($h) { $hashes.Add($h) } }
        foreach ($f in @($findings | Where-Object { $_.TargetMatch -or $_.Severity -ne 'Info' } | Sort-Object Score -Descending)) {
            $h = Get-B3nFirst $f.Sha256 $(if ($f.FileInfo) { $f.FileInfo.Sha256 })
            if ($h) { $hashes.Add([string]$h) }
        }
        $vtResults = Invoke-B3nVirusTotalLookup -Hashes $hashes.ToArray() -ApiKey $VirusTotal.ApiKey -Max $VirusTotal.Max -PublicApi ([bool]$VirusTotal.Public)
        foreach ($f in $findings) {
            $h = Get-B3nFirst $f.Sha256 $(if ($f.FileInfo) { $f.FileInfo.Sha256 })
            if (-not $h) { continue }
            $vt = $vtResults[([string]$h).ToUpperInvariant()]
            if (-not $vt -or $vt.Status -ne 'Found') { continue }
            $f.VirusTotal = $vt
            $pts = if ($vt.Malicious -ge 5) { 60 } elseif ($vt.Malicious -ge 1) { 25 } else { 0 }
            if ($pts) {
                $f.Reasons = @($f.Reasons) + @(New-B3nReason $pts "VirusTotal: $($vt.Malicious) Engines melden Schadcode$(if ($vt.Label) { " ($($vt.Label))" })")
                $f.Score = [int]$f.Score + $pts
                $f.Severity = Get-B3nSeverity $f.Score
            }
        }
    }

    $before = $findings.Count
    $findings = @(Merge-B3nDuplicateFindings $findings)
    if ($findings.Count -lt $before) { Write-B3nLog "Analyse: $($before - $findings.Count) gleichartige Funde zusammengefasst" }

    $baselineNote = $null
    if ($BaselineFile) {
        $base = Import-B3nBaseline $BaselineFile
        if ($base.ComputerName -ne [string]$Collection.Meta.ComputerName) { Write-B3nLog "Baseline stammt von einem anderen Rechner ($($base.ComputerName))" WARN }
        $new = 0; $known = 0
        foreach ($f in $findings) {
            if (-not (Test-B3nBaselineState $f)) { continue }
            if (-not $base.Keys.Contains((Get-B3nBaselineKey $f))) {
                if ($f.Score -gt 0) { $new++; $f.Title = "NEU: $($f.Title)" }
                continue
            }
            # Kritisches und Funde zur gemeldeten Datei bleiben: die Baseline kann selbst schon befallen gewesen sein.
            if ($f.Severity -eq 'Kritisch' -or $f.TargetMatch -or $f.Score -le 0) { continue }
            $known++
            $f.Reasons = @($f.Reasons) + @(New-B3nReason (-$f.Score) "Bereits in der Baseline ($($base.File))")
            $f.Score = 0; $f.Severity = 'Info'
        }
        $baselineNote = "Baseline $($base.File) (Rechner $($base.ComputerName)): $new neue Funde mit 'NEU' markiert, $known bekannte abgestuft. War der Rechner beim Erstellen schon befallen, sind unauffaellige Spuren davon jetzt ausgeblendet."
        Write-B3nLog $baselineNote
    }

    $sevRank = @{ Kritisch = 0; Verdaechtig = 1; Info = 2 }
    $ordered = @($findings | Sort-Object @{ Expression = { $sevRank[$_.Severity] } }, @{ Expression = { if ($_.TargetMatch) { 0 } else { 1 } } }, @{ Expression = { $_.Score }; Descending = $true }, @{ Expression = { $_.Time } })
    $i = 0
    foreach ($f in $ordered) { $i++; $f.Id = 'F{0:D4}' -f $i }

    $verdict = Get-B3nVerdict -Findings $ordered -Collection $Collection
    $limits = @(Get-B3nLimitNotes -Collection $Collection) + @($baselineNote | Where-Object { $_ })
    $chain = Get-B3nAttackChain -Findings $ordered
    [pscustomobject]@{
        Findings   = $ordered
        Verdict    = $verdict
        Summary    = Get-B3nSummary -Findings $ordered -Verdict $verdict -Chain $chain -Limits $limits
        Chain      = $chain
        Iocs       = @(Get-B3nIocs -Findings $ordered)
        Timeline   = @(Get-B3nTimeline -Findings $ordered -Meta $Collection.Meta)
        VirusTotal = @($vtResults.Values)
        Limits     = $limits
        Counts     = [pscustomobject]@{
            Kritisch    = @($ordered | Where-Object { $_.Severity -eq 'Kritisch' }).Count
            Verdaechtig = @($ordered | Where-Object { $_.Severity -eq 'Verdaechtig' }).Count
            # Info = schwache Hinweise (Score > 0 oder Zielbezug); Inventar = unauffaellig, nur im JSON.
            Info        = @($ordered | Where-Object { $_.Severity -eq 'Info' -and ($_.Score -gt 0 -or $_.TargetMatch) }).Count
            Inventar    = @($ordered | Where-Object { $_.Severity -eq 'Info' -and $_.Score -le 0 -and -not $_.TargetMatch }).Count
        }
    }
}
