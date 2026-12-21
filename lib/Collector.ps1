<#
    Collector.ps1 - Ablaufsteuerung der Datensammlung (Phase 1).

    Invoke-B3nCollection laeuft auf dem untersuchten Rechner (lokal oder in der WinRM-Session),
    veraendert nichts ausser einem temporaeren Arbeitsordner (Hive-/DB-Kopien), der am Ende geloescht wird,
    und liefert ein Objekt mit Meta, Target, Environment, Users, Artifacts, Coverage, Log.
#>

function Invoke-B3nCollection {
    param([Parameter(Mandatory)][hashtable]$Config)

    $script:B3nCfg = $Config
    $script:B3nArtifacts = New-Object System.Collections.Generic.List[object]
    $script:B3nNetCache = New-Object System.Collections.Generic.List[object]
    $script:B3nCoverage = New-Object System.Collections.Generic.List[object]
    $script:B3nLogLines = New-Object System.Collections.Generic.List[string]
    $script:B3nMounted = New-Object System.Collections.Generic.List[string]
    $script:B3nFileCache = @{}
    $script:B3nPathRoots = $null
    $script:B3nRegBases = $null
    $script:B3nSidCache = @{}
    $started = [DateTime]::UtcNow

    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Administratorrechte erforderlich (Rechner $env:COMPUTERNAME). Bitte PowerShell 'Als Administrator ausfuehren'."
    }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw '64-Bit-PowerShell erforderlich: in 32-Bit-Prozessen leitet Windows Registry- und System32-Zugriffe um (WOW64), Ergebnisse waeren falsch.'
    }

    $script:B3nWorkDir = Join-Path $env:TEMP ('CleanerFish_' + [guid]::NewGuid().ToString('N').Substring(0, 10))
    $null = New-Item -ItemType Directory -Path $script:B3nWorkDir -Force
    Write-B3nLog "Sammlung startet auf $env:COMPUTERNAME (Fenster $($Config.WindowStartUtc.ToString('u')) bis $($Config.WindowEndUtc.ToString('u')))"

    $environment = $null
    try {
        Initialize-B3nTarget
        Initialize-B3nUserHives

        $checks = @(
            # Zuerst der Dateisystem-Sweep: gefundene Kopien der gemeldeten Datei (Hash-Treffer) erweitern den Zielabgleich.
            @{ Area = 'C'; Name = 'Dateisystem-Sweep (Zeitfenster, Hash, ADS, MotW)'; Script = { Get-B3nFileSweep } }
            @{ Area = 'A'; Name = 'Prefetch'; Script = { Get-B3nPrefetch } }
            @{ Area = 'A'; Name = 'Amcache'; Script = { Get-B3nAmcache } }
            @{ Area = 'A'; Name = 'Shimcache (AppCompatCache)'; Script = { Get-B3nShimcache } }
            @{ Area = 'A'; Name = 'UserAssist'; Script = { Get-B3nUserAssist } }
            @{ Area = 'A'; Name = 'BAM/DAM'; Script = { Get-B3nBam } }
            @{ Area = 'A'; Name = 'PCA (Program Compatibility Assistant)'; Script = { Get-B3nPca } }
            @{ Area = 'A'; Name = 'RecentDocs und RunMRU'; Script = { Get-B3nRecentDocs } }
            @{ Area = 'A'; Name = 'LNK-Dateien (Recent)'; Script = { Get-B3nRecentLnk } }
            @{ Area = 'A'; Name = 'Jump Lists'; Script = { Get-B3nJumpLists } }
            @{ Area = 'A'; Name = 'Prozess-Ereignisse (4688, Sysmon)'; Script = { Get-B3nProcessEvents } }
            @{ Area = 'A'; Name = 'PowerShell-Ereignisse (4103/4104/400)'; Script = { Get-B3nPowerShellEvents } }
            @{ Area = 'A'; Name = 'Defender-Ereignisse und -Historie'; Script = { Get-B3nDefenderDetections } }
            @{ Area = 'A'; Name = 'Windows Installer (MSI)'; Script = { Get-B3nMsiEvents } }
            @{ Area = 'A'; Name = 'PowerShell-History und Transkripte'; Script = { Get-B3nPsHistory } }
            @{ Area = 'A'; Name = 'Browser-Download-Historie'; Script = { Get-B3nBrowserDownloads } }
            @{ Area = 'A'; Name = 'SRUM'; Script = { Set-B3nCheckStatus 'Skipped' 'SRUDB.dat ist eine ESE-Datenbank; nativ nicht ausgewertet. Option: SrumECmd (siehe docs/KONZEPT.md).' } }
            @{ Area = 'B'; Name = 'Registry-Autostarts (Run/RunOnce/Policies/Load)'; Script = { Get-B3nRunKeys } }
            @{ Area = 'B'; Name = 'Winlogon, IFEO, AppInit/AppCert'; Script = { Get-B3nWinlogonIfeo } }
            @{ Area = 'B'; Name = 'Active Setup'; Script = { Get-B3nActiveSetup } }
            @{ Area = 'B'; Name = 'Explorer-Shell-Erweiterungen'; Script = { Get-B3nShellExtensions } }
            @{ Area = 'B'; Name = 'COM-Hijacking (HKCU\Software\Classes\CLSID)'; Script = { Get-B3nComHijack } }
            @{ Area = 'B'; Name = 'Netsh-Helper, LSA-Pakete, Print Monitors'; Script = { Get-B3nSensitiveDlls } }
            @{ Area = 'B'; Name = 'Autostart-Ordner'; Script = { Get-B3nStartupFolders } }
            @{ Area = 'B'; Name = 'Geplante Aufgaben (XML + TaskCache)'; Script = { Get-B3nScheduledTasks } }
            @{ Area = 'B'; Name = 'Dienste und Treiber'; Script = { Get-B3nServices } }
            @{ Area = 'B'; Name = 'WMI-Event-Subscriptions'; Script = { Get-B3nWmiPersistence } }
            @{ Area = 'B'; Name = 'Browser-Erweiterungen'; Script = { Get-B3nBrowserExtensions } }
            @{ Area = 'B'; Name = 'GPO-/Logon-Skripte'; Script = { Get-B3nGpoScripts } }
            @{ Area = 'B'; Name = 'BITS-Jobs'; Script = { Get-B3nBitsJobs } }
            @{ Area = 'B'; Name = 'Office-Add-ins und Startordner'; Script = { Get-B3nOfficePersistence } }
            @{ Area = 'C'; Name = 'Prozesse und Netzwerkverbindungen'; Script = { Get-B3nProcesses } }
            @{ Area = 'C'; Name = 'Geladene DLLs aus Benutzerpfaden (Sideloading)'; Script = { Get-B3nLoadedModules } }
            @{ Area = 'C'; Name = 'Benutzer, Gruppen, Log-Loeschung'; Script = { Get-B3nAccountChanges } }
            @{ Area = 'C'; Name = 'Netzwerk-/RDP-Anmeldungen und Fehlversuche (4624/4625)'; Script = { Get-B3nLogonEvents } }
            @{ Area = 'C'; Name = 'Hosts, Proxy, DNS'; Script = { Get-B3nNetworkConfig } }
            @{ Area = 'C'; Name = 'Fernwartung: Verbindungslogs (AnyDesk, TeamViewer)'; Script = { Get-B3nRemoteSessions } }
            @{ Area = 'C'; Name = 'DNS-Cache und Gegenstellen'; Script = { Get-B3nNetCache } }
            @{ Area = 'C'; Name = 'Stammzertifikate'; Script = { Get-B3nRootCertificates } }
            @{ Area = 'C'; Name = 'Ransomware-Vorzeichen'; Script = { Get-B3nRansomTraces } }
            @{ Area = 'C'; Name = 'USB-Speicher'; Script = { Get-B3nUsbDevices } }
            @{ Area = 'C'; Name = 'Gespeicherte Zugangsdaten (nur Webseiten)'; Script = { Get-B3nStoredLogins } }
            @{ Area = 'C'; Name = 'Defender, Firewall, UAC, WDigest'; Script = { Get-B3nSecurityConfig } }
            @{ Area = 'C'; Name = 'Persistenz-Ereignisse (7045/4697/4698/106/5861/BITS)'; Script = { Get-B3nPersistenceEvents } }
        )
        foreach ($c in $checks) { Invoke-B3nCheck -Name $c.Name -Area $c.Area -Script $c.Script }
        $environment = Get-B3nEnvironmentFacts
    }
    finally {
        foreach ($m in @($script:B3nMounted)) { Dismount-B3nHive -Mount $m }
        try { Remove-Item -LiteralPath $script:B3nWorkDir -Recurse -Force -ErrorAction Stop }
        catch { Write-B3nLog "Arbeitsordner konnte nicht geloescht werden: $($script:B3nWorkDir)" 'WARN' }
    }

    Write-B3nLog ("Sammlung beendet: {0} Artefakte" -f $script:B3nArtifacts.Count)
    [pscustomobject]@{
        Meta        = [pscustomobject]@{
            ComputerName = $env:COMPUTERNAME
            CollectedBy  = [Security.Principal.WindowsIdentity]::GetCurrent().Name
            StartedUtc   = $started
            FinishedUtc  = [DateTime]::UtcNow
            ToolVersion  = $script:B3nVersion
            PSVersion    = $PSVersionTable.PSVersion.ToString()
            WindowStart  = $Config.WindowStartUtc
            WindowEnd    = $Config.WindowEndUtc
            AlertTimeUtc = $Config.AlertTimeUtc
            TargetUser   = $Config.TargetUser
        }
        Target      = $script:B3nTarget
        Environment = $environment
        Users       = @($script:B3nUsers | Select-Object Sid, User, ProfilePath, Mode, Note)
        Artifacts   = $script:B3nArtifacts.ToArray()
        NetCache    = $script:B3nNetCache.ToArray()
        Coverage    = $script:B3nCoverage.ToArray()
        Log         = $script:B3nLogLines.ToArray()
    }
}

# ------------------------------------------------------------------------------------------- Ziel

function Initialize-B3nTarget {
    $c = $script:B3nCfg
    $t = [pscustomobject]@{
        InputPath = $c.TargetPath; InputSha256 = $c.TargetSha256; InputName = $c.TargetFileName
        Paths = @(); Names = @(); Sha256 = @(); Sha1 = @(); Info = $null; Copies = @(); Defined = $false
    }
    $script:B3nTarget = $t
    if ($c.TargetPath) {
        $p = [Environment]::ExpandEnvironmentVariables($c.TargetPath)
        $t.Paths += $p.ToLowerInvariant()
        $t.Names += [IO.Path]::GetFileName($p).ToLowerInvariant()
    }
    if ($c.TargetFileName) { $t.Names += $c.TargetFileName.Trim().ToLowerInvariant() }
    if ($c.TargetSha256) { $t.Sha256 += $c.TargetSha256.ToUpperInvariant() }
    if ($c.TargetPath) {
        $t.Info = Get-B3nFileInfo -Path ([Environment]::ExpandEnvironmentVariables($c.TargetPath)) -Full
        if ($t.Info.Exists) {
            if ($t.Info.Sha256 -and $t.Sha256 -notcontains $t.Info.Sha256) { $t.Sha256 += $t.Info.Sha256 }
            if ($t.Info.Sha1) { $t.Sha1 += $t.Info.Sha1 }
            if ($c.TargetSha256 -and $t.Info.Sha256 -and $t.Info.Sha256 -ne $c.TargetSha256.ToUpperInvariant()) {
                Write-B3nLog 'Achtung: SHA256 der Datei am angegebenen Pfad weicht vom angegebenen Hash ab - beide werden gesucht.' 'WARN'
            }
        }
        else { Write-B3nLog 'Gemeldete Datei existiert am angegebenen Pfad nicht (mehr) - Suche erfolgt ueber Name/Hash.' }
    }
    $t.Names = @($t.Names | Where-Object { $_ } | Select-Object -Unique)
    $t.Defined = (($t.Paths.Count + $t.Names.Count + $t.Sha256.Count) -gt 0)
    if (-not $t.Defined) { Write-B3nLog 'Keine gemeldete Datei angegeben - es wird nur allgemein nach Auffaelligkeiten gesucht.' 'WARN' }
}

# Eine gefundene Kopie (gleicher SHA256) wird Teil des Ziels: Name/Pfad/SHA1 fliessen in alle weiteren Abgleiche ein.
function Add-B3nTargetCopy {
    param($FileInfo)
    $t = $script:B3nTarget
    $lp = $FileInfo.Path.ToLowerInvariant()
    if ($t.Paths -contains $lp) { return }
    Write-B3nLog "Kopie der gemeldeten Datei gefunden: $($FileInfo.Path)" 'WARN'
    $t.Paths += $lp
    $t.Copies += $FileInfo.Path
    $n = [IO.Path]::GetFileName($lp)
    if ($t.Names -notcontains $n) { $t.Names += $n }
    if ($FileInfo.Sha1 -and $t.Sha1 -notcontains $FileInfo.Sha1) { $t.Sha1 += $FileInfo.Sha1 }
}

# ------------------------------------------------------------------------------------------- Benutzer-Hives

<#
    Ermittelt alle Profile aus ProfileList. Geladene Hives (angemeldete Benutzer, SYSTEM, Dienste) werden live gelesen,
    nicht geladene Benutzer-Hives (NTUSER.DAT, UsrClass.dat) als Kopie eingehaengt.
#>
function Initialize-B3nUserHives {
    $list = New-Object System.Collections.Generic.List[object]
    $plPath = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $pl = Get-B3nRegKey HKLM $plPath
    $loaded = @((Get-B3nRegBase HKU).GetSubKeyNames())
    $suffix = [guid]::NewGuid().ToString('N').Substring(0, 6)
    $i = 0
    foreach ($sid in @($pl.SubKeys)) {
        $k = Get-B3nRegKey HKLM "$plPath\$sid"
        $profPath = [Environment]::ExpandEnvironmentVariables([string](Get-B3nRegValue $k 'ProfileImagePath'))
        $user = Resolve-B3nSid $sid
        if ($user -eq $sid -and $profPath) { $user = Split-Path -Leaf $profPath }
        $entry = [pscustomobject]@{
            Sid = $sid; User = $user; ProfilePath = $profPath; Root = $null; ClassesRoot = $null; HiveFile = $null; ClassesFile = $null
            Mode = 'None'; Note = ''; IsSystem = ($sid -in 'S-1-5-18', 'S-1-5-19', 'S-1-5-20')
        }
        if ($loaded -contains $sid) {
            $entry.Root = $sid; $entry.Mode = 'Live'
            if ($loaded -contains "$($sid)_Classes") { $entry.ClassesRoot = "$($sid)_Classes" }
        }
        elseif ($profPath -and (Test-Path -LiteralPath $profPath)) {
            $i++
            $nt = Join-Path $profPath 'NTUSER.DAT'
            if (Test-Path -LiteralPath $nt) {
                $m = Mount-B3nHive -File $nt -Name "B3N_U$($i)_$suffix"
                if ($m) { $entry.Root = $m; $entry.Mode = 'Offline'; $entry.HiveFile = $nt } else { $entry.Note = 'NTUSER.DAT nicht ladbar' }
            }
            $uc = Join-Path $profPath 'AppData\Local\Microsoft\Windows\UsrClass.dat'
            if (Test-Path -LiteralPath $uc) {
                $m = Mount-B3nHive -File $uc -Name "B3N_C$($i)_$suffix"
                if ($m) { $entry.ClassesRoot = $m; $entry.ClassesFile = $uc }
            }
        }
        $list.Add($entry)
    }
    $script:B3nUsers = $list
    Write-B3nLog ("Profile: {0} (live {1}, offline {2})" -f $list.Count, @($list | Where-Object Mode -eq 'Live').Count, @($list | Where-Object Mode -eq 'Offline').Count)
}

function Get-B3nUsersWithHive { @($script:B3nUsers | Where-Object { $_.Root }) }
function Get-B3nUserProfiles { @($script:B3nUsers | Where-Object { $_.ProfilePath -and (Test-Path -LiteralPath $_.ProfilePath) }) }

# Remediation-Hinweis fuer einen Registry-Wert/-Schluessel. Offline-Hives werden spaeter am Original geladen.
function New-B3nRegHint {
    param([string]$Type, [string]$Hive, $UserEntry, [switch]$Classes, [string]$SubPath, [string]$ValueName, $Data)
    $root = $null; $file = $null
    if ($Hive -eq 'HKU' -and $UserEntry) {
        if ($Classes) {
            if ($UserEntry.ClassesFile) { $file = $UserEntry.ClassesFile } else { $root = $UserEntry.ClassesRoot }
        }
        else {
            if ($UserEntry.Mode -eq 'Offline') { $file = $UserEntry.HiveFile } else { $root = $UserEntry.Root }
        }
    }
    [pscustomobject]@{ Type = $Type; Hive = $Hive; Root = $root; HiveFile = $file; SubPath = $SubPath; ValueName = $ValueName; Data = $Data }
}

# ------------------------------------------------------------------------------------------- Umgebungsfakten (fuer "Grenzen")

function Get-B3nEnvironmentFacts {
    $os = $null
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { }
    $cs = $null
    try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch { }

    $pp = Get-B3nRegKey HKLM 'SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
    $sysmain = Get-Service -Name SysMain -ErrorAction SilentlyContinue
    $pfCount = @(Get-ChildItem -LiteralPath "$env:SystemRoot\Prefetch" -Filter *.pf -ErrorAction SilentlyContinue).Count

    $audit = Get-B3nRegKey HKLM 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    $sbl = Get-B3nRegKey HKLM 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    $mod = Get-B3nRegKey HKLM 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
    $trn = Get-B3nRegKey HKLM 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'

    $has4688 = $false
    try { $has4688 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688 } -MaxEvents 1 -ErrorAction Stop).Count -gt 0 } catch { }

    $logs = foreach ($ln in 'Security', 'System', 'Application', 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell',
        'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
        'Microsoft-Windows-WMI-Activity/Operational', 'Microsoft-Windows-Bits-Client/Operational') {
        $info = $null
        try { $info = Get-WinEvent -ListLog $ln -ErrorAction Stop } catch { }
        $oldest = $null
        if ($info -and $info.RecordCount -gt 0) {
            try { $oldest = (Get-WinEvent -LogName $ln -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated.ToUniversalTime() } catch { }
        }
        [pscustomobject]@{
            Log          = $ln
            Exists       = [bool]$info
            Enabled      = if ($info) { $info.IsEnabled } else { $false }
            RecordCount  = if ($info) { $info.RecordCount } else { 0 }
            MaxSizeMB    = if ($info) { [Math]::Round($info.MaximumSizeInBytes / 1MB, 1) } else { 0 }
            OldestUtc    = $oldest
            CoversWindow = [bool]($oldest -and $oldest -le $script:B3nCfg.WindowStartUtc)
        }
    }

    [pscustomobject]@{
        OS                     = if ($os) { "$($os.Caption) ($($os.Version), Build $($os.BuildNumber))" } else { $null }
        InstallDateUtc         = if ($os) { ConvertTo-B3nUtc $os.InstallDate } else { $null }
        LastBootUtc            = if ($os) { ConvertTo-B3nUtc $os.LastBootUpTime } else { $null }
        Domain                 = if ($cs) { $cs.Domain } else { $null }
        PartOfDomain           = if ($cs) { $cs.PartOfDomain } else { $null }
        TimeZone               = [TimeZoneInfo]::Local.Id
        IsServer               = if ($os) { $os.ProductType -ne 1 } else { $null }
        EnablePrefetcher       = Get-B3nRegValue $pp 'EnablePrefetcher'
        SysMainStatus          = if ($sysmain) { "$($sysmain.Status)/$($sysmain.StartType)" } else { 'nicht vorhanden' }
        PrefetchFiles          = $pfCount
        Has4688Events          = $has4688
        CmdLineInProcessEvents = ((Get-B3nRegValue $audit 'ProcessCreationIncludeCmdLine_Enabled') -eq 1)
        ScriptBlockLogging     = ((Get-B3nRegValue $sbl 'EnableScriptBlockLogging') -eq 1)
        ModuleLogging          = ((Get-B3nRegValue $mod 'EnableModuleLogging') -eq 1)
        Transcription          = ((Get-B3nRegValue $trn 'EnableTranscripting') -eq 1)
        TranscriptDirectory    = Get-B3nRegValue $trn 'OutputDirectory'
        SysmonInstalled        = [bool](@($logs | Where-Object { $_.Log -eq 'Microsoft-Windows-Sysmon/Operational' -and $_.Exists }).Count)
        Logs                   = @($logs)
    }
}
