<#
    Collect-System.ps1 - Bereich C: weitere Indikatoren.

    Dateisystem-Sweep (Zeitfenster, Hash-Abgleich, ADS, MotW), laufende Prozesse mit Verbindungen,
    Konten-/Gruppenaenderungen, Hosts/Proxy/DNS, Defender/Firewall/UAC/WDigest und Persistenz-Ereignisse.
#>

# Ereignisse lesen, ohne dass ein einzelnes unlesbares Protokoll den ganzen Check abbricht.
function Read-B3nEventSet {
    param([string]$LogName, [int[]]$Id, [switch]$AllTime, [string]$DataXPath)
    $ev = $null
    try { $ev = Get-B3nEvents -LogName $LogName -Id $Id -AllTime:$AllTime -DataXPath $DataXPath }
    catch { Add-B3nCheckNote "$LogName : $($_.Exception.Message)"; return @() }
    if ($null -eq $ev) { Add-B3nCheckNote "$LogName nicht vorhanden oder nicht lesbar"; return @() }
    return @($ev)
}

# ------------------------------------------------------------------------------------------- Dateisystem-Sweep

$script:B3nPeExtensions = @('.exe', '.dll', '.sys', '.scr', '.com', '.ocx', '.cpl', '.drv', '.efi', '.mui', '.node', '.pyd', '.ax', '.acm', '.winmd', '.tlb', '.ime', '.tsp', '.olb', '.fon', '.mun', '.xll', '.wll', '.flt', '.msstyles', '.api', '.bpl', '.plugin', '.vst3')
$script:B3nSweepScriptExtensions = @('.py', '.pyw', '.bat', '.cmd', '.ps1', '.vbs', '.hta')
# shortcut: Entwickler-Abhaengigkeiten (node_modules, site-packages ...) werden nicht durchsucht - Supply-Chain-Malware ist nicht Ziel dieser Triage.
$script:B3nSweepSkipDirs = @('cache', 'code cache', 'gpucache', 'cache_data', 'cachestorage', 'scriptcache', 'grshadercache', 'shadercache', 'dawncache', 'dawngraphitecache', 'dawnwebgpucache', 'definition updates', 'winsxs',
    'node_modules', '.git', '__pycache__', 'site-packages')
# Doppelte Endungen in Browser-Erweiterungen (Chrome-ID: 32 Zeichen a-p) sind Build-Artefakte (chunk.zip.js), keine Tarnung.
$script:B3nDoubleExtBenignPath = '(?i)\\extensions\\[a-p]{32}\\|\\Microsoft\\Windows\\Recent\\[^\\]+\.lnk$'
$script:B3nArchiveExtensions = @('.zip', '.7z', '.rar', '.cab')
$script:B3nDoubleExtRegex = '(?i)\.(pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|bmp|zip|rar|7z|mp3|mp4|avi|mov|wav|html?)[\s_]*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|ps1|msi|cpl|jar)$'

function Test-B3nMzHeader {
    param([string]$Path)
    try {
        $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { return ($fs.ReadByte() -eq 0x4D -and $fs.ReadByte() -eq 0x5A) } finally { $fs.Dispose() }
    }
    catch { return $false }
}

# DLL-Sideloading: unsignierte DLL im Benutzer-/Fremdpfad neben gueltig signierter EXE. Traegt die DLL zudem den Namen
# einer System32-DLL (version.dll, winmm.dll ...), laedt die EXE mit hoher Wahrscheinlichkeit die fremde Kopie.
function Get-B3nSideloadFlag {
    param($Info, [string]$SystemDir = "$env:SystemRoot\System32")
    if (-not $Info -or -not $Info.IsPE -or [IO.Path]::GetExtension([string]$Info.Path) -ne '.dll' -or $Info.SigStatus -eq 'Valid') { return $null }
    if ((Get-B3nPathClass $Info.Path) -notin 'UserWritable', 'Other') { return $null }
    $dir = [IO.Path]::GetDirectoryName([string]$Info.Path)
    $signedExe = @(Get-ChildItem -LiteralPath $dir -Filter *.exe -File -ErrorAction SilentlyContinue | Select-Object -First 3 |
        Where-Object { (Get-B3nFileInfo $_.FullName).SigStatus -eq 'Valid' }).Count
    if (-not $signedExe) { return $null }
    if (Test-Path -LiteralPath (Join-Path $SystemDir ([IO.Path]::GetFileName([string]$Info.Path)))) { 'DllSideloadSystemName' } else { 'DllNextToSignedExe' }
}

function Get-B3nFileSweep {
    $cfg = $script:B3nCfg
    $t = $script:B3nTarget

    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($u in Get-B3nUserProfiles) {
        if ($u.IsSystem) { continue }
        foreach ($sub in 'AppData\Roaming', 'AppData\Local', 'Downloads') { $roots.Add((Join-Path $u.ProfilePath $sub)) }
    }
    $roots.Add($env:ProgramData)
    $roots.Add((Get-B3nFirst $env:PUBLIC "$env:SystemDrive\Users\Public"))
    $roots.Add("$env:SystemRoot\Temp")
    $roots.Add("$env:SystemRoot\System32\config\systemprofile\AppData")
    if ($t.InputPath) {
        $dir = Split-Path -Parent ([Environment]::ExpandEnvironmentVariables($t.InputPath))
        if ($dir -and ([IO.Directory]::Exists($dir))) { $roots.Add($dir) }
    }
    $targetSizes = @(); if ($t.Info -and $t.Info.Exists) { $targetSizes = @($t.Info.Size) }

    $stack = New-Object System.Collections.Generic.Stack[IO.DirectoryInfo]
    foreach ($r in $roots) { if ($r -and ([IO.Directory]::Exists($r))) { $stack.Push((New-Object IO.DirectoryInfo $r)) } }
    $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $candidates = New-Object System.Collections.Generic.List[object]
    $entries = 0; $dirErrors = 0; $overflow = 0; $noise = 0
    $maxEntries = [long]$cfg.FileSweepMaxEntries; $maxFiles = [int]$cfg.FileSweepMaxFiles

    while ($stack.Count -gt 0 -and $entries -lt $maxEntries) {
        $dirInfo = $stack.Pop()
        if (-not $visited.Add($dirInfo.FullName.TrimEnd('\'))) { continue }
        try {
            foreach ($e in $dirInfo.EnumerateFileSystemInfos()) {
                $entries++
                if ($entries -ge $maxEntries) { break }
                if ($e -is [IO.DirectoryInfo]) {
                    # Junctions/Symlinks (z. B. "Application Data") fuehren sonst zu Schleifen und Doppelzaehlung.
                    if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                    if ($script:B3nSweepSkipDirs -contains $e.Name.ToLowerInvariant()) { continue }
                    $stack.Push($e)
                    continue
                }
                $inWin = (Test-B3nInWindow $e.CreationTimeUtc) -or (Test-B3nInWindow $e.LastWriteTimeUtc)
                $nameHit = Test-B3nTargetName $e.Name
                $sizeHit = $targetSizes -contains $e.Length
                if (-not ($inWin -or $nameHit -or $sizeHit)) { continue }

                $reasons = @()
                if ($nameHit) { $reasons += 'Name wie gemeldete Datei' }
                if ($sizeHit -and -not $nameHit) {
                    $quick = Get-B3nFileInfo $e.FullName
                    if ($quick -and $quick.Sha256 -and $t.Sha256 -contains $quick.Sha256) { $reasons += 'Hash wie gemeldete Datei' }
                }
                if ($inWin) {
                    if ($e.Name -match $script:B3nDoubleExtRegex -and $e.FullName -notmatch $script:B3nDoubleExtBenignPath) { $reasons += 'Doppelte Dateiendung' }
                    # Inhaltspruefungen (MZ, ADS) kosten je Datei einen Zugriff: nur in Eintritts-/Ablageorten. Sonst nur Programmdateien nach Endung.
                    if (Get-B3nDropZone $e.FullName) {
                        if (Test-B3nInterestingExtension $e.Name) { $reasons += 'Ausfuehrbarer/skriptfaehiger Dateityp im Zeitfenster' }
                        elseif ($e.Length -ge 64 -and (Test-B3nMzHeader $e.FullName)) { $reasons += 'PE-Datei (MZ) im Zeitfenster' }
                        if (@(Get-B3nStreams -Path $e.FullName -Info $null).Count) { $reasons += 'Alternate Data Stream' }
                    }
                    elseif ($script:B3nPeExtensions -contains $e.Extension.ToLowerInvariant()) { $reasons += 'Programmdatei im Zeitfenster' }
                    # Skript-Loader verstecken sich gern in AppData\Local\Microsoft\Windows\... (KT14WKS03: wp.py). .js bewusst nicht: VS Code/Teams erzeugen davon tausende.
                    elseif ($script:B3nSweepScriptExtensions -contains $e.Extension.ToLowerInvariant() -and $e.FullName -match '(?i)^[a-z]:\\Users\\') { $reasons += 'Skript im Zeitfenster im Benutzerprofil' }
                }
                if (-not $reasons.Count) { if ($inWin) { $noise++ }; continue }
                if ($candidates.Count -ge $maxFiles -and -not ($nameHit -or $sizeHit)) { $overflow++; continue }
                $candidates.Add(@{ Path = $e.FullName; Reasons = $reasons; Created = $e.CreationTimeUtc; Modified = $e.LastWriteTimeUtc })
            }
        }
        catch { $dirErrors++ }
    }

    if ($entries -ge $maxEntries) { Set-B3nCheckStatus 'Partial' "Obergrenze von $maxEntries Verzeichniseintraegen erreicht - Sweep unvollstaendig" }
    if ($overflow) { Set-B3nCheckStatus 'Partial' "$overflow weitere auffaellige Dateien wegen Obergrenze ($maxFiles) nicht ausgewertet" }
    if ($dirErrors) { Add-B3nCheckNote "$dirErrors Verzeichnisse nicht (vollstaendig) lesbar" }
    Add-B3nCheckNote "$entries Eintraege geprueft, $($candidates.Count) auffaellig, $noise unauffaellige Dateiaenderungen im Zeitfenster ignoriert"

    $inputPath = if ($t.InputPath) { [Environment]::ExpandEnvironmentVariables($t.InputPath).ToLowerInvariant() } else { $null }
    $dropped = 0
    foreach ($c in $candidates) {
        # Programmdateien ausserhalb der Ablageorte: erst Signatur pruefen, die teure Vollanalyse (ACL, ADS) nur fuer unsignierte.
        if ((@($c.Reasons) -join '|') -eq 'Programmdatei im Zeitfenster') {
            $quick = Get-B3nFileInfo -Path $c.Path
            if ($quick -and $quick.SigStatus -eq 'Valid' -and -not ($quick.Sha256 -and $t.Sha256 -contains $quick.Sha256)) { $dropped++; continue }
        }
        $info = Get-B3nFileInfo -Path $c.Path -Full
        if (-not $info -or -not $info.Exists) { continue }
        $ext = [IO.Path]::GetExtension($c.Path).ToLowerInvariant()
        $flags = @()
        $isTarget = $false
        if ($info.Sha256 -and $t.Sha256 -contains $info.Sha256) {
            $isTarget = $true
            if ($c.Path.ToLowerInvariant() -ne $inputPath) { $flags += 'TargetHashCopy'; Add-B3nTargetCopy $info }
        }
        if ($info.IsPE -and $script:B3nPeExtensions -notcontains $ext) { $flags += $(if ($ext -eq '.tmp') { 'PeTempFile' } else { 'ExtensionMismatchPE' }) }
        if ([IO.Path]::GetFileName($c.Path) -match $script:B3nDoubleExtRegex -and $c.Path -notmatch $script:B3nDoubleExtBenignPath) { $flags += 'DoubleExtension' }
        if ($info.Hidden -and ($info.IsPE -or (Test-B3nInterestingExtension $c.Path))) { $flags += 'HiddenFile' }
        $sl = Get-B3nSideloadFlag $info; if ($sl) { $flags += $sl }
        if (@($info.Streams).Count) { $flags += 'AdsNonStandard' }
        if (@($info.Streams | Where-Object { $_.IsPE }).Count) { $flags += 'AdsExecutable' }
        $isTarget = $isTarget -or (Test-B3nTargetName ([IO.Path]::GetFileName($c.Path)))
        # Ohne eigenes Merkmal und Zielbezug nur nicht gueltig signierten Code melden; signierte Updates/Installationen sind Alltag.
        if (-not $flags.Count -and -not $isTarget) {
            $code = $info.IsPE -or ((Test-B3nInterestingExtension $c.Path) -and $script:B3nArchiveExtensions -notcontains $ext)
            if (-not $code -or $info.SigStatus -eq 'Valid') { $dropped++; continue }
        }
        if ($info.ZoneId -ge 3) { $flags += 'MarkOfTheWeb' }
        New-B3nArtifact -Check 'FileSweep' -Category FileSystem -Title "Datei: $([IO.Path]::GetFileName($c.Path))" -Name ([IO.Path]::GetFileName($c.Path)) `
            -Time $c.Created -TimeKind 'Datei angelegt (Dateisystem)' -ExtraTimes @(New-B3nTime $c.Modified 'Datei geaendert') `
            -User $info.Owner -Path $c.Path -Location (Split-Path -Parent $c.Path) -Flags $flags -FileInfo $info -Sha256 $info.Sha256 `
            -Urls @($info.HostUrl, $info.ReferrerUrl) -ExecEvidence $(if ($isTarget) { 'Weak' } else { '' }) `
            -Details @{ Grund = $c.Reasons; Streams = @($info.Streams | ForEach-Object { "$($_.Name) ($($_.Length) Bytes$(if ($_.IsPE) { ', PE' }))" }); ZoneId = $info.ZoneId } `
            -Remediation ([pscustomobject]@{ Type = 'FileQuarantine'; Path = $c.Path })
    }
    if ($dropped) { Add-B3nCheckNote "$dropped gueltig signierte bzw. unauffaellige Dateien nicht gemeldet" }
}

# ------------------------------------------------------------------------------------------- Prozesse

function Get-B3nProcesses {
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    $byPid = @{}
    foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }

    $conns = @{}
    try {
        # Nicht per -State filtern: fehlt ein Zustand (z. B. kein SynSent), wirft das Cmdlet und alle Verbindungen gingen verloren.
        foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { [string]$_.State -in 'Established', 'SynSent' })) {
            if ($c.RemoteAddress -match '^(127\.|0\.0\.0\.0$|::1$|::$)') { continue }
            $owner = [int]$c.OwningProcess
            if (-not $conns.ContainsKey($owner)) { $conns[$owner] = New-Object System.Collections.Generic.List[string] }
            $conns[$owner].Add("$($c.RemoteAddress):$($c.RemotePort) ($($c.State))")
        }
    }
    catch { Add-B3nCheckNote "Get-NetTCPConnection: $($_.Exception.Message)" }

    foreach ($p in $procs) {
        $img = $p.ExecutablePath
        if (-not $img) { continue }   # Leerlauf/System/geschuetzte Prozesse ohne lesbaren Pfad
        $parent = $byPid[[int]$p.ParentProcessId]
        # PID-Wiederverwendung: ein "Elternprozess", der nach dem Kind gestartet wurde, ist nicht der echte Elternprozess.
        $parentValid = $parent -and $parent.CreationDate -and $p.CreationDate -and $parent.CreationDate -le $p.CreationDate
        $parentPath = if ($parentValid) { Get-B3nFirst $parent.ExecutablePath $parent.Name } else { $null }
        $info = Get-B3nFileInfo $img
        # Programmdatei geloescht, Prozess laeuft weiter: typisch fuer Malware, die sich nach dem Start selbst entfernt.
        $imageGone = $info -and -not $info.Exists -and -not $info.Error
        $keep = $imageGone -or (Test-B3nKeepProcess $img $p.CommandLine $parentPath) -or
            ($info -and $info.Exists -and $info.SigStatus -and $info.SigStatus -notin 'Valid', 'NotChecked')
        if (-not $keep) { continue }

        $user = $null
        try {
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
            if ($o.ReturnValue -eq 0) { $user = "$($o.Domain)\$($o.User)" }
        }
        catch { }
        $flags = @('RunningProcess')
        if ((Test-B3nOfficeParent $parentPath) -and (Test-B3nLolbin $img)) { $flags += 'OfficeChildProcess' }
        $c = $conns[[int]$p.ProcessId]
        if ($c) { $flags += 'NetworkConnection' }
        if (-not $parentValid) { $flags += 'ParentExited' }
        if ($imageGone) { $flags += 'ProcessImageDeleted' }
        $r = Resolve-B3nCommand $p.CommandLine
        New-B3nArtifact -Check 'Process' -Category Execution -ExecEvidence Strong `
            -Title "Laufender Prozess: $($p.Name) (PID $($p.ProcessId))" -Name $p.Name -Time $p.CreationDate -TimeKind 'Prozess gestartet' `
            -User $user -Path $img -CommandLine $p.CommandLine -Location "PID $($p.ProcessId)" -Flags $flags `
            -FileInfo $info -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
            -Details @{ ProcessId = $p.ProcessId; ParentProcessId = $p.ParentProcessId; Parent = $parentPath
                ParentCommandLine = $(if ($parentValid) { $parent.CommandLine }); Connections = $(if ($c) { $c.ToArray() } else { @() }) } `
            -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Prozess beenden (nach Sicherung von Speicherabbild/Datei): Stop-Process -Id $($p.ProcessId) -Force" })
    }
}

# Geladene DLLs aus Benutzer-/Fremdpfaden, die nicht gueltig signiert sind (Sideloading in laufende Prozesse).
# Nur Pfadklasse UserWritable/Other wird signaturgeprueft - System-/Programme-DLLs kosten sonst Minuten.
function Get-B3nLoadedModules {
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $denied = 0
    foreach ($p in Get-Process) {
        $mods = try { @($p.Modules) } catch { $denied++; @() }
        foreach ($m in $mods) {
            $path = [string]$m.FileName
            if (-not $path -or [IO.Path]::GetExtension($path) -ne '.dll' -or -not $seen.Add($path)) { continue }
            if ((Get-B3nPathClass $path) -notin 'UserWritable', 'Other') { continue }
            $info = Get-B3nFileInfo $path
            if (-not $info -or -not $info.Exists -or $info.SigStatus -eq 'Valid') { continue }
            # Apps im Profil (Electron, Plugins) laden massenhaft eigene unsignierte DLLs - nur melden, wenn es nach
            # Sideloading aussieht oder ein Prozess aus Windows/Programme eine unsignierte DLL aus dem Benutzerpfad laedt.
            $flag = Get-B3nSideloadFlag $info
            if (-not $flag) {
                $procPath = try { $p.Path } catch { $null }
                if ($procPath -and (Get-B3nPathClass $procPath) -notin 'UserWritable', 'Other', 'Network') { $flag = 'UnsignedModuleUserPath' } else { continue }
            }
            New-B3nArtifact -Check 'LoadedModule' -Category Execution -ExecEvidence Strong `
                -Title "Geladene DLL: $([IO.Path]::GetFileName($path)) in $($p.ProcessName) (PID $($p.Id))" -Name ([IO.Path]::GetFileName($path)) `
                -Time $info.CreatedUtc -TimeKind 'DLL-Datei angelegt' -Path $path -Location "PID $($p.Id)" -FileInfo $info -Sha256 $info.Sha256 `
                -Flags $flag `
                -Details @{ ProcessId = $p.Id; Process = $p.ProcessName; ProcessPath = $(try { $p.Path } catch { $null }) } `
                -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Prozess $($p.Id) beenden, danach DLL sichern/quarantaenisieren" })
        }
    }
    if ($denied) { Add-B3nCheckNote "$denied Prozesse ohne Zugriff auf die Modulliste (ohne Admin bzw. geschuetzte Prozesse)" }
}

# ------------------------------------------------------------------------------------------- Konten und Gruppen

function Get-B3nAccountChanges {
    $adminSid = 'S-1-5-32-544'
    try {
        foreach ($u in Get-LocalUser -ErrorAction Stop) {
            if (-not $u.Enabled) { continue }
            $flags = @('LocalUser')
            if (Test-B3nInWindow (ConvertTo-B3nUtc $u.PasswordLastSet)) { $flags += 'LocalUserNewInWindow' }
            if ($u.Name.EndsWith('$')) { $flags += 'LocalUserDollar' }
            New-B3nArtifact -Check 'LocalUser' -Category System -Title "Aktives lokales Konto: $($u.Name)" -Name $u.Name `
                -Time $u.PasswordLastSet -TimeKind 'Kennwort zuletzt gesetzt' -ExtraTimes @(New-B3nTime $u.LastLogon 'Letzte Anmeldung') `
                -User $u.Name -Location 'Lokale Benutzer' -Flags $flags -Details @{ Sid = [string]$u.SID; Description = $u.Description }
        }
    }
    catch { Add-B3nCheckNote "Get-LocalUser: $($_.Exception.Message) (z. B. Domaenencontroller)" }

    $members = @()
    try { $members = @(Get-LocalGroupMember -SID $adminSid -ErrorAction Stop | ForEach-Object { "$($_.Name) ($($_.ObjectClass), $($_.PrincipalSource))" }) }
    catch {
        # Bekannter Fehler bei verwaisten SIDs / Azure-AD-Mitgliedern: Fallback ueber ADSI (WinNT-Provider).
        try {
            $groupName = ((New-Object Security.Principal.SecurityIdentifier $adminSid).Translate([Security.Principal.NTAccount]).Value -split '\\')[-1]
            $grp = [ADSI]"WinNT://./$groupName,group"
            $members = @($grp.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null) -replace '^WinNT://', '' })
        }
        catch { Add-B3nCheckNote "Administratoren-Gruppe nicht lesbar: $($_.Exception.Message)" }
    }
    foreach ($m in $members) {
        New-B3nArtifact -Check 'LocalAdmins' -Category System -Title "Mitglied der lokalen Administratoren: $m" -Name $m -User $m -Location 'Lokale Gruppe Administratoren' -Flags 'LocalAdminMember'
    }

    foreach ($e in Read-B3nEventSet -LogName 'Security' -Id 4720, 4722, 4726, 4728, 4732, 4756) {
        $x = ConvertFrom-B3nEvent $e
        $d = $x.Data
        $actor = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"
        if ($x.Id -in 4720, 4722, 4726) {
            $what = @{ 4720 = 'Benutzerkonto angelegt'; 4722 = 'Benutzerkonto aktiviert'; 4726 = 'Benutzerkonto geloescht' }[[int]$x.Id]
            $flag = @{ 4720 = 'NewLocalUser'; 4722 = 'UserEnabled'; 4726 = 'UserDeleted' }[[int]$x.Id]
            New-B3nArtifact -Check "Event$($x.Id)" -Category System -Title "$($what): $($d['TargetDomainName'])\$($d['TargetUserName'])" -Name $d['TargetUserName'] `
                -Time $x.TimeUtc -TimeKind $what -User $actor -Location "Security/$($x.Id)" -Flags $flag -Details @{ TargetSid = $d['TargetSid']; Durch = $actor }
        }
        else {
            $groupSid = [string]$d['TargetSid']
            $isAdmin = $groupSid -eq $adminSid -or $groupSid -match '-(512|518|519)$'
            $member = Get-B3nFirst $d['MemberName'] (Resolve-B3nSid $d['MemberSid'])
            New-B3nArtifact -Check "Event$($x.Id)" -Category System -Title "Gruppenmitglied hinzugefuegt: $member -> $($d['TargetDomainName'])\$($d['TargetUserName'])" `
                -Name $member -Time $x.TimeUtc -TimeKind 'Gruppenmitglied hinzugefuegt' -User $actor -Location "Security/$($x.Id)" `
                -Flags $(if ($isAdmin) { 'AdminGroupAdd' } else { 'GroupAdd' }) -Details @{ Group = $d['TargetUserName']; GroupSid = $groupSid; MemberSid = $d['MemberSid']; Durch = $actor }
        }
    }

    # Protokoll-Loeschungen sind selten und unabhaengig vom Zeitfenster relevant (Anti-Forensik).
    foreach ($spec in @(@{ Log = 'Security'; Id = 1102 }, @{ Log = 'System'; Id = 104 })) {
        foreach ($e in Read-B3nEventSet -LogName $spec.Log -Id $spec.Id -AllTime) {
            $x = ConvertFrom-B3nEvent $e
            if ($x.Provider -notlike '*Eventlog*') { continue }
            $subject = "$($x.Data['SubjectDomainName'])\$($x.Data['SubjectUserName'])".Trim('\')
            $user = Get-B3nFirst $subject (Resolve-B3nSid $x.UserSid)
            $cleared = Get-B3nFirst $x.Data['Channel'] $spec.Log
            # Nur sicherheitsrelevante Protokolle zaehlen als Anti-Forensik; geloeschte Anwendungsprotokolle (z. B. DATEV-RZ) nicht.
            $flag = if ($cleared -match '(?i)^(Security|System|Windows PowerShell|Microsoft-Windows-PowerShell/Operational|Microsoft-Windows-Sysmon/Operational|Microsoft-Windows-Windows Defender/Operational)$') { 'LogCleared' } else { 'LogClearedApp' }
            New-B3nArtifact -Check "Event$($spec.Id)" -Category System -Title "Ereignisprotokoll geloescht: $cleared" -Name $cleared `
                -Time $x.TimeUtc -TimeKind 'Protokoll geloescht' -User $user -Location "$($spec.Log)/$($spec.Id)" -Flags $flag
        }
    }
}

# ------------------------------------------------------------------------------------------- Anmeldungen (4624/4625)

$script:B3nBruteForceMin = 10   # Fehlversuche je Quelladresse, ab denen von Brute Force/Password Spraying ausgegangen wird

# Oeffentliche Adresse = weder privat, Loopback, Link-Local noch CGNAT (100.64/10, z. B. Tailscale).
function Test-B3nPublicIp {
    param([string]$Ip)
    $a = $null
    if (-not [Net.IPAddress]::TryParse(([string]$Ip).Trim(), [ref]$a)) { return $false }
    if ($a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }
    $b = $a.GetAddressBytes()
    if ($a.AddressFamily -eq 'InterNetwork') {
        return -not ($b[0] -in 0, 10, 127 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or
            ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or $b[0] -ge 224)
    }
    return -not ([Net.IPAddress]::IsLoopback($a) -or $a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or ($b[0] -band 0xFE) -eq 0xFC -or $a.IsIPv6Multicast -or $a.Equals([Net.IPAddress]::IPv6None))
}

function Get-B3nLogonEvents {
    # Nur Netzwerk- (3) und RDP-Anmeldungen (10); lokale, Dienst- und Entsperr-Anmeldungen sind fuer "Wie kam der Angreifer rein?" Rauschen.
    $records = foreach ($e in Read-B3nEventSet -LogName 'Security' -Id 4624, 4625 -DataXPath "Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10'") { ConvertFrom-B3nEvent $e }
    ConvertTo-B3nLogonArtifacts -Records @($records) -ComputerName $env:COMPUTERNAME
}

# Fasst Anmeldungen je Konto/Quelle/Typ und Fehlversuche je Quelle zusammen (ein Fund statt Tausender Ereignisse).
function ConvertTo-B3nLogonArtifacts {
    param([object[]]$Records, [string]$ComputerName)
    $ok = @{}; $fail = @{}
    foreach ($x in $Records) {
        if (-not $x) { continue }
        $d = $x.Data
        $ip = ([string]$d['IpAddress']).Trim()
        $user = [string]$d['TargetUserName']
        $type = [int]$d['LogonType']
        $localAcct = [bool]$ComputerName -and [string]$d['TargetDomainName'] -eq $ComputerName
        # RDP von Loopback (Tunnel: ngrok, ssh -R) und lokale Konten mit $ (Tarnung) bleiben; nur Netzwerk-Rauschen faellt weg.
        if ($ip -in '', '-' -or $user -eq 'ANONYMOUS LOGON') { continue }
        if ($type -eq 3 -and ($ip -in '127.0.0.1', '::1' -or ($user.EndsWith('$') -and -not $localAcct))) { continue }
        $acct = "$($d['TargetDomainName'])\$user".TrimStart('\')
        $key = if ($x.Id -eq 4625) { $ip } else { "$acct|$ip|$type" }
        $set = if ($x.Id -eq 4625) { $fail } else { $ok }
        if (-not $set.ContainsKey($key)) {
            $set[$key] = @{ Ip = $ip; Acct = $acct; Domain = [string]$d['TargetDomainName']; Type = $type; Count = 0; First = $x.TimeUtc; Last = $x.TimeUtc
                Users = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); Auth = [string]$d['AuthenticationPackageName']; Ws = [string]$d['WorkstationName'] }
        }
        $s = $set[$key]
        $s.Count++
        if ($x.TimeUtc -lt $s.First) { $s.First = $x.TimeUtc }
        if ($x.TimeUtc -gt $s.Last) { $s.Last = $x.TimeUtc }
        $null = $s.Users.Add($acct)
    }

    foreach ($s in $fail.Values) {
        if ($s.Count -lt $script:B3nBruteForceMin) { continue }
        $flags = @('LogonBruteForce')
        if (Test-B3nPublicIp $s.Ip) { $flags += 'FailedLogonsFromPublicIp' }
        $users = @($s.Users | Sort-Object | Select-Object -First 10)
        New-B3nArtifact -Check 'Event4625' -Category System -Title "Fehlgeschlagene Anmeldungen von $($s.Ip): $($s.Count)x ($(@($s.Users).Count) Konto/Konten)" -Name $s.Ip `
            -Time $s.Last -TimeKind 'Letzter Fehlversuch' -ExtraTimes @(New-B3nTime $s.First 'Erster Fehlversuch') -Location 'Security/4625' -Flags $flags `
            -Details @{ Quelle = $s.Ip; Fehlversuche = $s.Count; Konten = ($users -join ', '); Arbeitsstation = $s.Ws }
    }
    foreach ($s in $ok.Values) {
        $flags = @()
        $kind = if ($s.Type -eq 10) { 'RDP-Anmeldung' } else { 'Netzwerk-Anmeldung' }
        if ($s.Type -eq 10) { $flags += 'RdpLogon' } else { $flags += 'NetworkLogon' }
        if (Test-B3nPublicIp $s.Ip) { $flags += 'LogonFromPublicIp' }
        if ($s.Type -eq 10 -and $s.Ip -in '127.0.0.1', '::1') { $flags += 'RdpLogonViaLoopback' }
        if ($s.Acct.EndsWith('$') -and $ComputerName -and $s.Domain -eq $ComputerName) { $flags += 'LocalUserDollar' }
        # Lokales Konto per Netzwerk (NTLM) ist typisch fuer Lateral Movement mit gestohlenem Hash.
        if ($s.Type -eq 3 -and $ComputerName -and $s.Domain -eq $ComputerName) { $flags += 'NetworkLogonLocalAccount' }
        $bf = $fail[$s.Ip]
        if ($bf -and $bf.Count -ge $script:B3nBruteForceMin -and $s.Last -ge $bf.First) { $flags += 'LogonAfterBruteForce' }
        New-B3nArtifact -Check 'Event4624' -Category System -Title "$($kind): $($s.Acct) von $($s.Ip) ($($s.Count)x)" -Name $s.Acct `
            -Time $s.Last -TimeKind "Letzte $kind" -ExtraTimes @(New-B3nTime $s.First "Erste $kind") -User $s.Acct -Location 'Security/4624' -Flags $flags `
            -Details @{ Quelle = $s.Ip; Anmeldetyp = $s.Type; Anzahl = $s.Count; Authentifizierung = $s.Auth; Arbeitsstation = $s.Ws }
    }
}

# ------------------------------------------------------------------------------------------- Fernwartung (Verbindungslogs)

# AnyDesk connection_trace.txt: "Incoming|Outgoing  2026-12-01, 10:23  User|Passwd|Token|REJECTED  123456789 ..." (UTC)
# TeamViewer Connections_incoming.txt: Tab-getrennt ID, Name, Beginn (dd-MM-yyyy HH:mm:ss, UTC), Ende, ...
function ConvertFrom-B3nRemoteLogLine {
    param([string]$Line, [ValidateSet('AnyDesk', 'TeamViewer')][string]$Tool)
    $utc = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $t = [datetime]::MinValue
    if ($Tool -eq 'AnyDesk') {
        if ($Line -notmatch '^\s*(Incoming|Outgoing)\s+(\d{4}-\d{2}-\d{2}), (\d{2}:\d{2})\s+(\S+)\s+(\S+)') { return }
        $m = $Matches
        if (-not [datetime]::TryParseExact("$($m[2]) $($m[3])", 'yyyy-MM-dd HH:mm', $inv, $utc, [ref]$t)) { return }
        [pscustomobject]@{ TimeUtc = $t; RemoteId = $m[5]; RemoteName = ''; Rejected = ($m[4] -eq 'REJECTED'); Outgoing = ($m[1] -eq 'Outgoing') }
    }
    else {
        $f = @($Line -split "`t")
        if ($f.Count -lt 3 -or $f[0].Trim() -notmatch '^\d+$') { return }
        if (-not [datetime]::TryParseExact($f[2].Trim(), 'dd-MM-yyyy HH:mm:ss', $inv, $utc, [ref]$t)) { return }
        [pscustomobject]@{ TimeUtc = $t; RemoteId = $f[0].Trim(); RemoteName = $f[1].Trim(); Rejected = $false; Outgoing = $false }
    }
}

function Get-B3nRemoteSessions {
    $logs = @(@{ Tool = 'AnyDesk'; Path = "$env:ProgramData\AnyDesk\connection_trace.txt" })
    foreach ($u in Get-B3nUserProfiles) { $logs += @{ Tool = 'AnyDesk'; Path = (Join-Path $u.ProfilePath 'AppData\Roaming\AnyDesk\connection_trace.txt') } }
    foreach ($base in $env:ProgramFiles, ${env:ProgramFiles(x86)}) { if ($base) { $logs += @{ Tool = 'TeamViewer'; Path = (Join-Path $base 'TeamViewer\Connections_incoming.txt') } } }
    foreach ($log in $logs) {
        if (-not [IO.File]::Exists($log.Path)) { continue }
        try { $bytes = Read-B3nFileBytes -Path $log.Path }
        catch { Add-B3nCheckNote "$($log.Path): $($_.Exception.Message)" -Partial; continue }
        $enc = if ($bytes.Length -ge 2 -and ($bytes[1] -eq 0 -or ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE))) { [Text.Encoding]::Unicode } else { [Text.Encoding]::UTF8 }
        $unread = 0
        foreach ($line in ($enc.GetString($bytes).TrimStart([char]0xFEFF) -split "`r?`n")) {
            if (-not $line.Trim()) { continue }
            $s = ConvertFrom-B3nRemoteLogLine -Line $line -Tool $log.Tool
            if (-not $s) { $unread++; continue }
            $who = if ($s.RemoteName) { "$($s.RemoteName) ($($s.RemoteId))" } else { $s.RemoteId }
            $flag = if ($s.Outgoing) { 'RemoteOutgoing' } elseif ($s.Rejected) { 'RemoteRejected' } else { 'RemoteIncoming' }
            $what = if ($s.Outgoing) { "ausgehende Verbindung zu $who" } else { "eingehende Verbindung von $who$(if ($s.Rejected) { ' (abgelehnt)' })" }
            New-B3nArtifact -Check 'RemoteSession' -Category System -Flags $flag `
                -Title "$($log.Tool): $what" -Name $log.Tool -Time $s.TimeUtc -TimeKind 'Verbindungsbeginn' `
                -CommandLine $line.Trim() -Location $log.Path -Details @{ Gegenstelle = $who }
        }
        if ($unread) { Add-B3nCheckNote "$($log.Path): $unread Zeile(n) in unbekanntem Format" -Partial }
    }
}

# ------------------------------------------------------------------------------------------- DNS-Cache und Gegenstellen

# Keine Funde: nur Rohdaten fuer den Abgleich mit config\ioc-domains.txt in der Analyse (auch bei Offline-Neuanalyse).
function Get-B3nNetCache {
    try {
        foreach ($d in Get-DnsClientCache -ErrorAction Stop) { $script:B3nNetCache.Add([pscustomobject]@{ Host = [string]$d.Entry; Address = [string]$d.Data; Source = 'DNS-Cache' }) }
    }
    catch { Add-B3nCheckNote "Get-DnsClientCache: $($_.Exception.Message)" -Partial }
    try {
        foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { [string]$_.State -in 'Established', 'SynSent' })) {
            $proc = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
            $script:B3nNetCache.Add([pscustomobject]@{ Host = ''; Address = [string]$c.RemoteAddress; Source = "Verbindung Port $($c.RemotePort) ($proc)" })
        }
    }
    catch { Add-B3nCheckNote "Get-NetTCPConnection: $($_.Exception.Message)" -Partial }
}

# ------------------------------------------------------------------------------------------- Stammzertifikate

# Von Windows selbst mitgeliefert, aber nicht in AuthRoot (Microsoft- und alte Zeitstempel-Stammzertifikate).
$script:B3nWindowsRoots = @(
    'CDD4EEAE6000AC7F40C3802C171E30148030C072', 'A43489159A520F0D93D032CCAF37E7FE20A8B419', '245C97DF7514E7CF2DF8BE72AE957B9E04741E85',
    '7F88CD7223F3C813818C994614A89C99FA3B5247', '18F7C1FCC3090203FD5BAA2F861A754976C8DD25', 'BE36A4562FB2EE05DBB3D32323ADF445084ED656',
    '3B1EFD3A66EA28B16697394703A72CA340A05BD5', '8F43288AD272F3103B6FB1428485EA3014C0BCFE', '31F9FC8BA3805986B721EA7295C65B3A44534274',
    '06F1AA330B927B753A40E68CDF22E34BCBEF3352', '0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8', '92B46C76E13054E104F230517E6E504D43AB10B5')

# Registry-"Blob" des Zertifikatspeichers: Folge aus (PropId, Reserviert, Laenge, Daten). 32 = Zertifikat (DER), 2 = privater Schluessel.
function ConvertFrom-B3nCertBlob {
    param([byte[]]$Blob)
    $i = 0; $der = $null; $key = $false
    while ($Blob -and $i + 12 -le $Blob.Length) {
        $id = [BitConverter]::ToInt32($Blob, $i); $len = [BitConverter]::ToInt32($Blob, $i + 8); $i += 12
        if ($len -lt 0 -or $len -gt $Blob.Length - $i) { break }
        if ($id -eq 2) { $key = $true }
        if ($id -eq 32 -and $len -gt 0) { $der = New-Object byte[] $len; [Array]::Copy($Blob, $i, $der, 0, $len) }
        $i += $len
    }
    if ($der) { [pscustomobject]@{ Der = $der; HasPrivateKey = $key } }
}

function Get-B3nRootCertificates {
    $ms = Get-B3nRegKey HKLM 'SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates'
    if (-not $ms) { Set-B3nCheckStatus 'NotAvailable' 'Microsoft-Vergleichsliste (AuthRoot) nicht lesbar'; return }
    $known = @($ms.SubKeys) + $script:B3nWindowsRoots
    $stores = @(foreach ($root in Get-B3nRegRoots) {
            foreach ($rel in 'Microsoft\SystemCertificates\Root\Certificates', 'Policies\Microsoft\SystemCertificates\Root\Certificates') {
                @{ Root = $root; Path = (Get-B3nRegFull $root "$($root.Soft)\$rel") }
            }
        }
        @{ Root = [pscustomobject]@{ Hive = 'HKLM'; User = $null }; Path = 'SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates' })
    foreach ($s in $stores) {
        $store = Get-B3nRegKey $s.Root.Hive $s.Path
        if (-not $store) { continue }
        foreach ($thumb in @($store.SubKeys)) {
            if (-not $thumb -or $known -contains $thumb) { continue }
            $k = Get-B3nRegKey $s.Root.Hive "$($s.Path)\$thumb"
            $b = ConvertFrom-B3nCertBlob (Get-B3nRegValue $k 'Blob')
            if (-not $b) { Add-B3nCheckNote "Zertifikat $thumb nicht lesbar" -Partial; continue }
            try { $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $b.Der) }
            catch { Add-B3nCheckNote "Zertifikat $($thumb): $($_.Exception.Message)" -Partial; continue }
            $flags = @('RootCertForeign')
            if (Test-B3nInWindow $k.LastWriteUtc) { $flags += 'RootCertNew' }
            if ($b.HasPrivateKey) { $flags += 'RootCertPrivateKey' }
            $cn = $cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            New-B3nArtifact -Check 'RootCert' -Category System -Title "Stammzertifikat: $cn" -Name $cn -Time $k.LastWriteUtc -TimeKind 'Zertifikat eingetragen/geaendert' `
                -User (Get-B3nUserLabel $s.Root.User) -Location "$($s.Root.Hive)\$($s.Path)\$thumb" -Flags $flags `
                -Details @{ Fingerabdruck = $thumb; Inhaber = $cert.Subject; Aussteller = $cert.Issuer; GueltigBis = $cert.NotAfter.ToString('yyyy-MM-dd') } `
                -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Herkunft klaeren; unbekannt: in certlm.msc/certmgr.msc unter 'Vertrauenswuerdige Stammzertifizierungsstellen' entfernen (Fingerabdruck $thumb)." })
        }
    }
}

# ------------------------------------------------------------------------------------------- Ransomware-Vorzeichen

$script:B3nRansomNoteRegex = '(?i)^(?=.*\.(txt|html?|hta)$).*(decrypt|ransom|(restore|recover)[-_ !]*(my|your)?[-_ !]*files|how[-_ ]*to[-_ ]*(back|decrypt|restore|recover)|your[-_ ]*files[-_ ]*(are|have)|!!.*read[-_ ]*me)'
$script:B3nRansomBenignExt = @('bak', 'old', 'tmp', 'temp', 'part', 'partial', 'crdownload', 'download', 'opdownload', 'lnk', 'orig', 'copy', 'backup', 'json', 'xml', 'txt', 'md', 'csv', 'log', 'ini', 'meta',
    'zip', 'gz', '7z', 'rar', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'jpg', 'jpeg', 'png', 'gif', 'mp4', 'md5', 'sha1', 'sha256', 'sig', 'asc', 'gpg', 'pgp', 'xmp', 'aae', 'html', 'htm', 'exe')

# Angehaengte Endung hinter einer Dokumentendung ("bericht.docx.xyz" -> "xyz").
function Get-B3nAppendedExtension {
    param([string]$Name)
    if ($Name -match '(?i)\.(docx?|xlsx?|pptx?|pdf|jpe?g|png|txt|csv|zip|mp4|mp3)\.([a-z0-9_\-]{2,15})$') {
        $ext = $Matches[2].ToLowerInvariant()
        if ($script:B3nRansomBenignExt -notcontains $ext) { $ext }
    }
}

# Nur Dateinamen und Zeitstempel, keine Inhalte. Der Datei-Sweep durchsucht diese Ordner nicht.
function Get-B3nRansomTraces {
    param([int]$MinSameExtension = 20)
    $max = [long]$script:B3nCfg.FileSweepMaxEntries
    $entries = 0; $dirErrors = 0
    foreach ($u in Get-B3nUserProfiles) {
        if ($u.IsSystem) { continue }
        $stack = New-Object System.Collections.Generic.Stack[IO.DirectoryInfo]
        $roots = @('Documents', 'Desktop', 'Pictures' | ForEach-Object { Join-Path $u.ProfilePath $_ })
        $roots += @(Get-ChildItem -LiteralPath $u.ProfilePath -Directory -Filter 'OneDrive*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        foreach ($r in $roots) { if ([IO.Directory]::Exists($r)) { $stack.Push((New-Object IO.DirectoryInfo $r)) } }
        $byExt = @{}
        while ($stack.Count -gt 0 -and $entries -lt $max) {
            $dir = $stack.Pop()
            try {
                foreach ($e in $dir.EnumerateFileSystemInfos()) {
                    if (++$entries -ge $max) { break }
                    if ($e -is [IO.DirectoryInfo]) {
                        # Alte Kompatibilitaets-Junctions (versteckt + System) ueberspringen; OneDrive-Ordner sind auch Reparse Points.
                        $junction = [IO.FileAttributes]'ReparsePoint, Hidden, System'
                        if (($e.Attributes -band $junction) -ne $junction) { $stack.Push($e) }
                        continue
                    }
                    if (-not ((Test-B3nInWindow $e.LastWriteTimeUtc) -or (Test-B3nInWindow $e.CreationTimeUtc))) { continue }
                    if ($e.Name -match $script:B3nRansomNoteRegex) {
                        New-B3nArtifact -Check 'Ransomware' -Category FileSystem -Title "Moegliche Loesegeldnotiz: $($e.Name)" -Name $e.Name -Time $e.LastWriteTimeUtc -TimeKind 'Datei geschrieben' `
                            -User $u.User -Path $e.FullName -Location $dir.FullName -Flags 'RansomNote'
                    }
                    $ext = Get-B3nAppendedExtension $e.Name
                    if ($ext) {
                        if (-not $byExt.ContainsKey($ext)) { $byExt[$ext] = @{ Count = 0; First = $e.LastWriteTimeUtc; Examples = New-Object System.Collections.Generic.List[string] } }
                        $x = $byExt[$ext]; $x.Count++
                        if ($e.LastWriteTimeUtc -lt $x.First) { $x.First = $e.LastWriteTimeUtc }
                        if ($x.Examples.Count -lt 5) { $x.Examples.Add($e.FullName) }
                    }
                }
            }
            catch { $dirErrors++ }
        }
        foreach ($ext in @($byExt.Keys)) {
            $x = $byExt[$ext]
            if ($x.Count -lt $MinSameExtension) { continue }
            New-B3nArtifact -Check 'Ransomware' -Category FileSystem -Title "$($x.Count) Dokumente mit angehaengter Endung .$ext (moegliche Verschluesselung)" -Name ".$ext" `
                -Time $x.First -TimeKind 'Erste betroffene Datei' -User $u.User -Location $u.ProfilePath -Flags 'RansomExtensions' -Text ($x.Examples -join "`n")
        }
    }
    if ($entries -ge $max) { Set-B3nCheckStatus 'Partial' "Obergrenze von $max Eintraegen erreicht" }
    if ($dirErrors) { Add-B3nCheckNote "$dirErrors Verzeichnisse nicht (vollstaendig) lesbar" }
    try {
        if (-not @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop).Count) {
            New-B3nArtifact -Check 'Ransomware' -Category System -Title 'Keine Schattenkopien vorhanden' -Name 'Schattenkopien' -Flags 'NoShadowCopies'
        }
    }
    catch { Add-B3nCheckNote "Schattenkopien nicht abfragbar: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------------------------------- USB-Speicher

function Get-B3nUsbDevices {
    $base = 'SYSTEM\CurrentControlSet\Enum\USBSTOR'
    $root = Get-B3nRegKey HKLM $base
    if (-not $root) { return }   # nie ein USB-Speicher angeschlossen
    $props = @{ DEVPKEY_Device_FirstInstallDate = 'Erstmals angeschlossen'; DEVPKEY_Device_LastRemovalDate = 'Zuletzt entfernt' }
    foreach ($class in @($root.SubKeys)) {
        foreach ($serial in @((Get-B3nRegKey HKLM "$base\$class").SubKeys)) {
            if (-not $serial) { continue }
            $k = Get-B3nRegKey HKLM "$base\$class\$serial"
            $name = [string](Get-B3nFirst (Get-B3nRegValue $k 'FriendlyName') $class)
            $dates = @{}
            try {
                foreach ($d in Get-PnpDeviceProperty -InstanceId "USBSTOR\$class\$serial" -KeyName (@('DEVPKEY_Device_LastArrivalDate') + @($props.Keys)) -ErrorAction Stop) {
                    if ($d.Data -is [datetime]) { $dates[$d.KeyName] = $d.Data }
                }
            }
            catch { Add-B3nCheckNote "Geraetezeiten nicht lesbar ($name): $($_.Exception.Message)" -Partial }
            $last = $dates['DEVPKEY_Device_LastArrivalDate']
            $extra = @(foreach ($key in $props.Keys) { if ($dates[$key]) { New-B3nTime $dates[$key] $props[$key] } })
            New-B3nArtifact -Check 'USB' -Category System -Title "USB-Speicher: $name" -Name $name -Flags 'UsbStorage' `
                -Time $(if ($last) { $last } else { $k.LastWriteUtc }) -TimeKind $(if ($last) { 'Zuletzt angeschlossen' } else { 'Schluessel zuletzt geaendert' }) `
                -ExtraTimes $extra -Location "HKLM\$base\$class\$serial" -Details @{ Seriennummer = ($serial -replace '&\d+$', '') }
        }
    }
}

# ------------------------------------------------------------------------------------------- Gespeicherte Zugangsdaten

# Nur Hostnamen. Benutzernamen und Kennwoerter werden weder abgefragt noch gespeichert.
function Get-B3nLoginHosts {
    param([string[]]$Urls)
    @(foreach ($u in $Urls) {
            $uri = $null
            if ([Uri]::TryCreate([string]$u, [UriKind]::Absolute, [ref]$uri) -and $uri.Host) { $uri.Host.ToLowerInvariant() }
        }) | Sort-Object -Unique
}

function New-B3nLoginArtifact {
    param($User, [string]$Browser, [string]$Profile, [string]$File, [string[]]$Urls, [bool]$Cookies)
    if (-not @($Urls).Count) { return }
    $hosts = @(Get-B3nLoginHosts $Urls)
    New-B3nArtifact -Check 'StoredLogins' -Category System -Title "Gespeicherte Zugangsdaten: $Browser ($Profile), $(@($Urls).Count) fuer $($hosts.Count) Webseiten" -Name "$Browser/$Profile" `
        -User $User.User -Location $File -Flags 'StoredLogins' `
        -Details @{ Webseiten = $hosts; Anzahl = @($Urls).Count; CookiesVorhanden = $Cookies; Hinweis = 'Bei Verdacht auf Schadcode: Kennwoerter dieser Webseiten von einem sauberen Geraet aus aendern und Sitzungen abmelden.' }
}

function Get-B3nStoredLogins {
    $i = 0
    foreach ($u in Get-B3nUserProfiles) {
        foreach ($browser in $script:B3nChromiumRoots.Keys) {
            $root = Join-Path $u.ProfilePath $script:B3nChromiumRoots[$browser]
            if (-not (Test-Path -LiteralPath $root)) { continue }
            foreach ($prof in Get-B3nChildItem -LiteralPath $root -Directory) {
                $db = Join-Path $prof.FullName 'Login Data'
                if (-not ([IO.File]::Exists($db))) { continue }
                $i++
                $copy = Join-Path $script:B3nWorkDir "login_$i.db"
                if (-not (Copy-B3nLockedFile $db $copy)) { Add-B3nCheckNote "$browser/$($prof.Name): 'Login Data' nicht kopierbar" -Partial; continue }
                foreach ($ext in '-wal', '-journal') { if (Test-Path -LiteralPath ($db + $ext)) { $null = Copy-B3nLockedFile ($db + $ext) ($copy + $ext) } }
                try { $rows = [CleanerFish.Native]::SqliteQuery($copy, 'SELECT origin_url FROM logins WHERE blacklisted_by_user = 0') }
                catch { Add-B3nCheckNote "$browser/$($prof.Name): $($_.Exception.Message)" -Partial; continue }
                $cookies = [IO.File]::Exists((Join-Path $prof.FullName 'Network\Cookies'))
                New-B3nLoginArtifact -User $u -Browser $browser -Profile $prof.Name -File $db -Cookies $cookies -Urls @(foreach ($r in $rows.Rows) { [string]$r['origin_url'] })
            }
        }
        $ff = Join-Path $u.ProfilePath 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (-not (Test-Path -LiteralPath $ff)) { continue }
        foreach ($prof in Get-B3nChildItem -LiteralPath $ff -Directory) {
            $file = Join-Path $prof.FullName 'logins.json'
            if (-not ([IO.File]::Exists($file))) { continue }
            try { $json = [Text.Encoding]::UTF8.GetString((Read-B3nFileBytes -Path $file)) | ConvertFrom-Json }
            catch { Add-B3nCheckNote "Firefox/$($prof.Name): logins.json nicht lesbar" -Partial; continue }
            New-B3nLoginArtifact -User $u -Browser 'Firefox' -Profile $prof.Name -File $file -Cookies ([IO.File]::Exists((Join-Path $prof.FullName 'cookies.sqlite'))) `
                -Urls @($json.logins | ForEach-Object { [string]$_.hostname })
        }
    }
}

# ------------------------------------------------------------------------------------------- Hosts, Proxy, DNS

function Get-B3nNetworkConfig {
    $tcpRel = 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    $tcp = Get-B3nRegKey HKLM $tcpRel
    $dbRaw = [string](Get-B3nRegValue $tcp 'DataBasePath')
    $default = "$env:SystemRoot\System32\drivers\etc"
    $dbPath = if ($dbRaw) { [Environment]::ExpandEnvironmentVariables($dbRaw).TrimEnd('\') } else { $default }
    if ($dbPath -ne $default) {
        New-B3nArtifact -Check 'Hosts' -Category System -Title "Pfad der hosts-Datei umgeleitet: $dbPath" -Name 'DataBasePath' -Time $tcp.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
            -Path $dbPath -CommandLine $dbRaw -Location "HKLM\$tcpRel" -Flags 'HostsPathRedirected' `
            -Remediation (New-B3nRegHint -Type RegistryValueSet -Hive HKLM -SubPath $tcpRel -ValueName 'DataBasePath' -Data '%SystemRoot%\System32\drivers\etc')
    }
    $hosts = Join-Path $dbPath 'hosts'
    if ([IO.File]::Exists($hosts)) {
        $file = Get-Item -LiteralPath $hosts -Force
        $secRegex = '(?i)(microsoft|windowsupdate|windows\.com|msftncsi|defender|smartscreen|virustotal|kaspersky|eset|sophos|avast|avg\.com|mcafee|symantec|norton|bitdefender|malwarebytes|trendmicro|f-secure|gdata|clamav|safebrowsing|crowdstrike|sentinelone)'
        foreach ($line in (Get-Content -LiteralPath $hosts -ErrorAction Stop)) {
            $l = ($line -replace '#.*$', '').Trim()
            if (-not $l) { continue }
            $parts = @($l -split '\s+')
            if ($parts.Count -lt 2) { continue }
            $names = @($parts[1..($parts.Count - 1)])
            if (@($names | Where-Object { $_ -notin 'localhost', 'localhost.localdomain' }).Count -eq 0) { continue }
            $flags = @('HostsEntry'); if (@($names -match $secRegex).Count) { $flags += 'HostsSecurityDomain' }
            New-B3nArtifact -Check 'Hosts' -Category System -Title "hosts-Eintrag: $l" -Name ($names -join ' ') -Time $file.LastWriteTimeUtc -TimeKind 'hosts-Datei geaendert' `
                -Path $hosts -CommandLine $l -Location $hosts -Flags $flags -Details @{ Adresse = $parts[0]; Namen = $names } `
                -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Zeile '$l' aus $hosts entfernen (vorher Kopie anlegen)." })
        }
    }

    # Proxy je Benutzer und maschinenweit (WinINet).
    $isRel = 'Microsoft\Windows\CurrentVersion\Internet Settings'
    foreach ($root in Get-B3nRegRoots) {
        $rel = "$($root.Soft)\$isRel"
        $k = Get-B3nRegKey $root.Hive (Get-B3nRegFull $root $rel)
        if (-not $k) { continue }
        $loc = "$($root.Hive)\$(Get-B3nRegFull $root $rel)"
        $server = [string](Get-B3nRegValue $k 'ProxyServer')
        if ((Get-B3nRegValue $k 'ProxyEnable') -eq 1 -and $server) {
            $flags = @('ProxyEnabled'); if ($server -match '(?i)(^|=|;)(127\.\d+\.\d+\.\d+|localhost|\[?::1\]?)(:|$)') { $flags += 'ProxyLocal' }
            New-B3nArtifact -Check 'Proxy' -Category System -Title "Proxy aktiv: $server" -Name 'ProxyServer' -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User (Get-B3nUserLabel $root.User) -CommandLine $server -Location $loc -Flags $flags -Details @{ ProxyOverride = Get-B3nRegValue $k 'ProxyOverride' } `
                -Remediation (New-B3nRegHint -Type RegistryValueSet -Hive $root.Hive -UserEntry $root.User -SubPath $rel -ValueName 'ProxyEnable' -Data 0)
        }
        $pac = [string](Get-B3nRegValue $k 'AutoConfigURL')
        if ($pac) {
            New-B3nArtifact -Check 'Proxy' -Category System -Title "Proxy-Autokonfiguration (PAC): $pac" -Name 'AutoConfigURL' -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User (Get-B3nUserLabel $root.User) -CommandLine $pac -Location $loc -Flags 'ProxyAutoConfig' -Urls @($pac) `
                -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive $root.Hive -UserEntry $root.User -SubPath $rel -ValueName 'AutoConfigURL')
        }
    }

    # WinHTTP-Proxy (Dienste, Updates). Binaerformat: DWORD Groesse, DWORD Zaehler, DWORD Flags (2 = Proxy), DWORD Laenge, ASCII-Proxy, ...
    $whRel = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
    $wh = Get-B3nRegKey HKLM $whRel
    $blob = Get-B3nRegValue $wh 'WinHttpSettings'
    if ($blob -is [byte[]] -and $blob.Length -ge 16) {
        $flagsVal = [BitConverter]::ToInt32($blob, 8)
        $len = [BitConverter]::ToInt32($blob, 12)
        if (($flagsVal -band 2) -and $len -gt 0 -and 16 + $len -le $blob.Length) {
            $proxy = [Text.Encoding]::ASCII.GetString($blob, 16, $len)
            New-B3nArtifact -Check 'Proxy' -Category System -Title "WinHTTP-Proxy gesetzt: $proxy" -Name 'WinHttpSettings' -Time $wh.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User 'System (WinHTTP)' -CommandLine $proxy -Location "HKLM\$whRel" -Flags 'WinHttpProxy' `
                -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = 'Pruefen und ggf. zuruecksetzen: netsh winhttp reset proxy' })
        }
    }

    # Statisch eingetragene DNS-Server (per DHCP bezogene stehen in DhcpNameServer und sind unauffaellig).
    $adapters = @{}
    try { foreach ($a in Get-NetAdapter -IncludeHidden -ErrorAction Stop) { $adapters[([string]$a.InterfaceGuid).ToUpperInvariant()] = "$($a.Name) ($($a.InterfaceDescription))" } } catch { }
    foreach ($rel in $tcpRel, 'SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters') {
        $base = Get-B3nRegKey HKLM $rel
        $ns = [string](Get-B3nRegValue $base 'NameServer')
        if ($ns.Trim()) {
            New-B3nArtifact -Check 'DNS' -Category System -Title "Globaler DNS-Server statisch: $ns" -Name 'NameServer' -Time $base.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -CommandLine $ns -Location "HKLM\$rel" -Flags 'DnsStatic'
        }
        $ifs = Get-B3nRegKey HKLM "$rel\Interfaces"
        foreach ($g in @($ifs.SubKeys)) {
            if (-not $g) { continue }
            $k = Get-B3nRegKey HKLM "$rel\Interfaces\$g"
            $ns = [string](Get-B3nRegValue $k 'NameServer')
            if (-not $ns.Trim()) { continue }
            $name = Get-B3nFirst $adapters[$g.ToUpperInvariant()] $g
            New-B3nArtifact -Check 'DNS' -Category System -Title "Statischer DNS-Server auf $($name): $ns" -Name $g -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -CommandLine $ns -Location "HKLM\$rel\Interfaces\$g" -Flags 'DnsStatic' -Details @{ Adapter = $name }
        }
    }
}

# ------------------------------------------------------------------------------------------- Defender, Firewall, UAC, WDigest

function Get-B3nSecurityConfig {
    $thirdAv = @(); $thirdFw = @()
    try {
        $thirdAv = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | Where-Object { $_.displayName -notmatch '(?i)defender' } | ForEach-Object { $_.displayName })
        $thirdFw = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName FirewallProduct -ErrorAction Stop | ForEach-Object { $_.displayName })
    }
    catch { Add-B3nCheckNote 'SecurityCenter2 nicht verfuegbar (Server) - Drittanbieter-AV unbekannt' }
    $avNote = if ($thirdAv.Count) { "Drittanbieter-AV: $($thirdAv -join ', ')" } else { $null }

    $mpStatus = $null
    try { $mpStatus = Get-MpComputerStatus -ErrorAction Stop } catch { Add-B3nCheckNote "Get-MpComputerStatus: $($_.Exception.Message)" }
    if ($mpStatus) {
        $mode = [string]$mpStatus.AMRunningMode
        if (-not $mpStatus.RealTimeProtectionEnabled) {
            New-B3nArtifact -Check 'Defender' -Category System -Title 'Defender-Echtzeitschutz ist aus' -Name 'RealTimeProtectionEnabled' -Location 'Get-MpComputerStatus' `
                -Flags $(if ($thirdAv.Count) { 'DefenderOffThirdPartyAv' } else { 'DefenderRtpOff' }) -Details @{ AMRunningMode = $mode; Hinweis = $avNote }
        }
        if ($mode -match '(?i)passive|edr' -and -not $thirdAv.Count) {
            New-B3nArtifact -Check 'Defender' -Category System -Title "Defender laeuft im Modus '$mode'" -Name 'AMRunningMode' -Location 'Get-MpComputerStatus' -Flags 'DefenderPassive'
        }
        if ($mode -eq 'Normal' -and $mpStatus.PSObject.Properties['IsTamperProtected'] -and -not $mpStatus.IsTamperProtected) {
            New-B3nArtifact -Check 'Defender' -Category System -Title 'Defender-Manipulationsschutz (Tamper Protection) ist aus' -Name 'IsTamperProtected' -Location 'Get-MpComputerStatus' -Flags 'TamperProtectionOff'
        }
    }

    $pref = $null
    try { $pref = Get-MpPreference -ErrorAction Stop } catch { Add-B3nCheckNote "Get-MpPreference: $($_.Exception.Message)" }
    if ($pref) {
        $exKeyTime = @{}
        foreach ($kind in 'Paths', 'Extensions', 'Processes', 'IpAddresses') {
            $k = Get-B3nRegKey HKLM "SOFTWARE\Microsoft\Windows Defender\Exclusions\$kind"
            $exKeyTime[$kind] = if ($k) { $k.LastWriteUtc } else { $null }
        }
        $targetPaths = @($script:B3nTarget.Paths)
        $targetExts = @($script:B3nTarget.Names | ForEach-Object { [IO.Path]::GetExtension($_).TrimStart('.') } | Where-Object { $_ })
        $specs = @(
            @{ Prop = 'ExclusionPath'; Kind = 'Path'; Reg = 'Paths' }, @{ Prop = 'ExclusionExtension'; Kind = 'Extension'; Reg = 'Extensions' },
            @{ Prop = 'ExclusionProcess'; Kind = 'Process'; Reg = 'Processes' }, @{ Prop = 'ExclusionIpAddress'; Kind = 'IpAddress'; Reg = 'IpAddresses' })
        foreach ($s in $specs) {
            foreach ($v in @($pref.($s.Prop))) {
                if (-not $v -or $v -match '^N/A') { continue }
                $flags = @('DefenderExclusion')
                $exp = [Environment]::ExpandEnvironmentVariables([string]$v).TrimEnd('\').ToLowerInvariant()
                if ($s.Kind -eq 'Path') {
                    if ($exp -match '^[a-z]:$' -or $exp -eq '*' -or $exp -match '\\(users|programdata|windows|temp|appdata|downloads|public)(\\local|\\roaming|\\temp)?$' -or $exp -match '^%') { $flags += 'DefenderExclusionBroad' }
                    if (@($targetPaths | Where-Object { $_ -eq $exp -or $_.StartsWith($exp + '\') }).Count) { $flags += 'DefenderExclusionCoversTarget' }
                }
                elseif ($s.Kind -eq 'Extension') {
                    $e = $exp.TrimStart('*').TrimStart('.')
                    if ($e -in 'exe', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'js', 'hta', 'scr', 'msi', 'lnk') { $flags += 'DefenderExclusionBroad' }
                    if ($targetExts -contains $e) { $flags += 'DefenderExclusionCoversTarget' }
                }
                elseif ($s.Kind -eq 'Process') {
                    if (Test-B3nTargetText $exp) { $flags += 'DefenderExclusionCoversTarget' }
                    if (Test-B3nLolbin $exp) { $flags += 'DefenderExclusionBroad' }
                }
                New-B3nArtifact -Check 'DefenderExclusion' -Category System -Title "Defender-Ausnahme ($($s.Kind)): $v" -Name ([string]$v) `
                    -Time $exKeyTime[$s.Reg] -TimeKind 'Ausnahmeliste zuletzt geaendert' -Path $(if ($s.Kind -in 'Path', 'Process') { [string]$v }) `
                    -Location "Defender\Exclusions\$($s.Reg)" -Flags $flags `
                    -Remediation ([pscustomobject]@{ Type = 'DefenderExclusionRemove'; Kind = $s.Kind; Value = [string]$v })
            }
        }
        foreach ($name in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning', 'DisableBlockAtFirstSeen', 'DisableIntrusionPreventionSystem') {
            if ($pref.PSObject.Properties[$name] -and $pref.$name -eq $true) {
                New-B3nArtifact -Check 'Defender' -Category System -Title "Defender-Einstellung $name = True" -Name $name -Location 'Get-MpPreference' `
                    -Flags $(if ($thirdAv.Count -and $name -eq 'DisableRealtimeMonitoring') { 'DefenderOffThirdPartyAv' } else { 'DefenderFeatureDisabled' }) -Details @{ Hinweis = $avNote } `
                    -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Set-MpPreference -$name `$false (nur wirksam, wenn nicht per Richtlinie/Tamper Protection gesteuert)" })
            }
        }
    }

    $polRel = 'SOFTWARE\Policies\Microsoft\Windows Defender'
    foreach ($spec in @(@{ Rel = $polRel; Names = @('DisableAntiSpyware', 'DisableAntiVirus') }, @{ Rel = "$polRel\Real-Time Protection"; Names = @('DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection', 'DisableScanOnRealtimeEnable') })) {
        $k = Get-B3nRegKey HKLM $spec.Rel
        foreach ($n in $spec.Names) {
            if ((Get-B3nRegValue $k $n) -eq 1) {
                New-B3nArtifact -Check 'Defender' -Category System -Title "Defender per Richtlinie deaktiviert: $n = 1" -Name $n -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                    -Location "HKLM\$($spec.Rel)" -Flags $(if ($thirdAv.Count) { 'DefenderOffThirdPartyAv' } else { 'DefenderDisabledByPolicy' }) -Details @{ Hinweis = $avNote } `
                    -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKLM -SubPath $spec.Rel -ValueName $n)
            }
        }
    }

    try {
        foreach ($fp in Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) {
            if ([string]$fp.Enabled -eq 'False') {
                New-B3nArtifact -Check 'Firewall' -Category System -Title "Windows-Firewall-Profil '$($fp.Name)' ist aus" -Name $fp.Name -Location 'Get-NetFirewallProfile (ActiveStore)' `
                    -Flags $(if ($thirdFw.Count) { 'FirewallOffThirdParty' } else { 'FirewallProfileOff' }) -Details @{ DrittanbieterFirewall = $thirdFw } `
                    -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Set-NetFirewallProfile -Profile $($fp.Name) -Enabled True (Richtlinien pruefen)" })
            }
        }
    }
    catch { Add-B3nCheckNote "Get-NetFirewallProfile: $($_.Exception.Message)" }

    $uacRel = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $uac = Get-B3nRegKey HKLM $uacRel
    foreach ($spec in @(
            @{ Name = 'EnableLUA'; Bad = 0; Good = 1; Flag = 'UacDisabled'; Title = 'UAC ist deaktiviert (EnableLUA = 0)' },
            @{ Name = 'ConsentPromptBehaviorAdmin'; Bad = 0; Good = 5; Flag = 'UacNoPrompt'; Title = 'UAC erhoeht Administratoren ohne Rueckfrage (ConsentPromptBehaviorAdmin = 0)' },
            @{ Name = 'LocalAccountTokenFilterPolicy'; Bad = 1; Good = 0; Flag = 'LocalAccountTokenFilter'; Title = 'Remote-UAC fuer lokale Konten aus (LocalAccountTokenFilterPolicy = 1)' })) {
        $v = Get-B3nRegValue $uac $spec.Name
        if ($null -ne $v -and [int]$v -eq $spec.Bad) {
            New-B3nArtifact -Check 'UAC' -Category System -Title $spec.Title -Name $spec.Name -Time $uac.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -Location "HKLM\$uacRel" -Flags $spec.Flag -Remediation (New-B3nRegHint -Type RegistryValueSet -Hive HKLM -SubPath $uacRel -ValueName $spec.Name -Data $spec.Good)
        }
    }

    $wdRel = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    $wd = Get-B3nRegKey HKLM $wdRel
    if ((Get-B3nRegValue $wd 'UseLogonCredential') -eq 1) {
        New-B3nArtifact -Check 'WDigest' -Category System -Title 'WDigest speichert Klartext-Kennwoerter (UseLogonCredential = 1)' -Name 'UseLogonCredential' `
            -Time $wd.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' -Location "HKLM\$wdRel" -Flags 'WDigestEnabled' `
            -Remediation (New-B3nRegHint -Type RegistryValueSet -Hive HKLM -SubPath $wdRel -ValueName 'UseLogonCredential' -Data 0)
    }
}

# ------------------------------------------------------------------------------------------- Persistenz-Ereignisse

# Extrahiert Exec-Aktionen aus dem Task-XML eines 4698/4702-Ereignisses.
function Get-B3nTaskXmlActions {
    param([string]$Xml)
    if (-not $Xml) { return @() }
    $doc = New-Object Xml.XmlDocument
    $doc.XmlResolver = $null
    try { $doc.LoadXml($Xml) } catch { return @() }
    @($doc.SelectNodes("//$(Get-B3nX 'Exec')") | ForEach-Object {
            $cmd = [string](Get-B3nXmlText $_ (Get-B3nX 'Command'))
            ("`"$($cmd.Trim('"'))`" $(Get-B3nXmlText $_ (Get-B3nX 'Arguments'))").Trim()
        })
}

function Get-B3nPersistenceEvents {
    # Dienstinstallationen
    foreach ($e in Read-B3nEventSet -LogName 'System' -Id 7045) {
        $x = ConvertFrom-B3nEvent $e
        if ($x.Provider -notlike '*Service Control Manager*') { continue }
        $d = $x.Data
        $r = Resolve-B3nCommand $d['ImagePath']
        New-B3nArtifact -Check 'Event7045' -Category Persistence -Title "Dienst installiert (7045): $($d['ServiceName'])" -Name $d['ServiceName'] `
            -Time $x.TimeUtc -TimeKind 'Dienst installiert' -User (Get-B3nFirst $d['AccountName'] (Resolve-B3nSid $x.UserSid)) -Path $r.Exe -CommandLine $d['ImagePath'] `
            -Location 'System/7045' -Flags 'ServiceInstalledEvent' -FileInfo (Get-B3nFileInfoIfRelevant $r.Exe -Always) -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
            -Details @{ ServiceType = $d['ServiceType']; StartType = $d['StartType']; InstalledBy = Resolve-B3nSid $x.UserSid }
    }
    foreach ($e in Read-B3nEventSet -LogName 'Security' -Id 4697, 4698, 4699, 4702) {
        $x = ConvertFrom-B3nEvent $e
        $d = $x.Data
        $actor = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"
        if ($x.Id -eq 4697) {
            $r = Resolve-B3nCommand $d['ServiceFileName']
            New-B3nArtifact -Check 'Event4697' -Category Persistence -Title "Dienst installiert (4697): $($d['ServiceName'])" -Name $d['ServiceName'] `
                -Time $x.TimeUtc -TimeKind 'Dienst installiert' -User $actor -Path $r.Exe -CommandLine $d['ServiceFileName'] -Location 'Security/4697' `
                -Flags 'ServiceInstalledEvent' -FileInfo (Get-B3nFileInfoIfRelevant $r.Exe -Always) -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
                -Details @{ ServiceAccount = $d['ServiceAccount']; StartType = $d['ServiceStartType'] }
            continue
        }
        $flag = @{ 4698 = 'TaskCreatedEvent'; 4699 = 'TaskDeletedEvent'; 4702 = 'TaskUpdatedEvent' }[[int]$x.Id]
        $what = @{ 4698 = 'Aufgabe angelegt'; 4699 = 'Aufgabe geloescht'; 4702 = 'Aufgabe geaendert' }[[int]$x.Id]
        $content = Get-B3nFirst $d['TaskContent'] $d['TaskContentNew']
        $actions = @(Get-B3nTaskXmlActions $content)
        if (-not $actions.Count) { $actions = @($null) }
        foreach ($a in $actions) {
            $r = Resolve-B3nCommand $a
            New-B3nArtifact -Check "Event$($x.Id)" -Category Persistence -Title "$what ($($x.Id)): $($d['TaskName'])" -Name $d['TaskName'] `
                -Time $x.TimeUtc -TimeKind $what -User $actor -Path $r.Exe -CommandLine $a -Text $content -Location "Security/$($x.Id)" -Flags $flag `
                -FileInfo (Get-B3nFileInfoIfRelevant $r.Exe) -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls
        }
    }

    # Aufgabenplanung (Operational): 106 registriert, 141 geloescht, 200 Aktion gestartet (= Ausfuehrungsnachweis).
    foreach ($e in Read-B3nEventSet -LogName 'Microsoft-Windows-TaskScheduler/Operational' -Id 106, 141, 200) {
        $x = ConvertFrom-B3nEvent $e
        $d = $x.Data
        if ($x.Id -eq 200) {
            $action = [string]$d['ActionName']
            if (-not (Test-B3nKeepProcess $action $action '')) { continue }
            New-B3nArtifact -Check 'TaskEvent200' -Category Execution -ExecEvidence Strong -Title "Aufgabe hat Aktion gestartet: $($d['TaskName'])" -Name ([IO.Path]::GetFileName($action)) `
                -Time $x.TimeUtc -TimeKind 'Aktion gestartet' -Path $action -Location 'TaskScheduler/200' -Flags 'TaskActionStarted' `
                -FileInfo (Get-B3nFileInfoIfRelevant $action) -Details @{ TaskName = $d['TaskName']; TaskInstanceId = $d['TaskInstanceId'] }
            continue
        }
        $what = if ($x.Id -eq 106) { 'Aufgabe registriert' } else { 'Aufgabe geloescht' }
        New-B3nArtifact -Check "TaskEvent$($x.Id)" -Category Persistence -Title "$what (TaskScheduler/$($x.Id)): $($d['TaskName'])" `
            -Name $d['TaskName'] -Time $x.TimeUtc -TimeKind $what -User $d['UserContext'] `
            -Location "TaskScheduler/$($x.Id)" -Flags $(if ($x.Id -eq 106) { 'TaskCreatedEvent' } else { 'TaskDeletedEvent' })
    }

    # WMI: 5861 wird bei Registrierung einer permanenten Event-Subscription geschrieben (selten -> ohne Zeitfenster).
    foreach ($e in Read-B3nEventSet -LogName 'Microsoft-Windows-WMI-Activity/Operational' -Id 5861 -AllTime) {
        $x = ConvertFrom-B3nEvent $e
        $d = $x.Data
        $consumer = [string]$d['CONSUMER']
        New-B3nArtifact -Check 'WmiEvent5861' -Category Persistence -Title "WMI-Subscription registriert: $consumer" -Name $consumer `
            -Time $x.TimeUtc -TimeKind 'Subscription registriert' -Location 'WMI-Activity/5861' -Flags 'WmiSubscriptionEvent' -Text $d['PossibleCause'] `
            -Details @{ Namespace = $d['Namespace']; Filter = $d['ESS'] }
    }

    # BITS: 3 = Job angelegt, 59 = Uebertragung gestartet (mit URL). Bekannte Update-Quellen werden ausgelassen.
    $benignBits = '(?i)^https?://([^/]+\.)?(windowsupdate\.com|update\.microsoft\.com|delivery\.mp\.microsoft\.com|microsoft\.com|msedge\.net|office\.net|live\.com|onedrive\.com|gvt1\.com|googleapis\.com|dl\.google\.com)(/|:|$)'
    foreach ($e in Read-B3nEventSet -LogName 'Microsoft-Windows-Bits-Client/Operational' -Id 3, 59) {
        $x = ConvertFrom-B3nEvent $e
        $d = $x.Data
        $url = [string]$d['url']
        if ($x.Id -eq 59 -and $url -match $benignBits) { continue }
        $title = [string](Get-B3nFirst $d['jobTitle'] $d['name'] $d['Id'])
        if ($x.Id -eq 3 -and $title -match '(?i)^(Push Notification Platform Job|Font Download|Microsoft Outlook Offline Address Book|PreSignInSettingsConfigJSON|Chrome Component Updater|Edge Component Updater|Update for )') { continue }
        $what = if ($x.Id -eq 3) { 'BITS-Job angelegt' } else { 'BITS-Uebertragung gestartet' }
        New-B3nArtifact -Check "BitsEvent$($x.Id)" -Category Persistence -Title "$($what): $title" -Name $title `
            -Time $x.TimeUtc -TimeKind $what -User (Get-B3nFirst $d['jobOwner'] (Resolve-B3nSid $x.UserSid)) `
            -Location "Bits-Client/$($x.Id)" -Flags 'BitsTransferEvent' -Urls @($url) -Details @{ FileLength = $d['fileLength']; JobId = $d['jobId'] }
    }

    # Defender-Konfigurationsereignisse
    foreach ($e in Read-B3nEventSet -LogName 'Microsoft-Windows-Windows Defender/Operational' -Id 5001, 5007, 5010, 5012, 5013) {
        $x = ConvertFrom-B3nEvent $e -WithMessage
        $d = $x.Data
        $flag = $null; $title = $null
        if ($x.Id -eq 5001) { $flag = 'DefenderRtpOffEvent'; $title = 'Defender-Echtzeitschutz wurde deaktiviert (5001)' }
        elseif ($x.Id -in 5010, 5012) { $flag = 'DefenderFeatureOffEvent'; $title = "Defender-Scan deaktiviert ($($x.Id))" }
        elseif ($x.Id -eq 5013) { $flag = 'TamperBlockedEvent'; $title = 'Tamper Protection hat eine Aenderung an Defender blockiert (5013)' }
        else {
            $new = [string]$d['New Value']; $old = [string]$d['Old Value']
            if ($new -match '(?i)\\Exclusions\\') { $flag = 'DefenderExclusionAddedEvent'; $title = "Defender-Ausnahme hinzugefuegt: $new" }
            elseif ("$new $old" -match '(?i)disable|tamper|realtime|spynet|exclusions') { $flag = 'DefenderConfigChange'; $title = "Defender-Konfiguration geaendert: $(Get-B3nFirst $new $old)" }
            else { continue }
        }
        New-B3nArtifact -Check "DefenderEvent$($x.Id)" -Category System -Title $title -Name "$($x.Id)" -Time $x.TimeUtc -TimeKind 'Defender-Ereignis' `
            -Location "Windows Defender/$($x.Id)" -Flags $flag -CommandLine $(if ($x.Id -eq 5007) { "$($d['Old Value']) -> $($d['New Value'])" }) -Text $x.Message
    }
}
