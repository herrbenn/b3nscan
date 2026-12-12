<#
    Collect-Persistence.ps1 - Bereich B: Persistenzmechanismen.

    Persistenz wird vollstaendig erfasst (nicht nur im Zeitfenster), weil sie unabhaengig vom Alarmzeitpunkt wirkt.
    Die Bewertung (inkl. Allowlist fuer Microsoft-/Herstellereintraege) erfolgt erst im Analyzer.
    Jedes Artefakt traegt - wo sinnvoll - einen Remediation-Hinweis (Typ + exakter Fundort).
#>

# ------------------------------------------------------------------------------------------- Hilfen

function Get-B3nUserLabel { param($UserEntry) if ($UserEntry) { return $UserEntry.User } return 'Alle Benutzer (HKLM)' }

# Liest alle Werte eines Autostart-Schluessels als Befehlszeilen.
function Get-B3nRegAutoruns {
    param([string]$Check, [ValidateSet('HKLM', 'HKU')][string]$Hive, $UserEntry, [string]$RelPath, [string[]]$Flags = @(), [string[]]$OnlyValues, [string]$TitlePrefix = '')
    $full = if ($Hive -eq 'HKU') { "$($UserEntry.Root)\$RelPath" } else { $RelPath }
    $k = Get-B3nRegKey $Hive $full
    if (-not $k) { return }
    $loc = if ($Hive -eq 'HKU') { "HKU\$($UserEntry.Sid)\$RelPath" } else { "HKLM\$RelPath" }
    $profilePath = if ($UserEntry) { $UserEntry.ProfilePath } else { $null }
    foreach ($n in @($k.Values.Keys)) {
        if ($OnlyValues -and $OnlyValues -notcontains $n) { continue }
        $v = $k.Values[$n]
        if ($v -is [array]) { $v = ($v | ForEach-Object { [string]$_ }) -join ' ' }
        $v = [string]$v
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        $r = Resolve-B3nCommand -CommandLine $v -ProfilePath $profilePath
        New-B3nArtifact -Check $Check -Category Persistence -Title "$TitlePrefix$(if ($n) { $n } else { '(Standard)' })" -Name $n `
            -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' -User (Get-B3nUserLabel $UserEntry) `
            -Path $r.Exe -CommandLine $v -Location $loc -Flags $Flags -FileInfo (Get-B3nFileInfo $r.Exe) -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
            -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive $Hive -UserEntry $UserEntry -SubPath $RelPath -ValueName $n)
    }
}

# Server (DLL/EXE) eines COM-Objekts ermitteln: zuerst Benutzerklassen, dann HKLM (64/32 Bit).
function Get-B3nClsidServer {
    param([string]$Clsid, $UserEntry)
    $candidates = @()
    if ($UserEntry -and $UserEntry.ClassesRoot) { $candidates += , @('HKU', "$($UserEntry.ClassesRoot)\CLSID\$Clsid") }
    $candidates += , @('HKLM', "SOFTWARE\Classes\CLSID\$Clsid")
    $candidates += , @('HKLM', "SOFTWARE\WOW6432Node\Classes\CLSID\$Clsid")
    $profilePath = if ($UserEntry) { $UserEntry.ProfilePath } else { $null }
    foreach ($c in $candidates) {
        foreach ($srv in 'InprocServer32', 'LocalServer32') {
            $k = Get-B3nRegKey $c[0] "$($c[1])\$srv"
            $v = [string](Get-B3nRegValue $k '')
            if (-not $v) { continue }
            $path = if ($srv -eq 'InprocServer32') { Resolve-B3nExecutablePath (Expand-B3nPath $v $profilePath) } else { (Resolve-B3nCommand $v $profilePath).Exe }
            return [pscustomobject]@{ Path = $path; Raw = $v; Server = $srv; Hive = $c[0]; Key = $c[1] }
        }
    }
    return $null
}

# HKLM + alle Benutzer-Hives als einheitliche Liste (Hive, Benutzer, Pfadpraefix 'SOFTWARE' bzw. 'Software').
function Get-B3nRegRoots {
    $list = @([pscustomobject]@{ Hive = 'HKLM'; User = $null; Soft = 'SOFTWARE' })
    foreach ($u in Get-B3nUsersWithHive) { $list += [pscustomobject]@{ Hive = 'HKU'; User = $u; Soft = 'Software' } }
    return $list
}

function Get-B3nRegFull { param($Root, [string]$Rel) if ($Root.Hive -eq 'HKU') { return "$($Root.User.Root)\$Rel" } return $Rel }

# ------------------------------------------------------------------------------------------- Run-Schluessel

function Get-B3nRunKeys {
    $runRel = @(
        'Microsoft\Windows\CurrentVersion\Run', 'Microsoft\Windows\CurrentVersion\RunOnce',
        'Microsoft\Windows\CurrentVersion\RunServices', 'Microsoft\Windows\CurrentVersion\RunServicesOnce',
        'Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'WOW6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    foreach ($root in Get-B3nRegRoots) {
        foreach ($rel in $runRel) {
            Get-B3nRegAutoruns -Check 'RunKey' -Hive $root.Hive -UserEntry $root.User -RelPath "$($root.Soft)\$rel" -TitlePrefix 'Run-Eintrag: '
        }
        # RunOnceEx: Eintraege liegen in nummerierten Unterschluesseln.
        foreach ($rel in 'Microsoft\Windows\CurrentVersion\RunOnceEx', 'WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx') {
            $k = Get-B3nRegKey $root.Hive (Get-B3nRegFull $root "$($root.Soft)\$rel")
            foreach ($sub in @($k.SubKeys)) {
                if ($sub) { Get-B3nRegAutoruns -Check 'RunKey' -Hive $root.Hive -UserEntry $root.User -RelPath "$($root.Soft)\$rel\$sub" -TitlePrefix 'RunOnceEx: ' }
            }
        }
    }
    # Terminalserver-Installationsmodus (wird bei Anmeldung ausgefuehrt).
    Get-B3nRegAutoruns -Check 'RunKey' -Hive HKLM -RelPath 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run' -TitlePrefix 'Run (Terminal Server): '
    foreach ($u in Get-B3nUsersWithHive) {
        # Veraltete, aber weiterhin ausgewertete Werte "Load"/"Run" sowie eine benutzerspezifische Shell.
        Get-B3nRegAutoruns -Check 'WindowsLoad' -Hive HKU -UserEntry $u -RelPath 'Software\Microsoft\Windows NT\CurrentVersion\Windows' -OnlyValues 'Load', 'Run' -Flags 'LegacyLoadValue' -TitlePrefix 'Windows\'
        Get-B3nRegAutoruns -Check 'Winlogon' -Hive HKU -UserEntry $u -RelPath 'Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -OnlyValues 'Shell' -Flags 'WinlogonUserShell' -TitlePrefix 'Benutzer-Winlogon '
        # Logon-Skript ueber Umgebungsvariable.
        Get-B3nRegAutoruns -Check 'LogonScript' -Hive HKU -UserEntry $u -RelPath 'Environment' -OnlyValues 'UserInitMprLogonScript' -Flags 'LogonScriptEnv' -TitlePrefix 'Umgebung: '
    }
}

# ------------------------------------------------------------------------------------------- Winlogon / IFEO / AppInit

function Get-B3nWinlogonIfeo {
    $sysUserinit = "$env:SystemRoot\system32\userinit.exe".ToLowerInvariant()
    $explorer = "$env:SystemRoot\explorer.exe".ToLowerInvariant()
    foreach ($rel in 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon') {
        $wl = Get-B3nRegKey HKLM $rel
        if (-not $wl) { continue }
        $shell = [string](Get-B3nRegValue $wl 'Shell')
        if ($shell) {
            $parts = @($shell -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $foreign = @($parts | Where-Object { ([string](Resolve-B3nExecutablePath $_)).ToLowerInvariant() -ne $explorer })
            $r = Resolve-B3nCommand $(if ($foreign.Count) { $foreign[0] } else { $parts[0] })
            New-B3nArtifact -Check 'Winlogon' -Category Persistence -Title "Winlogon Shell = $shell" -Name 'Shell' -Time $wl.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User 'Alle Benutzer (HKLM)' -Path $r.Exe -CommandLine $shell -Location "HKLM\$rel" -Flags $(if ($foreign.Count) { 'WinlogonShellModified' }) `
                -FileInfo (Get-B3nFileInfo $r.Exe) -Details @{ Erwartet = 'explorer.exe' } `
                -Remediation $(if ($foreign.Count) { New-B3nRegHint -Type RegistryValueSet -Hive HKLM -SubPath $rel -ValueName 'Shell' -Data 'explorer.exe' })
        }
        $ui = [string](Get-B3nRegValue $wl 'Userinit')
        if ($ui) {
            $parts = @($ui -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $foreign = @($parts | Where-Object { ([string](Resolve-B3nExecutablePath $_)).ToLowerInvariant() -ne $sysUserinit })
            $r = Resolve-B3nCommand $(if ($foreign.Count) { $foreign[0] } else { $parts[0] })
            New-B3nArtifact -Check 'Winlogon' -Category Persistence -Title "Winlogon Userinit = $ui" -Name 'Userinit' -Time $wl.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User 'Alle Benutzer (HKLM)' -Path $r.Exe -CommandLine $ui -Location "HKLM\$rel" -Flags $(if ($foreign.Count) { 'WinlogonUserinitModified' }) `
                -FileInfo (Get-B3nFileInfo $r.Exe) -ArgFiles (Get-B3nArgFileInfos $r) -Details @{ Erwartet = "$env:SystemRoot\system32\userinit.exe," } `
                -Remediation $(if ($foreign.Count) { New-B3nRegHint -Type RegistryValueSet -Hive HKLM -SubPath $rel -ValueName 'Userinit' -Data "$env:SystemRoot\system32\userinit.exe," })
        }
        foreach ($extra in 'Taskman', 'AppSetup', 'GinaDLL') {
            $v = [string](Get-B3nRegValue $wl $extra)
            if (-not $v) { continue }
            $r = Resolve-B3nCommand $v
            New-B3nArtifact -Check 'Winlogon' -Category Persistence -Title "Winlogon $extra = $v" -Name $extra -Time $wl.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User 'Alle Benutzer (HKLM)' -Path $r.Exe -CommandLine $v -Location "HKLM\$rel" -Flags 'WinlogonExtraValue' -FileInfo (Get-B3nFileInfo $r.Exe) `
                -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKLM -SubPath $rel -ValueName $extra)
        }
        $notify = Get-B3nRegKey HKLM "$rel\Notify"
        foreach ($sub in @($notify.SubKeys)) {
            if (-not $sub) { continue }
            $n = Get-B3nRegKey HKLM "$rel\Notify\$sub"
            $dll = [string](Get-B3nRegValue $n 'DllName')
            if (-not $dll) { continue }
            $path = Resolve-B3nExecutablePath $dll
            New-B3nArtifact -Check 'Winlogon' -Category Persistence -Title "Winlogon-Notify-DLL: $sub" -Name $sub -Time $n.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User 'Alle Benutzer (HKLM)' -Path $path -CommandLine $dll -Location "HKLM\$rel\Notify\$sub" -Flags 'WinlogonNotify', 'SensitiveLoadPoint' -FileInfo (Get-B3nFileInfo $path) `
                -Remediation (New-B3nRegHint -Type RegistryKeyDelete -Hive HKLM -SubPath "$rel\Notify\$sub")
        }
    }

    # Image File Execution Options: Debugger (Start eines anderen Programms), VerifierDlls, SilentProcessExit-Monitor.
    $accessibility = @('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe')
    foreach ($soft in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
        $rel = "$soft\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        $ifeo = Get-B3nRegKey HKLM $rel
        foreach ($exe in @($ifeo.SubKeys)) {
            if (-not $exe) { continue }
            $k = Get-B3nRegKey HKLM "$rel\$exe"
            if (-not $k) { continue }
            $dbg = [string](Get-B3nRegValue $k 'Debugger')
            if ($dbg) {
                $r = Resolve-B3nCommand $dbg
                $flags = @('IFEODebugger'); if ($accessibility -contains $exe.ToLowerInvariant()) { $flags += 'IFEOAccessibility' }
                New-B3nArtifact -Check 'IFEO' -Category Persistence -Title "IFEO-Debugger fuer $exe" -Name $exe -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                    -User 'Alle Benutzer (HKLM)' -Path $r.Exe -CommandLine $dbg -Location "HKLM\$rel\$exe" -Flags $flags -FileInfo (Get-B3nFileInfo $r.Exe) -ArgFiles (Get-B3nArgFileInfos $r) `
                    -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKLM -SubPath "$rel\$exe" -ValueName 'Debugger')
            }
            $ver = [string](Get-B3nRegValue $k 'VerifierDlls')
            if ($ver) {
                $path = Resolve-B3nExecutablePath ($ver -split '\s+' | Select-Object -First 1)
                New-B3nArtifact -Check 'IFEO' -Category Persistence -Title "IFEO-VerifierDlls fuer $exe" -Name $exe -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                    -User 'Alle Benutzer (HKLM)' -Path $path -CommandLine $ver -Location "HKLM\$rel\$exe" -Flags 'IFEOVerifierDll', 'SensitiveLoadPoint' -FileInfo (Get-B3nFileInfo $path) `
                    -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKLM -SubPath "$rel\$exe" -ValueName 'VerifierDlls')
            }
            $gf = Get-B3nRegValue $k 'GlobalFlag'
            $gfInt = 0
            if ($gf -is [int]) { $gfInt = $gf } elseif ($gf) { try { $gfInt = [Convert]::ToInt32(([string]$gf -replace '^0x', ''), 16) } catch { } }
            if ($gfInt -band 0x200) {
                $speRel = "$soft\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\$exe"
                $spe = Get-B3nRegKey HKLM $speRel
                $mon = [string](Get-B3nRegValue $spe 'MonitorProcess')
                if ($mon) {
                    $r = Resolve-B3nCommand $mon
                    New-B3nArtifact -Check 'IFEO' -Category Persistence -Title "SilentProcessExit-Monitor fuer $exe" -Name $exe -Time $spe.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                        -User 'Alle Benutzer (HKLM)' -Path $r.Exe -CommandLine $mon -Location "HKLM\$speRel" -Flags 'SilentProcessExitMonitor' -FileInfo (Get-B3nFileInfo $r.Exe) `
                        -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKLM -SubPath $speRel -ValueName 'MonitorProcess')
                }
            }
        }

        # AppInit_DLLs: werden in jeden Prozess geladen, der user32.dll laedt.
        $rel = "$soft\Microsoft\Windows NT\CurrentVersion\Windows"
        $w = Get-B3nRegKey HKLM $rel
        $ai = [string](Get-B3nRegValue $w 'AppInit_DLLs')
        if ($ai.Trim()) {
            $load = (Get-B3nRegValue $w 'LoadAppInit_DLLs') -eq 1
            $flags = @('AppInitDlls', 'SensitiveLoadPoint'); if ($load) { $flags += 'AppInitEnabled' }
            foreach ($dll in ($ai -split '[,\s]+' | Where-Object { $_ })) {
                $path = Resolve-B3nExecutablePath $dll
                New-B3nArtifact -Check 'AppInit' -Category Persistence -Title "AppInit_DLLs: $dll" -Name $dll -Time $w.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                    -User 'Alle Benutzer (HKLM)' -Path $path -CommandLine $ai -Location "HKLM\$rel" -Flags $flags `
                    -FileInfo (Get-B3nFileInfo $path) -Details @{ LoadAppInit_DLLs = $load } `
                    -Remediation (New-B3nRegHint -Type RegistryValueSet -Hive HKLM -SubPath $rel -ValueName 'AppInit_DLLs' -Data '')
            }
        }
    }
    Get-B3nRegAutoruns -Check 'AppCert' -Hive HKLM -RelPath 'SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -Flags 'AppCertDll', 'SensitiveLoadPoint' -TitlePrefix 'AppCertDlls: '
}

# ------------------------------------------------------------------------------------------- Active Setup

function Get-B3nActiveSetup {
    foreach ($rel in 'SOFTWARE\Microsoft\Active Setup\Installed Components', 'SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components') {
        $root = Get-B3nRegKey HKLM $rel
        foreach ($sub in @($root.SubKeys)) {
            if (-not $sub) { continue }
            $k = Get-B3nRegKey HKLM "$rel\$sub"
            $stub = [string](Get-B3nRegValue $k 'StubPath')
            if (-not $stub.Trim()) { continue }
            $r = Resolve-B3nCommand $stub
            $label = Get-B3nFirst (Get-B3nRegValue $k '') (Get-B3nRegValue $k 'ComponentID') $sub
            New-B3nArtifact -Check 'ActiveSetup' -Category Persistence -Title "Active Setup: $label" -Name $sub -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User 'Alle Benutzer (HKLM)' -Path $r.Exe -CommandLine $stub -Location "HKLM\$rel\$sub" -FileInfo (Get-B3nFileInfo $r.Exe) -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
                -Details @{ IsInstalled = Get-B3nRegValue $k 'IsInstalled'; Version = Get-B3nRegValue $k 'Version' } `
                -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKLM -SubPath "$rel\$sub" -ValueName 'StubPath')
        }
    }
}

# ------------------------------------------------------------------------------------------- Shell-Erweiterungen

function Get-B3nShellExtensions {
    foreach ($rel in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved') {
        $k = Get-B3nRegKey HKLM $rel
        if (-not $k) { continue }
        foreach ($clsid in @($k.Values.Keys)) {
            if ($clsid -notmatch '^\{[0-9A-Fa-f\-]{36}\}$') { continue }
            $srv = Get-B3nClsidServer -Clsid $clsid
            if (-not $srv) { continue }
            New-B3nArtifact -Check 'ShellExtension' -Category Persistence -Title "Shell-Erweiterung: $(Get-B3nFirst ([string]$k.Values[$clsid]) $clsid)" -Name $clsid `
                -Time $k.LastWriteUtc -TimeKind 'Approved-Liste zuletzt geaendert' -User 'Alle Benutzer (HKLM)' `
                -Path $srv.Path -CommandLine $srv.Raw -Location "HKLM\$rel ($clsid)" -FileInfo (Get-B3nFileInfo $srv.Path) -Details @{ Server = $srv.Server; RegisteredIn = "$($srv.Hive)\$($srv.Key)" }
        }
    }
    foreach ($rel in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects', 'SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad') {
        $k = Get-B3nRegKey HKLM $rel
        if (-not $k) { continue }
        $ids = if ($rel -like '*DelayLoad') { @($k.Values.Keys | ForEach-Object { [string]$k.Values[$_] }) } else { @($k.SubKeys) }
        foreach ($clsid in $ids) {
            if ($clsid -notmatch '^\{[0-9A-Fa-f\-]{36}\}$') { continue }
            $srv = Get-B3nClsidServer -Clsid $clsid
            if (-not $srv) { continue }
            New-B3nArtifact -Check 'ShellExtension' -Category Persistence -Title "Explorer-Autostart-Objekt: $clsid" -Name $clsid -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User 'Alle Benutzer (HKLM)' -Path $srv.Path -CommandLine $srv.Raw -Location "HKLM\$rel" -FileInfo (Get-B3nFileInfo $srv.Path) -Details @{ Server = $srv.Server }
        }
    }
}

# ------------------------------------------------------------------------------------------- COM-Hijacking

function Get-B3nComHijack {
    foreach ($u in @($script:B3nUsers | Where-Object { $_.ClassesRoot })) {
        $root = Get-B3nRegKey HKU "$($u.ClassesRoot)\CLSID"
        foreach ($clsid in @($root.SubKeys)) {
            if (-not $clsid) { continue }
            foreach ($srv in 'InprocServer32', 'LocalServer32') {
                $s = Get-B3nRegKey HKU "$($u.ClassesRoot)\CLSID\$clsid\$srv"
                $v = [string](Get-B3nRegValue $s '')
                if (-not $v) { continue }
                $path = if ($srv -eq 'InprocServer32') { Resolve-B3nExecutablePath (Expand-B3nPath $v $u.ProfilePath) } else { (Resolve-B3nCommand $v $u.ProfilePath).Exe }
                # Hijack nur, wenn die Benutzerregistrierung eine systemweite Klasse auf einen ANDEREN Server umbiegt.
                # Gleicher Server in HKLM und HKCU (z. B. pro Benutzer installierte Apps mit Toast-Aktivierung) ist normal.
                $shadow = $false
                if (Get-B3nRegKey HKLM "SOFTWARE\Classes\CLSID\$clsid") {
                    $hv = [string](Get-B3nRegValue (Get-B3nRegKey HKLM "SOFTWARE\Classes\CLSID\$clsid\$srv") '')
                    $hp = if (-not $hv) { $null } elseif ($srv -eq 'InprocServer32') { Resolve-B3nExecutablePath (Expand-B3nPath $hv $u.ProfilePath) } else { (Resolve-B3nCommand $hv $u.ProfilePath).Exe }
                    $shadow = -not $hp -or -not $path -or ([string]$hp).TrimEnd('\') -ne ([string]$path).TrimEnd('\')
                }
                $flags = @($(if ($shadow) { 'ComHijackShadowsHKLM' } else { 'ComUserClsid' }))
                $urls = @()
                if ($v -match '(?i)scrobj\.dll') {
                    $su = [string](Get-B3nRegValue (Get-B3nRegKey HKU "$($u.ClassesRoot)\CLSID\$clsid\ScriptletURL") '')
                    $flags += 'ComScriptlet'
                    if ($su) { $urls += $su }
                }
                New-B3nArtifact -Check 'ComHijack' -Category Persistence -Title "Benutzer-COM-Objekt $clsid ($srv)" -Name $clsid -Time $s.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                    -User $u.User -Path $path -CommandLine $v -Location "HKU\$($u.Sid)_Classes\CLSID\$clsid\$srv" -Flags $flags -FileInfo (Get-B3nFileInfo $path) -Urls $urls `
                    -Details @{ UeberdecktHKLM = $shadow } `
                    -Remediation (New-B3nRegHint -Type RegistryKeyDelete -Hive HKU -UserEntry $u -Classes -SubPath "CLSID\$clsid")
            }
        }
    }
}

# ------------------------------------------------------------------------------------------- Netsh / LSA / Print Monitors

function Get-B3nSensitiveDlls {
    foreach ($rel in 'SOFTWARE\Microsoft\NetSh', 'SOFTWARE\WOW6432Node\Microsoft\NetSh') {
        $k = Get-B3nRegKey HKLM $rel
        if (-not $k) { continue }
        foreach ($n in @($k.Values.Keys)) {
            $dll = [string]$k.Values[$n]
            if (-not $dll) { continue }
            $path = Resolve-B3nExecutablePath $dll
            New-B3nArtifact -Check 'NetshHelper' -Category Persistence -Title "Netsh-Helper: $n" -Name $n -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User 'Alle Benutzer (HKLM)' -Path $path -CommandLine $dll -Location "HKLM\$rel" -Flags 'SensitiveLoadPoint' -FileInfo (Get-B3nFileInfo $path) `
                -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKLM -SubPath $rel -ValueName $n)
        }
    }
    foreach ($spec in @(
            @{ Rel = 'SYSTEM\CurrentControlSet\Control\Lsa'; Values = @('Authentication Packages', 'Notification Packages', 'Security Packages') },
            @{ Rel = 'SYSTEM\CurrentControlSet\Control\Lsa\OSConfig'; Values = @('Security Packages') })) {
        $k = Get-B3nRegKey HKLM $spec.Rel
        if (-not $k) { continue }
        foreach ($vn in $spec.Values) {
            foreach ($pkg in @(Get-B3nRegValue $k $vn)) {
                $pkg = ([string]$pkg).Trim().Trim('"')
                if (-not $pkg) { continue }
                $file = if ([IO.Path]::HasExtension($pkg)) { $pkg } else { "$pkg.dll" }
                $path = Resolve-B3nExecutablePath $file
                # Keine automatische Remediation: falsche Aenderungen an LSA verhindern die Anmeldung.
                New-B3nArtifact -Check 'LsaPackage' -Category Persistence -Title "LSA ($vn): $pkg" -Name $pkg -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                    -User 'SYSTEM (lsass.exe)' -Path $path -CommandLine $pkg -Location "HKLM\$($spec.Rel)\$vn" -Flags 'SensitiveLoadPoint' -FileInfo (Get-B3nFileInfo $path) `
                    -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Wert '$vn' unter HKLM\$($spec.Rel) manuell bereinigen (Backup!), danach Neustart." })
            }
        }
    }
    $rel = 'SYSTEM\CurrentControlSet\Control\Print\Monitors'
    $mon = Get-B3nRegKey HKLM $rel
    foreach ($sub in @($mon.SubKeys)) {
        if (-not $sub) { continue }
        $k = Get-B3nRegKey HKLM "$rel\$sub"
        $dll = [string](Get-B3nRegValue $k 'Driver')
        if (-not $dll) { continue }
        $path = Resolve-B3nExecutablePath $dll
        New-B3nArtifact -Check 'PrintMonitor' -Category Persistence -Title "Print Monitor: $sub" -Name $sub -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
            -User 'SYSTEM (spoolsv.exe)' -Path $path -CommandLine $dll -Location "HKLM\$rel\$sub" -Flags 'SensitiveLoadPoint' -FileInfo (Get-B3nFileInfo $path) `
            -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Schluessel HKLM\$rel\$sub nach Backup entfernen, Druckwarteschlange neu starten." })
    }
}

# ------------------------------------------------------------------------------------------- Autostart-Ordner

function Get-B3nStartupFolders {
    $dirs = New-Object System.Collections.Generic.List[object]
    $machineDefault = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
    $dirs.Add(@{ Dir = $machineDefault; User = 'Alle Benutzer' })
    $usf = Get-B3nRegKey HKLM 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $common = [string](Get-B3nRegValue $usf 'Common Startup')
    if ($common) {
        $exp = [Environment]::ExpandEnvironmentVariables($common).TrimEnd('\')
        if ($exp -ne $machineDefault.TrimEnd('\')) {
            New-B3nArtifact -Check 'StartupFolder' -Category Persistence -Title "Autostart-Ordner (Alle Benutzer) umgeleitet: $exp" -Name 'Common Startup' -Time $usf.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User 'Alle Benutzer' -Path $exp -Location 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Flags 'StartupFolderRedirected'
            $dirs.Add(@{ Dir = $exp; User = 'Alle Benutzer' })
        }
    }
    foreach ($u in Get-B3nUserProfiles) {
        if ($u.IsSystem) { continue }
        $default = "$($u.ProfilePath)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
        $dirs.Add(@{ Dir = $default; User = $u.User })
        if ($u.Root) {
            $rel = 'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
            $k = Get-B3nRegKey HKU "$($u.Root)\$rel"
            $v = [string](Get-B3nRegValue $k 'Startup')
            if ($v) {
                $exp = (Expand-B3nPath $v $u.ProfilePath).TrimEnd('\')
                if ($exp -ne $default) {
                    New-B3nArtifact -Check 'StartupFolder' -Category Persistence -Title "Autostart-Ordner umgeleitet: $exp" -Name 'Startup' -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                        -User $u.User -Path $exp -Location "HKU\$($u.Sid)\$rel" -Flags 'StartupFolderRedirected' `
                        -Remediation (New-B3nRegHint -Type RegistryValueSet -Hive HKU -UserEntry $u -SubPath $rel -ValueName 'Startup' -Data '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
                    $dirs.Add(@{ Dir = $exp; User = $u.User })
                }
            }
        }
    }

    $shell = New-Object -ComObject WScript.Shell
    try {
        foreach ($d in $dirs) {
            if (-not (Test-Path -LiteralPath $d.Dir)) { continue }
            foreach ($f in Get-B3nChildItem -LiteralPath $d.Dir -File -Force) {
                if ($f.Name -eq 'desktop.ini') { continue }
                $target = $f.FullName; $cmd = $f.FullName; $argFiles = @(); $urls = @()
                if ($f.Extension -eq '.lnk') {
                    try {
                        $sc = $shell.CreateShortcut($f.FullName)
                        if ($sc.TargetPath) { $target = $sc.TargetPath }
                        $cmd = ("`"$target`" $($sc.Arguments)").Trim()
                        $r = Resolve-B3nCommand $cmd
                        $argFiles = Get-B3nArgFileInfos $r; $urls = $r.Urls
                    }
                    catch { }
                }
                elseif ($f.Extension -eq '.url') {
                    $urlLine = Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue | Where-Object { $_ -match '^URL=' } | Select-Object -First 1
                    if ($urlLine) { $urls = @($urlLine.Substring(4)); $cmd = $urlLine.Substring(4) }
                }
                New-B3nArtifact -Check 'StartupFolder' -Category Persistence -Title "Autostart-Ordner: $($f.Name)" -Name $f.Name `
                    -Time $f.CreationTimeUtc -TimeKind 'Datei im Autostart-Ordner angelegt' -ExtraTimes @(New-B3nTime $f.LastWriteTimeUtc 'Datei geaendert') `
                    -User $d.User -Path $target -CommandLine $cmd -Location $f.FullName -Flags 'StartupFolderItem' `
                    -FileInfo (Get-B3nFileInfo $target) -ArgFiles $argFiles -Urls $urls `
                    -Remediation ([pscustomobject]@{ Type = 'FileQuarantine'; Path = $f.FullName })
            }
        }
    }
    finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
}

# ------------------------------------------------------------------------------------------- Geplante Aufgaben

function Get-B3nXmlText { param($Node, [string]$XPath) $n = $Node.SelectSingleNode($XPath); if ($n) { return $n.InnerText.Trim() } return $null }
function Get-B3nX { param([string]$Name) return "*[local-name()='$Name']" }

# DynamicInfo: Version(4) + Erstellung FILETIME(8) + letzter Start FILETIME(8) + ...
function ConvertFrom-B3nTaskDynamicInfo {
    param([byte[]]$Data)
    if (-not $Data -or $Data.Length -lt 20) { return $null }
    [pscustomobject]@{ CreatedUtc = ConvertFrom-B3nFileTime ([BitConverter]::ToInt64($Data, 4)); LastRunUtc = ConvertFrom-B3nFileTime ([BitConverter]::ToInt64($Data, 12)) }
}

function Get-B3nTaskCacheTree {
    $base = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    $map = @{}
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push('')
    while ($stack.Count) {
        $rel = $stack.Pop()
        $k = Get-B3nRegKey HKLM "$base$rel"
        if (-not $k) { continue }
        if ($k.Values.ContainsKey('Id')) {
            $sd = $k.Values['SD']
            $map[$rel.ToLowerInvariant()] = [pscustomobject]@{
                TaskPath = $rel; Id = [string]$k.Values['Id']; HasSD = ($sd -is [byte[]] -and $sd.Length -gt 0)
                Index = $k.Values['Index']; LastWriteUtc = $k.LastWriteUtc
            }
        }
        foreach ($s in $k.SubKeys) { if ($s) { $stack.Push("$rel\$s") } }
    }
    return $map
}

# Extrahiert lesbare UTF-16-Strings aus einem Binaerblob (TaskCache\Tasks\{ID}\Actions).
function Get-B3nUnicodeStrings {
    param([byte[]]$Data, [int]$MinLength = 4)
    if (-not $Data) { return @() }
    $text = [Text.Encoding]::Unicode.GetString($Data)
    @([regex]::Matches($text, "[\x20-\x7E\u00A0-\u00FF]{$MinLength,}") | ForEach-Object { $_.Value })
}

function Get-B3nScheduledTasks {
    $root = Join-Path $env:SystemRoot 'System32\Tasks'
    $tree = Get-B3nTaskCacheTree
    if ($tree.Count -eq 0) { Add-B3nCheckNote 'TaskCache\Tree nicht lesbar - Erkennung versteckter Tasks eingeschraenkt' }
    $seen = @{}
    $listErr = $null
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable listErr)
    if ($listErr) { Add-B3nCheckNote "Nicht alle Task-Ordner lesbar ($(@($listErr).Count) Fehler)" }
    foreach ($f in $files) {
        $taskPath = $f.FullName.Substring($root.Length)
        $seen[$taskPath.ToLowerInvariant()] = $true
        $t = $tree[$taskPath.ToLowerInvariant()]
        $flags = @()
        if (-not $t -and $tree.Count) { $flags += 'TaskNoRegistry' }
        elseif ($t -and -not $t.HasSD) { $flags += 'TaskHiddenNoSD' }

        $xml = New-Object Xml.XmlDocument
        $xml.XmlResolver = $null
        try { $xml.Load($f.FullName) }
        catch {
            New-B3nArtifact -Check 'ScheduledTask' -Category Persistence -Title "Geplante Aufgabe mit ungueltigem XML: $taskPath" -Name $f.Name -Time $f.CreationTimeUtc -TimeKind 'Datei angelegt' `
                -Location $f.FullName -Flags ($flags + 'TaskXmlInvalid') -Details @{ Fehler = $_.Exception.Message }
            continue
        }
        $ri = "//$(Get-B3nX 'RegistrationInfo')"
        $author = Get-B3nXmlText $xml "$ri/$(Get-B3nX 'Author')"
        $regDateText = Get-B3nXmlText $xml "$ri/$(Get-B3nX 'Date')"
        $principal = Get-B3nFirst (Get-B3nXmlText $xml "//$(Get-B3nX 'Principal')/$(Get-B3nX 'UserId')") (Get-B3nXmlText $xml "//$(Get-B3nX 'Principal')/$(Get-B3nX 'GroupId')")
        if ($principal -like 'S-1-*') { $principal = Resolve-B3nSid $principal }
        $runLevel = Get-B3nXmlText $xml "//$(Get-B3nX 'Principal')/$(Get-B3nX 'RunLevel')"
        $hidden = (Get-B3nXmlText $xml "//$(Get-B3nX 'Settings')/$(Get-B3nX 'Hidden')") -eq 'true'
        $enabled = (Get-B3nXmlText $xml "//$(Get-B3nX 'Settings')/$(Get-B3nX 'Enabled')") -ne 'false'
        $triggers = @($xml.SelectNodes("//$(Get-B3nX 'Triggers')/*") | ForEach-Object { $_.LocalName }) -join ', '
        if ($hidden) { $flags += 'TaskHiddenSetting' }
        if (-not $enabled) { $flags += 'TaskDisabled' }

        $regDate = $null
        if ($regDateText) {
            $tmp = [datetime]::MinValue
            if ([datetime]::TryParse($regDateText, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeLocal, [ref]$tmp)) { $regDate = $tmp.ToUniversalTime() }
        }
        $dyn = $null
        if ($t) { $dyn = ConvertFrom-B3nTaskDynamicInfo (Get-B3nRegValue (Get-B3nRegKey HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$($t.Id)") 'DynamicInfo') }
        $created = Get-B3nFirst $(if ($dyn) { $dyn.CreatedUtc }) $regDate $f.CreationTimeUtc
        $extra = @(
            New-B3nTime $(if ($dyn) { $dyn.LastRunUtc }) 'Letzter Start (TaskCache)'
            New-B3nTime $f.CreationTimeUtc 'Task-Datei angelegt'
            New-B3nTime $f.LastWriteTimeUtc 'Task-Datei geaendert'
        )
        $leafName = Split-Path -Leaf $taskPath
        $folder = $taskPath.Substring(0, $taskPath.Length - $leafName.Length)
        $remediation = if ($flags -contains 'TaskHiddenNoSD' -or $flags -contains 'TaskNoRegistry') {
            [pscustomobject]@{ Type = 'Manual'; Hinweis = 'Versteckte/inkonsistente Aufgabe: ueber die Aufgabenplanung nicht sichtbar. Entfernen nur als SYSTEM (TaskCache\Tree, TaskCache\Tasks und XML-Datei) nach Backup.' }
        }
        else { [pscustomobject]@{ Type = 'ScheduledTaskDisable'; TaskPath = $folder; TaskName = $leafName; XmlFile = $f.FullName } }

        $actions = @($xml.SelectNodes("//$(Get-B3nX 'Actions')/*"))
        if ($actions.Count -eq 0) { $actions = @($null) }
        foreach ($a in $actions) {
            $cmdLine = $null; $path = $null; $argFiles = @(); $urls = @(); $details = @{}
            if ($a -and $a.LocalName -eq 'Exec') {
                $cmd = [string](Get-B3nXmlText $a (Get-B3nX 'Command'))
                $arg = Get-B3nXmlText $a (Get-B3nX 'Arguments')
                $cmdLine = ("`"$($cmd.Trim('"'))`" $arg").Trim()
                $r = Resolve-B3nCommand $cmdLine
                $path = $r.Exe; $argFiles = Get-B3nArgFileInfos $r; $urls = $r.Urls
                $details.WorkingDirectory = Get-B3nXmlText $a (Get-B3nX 'WorkingDirectory')
            }
            elseif ($a -and $a.LocalName -eq 'ComHandler') {
                $clsid = Get-B3nXmlText $a (Get-B3nX 'ClassId')
                $srv = Get-B3nClsidServer -Clsid $clsid
                $cmdLine = "COM-Handler $clsid"
                if ($srv) { $path = $srv.Path; $cmdLine += " -> $($srv.Raw)" }
                $details.ComData = Get-B3nXmlText $a (Get-B3nX 'Data')
            }
            elseif ($a) { $cmdLine = "Aktion $($a.LocalName)" }
            $details.Author = $author; $details.RunLevel = $runLevel; $details.Triggers = $triggers; $details.Enabled = $enabled
            $details.Hidden = $hidden; $details.TaskCacheId = $(if ($t) { $t.Id })
            New-B3nArtifact -Check 'ScheduledTask' -Category Persistence -Title "Geplante Aufgabe: $taskPath" -Name $leafName `
                -Time $created -TimeKind 'Aufgabe registriert' -ExtraTimes $extra -User $principal `
                -Path $path -CommandLine $cmdLine -Location $f.FullName -Flags $flags -FileInfo (Get-B3nFileInfo $path) -ArgFiles $argFiles -Urls $urls `
                -Details $details -Remediation $remediation
        }
    }

    # Aufgaben, die nur noch in der Registry existieren (XML geloescht) - typisch fuer Verschleierung.
    $orphans = 0
    foreach ($key in @($tree.Keys)) {
        if ($seen.ContainsKey($key)) { continue }
        $t = $tree[$key]
        $task = Get-B3nRegKey HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$($t.Id)"
        $actionsBlob = Get-B3nRegValue $task 'Actions'
        # Tree-Eintrag ohne Aufgabendefinition (Tasks\{Id} fehlt/ohne Aktionen) kann nichts ausfuehren: Windows-Rest, kein Fund.
        if (-not ($actionsBlob -is [byte[]] -and $actionsBlob.Length)) { $orphans++; continue }
        $strings = @(Get-B3nUnicodeStrings $actionsBlob)
        $cmd = ($strings -join ' ')
        $r = Resolve-B3nCommand ($strings | Where-Object { $_ -match '\\|\.exe' } | Select-Object -First 1)
        $dyn = ConvertFrom-B3nTaskDynamicInfo (Get-B3nRegValue $task 'DynamicInfo')
        $flags = @('TaskNoXml'); if (-not $t.HasSD) { $flags += 'TaskHiddenNoSD' }
        New-B3nArtifact -Check 'ScheduledTask' -Category Persistence -Title "Geplante Aufgabe nur in Registry: $($t.TaskPath)" -Name (Split-Path -Leaf $t.TaskPath) `
            -Time $(if ($dyn -and $dyn.CreatedUtc) { $dyn.CreatedUtc } else { $t.LastWriteUtc }) -TimeKind 'Aufgabe registriert' -ExtraTimes @(New-B3nTime $(if ($dyn) { $dyn.LastRunUtc }) 'Letzter Start (TaskCache)') `
            -Path $r.Exe -CommandLine $cmd -Location "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree$($t.TaskPath)" -Flags $flags `
            -FileInfo (Get-B3nFileInfo $r.Exe) -Details @{ TaskCacheId = $t.Id; RegistryPath = Get-B3nRegValue $task 'Path' } `
            -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = 'Registry-Reste der Aufgabe (TaskCache\Tree und \Tasks) als SYSTEM nach Backup entfernen.' })
    }
    if ($orphans) { Add-B3nCheckNote "$orphans verwaiste TaskCache-Tree-Eintraege ohne Aufgabendefinition ignoriert (nicht ausfuehrbar)" }
}

# ------------------------------------------------------------------------------------------- Dienste und Treiber

function Get-B3nServices {
    $base = 'SYSTEM\CurrentControlSet\Services'
    $root = Get-B3nRegKey HKLM $base
    $startNames = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Automatisch'; 3 = 'Manuell'; 4 = 'Deaktiviert' }
    foreach ($name in @($root.SubKeys)) {
        if (-not $name) { continue }
        $k = Get-B3nRegKey HKLM "$base\$name"
        if (-not $k) { continue }
        $typeRaw = Get-B3nRegValue $k 'Type'
        $img = [string](Get-B3nRegValue $k 'ImagePath')
        if ($null -eq $typeRaw -and -not $img) { continue }
        $type = if ($null -ne $typeRaw) { [int]$typeRaw } else { 0 }
        $isDriver = ($type -band 0x0F) -ne 0
        if (-not $img) { if ($isDriver) { $img = "System32\drivers\$name.sys" } else { continue } }
        $start = Get-B3nRegValue $k 'Start'
        $params = Get-B3nRegKey HKLM "$base\$name\Parameters"
        $svcDll = [string](Get-B3nFirst (Get-B3nRegValue $params 'ServiceDll') (Get-B3nRegValue $k 'ServiceDll'))
        $r = Resolve-B3nCommand $img
        $mainPath = if ($svcDll) { Resolve-B3nExecutablePath $svcDll } else { $r.Exe }

        $flags = @()
        if ($isDriver) { $flags += 'KernelDriver' }
        if ($start -eq 4) { $flags += 'ServiceDisabled' }
        if ($img -notmatch '^\s*"' -and ([string]$r.Exe) -match ' ' -and (Get-B3nPathClass $r.Exe) -ne 'System') { $flags += 'ServiceUnquotedPath' }
        $kind = if ($isDriver) { 'Treiber' } else { 'Dienst' }
        $display = [string](Get-B3nRegValue $k 'DisplayName')
        $startText = if ($null -ne $start -and $startNames.ContainsKey([int]$start)) { $startNames[[int]$start] } else { $start }
        New-B3nArtifact -Check $(if ($isDriver) { 'Driver' } else { 'Service' }) -Category Persistence `
            -Title "$($kind): $name$(if ($display -and $display -notlike '@*') { " ($display)" })" -Name $name `
            -Time $k.LastWriteUtc -TimeKind 'Dienst-Schluessel zuletzt geaendert' -User ([string](Get-B3nRegValue $k 'ObjectName')) `
            -Path $mainPath -CommandLine $img -Location "HKLM\$base\$name" -Flags $flags `
            -FileInfo (Get-B3nFileInfo $mainPath) -ArgFiles $(if (-not $isDriver) { Get-B3nArgFileInfos $r }) -Urls $r.Urls `
            -Details @{ Start = $startText; Type = ('0x{0:X}' -f $type); ServiceDll = $svcDll; ServiceHost = $(if ($svcDll) { $r.Exe }) } `
            -Remediation ([pscustomobject]@{ Type = 'ServiceDisable'; Name = $name })

        $fc = [string](Get-B3nRegValue $k 'FailureCommand')
        if ($fc) {
            $rf = Resolve-B3nCommand $fc
            New-B3nArtifact -Check 'Service' -Category Persistence -Title "Wiederherstellungsbefehl von Dienst $name" -Name $name `
                -Time $k.LastWriteUtc -TimeKind 'Dienst-Schluessel zuletzt geaendert' -Path $rf.Exe -CommandLine $fc -Location "HKLM\$base\$name\FailureCommand" `
                -Flags 'ServiceFailureCommand' -FileInfo (Get-B3nFileInfo $rf.Exe) -ArgFiles (Get-B3nArgFileInfos $rf) `
                -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKLM -SubPath "$base\$name" -ValueName 'FailureCommand')
        }
    }
}

# ------------------------------------------------------------------------------------------- WMI

function Get-B3nWmiPersistence {
    foreach ($ns in 'root\subscription', 'root\default') {
        try {
            $filters = @(Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction Stop)
            $consumers = @(Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction Stop)
            $bindings = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction Stop)
        }
        catch { Add-B3nCheckNote "$ns : $($_.Exception.Message)"; continue }
        foreach ($c in $consumers) {
            if (-not $c) { continue }
            $cls = $c.CimClass.CimClassName
            $bound = @($bindings | Where-Object { $_ -and $_.Consumer -and $_.Consumer.Name -eq $c.Name -and $_.Consumer.CimSystemProperties.ClassName -eq $cls })
            $filterNames = @($bound | ForEach-Object { $_.Filter.Name })
            $queries = @($filters | Where-Object { $_ -and $filterNames -contains $_.Name } | ForEach-Object { $_.Query })
            $flags = @(); $cmd = $null; $text = $null; $path = $null
            if ($cls -eq 'CommandLineEventConsumer') {
                $flags += 'WmiCommandLineConsumer'
                $cmd = Get-B3nFirst $c.CommandLineTemplate $c.ExecutablePath
                $path = (Resolve-B3nCommand $cmd).Exe
            }
            elseif ($cls -eq 'ActiveScriptEventConsumer') {
                $flags += 'WmiScriptConsumer'
                $text = $c.ScriptText
                $cmd = "$($c.ScriptingEngine): $(Get-B3nFirst $c.ScriptFileName '(eingebettetes Skript)')"
                $path = $c.ScriptFileName
            }
            else { $cmd = $cls }
            if (-not $bound.Count) { $flags += 'WmiUnbound' }
            $creator = $null
            try { if ($c.CreatorSID) { $creator = Resolve-B3nSid ((New-Object Security.Principal.SecurityIdentifier ([byte[]]$c.CreatorSID), 0).Value) } } catch { }
            New-B3nArtifact -Check 'WMI' -Category Persistence -Title "WMI-Consumer $cls '$($c.Name)'" -Name $c.Name `
                -User $creator -Path $path -CommandLine $cmd -Text "$text`n$($queries -join "`n")" -Location "$ns\$cls" -Flags $flags `
                -FileInfo (Get-B3nFileInfo $path) -Details @{ Namespace = $ns; Filter = $filterNames; Query = $queries } `
                -Remediation ([pscustomobject]@{ Type = 'WmiRemove'; Namespace = $ns; ConsumerClass = $cls; ConsumerName = $c.Name; FilterNames = $filterNames })
        }
    }
}

# ------------------------------------------------------------------------------------------- Browser-Erweiterungen

function Read-B3nJson {
    param([string]$Path)
    if (-not $Path -or -not ([IO.File]::Exists($Path))) { return $null }
    if (-not $script:B3nJson) {
        Add-Type -AssemblyName System.Web.Extensions
        $script:B3nJson = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $script:B3nJson.MaxJsonLength = [int]::MaxValue
    }
    try { return $script:B3nJson.DeserializeObject([Text.Encoding]::UTF8.GetString((Read-B3nFileBytes $Path -MaxBytes 50MB))) } catch { return $null }
}

# Sicherer Zugriff auf verschachtelte Dictionaries (fehlende Schluessel -> $null).
function Get-B3nJsonValue {
    param($Object, [string[]]$Keys)
    $cur = $Object
    foreach ($k in $Keys) {
        # Dictionary<string,object> (JavaScriptSerializer) implementiert Contains nur explizit - in PS 5.1 nur ueber das Interface aufrufbar.
        if ($cur -is [Collections.IDictionary] -and [Collections.IDictionary].GetMethod('Contains').Invoke($cur, @($k))) { $cur = $cur[$k] } else { return $null }
    }
    return $cur
}

function Get-B3nExtensionName {
    param($Manifest, [string]$ExtDir)
    $name = [string](Get-B3nJsonValue $Manifest 'name')
    if ($name -match '^__MSG_(.+)__$' -and $ExtDir) {
        $key = $Matches[1]
        $loc = [string](Get-B3nJsonValue $Manifest 'default_locale')
        $msgs = Read-B3nJson (Join-Path $ExtDir "_locales\$loc\messages.json")
        if ($msgs -is [Collections.IDictionary]) {
            foreach ($mk in @($msgs.Keys)) { if ($mk -ieq $key) { return [string](Get-B3nJsonValue $msgs[$mk] 'message') } }
        }
    }
    return $name
}

function Get-B3nBrowserExtensions {
    $chromium = [ordered]@{ 'Chrome' = 'AppData\Local\Google\Chrome\User Data'; 'Edge' = 'AppData\Local\Microsoft\Edge\User Data'; 'Brave' = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'; 'Vivaldi' = 'AppData\Local\Vivaldi\User Data' }
    $locationNames = @{ 1 = 'Store/intern'; 2 = 'Extern (Prefs)'; 3 = 'Extern (Registry)'; 4 = 'Entpackt (Entwicklermodus)'; 5 = 'Komponente'; 6 = 'Extern (Download)'; 7 = 'Richtlinie (Download)'; 8 = 'Kommandozeile'; 9 = 'Richtlinie'; 10 = 'Externe Komponente' }
    $risky = @('cookies', 'webRequest', 'webRequestBlocking', 'nativeMessaging', 'debugger', 'proxy', 'management', 'clipboardRead', 'desktopCapture')
    foreach ($u in Get-B3nUserProfiles) {
        if ($u.IsSystem) { continue }
        foreach ($browser in $chromium.Keys) {
            $root = Join-Path $u.ProfilePath $chromium[$browser]
            if (-not (Test-Path -LiteralPath $root)) { continue }
            foreach ($prof in Get-B3nChildItem -LiteralPath $root -Directory) {
                $prefs = Read-B3nJson (Join-Path $prof.FullName 'Preferences')
                $secure = Read-B3nJson (Join-Path $prof.FullName 'Secure Preferences')
                if (-not $prefs -and -not $secure) { continue }
                $settings = @{}
                foreach ($src in $prefs, $secure) {
                    $s = Get-B3nJsonValue $src 'extensions', 'settings'
                    if ($s -is [Collections.IDictionary]) { foreach ($id in @($s.Keys)) { $settings[$id] = $s[$id] } }
                }
                $extRoot = Join-Path $prof.FullName 'Extensions'
                if (Test-Path -LiteralPath $extRoot) {
                    foreach ($d in Get-B3nChildItem -LiteralPath $extRoot -Directory) { if (-not $settings.ContainsKey($d.Name)) { $settings[$d.Name] = @{} } }
                }
                foreach ($id in @($settings.Keys)) {
                    $st = $settings[$id]
                    $location = Get-B3nJsonValue $st 'location'
                    if ($location -in 5, 10) { continue }
                    $extDir = [string](Get-B3nJsonValue $st 'path')
                    if ($extDir -and -not [IO.Path]::IsPathRooted($extDir)) { $extDir = Join-Path $extRoot $extDir }
                    if (-not $extDir -or -not (Test-Path -LiteralPath $extDir)) {
                        $ver = Get-B3nChildItem -LiteralPath (Join-Path $extRoot $id) -Directory | Sort-Object Name -Descending | Select-Object -First 1
                        $extDir = if ($ver) { $ver.FullName } else { $null }
                    }
                    $manifest = if ($extDir) { Read-B3nJson (Join-Path $extDir 'manifest.json') } else { Get-B3nJsonValue $st 'manifest' }
                    if (-not $manifest -and -not $location) { continue }
                    $name = Get-B3nFirst (Get-B3nExtensionName $manifest $extDir) $id
                    $perms = @(@(Get-B3nJsonValue $manifest 'permissions') + @(Get-B3nJsonValue $manifest 'host_permissions') | Where-Object { $_ -is [string] })
                    $flags = @()
                    if ($location -in 4, 8) { $flags += 'ExtUnpacked' }
                    elseif ($location -in 2, 3, 6) { $flags += 'ExtExternal' }
                    $broad = @($perms | Where-Object { $_ -in '<all_urls>', '*://*/*', 'http://*/*', 'https://*/*' }).Count -gt 0
                    $riskyHits = @($perms | Where-Object { $risky -contains $_ })
                    if ($broad -and $riskyHits.Count) { $flags += 'ExtRiskyPermissions' }
                    $installTime = ConvertFrom-B3nWebkitTime (Get-B3nFirst (Get-B3nJsonValue $st 'first_install_time') (Get-B3nJsonValue $st 'install_time'))
                    $locText = if ($null -ne $location -and $locationNames.ContainsKey([int]$location)) { $locationNames[[int]$location] } else { $location }
                    New-B3nArtifact -Check 'BrowserExtension' -Category Persistence -Title "$browser-Erweiterung: $name" -Name $id `
                        -Time $installTime -TimeKind 'Installiert' -User $u.User -Path $extDir -Location "$browser/$($prof.Name)" -Flags $flags `
                        -Details @{ Id = $id; Version = Get-B3nJsonValue $manifest 'version'; Location = $locText; FromWebstore = Get-B3nJsonValue $st 'from_webstore'; Permissions = $perms; RiskyPermissions = $riskyHits } `
                        -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Erweiterung '$name' ($id) im Browser ($browser, Profil $($prof.Name)) entfernen." })
                }
            }
        }

        $ffRoot = Join-Path $u.ProfilePath 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ffRoot) {
            foreach ($prof in Get-B3nChildItem -LiteralPath $ffRoot -Directory) {
                $json = Read-B3nJson (Join-Path $prof.FullName 'extensions.json')
                foreach ($a in @(Get-B3nJsonValue $json 'addons')) {
                    if (-not $a -or (Get-B3nJsonValue $a 'type') -ne 'extension') { continue }
                    $loc = [string](Get-B3nJsonValue $a 'location')
                    if ($loc -in 'app-builtin', 'app-system-defaults', 'app-system-addons', 'app-builtin-addons') { continue }
                    $signed = Get-B3nJsonValue $a 'signedState'
                    $flags = @()
                    if ($loc -eq 'app-profile' -and $null -ne $signed -and [int]$signed -le 0) { $flags += 'ExtUnsigned' }
                    if ($loc -like 'winreg-*' -or $loc -like 'app-system-*') { $flags += 'ExtExternal' }
                    $installed = Get-B3nJsonValue $a 'installDate'
                    $name = Get-B3nFirst (Get-B3nJsonValue $a 'defaultLocale', 'name') (Get-B3nJsonValue $a 'id')
                    New-B3nArtifact -Check 'BrowserExtension' -Category Persistence -Title "Firefox-Erweiterung: $name" -Name (Get-B3nJsonValue $a 'id') `
                        -Time $(if ($installed) { [DateTimeOffset]::FromUnixTimeMilliseconds([long]$installed).UtcDateTime }) -TimeKind 'Installiert' `
                        -User $u.User -Path (Get-B3nJsonValue $a 'path') -Location "Firefox/$($prof.Name)" -Flags $flags `
                        -Details @{ Version = Get-B3nJsonValue $a 'version'; Location = $loc; SignedState = $signed; Active = Get-B3nJsonValue $a 'active'; SourceUri = Get-B3nJsonValue $a 'sourceURI' } `
                        -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Erweiterung '$name' in Firefox (Profil $($prof.Name)) entfernen." })
                }
            }
        }
    }

    # Per Richtlinie zwangsinstallierte Erweiterungen (legitim in Unternehmen, aber auch von Malware genutzt).
    foreach ($root in Get-B3nRegRoots) {
        foreach ($rel in 'Policies\Google\Chrome\ExtensionInstallForcelist', 'Policies\Microsoft\Edge\ExtensionInstallForcelist', 'Policies\BraveSoftware\Brave\ExtensionInstallForcelist') {
            $full = Get-B3nRegFull $root "$($root.Soft)\$rel"
            $k = Get-B3nRegKey $root.Hive $full
            if (-not $k) { continue }
            foreach ($n in @($k.Values.Keys)) {
                $v = [string]$k.Values[$n]
                if (-not $v) { continue }
                $parts = $v -split ';', 2
                $flags = @('ExtForceInstalled')
                if ($parts.Count -gt 1 -and $parts[1] -notmatch '(?i)^https://(clients2\.google\.com|edge\.microsoft\.com)/') { $flags += 'ExtForceInstalledCustomUrl' }
                New-B3nArtifact -Check 'ExtForcelist' -Category Persistence -Title "Zwangsinstallierte Erweiterung: $($parts[0])" -Name $parts[0] `
                    -Time $k.LastWriteUtc -TimeKind 'Richtlinie zuletzt geaendert' -User (Get-B3nUserLabel $root.User) -CommandLine $v `
                    -Location "$($root.Hive)\$full" -Flags $flags -Urls @($parts | Select-Object -Skip 1) `
                    -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive $root.Hive -UserEntry $root.User -SubPath "$($root.Soft)\$rel" -ValueName $n)
            }
        }
    }
}

# ------------------------------------------------------------------------------------------- GPO-/Logon-Skripte

function Get-B3nGpoScripts {
    # Lokale Richtlinie: scripts.ini / psscripts.ini
    $iniFiles = @(
        "$env:SystemRoot\System32\GroupPolicy\Machine\Scripts\scripts.ini", "$env:SystemRoot\System32\GroupPolicy\Machine\Scripts\psscripts.ini",
        "$env:SystemRoot\System32\GroupPolicy\User\Scripts\scripts.ini", "$env:SystemRoot\System32\GroupPolicy\User\Scripts\psscripts.ini"
    )
    if (Test-Path -LiteralPath "$env:SystemRoot\System32\GroupPolicyUsers") {
        $iniFiles += @(Get-B3nChildItem -LiteralPath "$env:SystemRoot\System32\GroupPolicyUsers" -Recurse -File -Force | Where-Object { $_.Name -in 'scripts.ini', 'psscripts.ini' } | ForEach-Object { $_.FullName })
    }
    foreach ($ini in $iniFiles) {
        if (-not (Test-Path -LiteralPath $ini)) { continue }
        $file = Get-Item -LiteralPath $ini -Force
        $section = ''; $entries = @{}
        foreach ($line in (Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue)) {
            if ($line -match '^\s*\[(.+)\]\s*$') { $section = $Matches[1]; continue }
            if ($line -match '^\s*(\d+)(CmdLine|Parameters)\s*=\s*(.*)$') {
                $key = "$section|$($Matches[1])"
                if (-not $entries.ContainsKey($key)) { $entries[$key] = @{ Section = $section; CmdLine = ''; Parameters = '' } }
                $entries[$key][$Matches[2]] = $Matches[3]
            }
        }
        foreach ($e in $entries.Values) {
            if (-not $e.CmdLine) { continue }
            $cmd = "`"$($e.CmdLine)`" $($e.Parameters)".Trim()
            $r = Resolve-B3nCommand $cmd
            New-B3nArtifact -Check 'GpoScript' -Category Persistence -Title "Lokales Richtlinien-Skript ($($e.Section)): $($e.CmdLine)" -Name $e.CmdLine `
                -Time $file.LastWriteTimeUtc -TimeKind 'INI-Datei geaendert' -Path $r.Exe -CommandLine $cmd -Location $ini -Flags 'GpoScript' `
                -FileInfo (Get-B3nFileInfo $r.Exe) -ArgFiles (Get-B3nArgFileInfos $r) `
                -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "Skript in gpedit.msc bzw. $ini entfernen, danach gpupdate /force." })
        }
    }

    # Registry-Abbild der (auch Domaenen-)Richtlinienskripte.
    foreach ($root in Get-B3nRegRoots) {
        $phases = if ($root.Hive -eq 'HKLM') { 'Startup', 'Shutdown' } else { 'Logon', 'Logoff' }
        foreach ($phase in $phases) {
            $rel = "$($root.Soft)\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\$phase"
            $k = Get-B3nRegKey $root.Hive (Get-B3nRegFull $root $rel)
            foreach ($gpo in @($k.SubKeys)) {
                if (-not $gpo) { continue }
                $g = Get-B3nRegKey $root.Hive (Get-B3nRegFull $root "$rel\$gpo")
                $sysPath = [string](Get-B3nRegValue $g 'FileSysPath')
                foreach ($idx in @($g.SubKeys)) {
                    if (-not $idx) { continue }
                    $s = Get-B3nRegKey $root.Hive (Get-B3nRegFull $root "$rel\$gpo\$idx")
                    $script = [string](Get-B3nRegValue $s 'Script')
                    if (-not $script) { continue }
                    if (-not [IO.Path]::IsPathRooted($script) -and $sysPath) { $script = Join-Path $sysPath "Scripts\$phase\$script" }
                    $cmd = "`"$script`" $(Get-B3nRegValue $s 'Parameters')".Trim()
                    $r = Resolve-B3nCommand $cmd
                    New-B3nArtifact -Check 'GpoScript' -Category Persistence -Title "Richtlinien-Skript ($phase): $script" -Name $script `
                        -Time $s.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' -User (Get-B3nUserLabel $root.User) -Path $r.Exe -CommandLine $cmd `
                        -Location "$($root.Hive)\$(Get-B3nRegFull $root "$rel\$gpo\$idx")" -Flags 'GpoScript' -FileInfo (Get-B3nFileInfo $r.Exe) -ArgFiles (Get-B3nArgFileInfos $r) `
                        -Details @{ GPO = Get-B3nRegValue $g 'GPO-ID'; DisplayName = Get-B3nRegValue $g 'DisplayName' } `
                        -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = 'Skript in der zustaendigen Gruppenrichtlinie entfernen.' })
                }
            }
        }
    }
}

# ------------------------------------------------------------------------------------------- BITS

function Get-B3nBitsJobs {
    $jobs = @()
    try { Import-Module BitsTransfer -ErrorAction Stop; $jobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop) }
    catch { Add-B3nCheckNote "Get-BitsTransfer: $($_.Exception.Message)" }

    # Benachrichtigungs-Befehlszeilen (Persistenztechnik) liefert nur bitsadmin (englische Ausgabe).
    $notify = @{}
    try {
        $raw = (& "$env:SystemRoot\System32\bitsadmin.exe" /list /allusers /verbose 2>&1) -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "Exit-Code $LASTEXITCODE" }
        foreach ($block in ($raw -split '(?m)^GUID: ')) {
            $g = [regex]::Match($block, '^\{[0-9A-Fa-f\-]{36}\}').Value
            $n = [regex]::Match($block, '(?m)^NOTIFICATION COMMAND LINE:\s*(.+)$').Groups[1].Value.Trim()
            if ($g -and $n -and $n -ne 'none') { $notify[$g.ToUpperInvariant()] = ($n -replace "'\s+'", ' ').Trim("'") }
        }
    }
    catch { Add-B3nCheckNote -Partial "bitsadmin nicht auswertbar - Benachrichtigungsbefehle von BITS-Jobs ungeprueft: $($_.Exception.Message)" }

    foreach ($j in $jobs) {
        if (-not $j) { continue }
        $files = @($j.FileList | ForEach-Object { "$($_.RemoteName) -> $($_.LocalName)" })
        $gid = "{$($j.JobId.ToString().ToUpperInvariant())}"
        $cmd = $notify[$gid]
        $flags = @('BitsJob'); if ($cmd) { $flags += 'BitsNotifyCmd' }
        $r = Resolve-B3nCommand $cmd
        $local = $j.FileList | ForEach-Object { $_.LocalName } | Select-Object -First 1
        New-B3nArtifact -Check 'BITS' -Category Persistence -Title "BITS-Job: $($j.DisplayName) ($($j.JobState))" -Name $j.DisplayName `
            -Time $j.CreationTime -TimeKind 'Job angelegt' -ExtraTimes @(New-B3nTime $j.ModificationTime 'Job geaendert') -User $j.OwnerAccount `
            -Path $(if ($cmd) { $r.Exe } else { $local }) -CommandLine $cmd -Location 'BITS' -Flags $flags `
            -Urls @($j.FileList | ForEach-Object { $_.RemoteName } | Where-Object { $_ -match '^https?://' }) -ArgFiles (Get-B3nArgFileInfos $r) `
            -Details @{ JobId = $gid; Files = $files; TransferType = [string]$j.TransferType; Description = $j.Description } `
            -Remediation ([pscustomobject]@{ Type = 'Manual'; Hinweis = "BITS-Job entfernen: Get-BitsTransfer -AllUsers | Where-Object JobId -eq '$($j.JobId)' | Remove-BitsTransfer" })
    }
}

# ------------------------------------------------------------------------------------------- Office

function Get-B3nOfficePersistence {
    $apps = 'Word', 'Excel', 'PowerPoint', 'Outlook', 'Access', 'MS Project', 'Visio', 'OneNote'
    foreach ($root in Get-B3nRegRoots) {
        # "Office test"-Schluessel: laedt eine DLL bei jedem Office-Start (bekannte APT-Technik, praktisch nie legitim).
        $rel = "$($root.Soft)\Microsoft\Office test\Special\Perf"
        $k = Get-B3nRegKey $root.Hive (Get-B3nRegFull $root $rel)
        $v = [string](Get-B3nRegValue $k '')
        if ($v) {
            $path = Resolve-B3nExecutablePath $v
            New-B3nArtifact -Check 'OfficeTest' -Category Persistence -Title "Office-test-DLL: $v" -Name 'Office test' -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                -User (Get-B3nUserLabel $root.User) -Path $path -CommandLine $v -Location "$($root.Hive)\$(Get-B3nRegFull $root $rel)" -Flags 'OfficeTestKey' -FileInfo (Get-B3nFileInfo $path) `
                -Remediation (New-B3nRegHint -Type RegistryKeyDelete -Hive $root.Hive -UserEntry $root.User -SubPath "$($root.Soft)\Microsoft\Office test")
        }

        $softs = @($root.Soft); if ($root.Hive -eq 'HKLM') { $softs += 'SOFTWARE\WOW6432Node' }
        foreach ($soft in $softs) {
            foreach ($app in $apps) {
                $rel = "$soft\Microsoft\Office\$app\Addins"
                $ak = Get-B3nRegKey $root.Hive (Get-B3nRegFull $root $rel)
                foreach ($progId in @($ak.SubKeys)) {
                    if (-not $progId) { continue }
                    $a = Get-B3nRegKey $root.Hive (Get-B3nRegFull $root "$rel\$progId")
                    $manifest = [string](Get-B3nRegValue $a 'Manifest')
                    $path = $null; $cmd = $null
                    if ($manifest) {
                        $cmd = $manifest
                        $m = $manifest -replace '\|vstolocal$', ''
                        try { $path = if ($m -match '^file:') { ([uri]$m).LocalPath } else { $m } } catch { $path = $m }
                    }
                    else {
                        $clsid = [string](Get-B3nRegValue (Get-B3nRegKey HKLM "SOFTWARE\Classes\$progId\CLSID") '')
                        if (-not $clsid -and $root.User -and $root.User.ClassesRoot) { $clsid = [string](Get-B3nRegValue (Get-B3nRegKey HKU "$($root.User.ClassesRoot)\$progId\CLSID") '') }
                        if ($clsid) {
                            $srv = Get-B3nClsidServer -Clsid $clsid -UserEntry $root.User
                            if ($srv) { $path = $srv.Path; $cmd = "$progId -> $clsid -> $($srv.Raw)" }
                        }
                    }
                    New-B3nArtifact -Check 'OfficeAddin' -Category Persistence -Title "$app-Add-in: $(Get-B3nFirst (Get-B3nRegValue $a 'FriendlyName') $progId)" -Name $progId `
                        -Time $a.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' -User (Get-B3nUserLabel $root.User) -Path $path -CommandLine $cmd `
                        -Location "$($root.Hive)\$(Get-B3nRegFull $root "$rel\$progId")" -FileInfo (Get-B3nFileInfo $path) `
                        -Details @{ LoadBehavior = Get-B3nRegValue $a 'LoadBehavior'; Manifest = $manifest } `
                        -Remediation (New-B3nRegHint -Type RegistryKeyDelete -Hive $root.Hive -UserEntry $root.User -SubPath "$rel\$progId")
                }
            }
        }

        # Excel-XLL/Add-ins ueber OPEN-Werte (nur Benutzer-Hives).
        if ($root.Hive -eq 'HKU') {
            $off = Get-B3nRegKey HKU "$($root.User.Root)\Software\Microsoft\Office"
            foreach ($ver in @($off.SubKeys | Where-Object { $_ -match '^\d+\.\d$' })) {
                $rel = "Software\Microsoft\Office\$ver\Excel\Options"
                $k = Get-B3nRegKey HKU "$($root.User.Root)\$rel"
                if (-not $k) { continue }
                foreach ($n in @($k.Values.Keys | Where-Object { $_ -match '^OPEN\d*$' })) {
                    $v = [string]$k.Values[$n]
                    $p = [regex]::Match($v, '"([^"]+)"').Groups[1].Value
                    if (-not $p) { $p = ($v -replace '^/\w+\s+', '').Trim() }
                    New-B3nArtifact -Check 'OfficeAddin' -Category Persistence -Title "Excel laedt beim Start: $p" -Name $n -Time $k.LastWriteUtc -TimeKind 'Schluessel zuletzt geaendert' `
                        -User $root.User.User -Path $p -CommandLine $v -Location "HKU\$($root.User.Sid)\$rel" -Flags 'OfficeXll' -FileInfo (Get-B3nFileInfo $p) `
                        -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKU -UserEntry $root.User -SubPath $rel -ValueName $n)
                }
            }
        }
    }

    # Office-Startordner: Dateien darin werden bei jedem Start geladen.
    $dirs = @()
    foreach ($u in Get-B3nUserProfiles) {
        if ($u.IsSystem) { continue }
        $dirs += @{ Dir = "$($u.ProfilePath)\AppData\Roaming\Microsoft\Word\STARTUP"; User = $u.User }
        $dirs += @{ Dir = "$($u.ProfilePath)\AppData\Roaming\Microsoft\Excel\XLSTART"; User = $u.User }
    }
    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | Select-Object -Unique) {
        foreach ($d in @(Get-ChildItem -Path "$pf\Microsoft Office\root\Office*", "$pf\Microsoft Office\Office*" -Directory -ErrorAction SilentlyContinue)) {
            $dirs += @{ Dir = "$($d.FullName)\STARTUP"; User = 'Alle Benutzer' }
            $dirs += @{ Dir = "$($d.FullName)\XLSTART"; User = 'Alle Benutzer' }
        }
    }
    foreach ($d in $dirs) {
        if (-not (Test-Path -LiteralPath $d.Dir)) { continue }
        foreach ($f in Get-B3nChildItem -LiteralPath $d.Dir -File -Force) {
            New-B3nArtifact -Check 'OfficeStartup' -Category Persistence -Title "Office-Startordner: $($f.Name)" -Name $f.Name `
                -Time $f.CreationTimeUtc -TimeKind 'Datei angelegt' -ExtraTimes @(New-B3nTime $f.LastWriteTimeUtc 'Datei geaendert') -User $d.User `
                -Path $f.FullName -Location $d.Dir -Flags 'OfficeStartupFile' -FileInfo (Get-B3nFileInfo $f.FullName) `
                -Remediation ([pscustomobject]@{ Type = 'FileQuarantine'; Path = $f.FullName })
        }
    }
}
