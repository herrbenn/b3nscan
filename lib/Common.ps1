<#
    Common.ps1 - Gemeinsame Hilfsfunktionen.

    Wird lokal dot-gesourct und im Remote-Modus als Text in die WinRM-Session uebertragen.
    Deshalb: keine Abhaengigkeit von $PSScriptRoot, keine Ausgaben ausser ueber Write-B3nLog.

    Datenmodell "Artefakt" (eine Beobachtung aus einer Quelle, noch ohne Bewertung):
      Check        Kennung der Pruefung (z. B. 'Prefetch', 'RunKey')
      Category     Execution | Persistence | System | FileSystem | Detection
      Title        Kurzbeschreibung
      Name         Bezeichner (Dateiname, Wertname, Taskname ...)
      Time         UTC-Zeitpunkt (oder $null), TimeKind beschreibt, was der Zeitpunkt bedeutet
      ExtraTimes   weitere Zeitpunkte (z. B. 8 Prefetch-Laufzeiten) als @{Time;Kind}
      User         Benutzerkontext
      Path         Hauptdatei (aufgeloester Pfad)
      CommandLine  vollstaendige Befehlszeile / Wert
      Location     Fundort (Registry-Pfad, Datei, Log)
      Flags        quellspezifische Fakten, die der Analyzer bewertet (z. B. 'TaskHiddenNoSD')
      FileInfo     Datei-Fakten der Hauptdatei (Hash, Signatur, MotW ...)
      ArgFiles     Datei-Fakten zu Pfaden aus den Argumenten
      Urls         URLs aus der Befehlszeile
      Sha256       aus der Quelle bekannter Hash (z. B. Sysmon)
      Text         zusaetzlicher Suchtext (gekuerzt), z. B. Skriptblock
      ExecEvidence Strong | Medium | Weak - Beweiskraft fuer "Datei wurde ausgefuehrt", falls das Artefakt die gemeldete Datei betrifft
      Details      Hashtable mit weiteren Feldern
      Remediation  Hinweis fuer den Remediation-Modus (Typ + Parameter) oder $null
#>

$script:B3nVersion = '1.0.0'

# Erweiterungen, die als ausfuehrbar oder als typischer Malware-Traeger gelten.
$script:B3nInterestingExtensions = @(
    '.exe', '.dll', '.scr', '.com', '.pif', '.cpl', '.sys', '.ocx', '.drv', '.efi',
    '.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.sct',
    '.lnk', '.url', '.msi', '.msp', '.msix', '.appx', '.appxbundle', '.application', '.appref-ms',
    '.jar', '.iso', '.img', '.vhd', '.vhdx', '.zip', '.7z', '.rar', '.cab', '.one', '.xll', '.chm',
    '.reg', '.inf', '.settingcontent-ms', '.library-ms', '.py', '.pyw', '.au3', '.a3x', '.ahk'
)

# Programme, die beliebigen Code ausfuehren koennen ("Living off the Land"). Eine gueltige Microsoft-Signatur
# dieser Dateien sagt nichts ueber die Harmlosigkeit des gestarteten Inhalts aus.
$script:B3nLolbins = @(
    'powershell.exe', 'pwsh.exe', 'powershell_ise.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe',
    'rundll32.exe', 'regsvr32.exe', 'msiexec.exe', 'certutil.exe', 'bitsadmin.exe', 'wmic.exe', 'forfiles.exe',
    'msbuild.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'cmstp.exe', 'odbcconf.exe', 'conhost.exe',
    'explorer.exe', 'curl.exe', 'hh.exe', 'pcalua.exe', 'scriptrunner.exe', 'bash.exe', 'wsl.exe', 'schtasks.exe',
    'java.exe', 'javaw.exe', 'python.exe', 'pythonw.exe', 'node.exe', 'autoit3.exe', 'autohotkey.exe',
    'msxsl.exe', 'ieexec.exe', 'presentationhost.exe', 'syncappvpublishingserver.exe', 'control.exe',
    'mavinject.exe', 'ftp.exe', 'finger.exe', 'tar.exe', 'expand.exe', 'extrac32.exe', 'esentutl.exe', 'reg.exe'
)
# Teilmenge: Proxy-Lader, die fremde DLLs/HTA/Projekte ausfuehren. Anders als Interpreter (powershell -File ...) laden sie
# legitim fast nie Dateien aus Benutzerprofilen.
$script:B3nProxyLoaders = @('rundll32.exe', 'regsvr32.exe', 'mshta.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'msbuild.exe',
    'odbcconf.exe', 'cmstp.exe', 'mavinject.exe', 'control.exe', 'presentationhost.exe', 'ieexec.exe', 'msxsl.exe', 'hh.exe')

# Muster fuer verdaechtige Befehlszeilen / Skriptinhalte. Punkte werden im Analyzer addiert (gedeckelt).
$script:B3nSuspiciousPatterns = @(
    @{ Id = 'EncodedCommand';  Points = 30; Label = 'Base64-kodierter PowerShell-Befehl (-EncodedCommand)'; Regex = '(?i)(?:^|\s)[-/]e[a-z]*\s+[A-Za-z0-9+/]{20,}={0,2}(?:\s|$|")' }
    @{ Id = 'FromBase64';      Points = 20; Label = 'Base64-Dekodierung im Skript (FromBase64String)';      Regex = '(?i)frombase64string' }
    # Einzeln alltaeglich (Admin-Skripte, Installer); stark ist erst die Kombination "herunterladen und ausfuehren".
    # 30 statt 50: auch offizielle Installer nutzen "irm https://... | iex" (Allowlist); ClickFix-Angriffe ebenso, daher nie unter "Verdaechtig".
    @{ Id = 'DownloadCradle';  Points = 30; Label = 'Download-Cradle: Code wird heruntergeladen und direkt ausgefuehrt'; Regex ='(?is)\b(?:iex|invoke-expression)\b.{0,200}?(?:downloadstring|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b)|(?:downloadstring|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b).{0,200}?\|\s*(?:iex|invoke-expression)\b' }
    @{ Id = 'ReverseShell';    Points = 50; Label = 'Reverse Shell (TCP-Verbindung mit Befehls-Shell)';      Regex = '(?is)net\.sockets\.tcpclient.{0,300}?getstream|\bn(?:c|cat)(?:64)?(?:\.exe)?\s[^\r\n]{0,100}\s-e\s+\S*(?:cmd|powershell|sh)\b' }
    @{ Id = 'OffensiveTool';   Points = 50; Label = 'Bekanntes Angriffswerkzeug (Reverse Shell, Credential-Dumping, AD-Aufklaerung)'; Regex = '(?i)\b(?:invoke-conptyshell|invoke-powershelltcp|powercat|invoke-kerberoast|rubeus|sharphound|invoke-bloodhound|powersploit|nishang)\b' }
    # Bewusst ohne Credential-Dumping-/Shellcode-Werkzeugnamen: deren Klartext laesst AMSI dieses Skript blockieren.
    @{ Id = 'Iex';             Points = 20; Label = 'Dynamische Code-Ausfuehrung (Invoke-Expression/IEX)';   Regex = '(?i)\b(?:iex|invoke-expression)\b' }
    @{ Id = 'Download';        Points = 20; Label = 'Download-Funktion in Befehlszeile/Skript';              Regex ='(?i)downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\s|invoke-restmethod|start-bitstransfer|bitsadmin(?:\.exe)?\s+/transfer|certutil(?:\.exe)?\s.*-urlcache|\bcurl(?:\.exe)?\s.*\s-o\s' }
    @{ Id = 'CertutilDecode';  Points = 25; Label = 'certutil -decode (Payload-Dekodierung)';                Regex = '(?i)certutil(?:\.exe)?\s.*-decode' }
    @{ Id = 'HiddenWindow';    Points = 15; Label = 'Verstecktes Fenster (-WindowStyle Hidden)';            Regex = '(?i)[-/]w(?:indowstyle|indowstyl|indowsty|indowst|indows|indow|indo|ind|in|i)?\s+h(?:idden)?\b' }
    @{ Id = 'ExecBypass';      Points = 10; Label = 'Ausfuehrungsrichtlinie umgangen (-ExecutionPolicy Bypass)'; Regex = '(?i)[-/]e(?:xecutionpolicy|xecutionpolic|xecution|xec|x|p)\s+(?:bypass|unrestricted)' }
    @{ Id = 'ScriptProtocol';  Points = 30; Label = 'Skript-Protokoll (javascript:/vbscript:) in Befehlszeile'; Regex = '(?i)\b(?:javascript|vbscript):' }
    @{ Id = 'Squiblydoo';      Points = 40; Label = 'regsvr32/scrobj-Technik (Squiblydoo)';                  Regex = '(?i)/i:\s*["'']?https?://|scrobj\.dll' }
    @{ Id = 'MshtaUrl';        Points = 40; Label = 'mshta laedt Inhalt aus dem Internet';                    Regex = '(?i)mshta(?:\.exe)?["'']?\s+["'']?https?://' }
    @{ Id = 'UncIp';           Points = 25; Label = 'Zugriff auf Netzwerkfreigabe per IP/WebDAV';              Regex = '(?i)\\\\\d{1,3}(?:\.\d{1,3}){3}(?:@\d+)?\\|@ssl\\|davwwwroot' }
    @{ Id = 'UrlIp';           Points = 20; Label = 'URL mit nackter IP-Adresse';                             Regex = '(?i)https?://\d{1,3}(?:\.\d{1,3}){3}' }
    @{ Id = 'AmsiBypass';      Points = 40; Label = 'AMSI-Umgehung';                                          Regex = '(?i)amsiutils|amsiinitfailed|amsiscanbuffer|amsicontext' }
    @{ Id = 'DefenderTamper';  Points = 35; Label = 'Defender-Konfiguration wird per Befehl geaendert';      Regex = '(?i)(?:add|set)-mppreference|disablerealtimemonitoring|exclusionpath' }
    @{ Id = 'RecoveryDelete';  Points = 50; Label = 'Loeschen von Schattenkopien/Backups (Ransomware-typisch)'; Regex = '(?i)vssadmin(?:\.exe)?\s+delete|wbadmin(?:\.exe)?\s+delete|recoveryenabled\s+no|shadowcopy\s+delete' }
    @{ Id = 'Reflection';      Points = 25; Label = 'Laden von .NET-Assemblies aus dem Speicher';            Regex = '(?i)reflection\.assembly\]::load|\[system\.reflection\.assembly\]' }
    @{ Id = 'CharObfuscation'; Points = 15; Label = 'Verschleierung (char-Arrays/-join/Caret-Escaping)';     Regex = '(?i)\[char\]\s*\d{2,3}\s*\+|-join\s*\(\s*\[char|(?:\^[a-z]){4,}' }
    @{ Id = 'LoadExtension';   Points = 35; Label = 'Browser wird mit fremder Erweiterung gestartet (--load-extension)'; Regex = '(?i)--load-extension' }
    @{ Id = 'UserAdd';         Points = 40; Label = 'Anlegen eines Benutzers / Aufnahme in eine Gruppe per net.exe'; Regex = '(?i)\bnet1?(?:\.exe)?\s+(?:user\s+\S+\s+\S+.*?/add|localgroup\s+\S+.*?/add)' }
    @{ Id = 'TaskCreate';      Points = 20; Label = 'Geplante Aufgabe wird per Befehl angelegt';             Regex = '(?i)schtasks(?:\.exe)?\s+/create|register-scheduledtask' }
    @{ Id = 'RunKeyAdd';       Points = 30; Label = 'Autostart-Registry-Schluessel wird per Befehl gesetzt'; Regex = '(?i)\\currentversion\\run(?:once)?\b.*(?:/v|-name|-value)|reg(?:\.exe)?\s+add\s+\S*\\run(?:once)?\b' }
    @{ Id = 'HiddenAttrib';    Points = 10; Label = 'Datei wird versteckt (attrib +h)';                      Regex = '(?i)attrib(?:\.exe)?\s+[^\r\n]*\+h' }
)

# ------------------------------------------------------------------------------------------- Logging / Status

function Write-B3nLog {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO')
    $line = '{0:HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level, $Message
    if ($null -ne $script:B3nLogLines) { $script:B3nLogLines.Add($line) }
    $color = switch ($Level) { 'WARN' { 'Yellow' } 'ERROR' { 'Red' } default { 'Gray' } }
    Write-Host $line -ForegroundColor $color
}

# Innerhalb einer Pruefung: Status setzen (NotAvailable/Skipped/Partial) bzw. Hinweise sammeln.
function Set-B3nCheckStatus {
    param([ValidateSet('OK', 'NotAvailable', 'Skipped', 'Partial')][string]$Status, [string]$Message)
    $script:B3nCheckState.Status = $Status
    if ($Message) { $script:B3nCheckState.Notes.Add($Message) }
}

function Add-B3nCheckNote {
    param([string]$Message)
    if ($script:B3nCheckState.Notes.Count -lt 25) { $script:B3nCheckState.Notes.Add($Message) }
    elseif ($script:B3nCheckState.Notes.Count -eq 25) { $script:B3nCheckState.Notes.Add('... weitere Hinweise unterdrueckt') }
}

<#
    Fuehrt eine Pruefung aus, faengt Fehler ab und protokolliert die Abdeckung.
    Nur Objekte vom Typ B3n.Artifact aus der Ausgabe werden uebernommen.
#>
function Invoke-B3nCheck {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Area, [Parameter(Mandatory)][scriptblock]$Script)
    Write-B3nLog "Pruefe: $Name"
    $script:B3nCheckState = @{ Status = 'OK'; Notes = New-Object System.Collections.Generic.List[string] }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $count = 0
    try {
        foreach ($item in (& $Script)) {
            if ($null -ne $item -and $item.PSObject.TypeNames -contains 'B3n.Artifact') { $script:B3nArtifacts.Add($item); $count++ }
        }
    }
    catch {
        $script:B3nCheckState.Status = 'Error'
        $script:B3nCheckState.Notes.Add($_.Exception.Message)
        Write-B3nLog "$Name fehlgeschlagen: $($_.Exception.Message)" 'WARN'
    }
    $sw.Stop()
    $script:B3nCoverage.Add([pscustomobject]@{
            Area    = $Area
            Check   = $Name
            Status  = $script:B3nCheckState.Status
            Count   = $count
            Message = ($script:B3nCheckState.Notes -join ' | ')
            Seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
        })
}

# ------------------------------------------------------------------------------------------- Artefakt

function New-B3nArtifact {
    param(
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][ValidateSet('Execution', 'Persistence', 'System', 'FileSystem', 'Detection')][string]$Category,
        [string]$Title,
        [string]$Name,
        $Time,
        [string]$TimeKind,
        [object[]]$ExtraTimes = @(),
        [string]$User,
        [string]$Path,
        [string]$CommandLine,
        [string]$Location,
        [string[]]$Flags = @(),
        $FileInfo,
        [object[]]$ArgFiles = @(),
        [string[]]$Urls = @(),
        [string]$Sha256,
        [string]$Text,
        [ValidateSet('', 'Strong', 'Medium', 'Weak')][string]$ExecEvidence = '',
        [hashtable]$Details = @{},
        $Remediation
    )
    if ($Text -and $Text.Length -gt 4000) { $Text = $Text.Substring(0, 4000) + ' [gekuerzt]' }
    if ($CommandLine -and $CommandLine.Length -gt 4000) { $CommandLine = $CommandLine.Substring(0, 4000) + ' [gekuerzt]' }
    [pscustomobject]@{
        PSTypeName   = 'B3n.Artifact'
        Check        = $Check
        Category     = $Category
        Title        = $Title
        Name         = $Name
        Time         = (ConvertTo-B3nUtc $Time)
        TimeKind     = $TimeKind
        ExtraTimes   = @($ExtraTimes | Where-Object { $_ -and $_.Time })
        User         = $User
        Path         = $Path
        CommandLine  = $CommandLine
        Location     = $Location
        Flags        = @($Flags | Where-Object { $_ })
        FileInfo     = $FileInfo
        ArgFiles     = @($ArgFiles | Where-Object { $_ })
        Urls         = @($Urls | Where-Object { $_ })
        Sha256       = $Sha256
        Text         = $Text
        ExecEvidence = $ExecEvidence
        Details      = $Details
        Remediation  = $Remediation
    }
}

function New-B3nTime { param($Time, [string]$Kind) if ($Time) { [pscustomobject]@{ Time = (ConvertTo-B3nUtc $Time); Kind = $Kind } } }

function ConvertTo-B3nUtc {
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Utc) { return $Value }
        return $Value.ToUniversalTime()
    }
    return $null
}

function ConvertFrom-B3nFileTime {
    param([long]$FileTime)
    # Gueltiger Bereich: 1980 .. 2108, alles andere ist leer oder unplausibel.
    if ($FileTime -lt 119600064000000000 -or $FileTime -gt 159992928000000000) { return $null }
    return [DateTime]::FromFileTimeUtc($FileTime)
}

function Test-B3nInWindow {
    param($Time)
    if ($null -eq $Time) { return $false }
    return ($Time -ge $script:B3nCfg.WindowStartUtc -and $Time -le $script:B3nCfg.WindowEndUtc)
}

# ------------------------------------------------------------------------------------------- Registry (nur lesend)

function Get-B3nRegBase {
    param([ValidateSet('HKLM', 'HKU')][string]$Hive)
    if (-not $script:B3nRegBases) { $script:B3nRegBases = @{} }
    if (-not $script:B3nRegBases.ContainsKey($Hive)) {
        $h = if ($Hive -eq 'HKLM') { [Microsoft.Win32.RegistryHive]::LocalMachine } else { [Microsoft.Win32.RegistryHive]::Users }
        $script:B3nRegBases[$Hive] = [Microsoft.Win32.RegistryKey]::OpenBaseKey($h, [Microsoft.Win32.RegistryView]::Registry64)
    }
    return $script:B3nRegBases[$Hive]
}

<#
    Liest einen Schluessel vollstaendig ein (Werte unexpandiert, Unterschluessel-Namen, LastWriteTime)
    und schliesst ihn sofort wieder. Liefert $null, wenn der Schluessel fehlt oder nicht lesbar ist.
#>
function Get-B3nRegKey {
    param([Parameter(Mandatory)][ValidateSet('HKLM', 'HKU')][string]$Hive, [Parameter(Mandatory)][string]$Path)
    $key = $null
    try { $key = (Get-B3nRegBase $Hive).OpenSubKey($Path, $false) } catch { return $null }
    if (-not $key) { return $null }
    try {
        $values = @{}
        foreach ($n in $key.GetValueNames()) {
            try { $values[$n] = $key.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } catch { $values[$n] = $null }
        }
        $subKeys = @()
        try { $subKeys = @($key.GetSubKeyNames()) } catch { }
        return [pscustomobject]@{
            Hive         = $Hive
            Path         = $Path
            LastWriteUtc = [B3nHunt.Native]::GetKeyLastWriteUtc($key)
            Values       = $values
            SubKeys      = $subKeys
        }
    }
    finally { $key.Close() }
}

# Komma-Operator: sonst entrollt PowerShell REG_BINARY (byte[]) und REG_MULTI_SZ (string[]) bei der Rueckgabe.
function Get-B3nRegValue { param($Key, [string]$Name) if ($Key -and $Key.Values.ContainsKey($Name)) { return , $Key.Values[$Name] } return $null }

# Kopiert eine (ggf. gesperrte) Datei. Erst normal mit Freigabe-Flags, dann optional per VSS (esentutl /vss).
function Copy-B3nLockedFile {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Force }
    $in = $null; $out = $null; $ok = $false
    try {
        $in = [IO.FileStream]::new($Source, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        $out = [IO.File]::Create($Destination)
        $in.CopyTo($out)
        $ok = $true
    }
    catch { }
    finally { if ($in) { $in.Dispose() }; if ($out) { $out.Dispose() } }
    if ($ok) { return $true }
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Force }

    if ($script:B3nCfg.AllowVssCopy) {
        # esentutl kopiert ueber einen temporaeren Volume-Shadow-Copy-Snapshot (Windows-Bordmittel).
        $null = & "$env:SystemRoot\System32\esentutl.exe" /y /vss $Source /d $Destination 2>&1
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $Destination)) { return $true }
    }
    return $false
}

<#
    Laedt eine KOPIE einer Hive-Datei (inkl. Transaktionslogs) unter HKU\<Name> bzw. HKLM\<Name>.
    Das Original wird nie geladen, damit es nicht veraendert wird.
#>
function Mount-B3nHive {
    param([Parameter(Mandatory)][string]$File, [Parameter(Mandatory)][string]$Name, [ValidateSet('HKLM', 'HKU')][string]$Root = 'HKU')
    $dest = Join-Path $script:B3nWorkDir ('{0}_{1}' -f $Name, (Split-Path -Leaf $File))
    if (-not (Copy-B3nLockedFile -Source $File -Destination $dest)) {
        Write-B3nLog "Hive nicht kopierbar: $File" 'WARN'
        return $null
    }
    foreach ($ext in '.LOG1', '.LOG2') {
        if (Test-Path -LiteralPath ($File + $ext)) { $null = Copy-B3nLockedFile -Source ($File + $ext) -Destination ($dest + $ext) }
    }
    $out = & "$env:SystemRoot\System32\reg.exe" load "$Root\$Name" $dest 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-B3nLog "reg load fehlgeschlagen fuer $File : $out" 'WARN'
        return $null
    }
    $script:B3nMounted.Add("$Root\$Name")
    return $Name
}

function Dismount-B3nHive {
    param([Parameter(Mandatory)][string]$Mount)
    # Offene .NET-Handles verhindern das Entladen -> vorher aufraeumen.
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    for ($i = 0; $i -lt 5; $i++) {
        $null = & "$env:SystemRoot\System32\reg.exe" unload $Mount 2>&1
        if ($LASTEXITCODE -eq 0) { [void]$script:B3nMounted.Remove($Mount); return }
        Start-Sleep -Milliseconds 700
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    }
    Write-B3nLog "Hive $Mount konnte nicht entladen werden - bitte manuell: reg unload $Mount" 'WARN'
}

# ------------------------------------------------------------------------------------------- Pfade

function Expand-B3nPath {
    param([string]$Path, [string]$ProfilePath)
    if ([string]::IsNullOrEmpty($Path)) { return $Path }
    $p = $Path
    if ($ProfilePath) {
        # Benutzerspezifische Variablen auf das Profil des betroffenen Benutzers abbilden, nicht auf den Analysten.
        $map = [ordered]@{
            '%USERPROFILE%'  = $ProfilePath
            '%APPDATA%'      = "$ProfilePath\AppData\Roaming"
            '%LOCALAPPDATA%' = "$ProfilePath\AppData\Local"
            '%TEMP%'         = "$ProfilePath\AppData\Local\Temp"
            '%TMP%'          = "$ProfilePath\AppData\Local\Temp"
        }
        foreach ($k in $map.Keys) { $p = [regex]::Replace($p, [regex]::Escape($k), $map[$k].Replace('$', '$$'), 'IgnoreCase') }
    }
    return [Environment]::ExpandEnvironmentVariables($p)
}

# Normalisiert einen Programmpfad (Dienst-ImagePath-Varianten, fehlende Endung, nackter Dateiname).
function Resolve-B3nExecutablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim().Trim('"').Trim()
    if ($p -match '^\\\?\?\\') { $p = $p.Substring(4) }
    elseif ($p -match '^\\\\\?\\') { $p = $p.Substring(4) }
    if ($p -match '^(?i)\\systemroot\\') { $p = $env:SystemRoot + $p.Substring(11) }
    elseif ($p -match '^(?i)system32\\') { $p = Join-Path $env:SystemRoot $p }
    $p = [Environment]::ExpandEnvironmentVariables($p)
    if ($p.IndexOfAny([IO.Path]::GetInvalidPathChars()) -ge 0) { return $p }

    if ($p -notmatch '[\\/]') {
        foreach ($dir in @("$env:SystemRoot\System32", $env:SystemRoot, "$env:SystemRoot\System32\wbem", "$env:SystemRoot\System32\WindowsPowerShell\v1.0", "$env:SystemRoot\SysWOW64")) {
            foreach ($cand in @((Join-Path $dir $p), (Join-Path $dir "$p.exe"))) {
                if ([IO.File]::Exists($cand)) { return $cand }
            }
        }
        return $p
    }
    if (-not [IO.Path]::HasExtension($p) -and ([IO.File]::Exists("$p.exe"))) { $p = "$p.exe" }
    try { return [IO.Path]::GetFullPath($p) } catch { return $p }
}

<#
    Zerlegt eine Befehlszeile wie CreateProcess: Programm (gequotet oder wachsend, bis eine Datei existiert),
    Argumente, darin enthaltene Pfade und URLs.
#>
function Resolve-B3nCommand {
    param([string]$CommandLine, [string]$ProfilePath)
    $r = [ordered]@{ Exe = $null; Arguments = ''; ArgPaths = @(); Urls = @() }
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return [pscustomobject]$r }
    $cmd = (Expand-B3nPath -Path $CommandLine.Trim() -ProfilePath $ProfilePath)
    $exe = $null; $rest = ''
    if ($cmd.StartsWith('"')) {
        $end = $cmd.IndexOf('"', 1)
        if ($end -gt 0) { $exe = $cmd.Substring(1, $end - 1); $rest = $cmd.Substring($end + 1) } else { $exe = $cmd.Trim('"') }
    }
    else {
        $parts = $cmd -split ' '
        for ($i = 0; $i -lt $parts.Count; $i++) {
            $candidate = ($parts[0..$i] -join ' ')
            $resolved = Resolve-B3nExecutablePath $candidate
            if ($resolved -and $resolved -match '\\' -and ([IO.File]::Exists($resolved))) {
                $exe = $resolved
                $rest = if ($i + 1 -lt $parts.Count) { $parts[($i + 1)..($parts.Count - 1)] -join ' ' } else { '' }
                break
            }
        }
        # Datei existiert nicht (mehr): bis zur ersten Programmendung lesen statt am ersten Leerzeichen ("C:\Program") abzuschneiden.
        $m = [regex]::Match($cmd, '(?i)^([a-z]:\\.+?\.(?:exe|sys|dll|com|scr|bat|cmd))(?=\s|$)')
        if (-not $exe -and $m.Success) { $exe = $m.Groups[1].Value; $rest = $cmd.Substring($m.Length) }
        if (-not $exe) {
            $exe = $parts[0]
            $rest = if ($parts.Count -gt 1) { $parts[1..($parts.Count - 1)] -join ' ' } else { '' }
        }
    }
    $r.Exe = Resolve-B3nExecutablePath $exe
    $r.Arguments = $rest.Trim()

    $paths = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($r.Arguments, '(?i)(?<![\w/])([a-z]:\\[^"''|<>\r\n,;]*?\.[a-z0-9]{1,12})(?=$|[\s"'',;])')) { $paths.Add($m.Groups[1].Value) }
    foreach ($m in [regex]::Matches($r.Arguments, '(?i)(\\\\[^\\\s"'']+\\[^"''|<>\r\n,;]+?\.[a-z0-9]{1,12})(?=$|[\s"'',;])')) { $paths.Add($m.Groups[1].Value) }
    # rundll32/regsvr32 mit nacktem DLL-Namen: im Systemverzeichnis suchen.
    foreach ($m in [regex]::Matches($r.Arguments, '(?i)(?:^|\s)["'']?([\w.\-]+\.(?:dll|ocx|cpl))(?=$|[\s"'',])')) {
        $resolved = Resolve-B3nExecutablePath $m.Groups[1].Value
        if ($resolved -match '\\') { $paths.Add($resolved) }
    }
    $r.ArgPaths = @($paths | Select-Object -Unique)
    $r.Urls = @([regex]::Matches($CommandLine, '(?i)\b(?:https?|ftp)://[^\s"''<>]+') | ForEach-Object { $_.Value } | Select-Object -Unique)
    return [pscustomobject]$r
}

<#
    Ordnet einen Pfad einer Klasse zu:
      System        unter %SystemRoot% (ohne beschreibbare Unterordner)
      ProgramFiles  unter Program Files / Program Files (x86)
      UserWritable  Benutzerprofile, ProgramData, Public, Temp, beschreibbare Windows-Unterordner, Papierkorb
      DomainShare   SYSVOL/NETLOGON (typische, legitime Domaenen-Skripte)
      Network       sonstige UNC-Pfade
      Other         sonstige lokale Pfade (z. B. C:\Tools, D:\)
      Unknown       leer / nicht absolut
#>
function Get-B3nPathClass {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return 'Unknown' }
    $p = $Path.Trim('"').ToLowerInvariant()
    if ($p.StartsWith('\\')) {
        if ($p -match '\\(sysvol|netlogon)\\') { return 'DomainShare' }
        return 'Network'
    }
    if ($p -notmatch '^[a-z]:\\') { return 'Unknown' }
    if (-not $script:B3nPathRoots) { Initialize-B3nPathRoots }
    $roots = $script:B3nPathRoots
    foreach ($w in $roots.WritableSystem) { if ($p.StartsWith($w)) { return 'UserWritable' } }
    if ($p.StartsWith($roots.Windows)) { return 'System' }
    foreach ($pf in $roots.ProgramFiles) { if ($p.StartsWith($pf)) { return 'ProgramFiles' } }
    foreach ($u in $roots.UserWritable) { if ($p.StartsWith($u)) { return 'UserWritable' } }
    if ($p -match '^[a-z]:\\(\$recycle\.bin|perflogs|recovery|intel|temp|tmp)\\') { return 'UserWritable' }
    return 'Other'
}

<#
    Ablageort einer Datei:
      Drop     typische Malware-Ablage, in der Programme selten liegen (Public, Papierkorb, beschreibbare Windows-Ordner,
               Dateien direkt in der Wurzel von ProgramData/AppData)
      Staging  Eintrittswege Temp/Downloads/Desktop - alltaeglich, aber fuer neue Dateien im Zeitfenster relevant
#>
function Get-B3nDropZone {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim().Trim('"').ToLowerInvariant()
    if (-not $script:B3nPathRoots) { Initialize-B3nPathRoots }
    foreach ($w in $script:B3nPathRoots.WritableSystem) { if ($p.StartsWith($w)) { return 'Drop' } }
    if ($p -match '^[a-z]:\\(\$recycle\.bin|perflogs|users\\public)\\' -or $p -match '^[a-z]:\\programdata\\[^\\]+$' -or $p -match '\\appdata\\(roaming|local|locallow)\\[^\\]+$') { return 'Drop' }
    if ($p -match '\\appdata\\local\\temp\\|\\downloads\\|\\desktop\\') { return 'Staging' }
    return $null
}

function Initialize-B3nPathRoots {
    $win = ($env:SystemRoot.TrimEnd('\') + '\').ToLowerInvariant()
    $profiles = "$env:SystemDrive\Users"
    try {
        $pl = Get-B3nRegKey HKLM 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        $pd = Get-B3nRegValue $pl 'ProfilesDirectory'
        if ($pd) { $profiles = [Environment]::ExpandEnvironmentVariables($pd) }
    }
    catch { }
    $pf = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { $_ } | ForEach-Object { ($_.TrimEnd('\') + '\').ToLowerInvariant() } | Select-Object -Unique
    $script:B3nPathRoots = @{
        Windows        = $win
        ProgramFiles   = @($pf)
        UserWritable   = @(($profiles.TrimEnd('\') + '\').ToLowerInvariant(), ($env:ProgramData.TrimEnd('\') + '\').ToLowerInvariant())
        WritableSystem = @('temp\', 'tasks\', 'tracing\', 'system32\tasks\', 'syswow64\tasks\', 'system32\spool\drivers\color\', 'debug\', 'registration\crmlog\', 'servicing\packages\') | ForEach-Object { $win + $_ }
    }
}

# String-basiert statt [IO.Path]: Artefaktpfade aus Registry/Logs koennen ungueltige Zeichen enthalten (<, |, ") und GetFileName wirft dann.
function Get-B3nLeafName { param([string]$Path) return ($Path.Trim().Trim('"') -split '[\\/]')[-1] }

function Test-B3nLolbin { param([string]$Path) if (-not $Path) { return $false } return ($script:B3nLolbins -contains (Get-B3nLeafName $Path).ToLowerInvariant()) }

function Test-B3nInterestingExtension { param([string]$Path) if (-not $Path) { return $false } return ($script:B3nInterestingExtensions -contains ([regex]::Match((Get-B3nLeafName $Path), '\.[^.]*$').Value).ToLowerInvariant()) }

# Liefert die Treffer der Verdachtsmuster in einem Text.
# powershell -e/-ec/-enc/-EncodedCommand <Base64 UTF-16LE>. Gekuerzte Ereignistexte werden bis zur letzten vollstaendigen 4er-Gruppe dekodiert.
function ConvertFrom-B3nEncodedCommand {
    param([string]$CommandLine)
    if (-not $CommandLine) { return $null }
    $m = [regex]::Match($CommandLine, '(?i)(?:^|\s)[-/]e(?:c|n[a-z]*)?\s+"?([A-Za-z0-9+/]{16,}={0,2})')
    if (-not $m.Success) { return $null }
    $b64 = $m.Groups[1].Value
    if ($b64.Length % 4) { $b64 = $b64.TrimEnd('='); $b64 = $b64.Substring(0, $b64.Length - ($b64.Length % 4)) }
    try { $text = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64)) } catch { return $null }
    # Kein plausibler Text (z. B. falsch erkannter Parameter) -> verwerfen.
    if (-not $text -or ($text -replace '[\x09\x0A\x0D\x20-\x7E -ɏ]', '').Length -gt $text.Length / 10) { return $null }
    return $text
}

function Get-B3nPatternHits {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    @($script:B3nSuspiciousPatterns | Where-Object { $Text -match $_.Regex })
}

# ------------------------------------------------------------------------------------------- Zielabgleich (Vorfilter)

<#
    Prueft, ob ein Text die gemeldete Datei erwaehnt. Rueckgabe 'Path', 'Name' oder $null.
    Namen werden nur an Wortgrenzen erkannt (a.exe trifft nicht data.exe).
#>
function Test-B3nTargetText {
    param([string]$Text, $Target = $script:B3nTarget)
    if ([string]::IsNullOrEmpty($Text) -or -not $Target) { return $null }
    foreach ($p in $Target.Paths) { if ($p -and $Text.IndexOf($p, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return 'Path' } }
    foreach ($n in $Target.Names) {
        if (-not $n) { continue }
        if ([regex]::IsMatch($Text, '(?i)(?<![\w.\-$])' + [regex]::Escape($n) + '(?![\w\-])')) { return 'Name' }
    }
    return $null
}

function Test-B3nTargetName {
    param([string]$Name, $Target = $script:B3nTarget)
    if (-not $Name -or -not $Target) { return $false }
    $n = $Name.ToLowerInvariant()
    foreach ($t in $Target.Names) {
        if ($t -eq $n) { return $true }
        # Prefetch kuerzt den Programmnamen auf 29 Zeichen.
        if ($n.Length -eq 29 -and $t.StartsWith($n)) { return $true }
    }
    return $false
}

# ------------------------------------------------------------------------------------------- Dateien

function Read-B3nFileBytes {
    param([Parameter(Mandatory)][string]$Path, [long]$MaxBytes = 104857600)
    $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
        if ($fs.Length -gt $MaxBytes) { throw "Datei groesser als $MaxBytes Bytes" }
        $buf = New-Object byte[] ([int]$fs.Length)
        $read = 0
        while ($read -lt $buf.Length) {
            $n = $fs.Read($buf, $read, $buf.Length - $read)
            if ($n -le 0) { break }
            $read += $n
        }
        return , $buf
    }
    finally { $fs.Dispose() }
}

function Get-B3nCertOrg {
    param([string]$Subject)
    if (-not $Subject) { return $null }
    $m = [regex]::Match($Subject, '(?:^|,\s*)O=("(?:[^"]|"")*"|[^,]*)')
    if ($m.Success) { return $m.Groups[1].Value.Trim().Trim('"').Replace('""', '"') }
    $m = [regex]::Match($Subject, '(?:^|,\s*)CN=("(?:[^"]|"")*"|[^,]*)')
    if ($m.Success) { return $m.Groups[1].Value.Trim().Trim('"').Replace('""', '"') }
    return $null
}

# Standard-ADS, die Windows/Programme selbst anlegen.
$script:B3nBenignStreams = @('Zone.Identifier', 'SmartScreen', 'encryptable', 'favicon', 'com.dropbox.attrs', 'com.dropbox.attributes',
    'AFP_AfpInfo', 'AFP_Resource', 'OECustomProperty', 'ms-properties', 'Win32App_1', 'TaskbarPinIcon', 'KAV.Checksum')

<#
    Sammelt Fakten zu einer Datei (gecacht): Existenz, Groesse, Zeiten, SHA256 (bis MaxHashBytes),
    SHA1 (nur fuer die gemeldete Datei bzw. Hash-Treffer), PE-Header, Authenticode, Versionsinfo.
    -Full ergaenzt Besitzer, Mark-of-the-Web und Alternate Data Streams.
#>
function Get-B3nFileInfo {
    param([string]$Path, [switch]$Full)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $Path = $Path.Trim().Trim('"')
    # Relative Pfade wuerden gegen das Arbeitsverzeichnis des Scanners aufgeloest und falsche Dateien treffen.
    if ($Path -notmatch '^([a-zA-Z]:\\|\\\\)') { return $null }
    $cacheKey = $Path.ToLowerInvariant() + $(if ($Full) { '|full' } else { '' })
    if ($script:B3nFileCache.ContainsKey($cacheKey)) { return $script:B3nFileCache[$cacheKey] }

    $info = [ordered]@{
        Path = $Path; Exists = $false; Size = $null; CreatedUtc = $null; ModifiedUtc = $null; Sha256 = $null; Sha1 = $null
        IsPE = $false; SigStatus = $null; Signer = $null; SignerOrg = $null; Company = $null; OriginalName = $null
        Owner = $null; ZoneId = $null; HostUrl = $null; ReferrerUrl = $null; Streams = @(); Hidden = $false; Error = $null
    }
    try {
        $fi = New-Object IO.FileInfo $Path
        if ($fi.Exists) {
            $info.Exists = $true
            $info.Size = $fi.Length
            $info.CreatedUtc = $fi.CreationTimeUtc
            $info.ModifiedUtc = $fi.LastWriteTimeUtc
            $info.Hidden = [bool]($fi.Attributes -band [IO.FileAttributes]::Hidden)
            $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
            try {
                $hdr = New-Object byte[] 2
                $info.IsPE = ($fs.Read($hdr, 0, 2) -eq 2 -and $hdr[0] -eq 0x4D -and $hdr[1] -eq 0x5A)
                if ($fi.Length -le $script:B3nCfg.MaxHashBytes) {
                    $fs.Position = 0
                    $sha = [Security.Cryptography.SHA256]::Create()
                    try { $info.Sha256 = [BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '') } finally { $sha.Dispose() }
                    if ($Full -or ($script:B3nTarget -and $script:B3nTarget.Sha256 -contains $info.Sha256)) {
                        $fs.Position = 0
                        $sha1 = [Security.Cryptography.SHA1]::Create()
                        try { $info.Sha1 = [BitConverter]::ToString($sha1.ComputeHash($fs)).Replace('-', '') } finally { $sha1.Dispose() }
                    }
                }
            }
            finally { $fs.Dispose() }

            if ($fi.Length -le $script:B3nCfg.MaxHashBytes) {
                $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
                $info.SigStatus = [string]$sig.Status
                if ($sig.SignerCertificate) { $info.Signer = $sig.SignerCertificate.Subject; $info.SignerOrg = Get-B3nCertOrg $sig.SignerCertificate.Subject }
            }
            else { $info.SigStatus = 'NotChecked' }
            if ($info.IsPE) {
                $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
                $info.Company = $vi.CompanyName
                $info.OriginalName = $vi.OriginalFilename
            }
            if ($Full) {
                try { $info.Owner = (Get-Acl -LiteralPath $Path -ErrorAction Stop).Owner } catch { }
                $info.Streams = @(Get-B3nStreams -Path $Path -Info $info)
            }
        }
    }
    catch { $info.Error = $_.Exception.Message }
    $obj = [pscustomobject]$info
    $script:B3nFileCache[$cacheKey] = $obj
    return $obj
}

# Liest Alternate Data Streams; Zone.Identifier wird in $Info (MotW) eingetragen, Standard-Streams ignoriert.
function Get-B3nStreams {
    param([string]$Path, $Info)
    $streams = @()
    try { $streams = @(Get-Item -LiteralPath $Path -Stream * -ErrorAction Stop | Where-Object { $_.Stream -ne ':$DATA' }) } catch { return }
    foreach ($s in $streams) {
        if ($s.Stream -eq 'Zone.Identifier') {
            if ($Info) {
                foreach ($line in (Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)) {
                    if ($line -match '^\s*ZoneId\s*=\s*(\d+)') { $Info.ZoneId = [int]$Matches[1] }
                    elseif ($line -match '^\s*HostUrl\s*=\s*(.+)$') { $Info.HostUrl = $Matches[1].Trim() }
                    elseif ($line -match '^\s*ReferrerUrl\s*=\s*(.+)$') { $Info.ReferrerUrl = $Matches[1].Trim() }
                }
            }
            continue
        }
        if ($script:B3nBenignStreams -contains $s.Stream) { continue }
        $isPe = $false
        try {
            $b = @(Get-Content -LiteralPath $Path -Stream $s.Stream -Encoding Byte -TotalCount 2 -ErrorAction Stop)
            $isPe = ($b.Count -eq 2 -and $b[0] -eq 0x4D -and $b[1] -eq 0x5A)
        }
        catch { }
        [pscustomobject]@{ Name = $s.Stream; Length = $s.Length; IsPE = $isPe }
    }
}

# Dateifakten nur fuer Pfade, deren Bewertung sich lohnt (spart Zeit bei tausenden Systemdateien).
function Get-B3nFileInfoIfRelevant {
    param([string]$Path, [switch]$Always)
    if (-not $Path) { return $null }
    $cls = Get-B3nPathClass $Path
    if ($Always -or $cls -in 'UserWritable', 'Other', 'Network' -or (Test-B3nTargetName (Get-B3nLeafName $Path))) { return Get-B3nFileInfo $Path }
    return $null
}

# Dateifakten fuer alle Pfade aus Argumenten (bei LOLBins entscheidend: rundll32 <dll>, wscript <skript> ...).
function Get-B3nArgFileInfos {
    param($Resolved)
    if (-not $Resolved) { return @() }
    @($Resolved.ArgPaths | Select-Object -First 5 | ForEach-Object { Get-B3nFileInfo $_ })
}

# ------------------------------------------------------------------------------------------- Ereignisprotokolle

<#
    Liest Ereignisse im Zeitfenster. Gibt rohe EventLogRecords zurueck; "keine Treffer" ist kein Fehler.
    Ist das Log nicht vorhanden, wird $null geliefert (Aufrufer setzt NotAvailable).
#>
function Get-B3nEvents {
    param([Parameter(Mandatory)][string]$LogName, [int[]]$Id, [string]$ProviderName, [switch]$AllTime, [int]$Max = $script:B3nCfg.MaxEventsPerQuery)
    try { $null = Get-WinEvent -ListLog $LogName -ErrorAction Stop } catch { return $null }
    $filter = @{ LogName = $LogName }
    if ($Id) { $filter.Id = $Id }
    if ($ProviderName) { $filter.ProviderName = $ProviderName }
    if (-not $AllTime) { $filter.StartTime = $script:B3nCfg.WindowStartUtc; $filter.EndTime = $script:B3nCfg.WindowEndUtc }
    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $Max -ErrorAction Stop)
        if ($events.Count -ge $Max) { Add-B3nCheckNote "$LogName : Obergrenze von $Max Ereignissen erreicht - Ergebnis unvollstaendig" }
        return , $events
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return , @() }
        throw
    }
}

# Wandelt ein Ereignis in ein flaches Objekt (EventData/UserData als Hashtable, Name -> Wert).
function ConvertFrom-B3nEvent {
    param([Parameter(Mandatory)]$Record, [switch]$WithMessage)
    $xml = [xml]$Record.ToXml()
    $ns = New-Object Xml.XmlNamespaceManager $xml.NameTable
    $ns.AddNamespace('e', 'http://schemas.microsoft.com/win/2004/08/events/event')
    $data = @{}
    $i = 0
    foreach ($n in $xml.SelectNodes('/e:Event/e:EventData/e:Data', $ns)) {
        $name = $n.GetAttribute('Name')
        if (-not $name) { $name = "Data$i" }
        $data[$name] = $n.InnerText
        $i++
    }
    $ud = $xml.SelectSingleNode('/e:Event/e:UserData', $ns)
    if ($ud) { foreach ($n in $ud.SelectNodes('.//*[not(*)]')) { $data[$n.LocalName] = $n.InnerText } }
    $msg = $null
    if ($WithMessage) {
        try { $msg = $Record.FormatDescription() } catch { }
        if ($msg) { $msg = ($msg -split "`r?`n")[0]; if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) } }
    }
    $sid = if ($Record.UserId) { $Record.UserId.Value } else { $null }
    [pscustomobject]@{
        TimeUtc  = $Record.TimeCreated.ToUniversalTime()
        Id       = $Record.Id
        Log      = $Record.LogName
        Provider = $Record.ProviderName
        RecordId = $Record.RecordId
        Level    = $Record.Level
        UserSid  = $sid
        Data     = $data
        Message  = $msg
        AllText  = (@($data.Values) -join ' | ')
    }
}

function Resolve-B3nSid {
    param([string]$Sid)
    if (-not $Sid) { return $null }
    if (-not $script:B3nSidCache) { $script:B3nSidCache = @{} }
    if ($script:B3nSidCache.ContainsKey($Sid)) { return $script:B3nSidCache[$Sid] }
    $name = $Sid
    try { $name = (New-Object Security.Principal.SecurityIdentifier $Sid).Translate([Security.Principal.NTAccount]).Value } catch { }
    $script:B3nSidCache[$Sid] = $name
    return $name
}

# Gibt den ersten nicht-leeren Wert zurueck (PowerShell 5.1 kennt '??' nicht).
function Get-B3nFirst { foreach ($v in $args) { if ($null -ne $v -and "$v" -ne '' -and "$v" -ne '-') { return $v } } return $null }
