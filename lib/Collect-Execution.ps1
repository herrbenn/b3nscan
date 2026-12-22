<#
    Collect-Execution.ps1 - Bereich A: Ausfuehrungsnachweise.

    Jede Funktion liefert B3n.Artifact-Objekte. Massenquellen (Amcache, Shimcache, 4688, Sysmon) werden vorgefiltert:
    behalten wird, was die gemeldete Datei betrifft, aus benutzerbeschreibbaren/unueblichen Pfaden stammt,
    verdaechtige Muster enthaelt oder im Zeitfenster liegt.
#>

$script:B3nOfficeApps = @('winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'msaccess.exe', 'onenote.exe', 'mspub.exe', 'visio.exe', 'acrord32.exe', 'acrobat.exe')

$script:B3nKnownFolders = @{
    '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}' = { "$env:SystemRoot\System32" }
    '{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}' = { "$env:SystemRoot\SysWOW64" }
    '{F38BF404-1D43-42F2-9305-67DE0B28FC23}' = { $env:SystemRoot }
    '{6D809377-6AF0-444B-8957-A3773F02200E}' = { $env:ProgramW6432 }
    '{905E63B6-C1BF-494E-B29C-65B732D3D21A}' = { $env:ProgramFiles }
    '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}' = { ${env:ProgramFiles(x86)} }
    '{374DE290-123F-4565-9164-39C4925E467B}' = { param($p) "$p\Downloads" }
    '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}' = { param($p) "$p\Desktop" }
    '{FDD39AD0-238F-46AF-ADB4-6C85480369C7}' = { param($p) "$p\Documents" }
    '{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}' = { param($p) "$p\AppData\Local" }
    '{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}' = { param($p) "$p\AppData\Roaming" }
}

function Test-B3nOfficeParent { param([string]$Parent) if (-not $Parent) { return $false } return ($script:B3nOfficeApps -contains ([IO.Path]::GetFileName($Parent)).ToLowerInvariant()) }

# Vorfilter fuer Prozessstarts aus Ereignisprotokollen.
function Test-B3nKeepProcess {
    param([string]$Image, [string]$CommandLine, [string]$Parent)
    # Eigener Aufruf: kein Namensabgleich mit der gemeldeten Datei, die uebrigen Kriterien gelten weiter.
    if (-not (Test-B3nSelfCommand $CommandLine $Image) -and (Test-B3nTargetText "$Image | $CommandLine | $Parent")) { return $true }
    if ((Get-B3nPathClass $Image) -in 'UserWritable', 'Other', 'Network') { return $true }
    if ((Get-B3nPatternHits $CommandLine).Count -gt 0) { return $true }
    if (Test-B3nLolbin $Image) {
        if (Test-B3nOfficeParent $Parent) { return $true }
        if ($CommandLine -match '(?i)\\users\\|\\programdata\\|\\temp\\|\\appdata\\|https?://|\\\\') { return $true }
    }
    return $false
}

# ------------------------------------------------------------------------------------------- Prefetch

# Reiner Parser (testbar): entpackte Prefetch-Bytes -> Objekt. Unterstuetzt Version 26 (8.1), 30 (10/11), 31 (11 24H2).
function ConvertFrom-B3nPrefetchBytes {
    param([Parameter(Mandatory)][byte[]]$Bytes, [hashtable]$VolumeMap = @{})
    if ($Bytes.Length -lt 0x100) { throw 'Prefetch-Daten zu kurz' }
    $version = [BitConverter]::ToInt32($Bytes, 0)
    $sig = [Text.Encoding]::ASCII.GetString($Bytes, 4, 4)
    if ($sig -ne 'SCCA') { throw "Ungueltige Prefetch-Signatur '$sig'" }
    if ($version -notin 26, 30, 31) { throw "Prefetch-Version $version wird nicht unterstuetzt" }

    $exe = [Text.Encoding]::Unicode.GetString($Bytes, 16, 60)
    $nul = $exe.IndexOf([char]0)
    if ($nul -ge 0) { $exe = $exe.Substring(0, $nul) }
    $hash = [BitConverter]::ToUInt32($Bytes, 76).ToString('X8')

    # Dateiinformationen beginnen bei 0x54. Laufzeiten: 8 FILETIMEs ab 0x80.
    # Laufzaehler: 0xD0 (v26/v30), bei v30 "Variante 2" (Metrik-Offset 0x128) bei 0xC8.
    $metricsOffset = [BitConverter]::ToInt32($Bytes, 0x54)
    $runOffset = if ($version -ge 30 -and $metricsOffset -eq 0x128) { 0xC8 } else { 0xD0 }
    $runCount = [BitConverter]::ToInt32($Bytes, $runOffset)
    $runCountReliable = ($runCount -gt 0 -and $runCount -lt 10000000)

    $times = New-Object System.Collections.Generic.List[datetime]
    for ($i = 0; $i -lt 8; $i++) {
        $t = ConvertFrom-B3nFileTime ([BitConverter]::ToInt64($Bytes, 0x80 + 8 * $i))
        if ($t) { $times.Add($t) }
    }

    $files = @()
    $stringsOffset = [BitConverter]::ToInt32($Bytes, 0x64)
    $stringsSize = [BitConverter]::ToInt32($Bytes, 0x68)
    if ($stringsOffset -gt 0 -and $stringsSize -gt 0 -and ($stringsOffset + $stringsSize) -le $Bytes.Length) {
        $files = [Text.Encoding]::Unicode.GetString($Bytes, $stringsOffset, $stringsSize).Split([char]0) | Where-Object { $_ } | ForEach-Object {
            $m = [regex]::Match($_, '^\\VOLUME\{[0-9A-Fa-f]+-([0-9A-Fa-f]{8})\}')
            if ($m.Success -and $VolumeMap.ContainsKey($m.Groups[1].Value.ToLowerInvariant())) {
                $VolumeMap[$m.Groups[1].Value.ToLowerInvariant()] + $_.Substring($m.Length)
            }
            else { $_ }
        }
    }
    [pscustomobject]@{
        Version          = $version
        ExeName          = $exe
        Hash             = $hash
        RunCount         = $runCount
        RunCountReliable = $runCountReliable
        RunTimes         = @($times | Sort-Object -Descending)
        Files            = @($files)
    }
}

function Get-B3nVolumeSerialMap {
    $map = @{}
    try {
        foreach ($v in Get-CimInstance Win32_Volume -ErrorAction Stop) {
            if ($v.DriveLetter -and $null -ne $v.SerialNumber) { $map[('{0:x8}' -f [uint32]$v.SerialNumber)] = $v.DriveLetter }
        }
    }
    catch { Add-B3nCheckNote -Partial "Laufwerkszuordnung (Win32_Volume) fehlgeschlagen - Prefetch-Pfade ohne Laufwerksbuchstaben: $($_.Exception.Message)" }
    return $map
}

function Get-B3nPrefetch {
    $dir = Join-Path $env:SystemRoot 'Prefetch'
    $pp = Get-B3nRegKey HKLM 'SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
    $enabled = Get-B3nRegValue $pp 'EnablePrefetcher'
    $files = @(Get-ChildItem -LiteralPath $dir -Filter '*.pf' -File -ErrorAction Stop)
    if ($files.Count -eq 0) {
        Set-B3nCheckStatus 'NotAvailable' "Keine .pf-Dateien vorhanden (EnablePrefetcher=$enabled). Auf Servern ist Prefetch standardmaessig aus."
        return
    }
    $volMap = Get-B3nVolumeSerialMap
    foreach ($f in $files) {
        try { $pf = ConvertFrom-B3nPrefetchBytes -Bytes ([CleanerFish.Native]::DecompressMam((Read-B3nFileBytes $f.FullName))) -VolumeMap $volMap }
        catch { Add-B3nCheckNote "$($f.Name): $($_.Exception.Message)"; continue }

        $exePath = $pf.Files | Where-Object {
            $leaf = [IO.Path]::GetFileName($_)
            $leaf -eq $pf.ExeName -or ($pf.ExeName.Length -eq 29 -and $leaf.StartsWith($pf.ExeName, [StringComparison]::OrdinalIgnoreCase))
        } | Select-Object -First 1
        $refTarget = @($pf.Files | Where-Object { Test-B3nTargetText $_ } | Select-Object -First 20)
        $refSusp = @($pf.Files | Where-Object { (Get-B3nPathClass $_) -in 'UserWritable', 'Other', 'Network' -and (Test-B3nInterestingExtension $_) } | Select-Object -First 20)

        $extra = @($pf.RunTimes | Select-Object -Skip 1 | ForEach-Object { New-B3nTime $_ 'Fruehere Ausfuehrung (Prefetch)' })
        $extra += New-B3nTime $f.CreationTimeUtc 'Prefetch-Datei angelegt (~ erste Ausfuehrung)'
        $runText = if ($pf.RunCountReliable) { "$($pf.RunCount)x" } else { 'Anzahl unbekannt' }

        New-B3nArtifact -Check 'Prefetch' -Category Execution -ExecEvidence Strong `
            -Title "Prefetch: $($pf.ExeName) ($runText ausgefuehrt)" -Name $pf.ExeName `
            -Time ($pf.RunTimes | Select-Object -First 1) -TimeKind 'Letzte Ausfuehrung' -ExtraTimes $extra `
            -Path $exePath -Location $f.FullName -FileInfo (Get-B3nFileInfoIfRelevant $exePath) `
            -Text (@($refTarget + $refSusp) -join "`n") `
            -Details @{
            RunCount                  = $pf.RunCount
            RunCountReliable          = $pf.RunCountReliable
            RunTimesUtc               = @($pf.RunTimes | ForEach-Object { $_.ToString('o') })
            PrefetchVersion           = $pf.Version
            PrefetchHash              = $pf.Hash
            ReferencedTargetFiles     = $refTarget
            ReferencedSuspiciousFiles = $refSusp
            ReferencedFileCount       = $pf.Files.Count
        }
    }
}

# ------------------------------------------------------------------------------------------- Amcache

function Get-B3nAmcache {
    $src = Join-Path $env:SystemRoot 'appcompat\Programs\Amcache.hve'
    if (-not [IO.File]::Exists($src)) { Set-B3nCheckStatus 'NotAvailable' 'Amcache.hve nicht vorhanden'; return }
    $name = 'B3N_AMC_' + [guid]::NewGuid().ToString('N').Substring(0, 6)
    $mount = Mount-B3nHive -File $src -Name $name -Root HKLM
    if (-not $mount) { throw 'Amcache.hve konnte nicht kopiert/geladen werden (gesperrt). Abhilfe: $AllowVssCopy = $true.' }
    try {
        $base = "$mount\Root\InventoryApplicationFile"
        $k = Get-B3nRegKey HKLM $base
        if (-not $k) { Set-B3nCheckStatus 'NotAvailable' 'Amcache ohne InventoryApplicationFile (aelteres Format) - nicht ausgewertet'; return }
        foreach ($sub in $k.SubKeys) {
            $e = Get-B3nRegKey HKLM "$base\$sub"
            if (-not $e) { continue }
            $path = [string](Get-B3nRegValue $e 'LowerCaseLongPath')
            $fileId = [string](Get-B3nRegValue $e 'FileId')
            $sha1 = if ($fileId.Length -eq 44) { $fileId.Substring(4).ToUpperInvariant() } else { $null }
            $isTarget = (Test-B3nTargetText $path) -or ($sha1 -and $script:B3nTarget.Sha1 -contains $sha1)
            $cls = Get-B3nPathClass $path
            if (-not ($isTarget -or $cls -in 'UserWritable', 'Other', 'Network' -or (Test-B3nInWindow $e.LastWriteUtc))) { continue }
            $leaf = if ($path) { [IO.Path]::GetFileName($path) } else { [string](Get-B3nRegValue $e 'Name') }
            New-B3nArtifact -Check 'Amcache' -Category Execution -ExecEvidence Medium `
                -Title "Amcache: $leaf" -Name $leaf -Time $e.LastWriteUtc -TimeKind 'Amcache-Eintrag geschrieben (Inventarisierung/Ausfuehrung)' `
                -Path $path -Location "Amcache.hve\Root\InventoryApplicationFile\$sub" -FileInfo (Get-B3nFileInfoIfRelevant $path) `
                -Details @{
                Sha1          = $sha1
                Publisher     = Get-B3nRegValue $e 'Publisher'
                ProductName   = Get-B3nRegValue $e 'ProductName'
                Version       = Get-B3nRegValue $e 'Version'
                LinkDate      = Get-B3nRegValue $e 'LinkDate'
                OriginalName  = Get-B3nRegValue $e 'OriginalFileName'
                Size          = Get-B3nRegValue $e 'Size'
                IsOsComponent = Get-B3nRegValue $e 'IsOsComponent'
            }
        }
    }
    finally { Dismount-B3nHive -Mount "HKLM\$mount" }
}

# ------------------------------------------------------------------------------------------- Shimcache

# Reiner Parser (testbar) fuer das Windows-10/11-Format ("10ts"-Eintraege nach 0x30/0x34-Byte-Header).
function ConvertFrom-B3nShimcacheBytes {
    param([Parameter(Mandatory)][byte[]]$Data)
    if ($Data.Length -lt 0x34) { throw 'Shimcache-Daten zu kurz' }
    $pos = [BitConverter]::ToInt32($Data, 0)
    if ($pos -ne 0x30 -and $pos -ne 0x34) { throw ('Unbekanntes Shimcache-Format (Header 0x{0:X})' -f $pos) }
    $order = 0
    while ($pos + 12 -le $Data.Length) {
        if ([Text.Encoding]::ASCII.GetString($Data, $pos, 4) -ne '10ts') { break }
        $p = $pos + 12                                       # Signatur(4) + unbekannt(4) + Eintragsgroesse(4)
        if ($p + 2 -gt $Data.Length) { break }
        $pathLen = [BitConverter]::ToUInt16($Data, $p); $p += 2
        if ($p + $pathLen + 12 -gt $Data.Length) { break }
        $path = [Text.Encoding]::Unicode.GetString($Data, $p, $pathLen); $p += $pathLen
        $ft = [BitConverter]::ToInt64($Data, $p); $p += 8
        $dataLen = [BitConverter]::ToInt32($Data, $p); $p += 4
        if ($dataLen -lt 0 -or $p + $dataLen -gt $Data.Length) { break }
        $p += $dataLen
        $order++
        if ($path.StartsWith('\??\')) { $path = $path.Substring(4) }
        [pscustomobject]@{ Order = $order; Path = $path; LastModifiedUtc = (ConvertFrom-B3nFileTime $ft) }
        $pos = $p
    }
}

function Get-B3nShimcache {
    $k = Get-B3nRegKey HKLM 'SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache'
    $blob = Get-B3nRegValue $k 'AppCompatCache'
    if ($blob -isnot [byte[]]) { Set-B3nCheckStatus 'NotAvailable' 'AppCompatCache-Wert fehlt'; return }
    $entries = @(ConvertFrom-B3nShimcacheBytes -Data $blob)
    Add-B3nCheckNote "$($entries.Count) Eintraege; Shimcache wird erst beim Herunterfahren geschrieben - Programme seit dem letzten Neustart fehlen."
    foreach ($e in $entries) {
        $cls = Get-B3nPathClass $e.Path
        if (-not ((Test-B3nTargetText $e.Path) -or $cls -in 'UserWritable', 'Other', 'Network' -or (Test-B3nInWindow $e.LastModifiedUtc))) { continue }
        $leaf = [IO.Path]::GetFileName($e.Path)
        New-B3nArtifact -Check 'Shimcache' -Category Execution -ExecEvidence Weak `
            -Title "Shimcache: $leaf (Position $($e.Order))" -Name $leaf -Time $e.LastModifiedUtc -TimeKind 'Datei-Aenderungszeit laut Shimcache (keine Ausfuehrungszeit!)' `
            -Path $e.Path -Location 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache' -FileInfo (Get-B3nFileInfoIfRelevant $e.Path) `
            -Details @{ Position = $e.Order; Hinweis = 'Ab Windows 10 belegt Shimcache nur, dass die Datei vom System gesehen wurde, nicht zwingend die Ausfuehrung.' }
    }
}

# ------------------------------------------------------------------------------------------- UserAssist

function ConvertFrom-B3nRot13 {
    param([string]$Text)
    $chars = $Text.ToCharArray()
    for ($i = 0; $i -lt $chars.Length; $i++) {
        $c = [int]$chars[$i]
        if ($c -ge 65 -and $c -le 90) { $chars[$i] = [char](65 + (($c - 65 + 13) % 26)) }
        elseif ($c -ge 97 -and $c -le 122) { $chars[$i] = [char](97 + (($c - 97 + 13) % 26)) }
    }
    return -join $chars
}

# UserAssist-Wert (Win7+, 72 Byte): Laufzaehler @4, Fokuszaehler @8, Fokuszeit ms @12, letzte Ausfuehrung FILETIME @60.
function ConvertFrom-B3nUserAssistData {
    param([byte[]]$Data)
    if (-not $Data -or $Data.Length -lt 68) { return $null }
    [pscustomobject]@{
        RunCount     = [BitConverter]::ToInt32($Data, 4)
        FocusCount   = [BitConverter]::ToInt32($Data, 8)
        FocusTimeSec = [Math]::Round([BitConverter]::ToInt32($Data, 12) / 1000)
        LastRunUtc   = ConvertFrom-B3nFileTime ([BitConverter]::ToInt64($Data, 60))
    }
}

function Resolve-B3nKnownFolderPath {
    param([string]$Path, [string]$ProfilePath)
    $m = [regex]::Match($Path, '^(\{[0-9A-Fa-f\-]{36}\})(.*)$')
    if (-not $m.Success) { return $Path }
    $guid = $m.Groups[1].Value.ToUpperInvariant()
    if (-not $script:B3nKnownFolders.ContainsKey($guid)) { return $Path }
    $base = & $script:B3nKnownFolders[$guid] $ProfilePath
    if (-not $base) { return $Path }
    return $base + $m.Groups[2].Value
}

function Get-B3nUserAssist {
    foreach ($u in Get-B3nUsersWithHive) {
        $rel = 'Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'
        $ua = Get-B3nRegKey HKU "$($u.Root)\$rel"
        if (-not $ua) { continue }
        foreach ($guid in $ua.SubKeys) {
            $c = Get-B3nRegKey HKU "$($u.Root)\$rel\$guid\Count"
            if (-not $c) { continue }
            foreach ($valueName in @($c.Values.Keys)) {
                $decoded = ConvertFrom-B3nRot13 $valueName
                if ($decoded -like 'UEME_*') { continue }
                $d = ConvertFrom-B3nUserAssistData $c.Values[$valueName]
                if (-not $d) { continue }
                $path = Resolve-B3nKnownFolderPath -Path $decoded -ProfilePath $u.ProfilePath
                $leaf = [IO.Path]::GetFileName($path)
                New-B3nArtifact -Check 'UserAssist' -Category Execution -ExecEvidence Strong `
                    -Title "UserAssist: $leaf ($($d.RunCount)x per Explorer gestartet)" -Name $leaf -Time $d.LastRunUtc -TimeKind 'Letzter Start ueber Explorer/Startmenue' `
                    -User $u.User -Path $path -Location "HKU\$($u.Sid)\$rel\$guid\Count" -FileInfo (Get-B3nFileInfoIfRelevant $path) `
                    -Details @{ RunCount = $d.RunCount; FocusCount = $d.FocusCount; FocusTimeSec = $d.FocusTimeSec; RawName = $decoded }
            }
        }
    }
}

# ------------------------------------------------------------------------------------------- BAM / DAM

function Get-B3nDeviceMap {
    $map = @{}
    foreach ($d in [IO.DriveInfo]::GetDrives()) {
        $letter = $d.Name.TrimEnd('\')
        $dev = [CleanerFish.Native]::GetDeviceForDrive($letter)
        if ($dev) { $map[$dev] = $letter }
    }
    return $map
}

function Convert-B3nDevicePath {
    param([string]$Path, [hashtable]$DeviceMap)
    foreach ($dev in $DeviceMap.Keys) {
        if ($Path.StartsWith($dev + '\', [StringComparison]::OrdinalIgnoreCase)) { return $DeviceMap[$dev] + $Path.Substring($dev.Length) }
    }
    return $Path
}

# PCA (Windows 11 22H2+): AppLaunchDic "Pfad|Zeit", GeneralDb "Zeit|Status|Pfad|...". Zeiten sind UTC.
function ConvertFrom-B3nPcaLine {
    param([string]$Line)
    $f = @($Line -split '\|')
    if ($f.Count -lt 2) { return }
    $path, $stamp = if ($f.Count -eq 2) { $f[0], $f[1] } else { $f[2], $f[0] }
    $t = [datetime]::MinValue
    if (-not $path -or -not [datetime]::TryParse($stamp, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$t)) { return }
    # Benutzerbezogene Variablen nicht aufloesen: sie zeigten sonst ins Profil des Analysten.
    if ($path -notmatch '(?i)%(userprofile|appdata|localappdata|temp|tmp|homepath)%') { $path = [Environment]::ExpandEnvironmentVariables($path) }
    [pscustomobject]@{ Path = $path; TimeUtc = $t; Launch = ($f.Count -eq 2) }
}

function Get-B3nPca {
    $dir = Join-Path $env:SystemRoot 'appcompat\pca'
    $files = @('PcaAppLaunchDic.txt', 'PcaGeneralDb0.txt', 'PcaGeneralDb1.txt' | ForEach-Object { Join-Path $dir $_ } | Where-Object { [IO.File]::Exists($_) })
    if (-not $files.Count) { Set-B3nCheckStatus 'NotAvailable' 'Keine PCA-Dateien (erst ab Windows 11 22H2)'; return }
    foreach ($file in $files) {
        try { $bytes = Read-B3nFileBytes -Path $file }
        catch { Add-B3nCheckNote "$($file): $($_.Exception.Message)" -Partial; continue }
        $enc = if ($bytes.Length -ge 2 -and ($bytes[1] -eq 0 -or ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE))) { [Text.Encoding]::Unicode } else { [Text.Encoding]::Default }
        foreach ($line in ($enc.GetString($bytes).TrimStart([char]0xFEFF) -split "`r?`n")) {
            $e = ConvertFrom-B3nPcaLine $line
            if (-not $e) { continue }
            $leaf = Get-B3nLeafName $e.Path
            New-B3nArtifact -Check 'PCA' -Category Execution -ExecEvidence $(if ($e.Launch) { 'Strong' } else { 'Medium' }) `
                -Title "PCA: $leaf" -Name $leaf -Time $e.TimeUtc -TimeKind $(if ($e.Launch) { 'Letzter Start' } else { 'PCA-Ereignis zur Ausfuehrung' }) `
                -Path $e.Path -Location $file -FileInfo (Get-B3nFileInfoIfRelevant $e.Path)
        }
    }
}

function Get-B3nBam {
    $devMap = Get-B3nDeviceMap
    $found = $false
    foreach ($svc in 'bam', 'dam') {
        foreach ($root in "SYSTEM\CurrentControlSet\Services\$svc\State\UserSettings", "SYSTEM\CurrentControlSet\Services\$svc\UserSettings") {
            $k = Get-B3nRegKey HKLM $root
            if (-not $k) { continue }
            $found = $true
            foreach ($sid in $k.SubKeys) {
                $s = Get-B3nRegKey HKLM "$root\$sid"
                if (-not $s) { continue }
                foreach ($n in @($s.Values.Keys)) {
                    if ($n -notlike '\Device\*') { continue }
                    $data = $s.Values[$n]
                    if ($data -isnot [byte[]] -or $data.Length -lt 8) { continue }
                    $path = Convert-B3nDevicePath -Path $n -DeviceMap $devMap
                    $leaf = [IO.Path]::GetFileName($path)
                    New-B3nArtifact -Check 'BAM' -Category Execution -ExecEvidence Strong `
                        -Title "$($svc.ToUpper()): $leaf" -Name $leaf -Time (ConvertFrom-B3nFileTime ([BitConverter]::ToInt64($data, 0))) -TimeKind 'Letzte Ausfuehrung (Background Activity Moderator)' `
                        -User (Resolve-B3nSid $sid) -Path $path -Location "HKLM\$root\$sid" -FileInfo (Get-B3nFileInfoIfRelevant $path) `
                        -Details @{ Sid = $sid; DevicePath = $n }
                }
            }
        }
    }
    if (-not $found) { Set-B3nCheckStatus 'NotAvailable' 'BAM/DAM-Schluessel nicht vorhanden (vor Windows 10 1709 oder Dienst deaktiviert)' }
}

# ------------------------------------------------------------------------------------------- RecentDocs / RunMRU

# ClickFix/Fake-CAPTCHA: Opfer fuegen per Win+R einen Befehl ein, der einen Interpreter mit einer URL startet.
function Get-B3nRunDialogFlags {
    param([string]$Command)
    if ($Command -match '(?i)^\s*"?(?:[a-z]:\\[^"]*\\)?(?:powershell|pwsh|mshta|cmd|curl|msiexec|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|conhost|forfiles)(?:\.exe)?\b' -and
        $Command -match '(?i)https?://|\\\\[^\\\s]+@ssl\\|\b\d{1,3}(?:\.\d{1,3}){3}\b') { 'RunDialogInterpreterUrl' }
}

function Get-B3nRecentDocs {
    foreach ($u in Get-B3nUsersWithHive) {
        # RunMRU: Befehle aus dem Ausfuehren-Dialog (Win+R) - typisch fuer "ClickFix"/Fake-CAPTCHA-Angriffe.
        $rel = 'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
        $k = Get-B3nRegKey HKU "$($u.Root)\$rel"
        if ($k) {
            $order = [string](Get-B3nRegValue $k 'MRUList')
            foreach ($n in @($k.Values.Keys)) {
                if ($n -eq 'MRUList' -or -not $n) { continue }
                $cmd = ([string]$k.Values[$n]) -replace '\\1$', ''
                $isNewest = ($order.Length -gt 0 -and $order[0] -eq $n[0])
                $r = Resolve-B3nCommand -CommandLine $cmd -ProfilePath $u.ProfilePath
                New-B3nArtifact -Check 'RunMRU' -Category Execution -ExecEvidence Strong -Flags @(Get-B3nRunDialogFlags $cmd) `
                    -Title "Ausfuehren-Dialog (Win+R): $cmd" -Name $n -Time $(if ($isNewest) { $k.LastWriteUtc }) -TimeKind 'Zuletzt eingegebener Befehl' `
                    -User $u.User -Path $r.Exe -CommandLine $cmd -Location "HKU\$($u.Sid)\$rel" -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
                    -Details @{ MRUPosition = $order.IndexOf($n); Hinweis = 'Zeitstempel nur fuer den neuesten Eintrag bekannt' } `
                    -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKU -UserEntry $u -SubPath $rel -ValueName $n)
            }
        }

        # RecentDocs: zuletzt im Explorer geoeffnete Dateien (je Erweiterung ein Unterschluessel).
        $rel = 'Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs'
        $root = Get-B3nRegKey HKU "$($u.Root)\$rel"
        if (-not $root) { continue }
        foreach ($sub in @('') + @($root.SubKeys)) {
            $k = if ($sub) { Get-B3nRegKey HKU "$($u.Root)\$rel\$sub" } else { $root }
            if (-not $k) { continue }
            $mru = Get-B3nRegValue $k 'MRUListEx'
            $newest = if ($mru -is [byte[]] -and $mru.Length -ge 4) { [BitConverter]::ToInt32($mru, 0) } else { -1 }
            foreach ($n in @($k.Values.Keys)) {
                if ($n -eq 'MRUListEx' -or $k.Values[$n] -isnot [byte[]]) { continue }
                $s = [Text.Encoding]::Unicode.GetString($k.Values[$n])
                $nul = $s.IndexOf([char]0)
                $file = if ($nul -ge 0) { $s.Substring(0, $nul) } else { $s }
                $ext = [IO.Path]::GetExtension($file).ToLowerInvariant()
                if (-not ((Test-B3nTargetName $file) -or ((Test-B3nInterestingExtension $file) -and $ext -notin '.lnk', '.url', '.zip'))) { continue }
                New-B3nArtifact -Check 'RecentDocs' -Category Execution -ExecEvidence Medium `
                    -Title "Zuletzt geoeffnet: $file" -Name $file -Time $(if ("$newest" -eq $n) { $k.LastWriteUtc }) -TimeKind 'Zuletzt geoeffnet (neuester Eintrag)' `
                    -User $u.User -Location "HKU\$($u.Sid)\$rel\$sub" -Details @{ Extension = $sub; Hinweis = 'Nur Dateiname bekannt; Zeitstempel nur fuer den neuesten Eintrag je Schluessel.' }
            }
        }
    }
}

# ------------------------------------------------------------------------------------------- LNK (Recent)

function Get-B3nRecentLnk {
    $shell = New-Object -ComObject WScript.Shell
    try {
        foreach ($u in Get-B3nUserProfiles) {
            foreach ($dir in "$($u.ProfilePath)\AppData\Roaming\Microsoft\Windows\Recent", "$($u.ProfilePath)\AppData\Roaming\Microsoft\Office\Recent") {
                if (-not (Test-Path -LiteralPath $dir)) { continue }
                foreach ($lnk in Get-B3nChildItem -LiteralPath $dir -Filter *.lnk -File -Force) {
                    $target = $null; $arguments = $null
                    try { $sc = $shell.CreateShortcut($lnk.FullName); $target = $sc.TargetPath; $arguments = $sc.Arguments } catch { }
                    $nameGuess = [IO.Path]::GetFileNameWithoutExtension($lnk.Name)
                    $isTarget = (Test-B3nTargetText "$target $arguments") -or (Test-B3nTargetName $nameGuess)
                    $probe = if ($target) { $target } else { $nameGuess }
                    $inWin = (Test-B3nInWindow $lnk.LastWriteTimeUtc) -or (Test-B3nInWindow $lnk.CreationTimeUtc)
                    if (-not ($isTarget -or ((Test-B3nInterestingExtension $probe) -and $inWin))) { continue }
                    New-B3nArtifact -Check 'LNK' -Category Execution -ExecEvidence Medium `
                        -Title "Verknuepfung (Recent): $nameGuess" -Name $nameGuess -Time $lnk.LastWriteTimeUtc -TimeKind 'Zuletzt geoeffnet (LNK geaendert)' `
                        -ExtraTimes @(New-B3nTime $lnk.CreationTimeUtc 'Erstmals geoeffnet (LNK angelegt)') `
                        -User $u.User -Path $target -CommandLine $(if ($arguments) { "`"$target`" $arguments" }) -Location $lnk.FullName `
                        -FileInfo (Get-B3nFileInfoIfRelevant $target)
                }
            }
        }
    }
    finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
}

# ------------------------------------------------------------------------------------------- Jump Lists (heuristisch)

function Get-B3nJumpLists {
    if (-not $script:B3nTarget.Names.Count) { Set-B3nCheckStatus 'Skipped' 'Kein Dateiname der gemeldeten Datei bekannt'; return }
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    foreach ($u in Get-B3nUserProfiles) {
        $base = "$($u.ProfilePath)\AppData\Roaming\Microsoft\Windows\Recent"
        foreach ($sub in 'AutomaticDestinations', 'CustomDestinations') {
            if (-not (Test-Path -LiteralPath "$base\$sub")) { continue }
            foreach ($f in Get-B3nChildItem -LiteralPath "$base\$sub" -File -Force) {
                try { $bytes = Read-B3nFileBytes $f.FullName -MaxBytes 20MB } catch { continue }
                # Strings koennen in UTF-16 (gerade/ungerade Ausrichtung) oder ANSI vorliegen.
                $texts = @([Text.Encoding]::Unicode.GetString($bytes), $latin1.GetString($bytes))
                if ($bytes.Length -gt 1) { $texts += [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1) }
                $hit = $null
                foreach ($n in $script:B3nTarget.Names) {
                    foreach ($t in $texts) { if ($t.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $n; break } }
                    if ($hit) { break }
                }
                if (-not $hit) { continue }
                New-B3nArtifact -Check 'JumpList' -Category Execution -ExecEvidence Medium `
                    -Title "Jump List erwaehnt $hit" -Name $hit -Time $f.LastWriteTimeUtc -TimeKind 'Jump-List-Datei zuletzt geaendert' `
                    -User $u.User -Location $f.FullName -Text $hit `
                    -Details @{ AppId = $f.BaseName; Hinweis = 'Heuristische Namenssuche. Fuer exakte Zeitstempel je Eintrag: JLECmd.' }
            }
        }
    }
}

# ------------------------------------------------------------------------------------------- Prozess-Ereignisse

function Get-B3nProcessEvents {
    # --- Security 4688
    $ev = Get-B3nEvents -LogName 'Security' -Id 4688
    if ($null -eq $ev) { Add-B3nCheckNote 'Security-Log nicht lesbar' }
    elseif ($ev.Count -eq 0) { Add-B3nCheckNote 'Keine 4688-Ereignisse im Zeitfenster (Ueberwachung "Prozesserstellung" vermutlich deaktiviert)' }
    foreach ($e in @($ev)) {
        if (-not $e) { continue }
        $x = ConvertFrom-B3nEvent $e
        $img = $x.Data['NewProcessName']; $cmd = $x.Data['CommandLine']; $parent = $x.Data['ParentProcessName']
        if (-not (Test-B3nKeepProcess $img $cmd $parent)) { continue }
        $r = Resolve-B3nCommand -CommandLine $cmd
        $flags = @(); if ((Test-B3nOfficeParent $parent) -and (Test-B3nLolbin $img)) { $flags += 'OfficeChildProcess' }
        $useTarget = ($x.Data['TargetUserName'] -and $x.Data['TargetUserName'] -ne '-')
        $user = if ($useTarget) { "$($x.Data['TargetDomainName'])\$($x.Data['TargetUserName'])" } else { "$($x.Data['SubjectDomainName'])\$($x.Data['SubjectUserName'])" }
        New-B3nArtifact -Check 'Event4688' -Category Execution -ExecEvidence Strong `
            -Title "Prozessstart (4688): $([IO.Path]::GetFileName($img))" -Name ([IO.Path]::GetFileName($img)) -Time $x.TimeUtc -TimeKind 'Prozessstart' `
            -User $user -Path $img -CommandLine $cmd -Location 'Security/4688' -Flags $flags `
            -FileInfo (Get-B3nFileInfoIfRelevant $img) -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
            -Details @{ Parent = $parent; ProcessId = $x.Data['NewProcessId']; ParentProcessId = $x.Data['ProcessId']; Elevation = $x.Data['TokenElevationType']; Integrity = $x.Data['MandatoryLabel'] }
    }

    # --- Sysmon
    $sy = Get-B3nEvents -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1, 3, 8, 10, 11, 13, 15, 22
    if ($null -eq $sy) { Add-B3nCheckNote 'Sysmon nicht installiert'; return }
    $persistRegex = '(?i)\\CurrentVersion\\Run|\\Image File Execution Options\\|\\Winlogon\\|\\Services\\[^\\]+\\(ImagePath|ServiceDll|FailureCommand)|\\InprocServer32|\\LocalServer32|AppInit_DLLs|\\Active Setup\\|UserInitMprLogonScript|\\Windows Defender\\Exclusions|\\Policies\\Explorer\\Run|\\SilentProcessExit\\|\\Office test\\'
    foreach ($e in $sy) {
        $x = ConvertFrom-B3nEvent $e
        $d = $x.Data
        $img = $d['Image']
        $imgLeaf = if ($img) { [IO.Path]::GetFileName($img) } else { '' }
        if ($x.Id -eq 1) {
            if (-not (Test-B3nKeepProcess $img $d['CommandLine'] $d['ParentImage'])) { continue }
            $r = Resolve-B3nCommand -CommandLine $d['CommandLine']
            $sha = if ($d['Hashes'] -match '(?i)SHA256=([0-9A-F]{64})') { $Matches[1].ToUpperInvariant() } else { $null }
            $flags = @(); if ((Test-B3nOfficeParent $d['ParentImage']) -and (Test-B3nLolbin $img)) { $flags += 'OfficeChildProcess' }
            New-B3nArtifact -Check 'Sysmon1' -Category Execution -ExecEvidence Strong `
                -Title "Prozessstart (Sysmon): $imgLeaf" -Name $imgLeaf -Time $x.TimeUtc -TimeKind 'Prozessstart' `
                -User $d['User'] -Path $img -CommandLine $d['CommandLine'] -Location 'Sysmon/1' -Flags $flags -Sha256 $sha `
                -FileInfo (Get-B3nFileInfoIfRelevant $img) -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
                -Details @{ Parent = $d['ParentImage']; ParentCommandLine = $d['ParentCommandLine']; ProcessId = $d['ProcessId']; Integrity = $d['IntegrityLevel']; OriginalFileName = $d['OriginalFileName']; Company = $d['Company']; CurrentDirectory = $d['CurrentDirectory'] }
        }
        elseif ($x.Id -eq 3 -or $x.Id -eq 22) {
            if (-not ((Test-B3nTargetText $img) -or (Get-B3nPathClass $img) -in 'UserWritable', 'Other', 'Network')) { continue }
            if ($x.Id -eq 3) {
                $dest = Get-B3nFirst $d['DestinationHostname'] $d['DestinationIp']
                New-B3nArtifact -Check 'Sysmon3' -Category System -Flags 'NetworkConnection' `
                    -Title "Netzwerkverbindung: $imgLeaf -> $($dest):$($d['DestinationPort'])" -Name $imgLeaf -Time $x.TimeUtc -TimeKind 'Verbindungsaufbau' `
                    -User $d['User'] -Path $img -Location 'Sysmon/3' -FileInfo (Get-B3nFileInfoIfRelevant $img) `
                    -Details @{ DestinationIp = $d['DestinationIp']; DestinationHost = $d['DestinationHostname']; DestinationPort = $d['DestinationPort']; Protocol = $d['Protocol']; Initiated = $d['Initiated'] }
            }
            else {
                New-B3nArtifact -Check 'Sysmon22' -Category System -Flags 'NetworkConnection' `
                    -Title "DNS-Abfrage: $($d['QueryName']) durch $imgLeaf" -Name $d['QueryName'] -Time $x.TimeUtc -TimeKind 'DNS-Abfrage' `
                    -User $d['User'] -Path $img -Location 'Sysmon/22' -Details @{ QueryName = $d['QueryName']; QueryResults = $d['QueryResults'] }
            }
        }
        elseif ($x.Id -eq 11 -or $x.Id -eq 15) {
            $tf = $d['TargetFilename']
            if (-not ((Test-B3nTargetText $tf) -or ((Test-B3nInterestingExtension $tf) -and (Get-B3nPathClass $tf) -in 'UserWritable', 'Other'))) { continue }
            $what = if ($x.Id -eq 15) { 'Stream angelegt (z. B. MotW beim Download)' } else { 'Datei angelegt' }
            $sha = if ($d['Hash'] -match '(?i)SHA256=([0-9A-F]{64})') { $Matches[1].ToUpperInvariant() } else { $null }
            New-B3nArtifact -Check "Sysmon$($x.Id)" -Category FileSystem -ExecEvidence Weak `
                -Title "$what (Sysmon): $([IO.Path]::GetFileName($tf)) durch $imgLeaf" -Name ([IO.Path]::GetFileName($tf)) `
                -Time $x.TimeUtc -TimeKind $what -User $d['User'] -Path $tf -Location "Sysmon/$($x.Id)" -Sha256 $sha `
                -Details @{ CreatedBy = $img; Contents = $d['Contents'] }
        }
        elseif ($x.Id -eq 8 -or $x.Id -eq 10) {
            # 8 = CreateRemoteThread, 10 = ProcessAccess. Nur Quellen ausserhalb von Windows/Programme; bei 10 nur Zugriff auf LSASS.
            $src = $d['SourceImage']; $dst = [string]$d['TargetImage']
            if ($x.Id -eq 10 -and $dst -notmatch '(?i)\\lsass\.exe$') { continue }
            if (-not ((Test-B3nTargetText $src) -or (Get-B3nPathClass $src) -in 'UserWritable', 'Other', 'Network')) { continue }
            $srcLeaf = [IO.Path]::GetFileName([string]$src)
            $flag, $title = if ($x.Id -eq 8) { 'RemoteThreadInjection', "Thread in fremdem Prozess gestartet: $srcLeaf -> $([IO.Path]::GetFileName($dst))" } else { 'LsassAccess', "Zugriff auf LSASS-Speicher: $srcLeaf" }
            New-B3nArtifact -Check "Sysmon$($x.Id)" -Category Execution -ExecEvidence Strong -Flags $flag `
                -Title $title -Name $srcLeaf -Time $x.TimeUtc -TimeKind $(if ($x.Id -eq 8) { 'Remote-Thread' } else { 'Prozesszugriff' }) `
                -User $d['SourceUser'] -Path $src -Location "Sysmon/$($x.Id)" -FileInfo (Get-B3nFileInfoIfRelevant $src) `
                -Details @{ TargetImage = $dst; GrantedAccess = $d['GrantedAccess']; StartFunction = $d['StartFunction']; CallTrace = $d['CallTrace'] }
        }
        elseif ($x.Id -eq 8 -or $x.Id -eq 10) {
            # 8 = CreateRemoteThread, 10 = ProcessAccess. Nur Quellen ausserhalb von Windows/Programme; bei 10 nur Zugriff auf LSASS.
            $src = $d['SourceImage']; $dst = [string]$d['TargetImage']
            if ($x.Id -eq 10 -and $dst -notmatch '(?i)\\lsass\.exe$') { continue }
            if (-not ((Test-B3nTargetText $src) -or (Get-B3nPathClass $src) -in 'UserWritable', 'Other', 'Network')) { continue }
            $srcLeaf = [IO.Path]::GetFileName([string]$src)
            $flag, $title = if ($x.Id -eq 8) { 'RemoteThreadInjection', "Thread in fremdem Prozess gestartet: $srcLeaf -> $([IO.Path]::GetFileName($dst))" } else { 'LsassAccess', "Zugriff auf LSASS-Speicher: $srcLeaf" }
            New-B3nArtifact -Check "Sysmon$($x.Id)" -Category Execution -ExecEvidence Strong -Flags $flag `
                -Title $title -Name $srcLeaf -Time $x.TimeUtc -TimeKind $(if ($x.Id -eq 8) { 'Remote-Thread' } else { 'Prozesszugriff' }) `
                -User $d['SourceUser'] -Path $src -Location "Sysmon/$($x.Id)" -FileInfo (Get-B3nFileInfoIfRelevant $src) `
                -Details @{ TargetImage = $dst; GrantedAccess = $d['GrantedAccess']; StartFunction = $d['StartFunction']; CallTrace = $d['CallTrace'] }
        }
        elseif ($x.Id -eq 13) {
            if ($d['TargetObject'] -notmatch $persistRegex) { continue }
            $val = [string]$d['Details']
            $r = Resolve-B3nCommand -CommandLine $val
            New-B3nArtifact -Check 'Sysmon13' -Category Persistence -Flags 'RegistryPersistenceEvent' `
                -Title "Registry-Autostart gesetzt (Sysmon): $($d['TargetObject'])" -Name ([IO.Path]::GetFileName($d['TargetObject'])) -Time $x.TimeUtc -TimeKind 'Wert gesetzt' `
                -User $d['User'] -Path $r.Exe -CommandLine $val -Location 'Sysmon/13' -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
                -Details @{ SetBy = $img; TargetObject = $d['TargetObject'] }
        }
    }
}

# ------------------------------------------------------------------------------------------- PowerShell-Ereignisse

function Get-B3nPowerShellEvents {
    $ev = Get-B3nEvents -LogName 'Microsoft-Windows-PowerShell/Operational' -Id 4103, 4104
    if ($null -eq $ev) { Add-B3nCheckNote 'PowerShell/Operational-Log nicht vorhanden' }
    # Der Scan protokolliert sich selbst (eigener Prozess, eigene Skriptdateien) - das ist kein Befund.
    $toolRoot = if ($script:B3nCfg.ToolRoot) { ([string]$script:B3nCfg.ToolRoot).TrimEnd('\') + '\' } else { $null }
    $self = 0
    foreach ($e in @($ev)) {
        if (-not $e) { continue }
        if ($e.ProcessId -eq $PID) { $self++; continue }
        $x = ConvertFrom-B3nEvent $e
        if ($x.Id -eq 4104) {
            $text = [string]$x.Data['ScriptBlockText']; $path = [string]$x.Data['Path']
            if ($toolRoot -and $path.StartsWith($toolRoot, [StringComparison]::OrdinalIgnoreCase)) { $self++; continue }
            $warn = ($x.Level -eq 3)
            if (-not ((Test-B3nTargetText "$path`n$text") -or $warn -or (Get-B3nPatternHits $text).Count)) { continue }
            $flags = @(); if ($warn) { $flags += 'PsSuspiciousBlock' }
            New-B3nArtifact -Check 'PS4104' -Category Execution -ExecEvidence Strong `
                -Title $(if ($path) { "PowerShell-Skriptblock aus $(Get-B3nLeafName $path)" } else { 'PowerShell-Skriptblock (interaktiv/dynamisch)' }) `
                -Name $(if ($path) { Get-B3nLeafName $path }) -Time $x.TimeUtc -TimeKind 'Skriptblock ausgefuehrt' `
                -User (Resolve-B3nSid $x.UserSid) -Path $(if ($path) { $path }) -Text $text -Location 'PowerShell/Operational 4104' -Flags $flags `
                -Details @{ ScriptBlockId = $x.Data['ScriptBlockId']; Part = "$($x.Data['MessageNumber'])/$($x.Data['MessageTotal'])"; WarningLevel = $warn }
        }
        else {
            $text = "$($x.Data['ContextInfo'])`n$($x.Data['Payload'])"
            if (-not ((Test-B3nTargetText $text) -or (Get-B3nPatternHits $text).Count)) { continue }
            New-B3nArtifact -Check 'PS4103' -Category Execution -ExecEvidence Strong `
                -Title 'PowerShell-Pipeline-Ausfuehrung (4103)' -Time $x.TimeUtc -TimeKind 'Befehl ausgefuehrt' `
                -User (Resolve-B3nSid $x.UserSid) -Text $text -Location 'PowerShell/Operational 4103'
        }
    }

    # Klassisches Log "Windows PowerShell" (400): enthaelt die Host-Befehlszeile, auch ohne Skriptblock-Logging.
    if ($self) { Add-B3nCheckNote "$self Ereignisse des Scans selbst ausgeblendet" }
    $ev = Get-B3nEvents -LogName 'Windows PowerShell' -Id 400
    foreach ($e in @($ev)) {
        if (-not $e) { continue }
        if ($e.ProcessId -eq $PID) { continue }
        $x = ConvertFrom-B3nEvent $e
        $m = [regex]::Match($x.AllText, 'HostApplication=([^\r\n]+)')
        if (-not $m.Success) { continue }
        $cmd = $m.Groups[1].Value.Trim()
        $ver = [regex]::Match($x.AllText, 'EngineVersion=([\d.]+)').Groups[1].Value
        $flags = @(); if ($ver -like '2.*') { $flags += 'PsDowngrade' }
        if (-not ((Test-B3nTargetText $cmd) -or (Get-B3nPatternHits $cmd).Count -or $flags.Count)) { continue }
        $r = Resolve-B3nCommand -CommandLine $cmd
        New-B3nArtifact -Check 'PS400' -Category Execution -ExecEvidence Strong `
            -Title 'PowerShell-Start (Windows PowerShell 400)' -Time $x.TimeUtc -TimeKind 'PowerShell-Engine gestartet' `
            -Path $r.Exe -CommandLine $cmd -Location 'Windows PowerShell/400' -Flags $flags -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
            -Details @{ EngineVersion = $ver }
    }
}

# ------------------------------------------------------------------------------------------- Defender

# Defender schreibt Pfade als "file:_C:\x.exe;containerfile:_C:\a.zip" usw.
function ConvertFrom-B3nDefenderPath {
    param([string]$Value)
    if (-not $Value) { return @() }
    @($Value -split ';' | ForEach-Object { ($_ -replace '^\w+:_', '').Trim() } | Where-Object { $_ -match '^[A-Za-z]:\\|^\\\\' })
}

# Defender-Kategorien fuer unerwuenschte, aber nicht schaedliche Software (Bundler, Adware, Toolbar-Installer).
$script:B3nPuaThreatRegex = '(?i)^(PUA|PUADlManager|PUADlMgr|PUAMiner|App|Adware|BrowserModifier|SoftwareBundler|MonitoringTool):'

function Get-B3nDefenderDetections {
    $log = 'Microsoft-Windows-Windows Defender/Operational'
    $ev = Get-B3nEvents -LogName $log -Id 1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119, 1121, 1122
    if ($null -eq $ev) { Add-B3nCheckNote 'Defender-Log nicht vorhanden (anderes AV-Produkt?)' }
    foreach ($e in @($ev)) {
        if (-not $e) { continue }
        $x = ConvertFrom-B3nEvent $e -WithMessage
        $d = $x.Data
        $paths = @(ConvertFrom-B3nDefenderPath $d['Path'])
        $proc = [string]$d['Process Name']
        $flags = @()
        if ($x.Id -in 1008, 1118, 1119) { $flags += 'DefenderActionFailed' }
        elseif ($x.Id -in 1121, 1122) { $flags += 'AsrEvent' }
        elseif ([string]$d['Threat Name'] -match $script:B3nPuaThreatRegex) { $flags += 'DefenderPua' }
        else { $flags += 'DefenderDetection' }
        $evidence = if ($proc -and $proc -ne 'Unknown' -and (Test-B3nTargetText $proc)) { 'Strong' } else { '' }
        New-B3nArtifact -Check "Defender$($x.Id)" -Category Detection -ExecEvidence $evidence `
            -Title "Defender $($x.Id): $(Get-B3nFirst $d['Threat Name'] $x.Message)" -Name $d['Threat Name'] -Time $x.TimeUtc -TimeKind 'Defender-Ereignis' `
            -User $d['Detection User'] -Path ($paths | Select-Object -First 1) -Location "$log/$($x.Id)" -Flags $flags -Text "$($d['Path']) $proc" `
            -Details @{ Threat = $d['Threat Name']; Action = $d['Action Name']; Error = $d['Error Description']; ProcessName = $proc; AllPaths = $paths; Severity = $d['Severity Name']; Category = $d['Category Name']; Message = $x.Message }
    }

    # Historie (auch aelter als das Zeitfenster): welcher Prozess, welcher Benutzer, war die Aktion erfolgreich?
    try {
        $threats = @{}
        foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { if ($t) { $threats[[string]$t.ThreatID] = $t.ThreatName } }
        foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
            if (-not $d) { continue }
            $paths = @($d.Resources | ForEach-Object { ConvertFrom-B3nDefenderPath $_ })
            $proc = [string]$d.ProcessName
            $evidence = if ($proc -and $proc -ne 'Unknown' -and (Test-B3nTargetText $proc)) { 'Strong' } else { '' }
            $threatName = $threats[[string]$d.ThreatID]
            # Historie reicht Jahre zurueck: erfolgreich behandelte Altfunde und PUA/Adware sind Kontext, keine Meldung.
            $flags = if (-not $d.ActionSuccess) { @('DefenderDetection', 'DefenderActionFailed') }
            elseif ([string]$threatName -match $script:B3nPuaThreatRegex) { @('DefenderPua') }
            elseif (-not (Test-B3nInWindow (ConvertTo-B3nUtc $d.InitialDetectionTime)) -and -not (Test-B3nInWindow (ConvertTo-B3nUtc $d.LastThreatStatusChangeTime))) { @('DefenderDetectionOld') }
            else { @('DefenderDetection') }
            New-B3nArtifact -Check 'DefenderHistory' -Category Detection -ExecEvidence $evidence `
                -Title "Defender-Historie: $threatName" -Name $threatName `
                -Time $d.InitialDetectionTime -TimeKind 'Erste Erkennung' -ExtraTimes @(New-B3nTime $d.LastThreatStatusChangeTime 'Letzte Statusaenderung') `
                -User $d.DomainUser -Path ($paths | Select-Object -First 1) -Location 'Get-MpThreatDetection' -Flags $flags -Text "$($d.Resources -join ' ') $proc" `
                -Details @{ ProcessName = $proc; ActionSuccess = $d.ActionSuccess; ThreatStatusID = $d.ThreatStatusID; Resources = @($d.Resources); DetectionSourceTypeID = $d.DetectionSourceTypeID }
        }
    }
    catch { Add-B3nCheckNote "Defender-Historie nicht verfuegbar: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------------------------------- MSI

function Get-B3nMsiEvents {
    $ev = Get-B3nEvents -LogName 'Application' -ProviderName 'MsiInstaller' -Id 1033, 1034, 1040, 1042, 11707, 11708, 11724
    foreach ($e in @($ev)) {
        if (-not $e) { continue }
        $x = ConvertFrom-B3nEvent $e -WithMessage
        $msi = [regex]::Match($x.AllText, '(?i)[A-Za-z]:\\[^|"]+?\.msi').Value
        New-B3nArtifact -Check 'MsiInstaller' -Category Execution -ExecEvidence Strong `
            -Title "Windows Installer $($x.Id): $(Get-B3nFirst $x.Message $x.AllText)" -Name $(if ($msi) { [IO.Path]::GetFileName($msi) }) `
            -Time $x.TimeUtc -TimeKind 'Installer-Ereignis' -User (Resolve-B3nSid $x.UserSid) -Path $msi -Location "Application/MsiInstaller/$($x.Id)" `
            -Text $x.AllText -FileInfo (Get-B3nFileInfoIfRelevant $msi)
    }
}

# ------------------------------------------------------------------------------------------- PowerShell-History

function Get-B3nPsHistory {
    foreach ($u in Get-B3nUserProfiles) {
        $dir = "$($u.ProfilePath)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine"
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        foreach ($f in Get-B3nChildItem -LiteralPath $dir -Filter '*_history.txt' -File -Force) {
            $lines = @()
            try { $lines = @([Text.Encoding]::UTF8.GetString((Read-B3nFileBytes $f.FullName)) -split "`r?`n") } catch { Add-B3nCheckNote "$($f.FullName): $($_.Exception.Message)"; continue }
            $last = $lines.Count - 1
            while ($last -ge 0 -and -not $lines[$last].Trim()) { $last-- }
            for ($i = 0; $i -le $last; $i++) {
                $line = $lines[$i]
                if (-not $line.Trim()) { continue }
                if (-not (((-not (Test-B3nSelfCommand $line)) -and (Test-B3nTargetText $line)) -or (Get-B3nPatternHits $line).Count)) { continue }
                $r = Resolve-B3nCommand -CommandLine $line
                New-B3nArtifact -Check 'PSHistory' -Category Execution -ExecEvidence Strong `
                    -Title "PowerShell-History Zeile $($i + 1) ($($f.Name))" -Name $f.Name `
                    -Time $(if ($i -eq $last) { $f.LastWriteTimeUtc }) -TimeKind 'Letzte Zeile: Datei zuletzt geschrieben' `
                    -User $u.User -CommandLine $line -Location $f.FullName -ArgFiles (Get-B3nArgFileInfos $r) -Urls $r.Urls `
                    -Details @{ Line = $i + 1; TotalLines = $last + 1; FileModifiedUtc = $f.LastWriteTimeUtc.ToString('o'); Hinweis = 'Die History speichert keine Zeitstempel je Zeile.' }
            }
        }
    }

    # Transkripte (falls per Richtlinie aktiviert): nur Dateien aus dem Zeitfenster durchsuchen.
    $trn = Get-B3nRegKey HKLM 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
    $dir = Get-B3nRegValue $trn 'OutputDirectory'
    if ((Get-B3nRegValue $trn 'EnableTranscripting') -eq 1 -and $dir) {
        $dir = [Environment]::ExpandEnvironmentVariables($dir)
        foreach ($f in Get-B3nChildItem -LiteralPath $dir -Recurse -File -Filter '*.txt' | Where-Object { Test-B3nInWindow $_.LastWriteTimeUtc }) {
            $content = ''
            try { $content = [Text.Encoding]::UTF8.GetString((Read-B3nFileBytes $f.FullName -MaxBytes 20MB)) } catch { continue }
            if (-not ((Test-B3nTargetText $content) -or (Get-B3nPatternHits $content).Count)) { continue }
            New-B3nArtifact -Check 'PSTranscript' -Category Execution -ExecEvidence Strong `
                -Title "PowerShell-Transkript: $($f.Name)" -Name $f.Name -Time $f.LastWriteTimeUtc -TimeKind 'Transkript zuletzt geschrieben' `
                -Location $f.FullName -Text $content
        }
    }
}

# ------------------------------------------------------------------------------------------- Browser-Downloads

function Get-B3nRowValue {
    param($Row, [string]$Column)
    if ($Row.Table.Columns.Contains($Column) -and $Row[$Column] -isnot [DBNull]) { return $Row[$Column] }
    return $null
}

# Chromium speichert Zeiten als Mikrosekunden seit 1601-01-01 (= FILETIME / 10).
function ConvertFrom-B3nWebkitTime { param($Value) if ($Value -and [long]$Value -gt 0) { return ConvertFrom-B3nFileTime ([long]$Value * 10) } return $null }

$script:B3nChromiumRoots = [ordered]@{ 'Chrome' = 'AppData\Local\Google\Chrome\User Data'; 'Edge' = 'AppData\Local\Microsoft\Edge\User Data'; 'Brave' = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'; 'Vivaldi' = 'AppData\Local\Vivaldi\User Data' }

function Get-B3nBrowserDownloads {
    $chromium = $script:B3nChromiumRoots
    $i = 0
    foreach ($u in Get-B3nUserProfiles) {
        foreach ($browser in $chromium.Keys) {
            $root = Join-Path $u.ProfilePath $chromium[$browser]
            if (-not (Test-Path -LiteralPath $root)) { continue }
            foreach ($prof in Get-B3nChildItem -LiteralPath $root -Directory) {
                $hist = Join-Path $prof.FullName 'History'
                if (-not ([IO.File]::Exists($hist))) { continue }
                $i++
                $copy = Join-Path $script:B3nWorkDir "hist_$i.db"
                if (-not (Copy-B3nLockedFile $hist $copy)) { Add-B3nCheckNote "$browser/$($prof.Name): History nicht kopierbar"; continue }
                foreach ($ext in '-wal', '-journal') { if (Test-Path -LiteralPath ($hist + $ext)) { $null = Copy-B3nLockedFile ($hist + $ext) ($copy + $ext) } }
                try {
                    $rows = [CleanerFish.Native]::SqliteQuery($copy, 'SELECT * FROM downloads')
                    $chains = [CleanerFish.Native]::SqliteQuery($copy, 'SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index')
                }
                catch {
                    # Ohne Download-Tabelle (z. B. Gastprofil) gibt es keine Downloads - keine Luecke in der Abdeckung.
                    if ($_.Exception.Message -notmatch 'no such table: downloads\b') { Add-B3nCheckNote "$browser/$($prof.Name): $($_.Exception.Message)" }
                    continue
                }
                $urls = @{}
                foreach ($c in $chains.Rows) {
                    $id = [string]$c['id']
                    if (-not $urls.ContainsKey($id)) { $urls[$id] = New-Object System.Collections.Generic.List[string] }
                    if ($c['url'] -isnot [DBNull]) { $urls[$id].Add([string]$c['url']) }
                }
                foreach ($row in $rows.Rows) {
                    $path = [string](Get-B3nRowValue $row 'target_path')
                    $start = ConvertFrom-B3nWebkitTime (Get-B3nRowValue $row 'start_time')
                    $id = [string](Get-B3nRowValue $row 'id')
                    $chain = if ($urls.ContainsKey($id)) { @($urls[$id]) } else { @() }
                    $finalUrl = $chain | Select-Object -Last 1
                    if (-not ((Test-B3nInWindow $start) -or (Test-B3nTargetText "$path $($chain -join ' ')"))) { continue }
                    $opened = ([string](Get-B3nRowValue $row 'opened')) -eq '1'
                    $leaf = if ($path) { [IO.Path]::GetFileName($path) } else { '' }
                    New-B3nArtifact -Check 'BrowserDownload' -Category Execution -ExecEvidence $(if ($opened) { 'Medium' } else { 'Weak' }) `
                        -Title "Download ($browser): $leaf" -Name $leaf -Time $start -TimeKind 'Download gestartet' `
                        -ExtraTimes @(New-B3nTime (ConvertFrom-B3nWebkitTime (Get-B3nRowValue $row 'end_time')) 'Download beendet') `
                        -User $u.User -Path $path -Location "$browser/$($prof.Name)/History" -Urls @($finalUrl) `
                        -FileInfo (Get-B3nFileInfoIfRelevant $path) `
                        -Details @{
                        Url = $finalUrl; UrlChain = $chain; Referrer = Get-B3nRowValue $row 'referrer'; TabUrl = Get-B3nRowValue $row 'tab_url'
                        MimeType = Get-B3nRowValue $row 'mime_type'; State = Get-B3nRowValue $row 'state'; DangerType = Get-B3nRowValue $row 'danger_type'
                        OpenedFromBrowser = $opened; TotalBytes = Get-B3nRowValue $row 'total_bytes'
                    }
                }
            }
        }

        # Firefox: Downloads stehen als Annotation 'downloads/destinationFileURI' in places.sqlite.
        $ffRoot = Join-Path $u.ProfilePath 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (-not (Test-Path -LiteralPath $ffRoot)) { continue }
        foreach ($prof in Get-B3nChildItem -LiteralPath $ffRoot -Directory) {
            $db = Join-Path $prof.FullName 'places.sqlite'
            if (-not (Test-Path -LiteralPath $db)) { continue }
            $i++
            $copy = Join-Path $script:B3nWorkDir "places_$i.db"
            if (-not (Copy-B3nLockedFile $db $copy)) { Add-B3nCheckNote "Firefox/$($prof.Name): places.sqlite nicht kopierbar"; continue }
            if (Test-Path -LiteralPath "$db-wal") { $null = Copy-B3nLockedFile "$db-wal" "$copy-wal" }
            try {
                $rows = [CleanerFish.Native]::SqliteQuery($copy, "SELECT p.url AS url, a.content AS dest, a.dateAdded AS added FROM moz_annos a JOIN moz_anno_attributes n ON a.anno_attribute_id = n.id JOIN moz_places p ON a.place_id = p.id WHERE n.name = 'downloads/destinationFileURI'")
            }
            catch {
                if ($_.Exception.Message -notmatch 'no such table: moz_annos\b') { Add-B3nCheckNote "Firefox/$($prof.Name): $($_.Exception.Message)" }
                continue
            }
            foreach ($row in $rows.Rows) {
                $dest = [string](Get-B3nRowValue $row 'dest')
                $path = $dest
                try { if ($dest -like 'file:*') { $path = ([uri]$dest).LocalPath } } catch { }
                $added = Get-B3nRowValue $row 'added'
                $time = if ($added) { [DateTimeOffset]::FromUnixTimeMilliseconds([long]([long]$added / 1000)).UtcDateTime } else { $null }
                $url = [string](Get-B3nRowValue $row 'url')
                if (-not ((Test-B3nInWindow $time) -or (Test-B3nTargetText "$path $url"))) { continue }
                $leaf = if ($path) { [IO.Path]::GetFileName($path) } else { '' }
                New-B3nArtifact -Check 'BrowserDownload' -Category Execution -ExecEvidence Weak `
                    -Title "Download (Firefox): $leaf" -Name $leaf -Time $time -TimeKind 'Download' `
                    -User $u.User -Path $path -Location "Firefox/$($prof.Name)/places.sqlite" -Urls @($url) -FileInfo (Get-B3nFileInfoIfRelevant $path) `
                    -Details @{ Url = $url }
            }
        }
    }
}
