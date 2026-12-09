<#
    Remediate.ps1 - Optionale Bereinigung mit Sicherung und Einzelbestaetigung.

    Grundsaetze:
      * Nur wenn $RemediationMode = $true gesetzt ist, und jede einzelne Aktion wird interaktiv bestaetigt (Standard: Nein).
      * Vor jeder Aenderung wird gesichert: Registry per "reg export", Aufgaben als XML, WMI-Objekte per Export-Clixml,
        Dateien werden in einen Quarantaeneordner verschoben (nicht geloescht), Defender-Ausnahmen als JSON protokolliert.
      * Schlaegt die Sicherung fehl, wird die Aktion NICHT ausgefuehrt.
      * Die Aktion ist ein eigenstaendiger Skriptblock und laeuft lokal oder per WinRM auf dem Zielrechner.
#>

$script:B3nRemediationAction = {
    param($Hint, [string]$BackupDir)
    $ErrorActionPreference = 'Stop'
    $reg = Join-Path $env:SystemRoot 'System32\reg.exe'
    $stamp = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $null = New-Item -ItemType Directory -Path $BackupDir -Force

    function New-Result { param([string]$Result, [string]$Backup, [string]$Message) [pscustomobject]@{ Result = $Result; Backup = $Backup; Message = $Message } }

    function Export-RegKey {
        param([string]$KeyPath, [string]$Name)
        $file = Join-Path $BackupDir ('{0}_{1}.reg' -f ($Name -replace '[^\w\-]', '_'), $stamp)
        $out = & $reg export $KeyPath $file /y 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $file)) { throw "Registry-Sicherung fehlgeschlagen ($KeyPath): $out" }
        return $file
    }

    # Liefert Basisschluessel und relativen Pfad; laedt bei Bedarf die Hive eines nicht angemeldeten Benutzers.
    function Open-HintKey {
        param($H)
        $mount = $null
        if ($H.Hive -eq 'HKLM') {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
            $rel = [string]$H.SubPath
            $regPath = "HKLM\$rel"
        }
        else {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users, [Microsoft.Win32.RegistryView]::Registry64)
            if ($H.HiveFile) {
                $mount = "B3N_REM_$stamp"
                $out = & $reg load "HKU\$mount" $H.HiveFile 2>&1
                if ($LASTEXITCODE -ne 0) { $base.Dispose(); throw "Hive $($H.HiveFile) konnte nicht geladen werden (Benutzer inzwischen angemeldet?): $out" }
                $rel = "$mount\$($H.SubPath)"
            }
            elseif ($H.Root) { $rel = "$($H.Root)\$($H.SubPath)" }
            else { $base.Dispose(); throw 'Bereinigungshinweis ohne Benutzer-Hive' }
            $regPath = "HKU\$rel"
        }
        [pscustomobject]@{ Base = $base; Rel = $rel; RegPath = $regPath; Mount = $mount }
    }

    function Close-HintKey {
        param($K)
        if (-not $K) { return }
        $K.Base.Dispose()
        if ($K.Mount) {
            for ($i = 0; $i -lt 5; $i++) {
                [GC]::Collect(); [GC]::WaitForPendingFinalizers()
                $null = & $reg unload "HKU\$($K.Mount)" 2>&1
                if ($LASTEXITCODE -eq 0) { return }
                Start-Sleep -Milliseconds 500
            }
            Write-Warning "Hive HKU\$($K.Mount) konnte nicht entladen werden - bitte manuell: reg unload HKU\$($K.Mount)"
        }
    }

    $type = [string]$Hint.Type
    if ($type -in 'RegistryValueDelete', 'RegistryValueSet', 'RegistryKeyDelete') {
        $k = $null
        try {
            $k = Open-HintKey $Hint
            $backup = Export-RegKey -KeyPath $k.RegPath -Name (Split-Path -Leaf ([string]$Hint.SubPath))
            if ($type -eq 'RegistryKeyDelete') {
                $parentRel = Split-Path -Parent $k.Rel
                $leaf = Split-Path -Leaf $k.Rel
                $parent = $k.Base.OpenSubKey($parentRel, $true)
                if (-not $parent) { throw "Uebergeordneter Schluessel nicht gefunden: $parentRel" }
                try { $parent.DeleteSubKeyTree($leaf, $false) } finally { $parent.Dispose() }
                return New-Result 'Erledigt' $backup "Schluessel $($k.RegPath) entfernt"
            }
            $key = $k.Base.OpenSubKey($k.Rel, $true)
            if (-not $key) { throw "Schluessel nicht gefunden: $($k.RegPath)" }
            try {
                $name = [string]$Hint.ValueName
                if ($type -eq 'RegistryValueDelete') {
                    if ($null -eq $key.GetValue($name, $null)) { return New-Result 'Nicht vorhanden' $backup "Wert '$name' existiert nicht mehr" }
                    $key.DeleteValue($name, $false)
                    return New-Result 'Erledigt' $backup "Wert '$name' in $($k.RegPath) entfernt"
                }
                # Typ eines vorhandenen Werts beibehalten.
                if ($null -ne $key.GetValue($name, $null)) { $kind = $key.GetValueKind($name) }
                elseif ($Hint.Data -is [int]) { $kind = [Microsoft.Win32.RegistryValueKind]::DWord }
                elseif ([string]$Hint.Data -match '%') { $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString }
                else { $kind = [Microsoft.Win32.RegistryValueKind]::String }
                $data = if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) { [int]$Hint.Data } else { [string]$Hint.Data }
                $key.SetValue($name, $data, $kind)
                return New-Result 'Erledigt' $backup "Wert '$name' in $($k.RegPath) auf '$data' gesetzt"
            }
            finally { $key.Dispose() }
        }
        finally { Close-HintKey $k }
    }
    if ($type -eq 'ScheduledTaskDisable') {
        $backup = Join-Path $BackupDir ('Task_{0}_{1}.xml' -f ($Hint.TaskName -replace '[^\w\-]', '_'), $stamp)
        if ($Hint.XmlFile -and (Test-Path -LiteralPath $Hint.XmlFile)) { Copy-Item -LiteralPath $Hint.XmlFile -Destination $backup -Force }
        else { Export-ScheduledTask -TaskName $Hint.TaskName -TaskPath $Hint.TaskPath | Set-Content -LiteralPath $backup -Encoding Unicode }
        if (-not (Test-Path -LiteralPath $backup)) { throw 'Sicherung der Aufgabe fehlgeschlagen' }
        $null = Disable-ScheduledTask -TaskName $Hint.TaskName -TaskPath $Hint.TaskPath
        return New-Result 'Erledigt' $backup "Aufgabe $($Hint.TaskPath)$($Hint.TaskName) deaktiviert (nicht geloescht)"
    }
    if ($type -eq 'ServiceDisable') {
        $rel = "SYSTEM\CurrentControlSet\Services\$($Hint.Name)"
        $backup = Export-RegKey -KeyPath "HKLM\$rel" -Name "Service_$($Hint.Name)"
        $stopOut = ((& (Join-Path $env:SystemRoot 'System32\sc.exe') stop $Hint.Name 2>&1) -join ' ').Trim()
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        try {
            $key = $base.OpenSubKey($rel, $true)
            if (-not $key) { throw "Dienst-Schluessel nicht gefunden: $rel" }
            try { $key.SetValue('Start', 4, [Microsoft.Win32.RegistryValueKind]::DWord) } finally { $key.Dispose() }
        }
        finally { $base.Dispose() }
        return New-Result 'Erledigt' $backup "Dienst/Treiber $($Hint.Name) gestoppt (sc: $stopOut) und deaktiviert (Start=4)"
    }
    if ($type -eq 'WmiRemove') {
        $ns = [string]$Hint.Namespace
        $isOurs = { param($b) $b.Consumer -and $b.Consumer.Name -eq $Hint.ConsumerName -and $b.Consumer.CimSystemProperties.ClassName -eq $Hint.ConsumerClass }
        $esc = ([string]$Hint.ConsumerName).Replace('\', '\\').Replace("'", "\'")
        $consumer = @(Get-CimInstance -Namespace $ns -ClassName $Hint.ConsumerClass -Filter "Name='$esc'")
        $allBindings = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding)
        $bindings = @($allBindings | Where-Object { & $isOurs $_ })
        $filters = @(Get-CimInstance -Namespace $ns -ClassName __EventFilter | Where-Object { @($Hint.FilterNames) -contains $_.Name })
        $backup = Join-Path $BackupDir ('Wmi_{0}_{1}.clixml' -f ($Hint.ConsumerName -replace '[^\w\-]', '_'), $stamp)
        [pscustomobject]@{ Consumer = $consumer; Bindings = $bindings; Filters = $filters } | Export-Clixml -LiteralPath $backup -Depth 5
        foreach ($b in $bindings) { Remove-CimInstance -InputObject $b }
        foreach ($c in $consumer) { Remove-CimInstance -InputObject $c }
        $removedFilters = 0
        foreach ($f in $filters) {
            # Filter nur entfernen, wenn kein anderer Consumer daran gebunden ist.
            $other = @($allBindings | Where-Object { $_.Filter -and $_.Filter.Name -eq $f.Name -and -not (& $isOurs $_) })
            if (-not $other.Count) { Remove-CimInstance -InputObject $f; $removedFilters++ }
        }
        return New-Result 'Erledigt' $backup "WMI: $($bindings.Count) Bindung(en), $($consumer.Count) Consumer, $removedFilters Filter entfernt"
    }
    if ($type -eq 'FileQuarantine') {
        $src = [string]$Hint.Path
        if (-not ([IO.File]::Exists($src))) { return New-Result 'Nicht vorhanden' $null "Datei existiert nicht mehr: $src" }
        $qDir = Join-Path $BackupDir 'Quarantaene'
        $null = New-Item -ItemType Directory -Path $qDir -Force
        $hash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
        $dest = Join-Path $qDir ('{0}_{1}.b3nq' -f [IO.Path]::GetFileName($src), $stamp)
        Move-Item -LiteralPath $src -Destination $dest
        [pscustomobject]@{ OriginalPath = $src; Sha256 = $hash; QuarantinedUtc = [DateTime]::UtcNow.ToString('o') } | ConvertTo-Json | Set-Content -LiteralPath "$dest.json" -Encoding UTF8
        return New-Result 'Erledigt' $dest "Datei in Quarantaene verschoben (Endung .b3nq, Originalpfad in $dest.json)"
    }
    if ($type -eq 'DefenderExclusionRemove') {
        $pref = Get-MpPreference
        $backup = Join-Path $BackupDir "DefenderExclusions_$stamp.json"
        [pscustomobject]@{ ExclusionPath = $pref.ExclusionPath; ExclusionExtension = $pref.ExclusionExtension; ExclusionProcess = $pref.ExclusionProcess; ExclusionIpAddress = $pref.ExclusionIpAddress } |
            ConvertTo-Json | Set-Content -LiteralPath $backup -Encoding UTF8
        $prop = "Exclusion$($Hint.Kind)"
        if ($prop -notin 'ExclusionPath', 'ExclusionExtension', 'ExclusionProcess', 'ExclusionIpAddress') { throw "Unbekannte Ausnahmeart $($Hint.Kind)" }
        $params = @{ $prop = [string]$Hint.Value }
        Remove-MpPreference @params
        if (@((Get-MpPreference).$prop) -contains [string]$Hint.Value) { return New-Result 'Teilweise' $backup 'Ausnahme weiterhin aktiv - vermutlich per Gruppenrichtlinie/Intune gesetzt; dort entfernen.' }
        return New-Result 'Erledigt' $backup "Defender-Ausnahme ($($Hint.Kind)) '$($Hint.Value)' entfernt"
    }
    return New-Result 'Uebersprungen' $null "Unbekannter Aktionstyp '$type'"
}

function Get-B3nRemediationCandidates {
    param($Analysis, [ValidateSet('Kritisch', 'Verdaechtig')][string]$MinSeverity = 'Kritisch')
    $rank = @{ Kritisch = 2; Verdaechtig = 1; Info = 0 }
    $min = $rank[$MinSeverity]
    @($Analysis.Findings | Where-Object {
            $_.Remediation -and -not $_.Allowlisted -and (
                $rank[[string]$_.Severity] -ge $min -or
                ($_.TargetMatch -and $_.Category -eq 'Persistence' -and $rank[[string]$_.Severity] -ge 1))
        })
}

function Get-B3nRemediationDescription {
    param($Hint)
    switch ([string]$Hint.Type) {
        'RegistryValueDelete' { "Registry-Wert '$($Hint.ValueName)' loeschen (vorher reg export)" }
        'RegistryValueSet' { "Registry-Wert '$($Hint.ValueName)' auf '$($Hint.Data)' setzen (vorher reg export)" }
        'RegistryKeyDelete' { 'Registry-Schluessel loeschen (vorher reg export)' }
        'ScheduledTaskDisable' { "Geplante Aufgabe $($Hint.TaskPath)$($Hint.TaskName) deaktivieren (XML wird gesichert)" }
        'ServiceDisable' { "Dienst/Treiber '$($Hint.Name)' stoppen und deaktivieren (vorher reg export)" }
        'WmiRemove' { "WMI-Subscription '$($Hint.ConsumerName)' entfernen (vorher Export-Clixml)" }
        'FileQuarantine' { "Datei in Quarantaene verschieben: $($Hint.Path)" }
        'DefenderExclusionRemove' { "Defender-Ausnahme ($($Hint.Kind)) '$($Hint.Value)' entfernen" }
        'Manual' { "Manuell: $($Hint.Hinweis)" }
        default { [string]$Hint.Type }
    }
}

function Invoke-B3nRemediation {
    param([Parameter(Mandatory)]$Analysis, [string]$MinSeverity = 'Kritisch', [Parameter(Mandatory)][string]$BackupDir, $Session)
    $log = New-Object System.Collections.Generic.List[object]
    $candidates = @(Get-B3nRemediationCandidates -Analysis $Analysis -MinSeverity $MinSeverity)
    if (-not $candidates.Count) { Write-B3nLog 'Bereinigung: keine Funde mit Bereinigungsvorschlag ab der gewaehlten Schwelle.'; return $log.ToArray() }

    Write-Host ''
    Write-Host "=== Bereinigungsmodus: $($candidates.Count) Vorschlag/Vorschlaege. Jede Aktion muss einzeln mit 'j' bestaetigt werden. ===" -ForegroundColor Yellow
    Write-Host "Sicherungen: $BackupDir$(if ($Session) { " (auf $($Session.ComputerName))" })" -ForegroundColor Yellow
    foreach ($f in $candidates) {
        $h = $f.Remediation
        $desc = Get-B3nRemediationDescription $h
        Write-Host ''
        Write-Host "[$($f.Id)] $($f.Severity) ($($f.Score)) - $($f.Title)" -ForegroundColor Cyan
        Write-Host "  Fundort : $($f.Location)"
        if ($f.CommandLine) { Write-Host "  Befehl  : $($f.CommandLine)" }
        Write-Host "  Aktion  : $desc"
        $entry = [ordered]@{ TimeUtc = [DateTime]::UtcNow; FindingId = $f.Id; Action = $desc; Result = $null; Backup = $null; Message = $null }
        if ($h.Type -eq 'Manual') {
            $entry.Result = 'Manuell'; $entry.Message = 'Keine automatische Aktion vorgesehen'
            $log.Add([pscustomobject]$entry); continue
        }
        if ($h.Type -eq 'ServiceDisable' -and @($f.Flags) -contains 'KernelDriver') {
            Write-Host '  ACHTUNG : Kerneltreiber - das Deaktivieren eines Boot-/Systemtreibers kann den Windows-Start verhindern.' -ForegroundColor Red
        }
        $answer = $null
        try { $answer = Read-Host '  Ausfuehren? (j/N)' } catch { $answer = $null }
        if ([string]$answer -notmatch '^\s*(j|ja|y|yes)\s*$') {
            $entry.Result = 'Abgelehnt'; $entry.Message = 'Nicht bestaetigt - nichts geaendert'
            $log.Add([pscustomobject]$entry); continue
        }
        try {
            $r = if ($Session) { Invoke-Command -Session $Session -ScriptBlock $script:B3nRemediationAction -ArgumentList $h, $BackupDir -ErrorAction Stop }
            else { & $script:B3nRemediationAction $h $BackupDir }
            $r = @($r | Where-Object { $_ -and $_.PSObject.Properties['Result'] }) | Select-Object -Last 1
            $entry.Result = $r.Result; $entry.Backup = $r.Backup; $entry.Message = $r.Message
            Write-Host "  Ergebnis: $($r.Result) - $($r.Message)" -ForegroundColor Green
        }
        catch {
            $entry.Result = 'Fehler'; $entry.Message = $_.Exception.Message
            Write-Host "  Fehler  : $($_.Exception.Message)" -ForegroundColor Red
        }
        $log.Add([pscustomobject]$entry)
    }
    Write-Host ''
    Write-Host 'Wiederherstellung: "reg import <Datei>.reg", Enable-ScheduledTask, Dienst-Start-Wert aus der .reg-Sicherung, .b3nq-Datei zurueckverschieben.' -ForegroundColor Yellow
    return $log.ToArray()
}
