<#
    Report.ps1 - Export als JSON, CSV-Timeline und eigenstaendiges HTML.

    JSON: vollstaendige Rohdaten (Zeiten als ISO 8601 UTC), UTF-8 ohne BOM.
    CSV:  Timeline mit ';' als Trennzeichen (Excel, deutsch), Schutz gegen Formel-Injektion.
    HTML: eine Datei ohne externe Ressourcen; Content-Security-Policy erlaubt nur das eingebettete Skript (per Hash).
#>

# Wandelt den Objektgraphen in JSON-taugliche Strukturen um (PS 5.1 serialisiert DateTime sonst als "\/Date(...)\/").
function ConvertTo-B3nPlain {
    param($InputObject, [int]$Depth = 0)
    if ($null -eq $InputObject -or $InputObject -is [DBNull]) { return $null }
    if ($Depth -gt 25) { return [string]$InputObject }
    if ($InputObject -is [datetime]) { return $InputObject.ToUniversalTime().ToString('o') }
    if ($InputObject -is [string] -or $InputObject -is [bool] -or $InputObject -is [char]) { return $InputObject }
    if ($InputObject -is [enum]) { return [string]$InputObject }
    if ($InputObject -is [ValueType]) { return $InputObject }
    if ($InputObject -is [byte[]]) { return [Convert]::ToBase64String($InputObject) }
    if ($InputObject -is [Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in $InputObject.Keys) { $h[[string]$k] = ConvertTo-B3nPlain $InputObject[$k] ($Depth + 1) }
        return $h
    }
    if ($InputObject -is [Collections.IEnumerable]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($i in $InputObject) { $list.Add((ConvertTo-B3nPlain $i ($Depth + 1))) }
        return , $list.ToArray()
    }
    $h = [ordered]@{}
    foreach ($p in $InputObject.PSObject.Properties) {
        if ($p.MemberType -notin 'NoteProperty', 'Property') { continue }
        $v = $null
        try { $v = $p.Value } catch { }
        $h[$p.Name] = ConvertTo-B3nPlain $v ($Depth + 1)
    }
    return $h
}

function Get-B3nReportObject {
    param($Collection, $Analysis, $RemediationLog)
    [ordered]@{
        Tool           = "CleanerFish $($Collection.Meta.ToolVersion)"
        Meta           = $Collection.Meta
        Target         = $Collection.Target
        Verdict        = $Analysis.Verdict
        Summary        = $Analysis.Summary
        AttackChain    = $Analysis.Chain
        Iocs           = $Analysis.Iocs
        Counts         = $Analysis.Counts
        Limits         = $Analysis.Limits
        Environment    = $Collection.Environment
        Users          = $Collection.Users
        Coverage       = $Collection.Coverage
        VirusTotal     = $Analysis.VirusTotal
        Findings       = $Analysis.Findings
        Timeline       = $Analysis.Timeline
        RemediationLog = $RemediationLog
        Log            = $Collection.Log
    }
}

function Export-B3nJson {
    param([Parameter(Mandatory)]$Collection, [Parameter(Mandatory)]$Analysis, $RemediationLog, [Parameter(Mandatory)][string]$Path)
    $plain = ConvertTo-B3nPlain (Get-B3nReportObject $Collection $Analysis $RemediationLog)
    $json = $plain | ConvertTo-Json -Depth 30
    [IO.File]::WriteAllText($Path, $json, (New-Object Text.UTF8Encoding $false))
}

# Werte, die Excel als Formel interpretieren wuerde, werden mit ' entschaerft.
function ConvertTo-B3nCsvSafe {
    param($Value)
    $s = [string]$Value
    if ($s -match '^[=+\-@\t\r]') { return "'" + $s }
    return $s
}

function Export-B3nTimelineCsv {
    param([Parameter(Mandatory)]$Analysis, [Parameter(Mandatory)][string]$Path)
    $rows = foreach ($t in @($Analysis.Timeline)) {
        [pscustomobject][ordered]@{
            ZeitUTC   = $(if ($t.TimeUtc) { ([datetime]$t.TimeUtc).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') })
            Ereignis  = ConvertTo-B3nCsvSafe $t.Kind
            Bewertung = ConvertTo-B3nCsvSafe $t.Severity
            Zielbezug = ConvertTo-B3nCsvSafe $t.TargetMatch
            Titel     = ConvertTo-B3nCsvSafe $t.Title
            Pfad      = ConvertTo-B3nCsvSafe $t.Path
            Pruefung  = ConvertTo-B3nCsvSafe $t.Check
            Fund      = ConvertTo-B3nCsvSafe $t.Id
        }
    }
    # Export-Csv -Encoding UTF8 schreibt in PS 5.1 ein BOM - damit erkennt Excel die Kodierung korrekt.
    @($rows) | Export-Csv -LiteralPath $Path -Delimiter ';' -NoTypeInformation -Encoding UTF8
}

# IOC-Liste als CSV (alle Typen) und als Hash-Datei im Format von config\ioc-hashes.txt (nur kritische Hashes nicht gueltig signierter Dateien).
function Export-B3nIocFiles {
    param([Parameter(Mandatory)]$Analysis, [Parameter(Mandatory)]$Collection, [Parameter(Mandatory)][string]$BasePath)
    $iocs = @($Analysis.Iocs)
    $out = [ordered]@{ Ioc = $null; IocHashes = $null }
    if (-not $iocs.Count) { return [pscustomobject]$out }
    $rows = foreach ($i in $iocs) {
        [pscustomobject][ordered]@{ Typ = $i.Typ; Wert = ConvertTo-B3nCsvSafe $i.Wert; Bewertung = $i.Bewertung; Fund = $i.Fund; Titel = ConvertTo-B3nCsvSafe $i.Titel; Kontext = ConvertTo-B3nCsvSafe $i.Kontext }
    }
    $out.Ioc = "$($BasePath)_iocs.csv"
    @($rows) | Export-Csv -LiteralPath $out.Ioc -Delimiter ';' -NoTypeInformation -Encoding UTF8
    $hashes = @($iocs | Where-Object { $_.Typ -eq 'SHA256' -and $_.Bewertung -eq 'Kritisch' })
    if ($hashes.Count) {
        $out.IocHashes = "$($BasePath)_ioc-hashes.txt"
        $lines = @("# CleanerFish-IOC-Hashes von $($Collection.Meta.ComputerName) - zum Anhaengen an config\ioc-hashes.txt (HASH;Bezeichnung)") +
        @($hashes | ForEach-Object { '{0};CleanerFish {1} {2} {3}' -f $_.Wert, $Collection.Meta.ComputerName, $_.Fund, (($_.Titel -replace '[;\r\n]', ' ').Trim()) })
        [IO.File]::WriteAllLines($out.IocHashes, $lines, (New-Object Text.UTF8Encoding $false))
    }
    return [pscustomobject]$out
}

# ------------------------------------------------------------------------------------------- HTML

function ConvertTo-B3nHtmlText { param($Value) [Net.WebUtility]::HtmlEncode([string]$Value) }

function Format-B3nTime {
    param($Time)
    if (-not $Time) { return '' }
    try { return ([datetime]$Time).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' } catch { return [string]$Time }
}

$script:B3nSevLabel = @{ Kritisch = 'Kritisch'; Verdaechtig = 'Verd&auml;chtig'; Info = 'Info'; Alarm = 'AV-Alarm' }

function Get-B3nSevBadge {
    param([string]$Severity)
    $cls = switch ($Severity) { 'Kritisch' { 'crit' } 'Verdaechtig' { 'susp' } 'Alarm' { 'alarm' } default { 'info' } }
    $label = $script:B3nSevLabel[$Severity]
    if (-not $label) { $label = ConvertTo-B3nHtmlText $Severity }
    "<span class=""badge $cls"">$label</span>"
}

# Zeilen einer Schluessel/Wert-Tabelle; leere Werte werden ausgelassen.
function Get-B3nKvRows {
    param([System.Collections.Specialized.OrderedDictionary]$Rows)
    $sb = New-Object Text.StringBuilder
    foreach ($k in $Rows.Keys) {
        $v = $Rows[$k]
        if ($null -eq $v -or "$v" -eq '') { continue }
        [void]$sb.Append("<tr><th>$(ConvertTo-B3nHtmlText $k)</th><td>$(ConvertTo-B3nHtmlText $v)</td></tr>")
    }
    return $sb.ToString()
}

function Get-B3nFileInfoText {
    param($Fi)
    if (-not $Fi) { return $null }
    if (-not $Fi.Exists) { return "Datei nicht vorhanden$(if ($Fi.Error) { " ($($Fi.Error))" })" }
    $parts = @("Signatur: $($Fi.SigStatus)")
    if ($Fi.SignerOrg) { $parts += "Herausgeber: $($Fi.SignerOrg)" }
    if ($Fi.Company) { $parts += "Firma: $($Fi.Company)" }
    if ($Fi.OriginalName) { $parts += "Originalname: $($Fi.OriginalName)" }
    if ($null -ne $Fi.Size) { $parts += "Groesse: $($Fi.Size) Bytes" }
    if ($Fi.ZoneId) { $parts += "ZoneId: $($Fi.ZoneId)" }
    return $parts -join ' | '
}

function Get-B3nRemediationText {
    param($R)
    if (-not $R) { return $null }
    $pairs = foreach ($p in $R.PSObject.Properties) {
        if ($p.Name -ne 'Type' -and $null -ne $p.Value -and "$($p.Value)" -ne '') { "$($p.Name)=$(@($p.Value) -join ', ')" }
    }
    return "$($R.Type): $(@($pairs) -join '; ')"
}

function Get-B3nFindingCard {
    param($F)
    $sb = New-Object Text.StringBuilder
    $sev = [string]$F.Severity
    [void]$sb.Append("<details class=""finding $($sev.ToLowerInvariant())"" id=""$($F.Id)"" data-filter data-s=""$sev""$(if ($sev -eq 'Kritisch') { ' open' })><summary>")
    [void]$sb.Append("$(Get-B3nSevBadge $sev) <span class=""score"">$($F.Score)</span> <b>$(ConvertTo-B3nHtmlText $F.Title)</b>")
    if ($F.TargetMatch) { [void]$sb.Append(" <span class=""badge target"">Zielbezug: $(ConvertTo-B3nHtmlText $F.TargetMatch)</span>") }
    if ($F.ExecEvidence) { [void]$sb.Append(" <span class=""badge exec"">Ausf&uuml;hrung: $(ConvertTo-B3nHtmlText $F.ExecEvidence)</span>") }
    [void]$sb.Append(" <span class=""muted"">$($F.Id) &middot; $(ConvertTo-B3nHtmlText $F.Check)</span></summary><table class=""kv"">")
    $fi = $F.FileInfo
    $rows = [ordered]@{
        'Zeit'             = $(if ($F.Time) { "$(Format-B3nTime $F.Time) ($($F.TimeKind))" })
        'Vorkommen'        = $(if ($F.Occurrences -gt 1) { "$($F.Occurrences) gleichartige Funde zusammengefasst" })
        'Weitere Zeiten'   = (@($F.ExtraTimes | Where-Object { $_ -and $_.Time } | ForEach-Object { "$(Format-B3nTime $_.Time) ($($_.Kind))" }) -join "`n")
        'Benutzer'         = $F.User
        'Pfad'             = $F.Path
        'Befehlszeile'     = $F.CommandLine
        'Fundort'          = $F.Location
        'SHA256'           = (Get-B3nFirst $F.Sha256 $(if ($fi) { $fi.Sha256 }))
        'Datei'            = (Get-B3nFileInfoText $fi)
        'Download-URL'     = $(if ($fi) { (@($fi.HostUrl, $fi.ReferrerUrl) | Where-Object { $_ }) -join ' | ' })
        'URLs'             = (@($F.Urls) -join ' | ')
        'Argument-Dateien' = (@($F.ArgFiles | Where-Object { $_ } | ForEach-Object { "$($_.Path) [$(Get-B3nFileInfoText $_)]" }) -join "`n")
        'Merkmale'         = (@($F.Flags) -join ', ')
        'VirusTotal'       = $(if ($F.VirusTotal) { "$($F.VirusTotal.Malicious) malicious / $($F.VirusTotal.Suspicious) suspicious - $($F.VirusTotal.Link)" })
    }
    [void]$sb.Append((Get-B3nKvRows $rows))
    if ($F.Details) {
        $d = [ordered]@{}
        $props = if ($F.Details -is [Collections.IDictionary]) { @($F.Details.Keys | ForEach-Object { @{ N = [string]$_; V = $F.Details[$_] } }) }
        else { @($F.Details.PSObject.Properties | ForEach-Object { @{ N = $_.Name; V = $_.Value } }) }
        foreach ($p in @($props | Sort-Object { $_.N })) {
            $val = $p.V
            if ($val -is [datetime]) { $val = Format-B3nTime $val }
            elseif ($val -is [Collections.IEnumerable] -and $val -isnot [string]) { $val = (@($val) | ForEach-Object { [string]$_ }) -join "`n" }
            $d["Detail: $($p.N)"] = $val
        }
        [void]$sb.Append((Get-B3nKvRows $d))
    }
    if ($F.Text) { [void]$sb.Append("<tr><th>Inhalt</th><td><pre>$(ConvertTo-B3nHtmlText $F.Text)</pre></td></tr>") }
    [void]$sb.Append('<tr><th>Begr&uuml;ndung</th><td><ul class="reasons">')
    foreach ($r in @($F.Reasons)) { if ($r) { [void]$sb.Append("<li><span class=""pts"">$(if ($r.Points -gt 0) { '+' })$($r.Points)</span> $(ConvertTo-B3nHtmlText $r.Text)$(if ($r.Kind -eq 'Context') { ' <span class="muted">(schwach)</span>' })</li>") } }
    [void]$sb.Append('</ul></td></tr>')
    if ($F.Remediation) { [void]$sb.Append("<tr><th>Bereinigung</th><td>$(ConvertTo-B3nHtmlText (Get-B3nRemediationText $F.Remediation))</td></tr>") }
    [void]$sb.Append('</table></details>')
    return $sb.ToString()
}

function Get-B3nIdLinks {
    param($Ids)
    $list = @($Ids | Where-Object { $_ })
    if (-not $list.Count) { return 'keine' }
    $links = ($list | Select-Object -First 40 | ForEach-Object { "<a href=""#$_"">$_</a>" }) -join ' '
    if ($list.Count -gt 40) { $links += " &hellip; (+$($list.Count - 40))" }
    return $links
}

function Export-B3nHtml {
    param([Parameter(Mandatory)]$Collection, [Parameter(Mandatory)]$Analysis, $RemediationLog, [Parameter(Mandatory)][string]$Path)
    $m = $Collection.Meta
    $t = $Collection.Target
    $v = $Analysis.Verdict
    $c = $Analysis.Counts
    $findings = @($Analysis.Findings)

    $js = @'
(function () {
  var q = document.getElementById('q');
  function apply() {
    var t = q.value.toLowerCase();
    var sev = {};
    Array.prototype.forEach.call(document.querySelectorAll('input[data-sev]'), function (c) { sev[c.getAttribute('data-sev')] = c.checked; });
    Array.prototype.forEach.call(document.querySelectorAll('[data-filter]'), function (el) {
      var s = el.getAttribute('data-s');
      var okS = !s || sev[s] !== false;
      var okT = !t || el.textContent.toLowerCase().indexOf(t) >= 0;
      el.style.display = (okS && okT) ? '' : 'none';
    });
  }
  q.addEventListener('input', apply);
  Array.prototype.forEach.call(document.querySelectorAll('input[data-sev]'), function (c) { c.addEventListener('change', apply); });
})();
'@
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $jsHash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($js))) } finally { $sha.Dispose() }

    $css = @'
body{font-family:Segoe UI,Arial,sans-serif;margin:0;color:#1d2330;background:#f4f6f9;font-size:14px}
header{background:#1d2330;color:#fff;padding:18px 28px}header h1{margin:0;font-size:22px}header .sub{color:#b8c0cf;margin-top:4px}
main{padding:20px 28px;max-width:1500px}section{background:#fff;border:1px solid #dde2ea;border-radius:6px;padding:16px 20px;margin-bottom:18px}
h2{font-size:17px;margin:0 0 12px}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:5px 8px;border-bottom:1px solid #eceff4}
table.kv th{width:210px;color:#56607a;font-weight:600}td{white-space:pre-wrap;word-break:break-word}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600}.crit{background:#c62828;color:#fff}.susp{background:#ef8f00;color:#fff}.info{background:#d9dee7;color:#333}.alarm{background:#6a1b9a;color:#fff}
.target{background:#1565c0;color:#fff}.exec{background:#2e7d32;color:#fff}.muted{color:#7a8396;font-size:12px}.score{display:inline-block;min-width:28px;text-align:right;font-weight:700;color:#56607a}
details.finding{border:1px solid #dde2ea;border-left-width:5px;border-radius:4px;margin:6px 0;padding:6px 10px;background:#fff}
details.finding.kritisch{border-left-color:#c62828}details.finding.verdaechtig{border-left-color:#ef8f00}details.finding.info{border-left-color:#b0b8c6}
summary{cursor:pointer}pre{margin:0;white-space:pre-wrap;word-break:break-word;font-family:Consolas,monospace;font-size:12px;max-height:400px;overflow:auto;background:#f6f8fa;padding:6px}
.verdict{font-size:16px;font-weight:600}.rec{padding:10px 14px;border-radius:4px;margin-top:10px}.rec.Neuaufsetzen{background:#fde7e7;border:1px solid #c62828}.rec.Vertiefte{background:#fff3e0;border:1px solid #ef8f00}.rec.Bereinigung{background:#e8f5e9;border:1px solid #2e7d32}
.toolbar{position:sticky;top:0;background:#f4f6f9;padding:8px 0;z-index:2}.toolbar input[type=search]{width:360px;padding:5px}ul.reasons{margin:0;padding-left:18px}.pts{display:inline-block;min-width:34px;font-weight:700}
.glance ol{margin:6px 0 12px;padding-left:22px}.glance li{margin:3px 0}.glance h3{font-size:14px;margin:12px 0 4px;color:#56607a}
.chain .stage{display:flex;gap:14px;border:1px solid #dde2ea;border-radius:4px;padding:8px 12px;background:#fafbfd}.chain .stname{flex:0 0 150px;font-weight:700;color:#1d2330}
.chain .stage ul{margin:0;padding-left:18px;flex:1}.chain .stage li{margin:3px 0}.chain .arrow{text-align:center;color:#9aa3b5;line-height:20px}.grp{background:#37474f;color:#fff}
.st-OK{color:#2e7d32}.st-Error{color:#c62828;font-weight:600}.st-Partial,.st-NotAvailable{color:#ef8f00}.st-Skipped{color:#7a8396}
'@

    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">')
    [void]$sb.Append("<meta http-equiv=""Content-Security-Policy"" content=""default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-$jsHash'; img-src data:"">")
    [void]$sb.Append("<title>CleanerFish - $(ConvertTo-B3nHtmlText $m.ComputerName) - $(Format-B3nTime $m.StartedUtc)</title><style>$css</style></head><body>")
    [void]$sb.Append("<header><h1>CleanerFish &ndash; Untersuchungsbericht $(ConvertTo-B3nHtmlText $m.ComputerName)</h1>")
    [void]$sb.Append("<div class=""sub"">Erstellt $(Format-B3nTime $m.FinishedUtc) von $(ConvertTo-B3nHtmlText $m.CollectedBy) &middot; Zeitfenster $(Format-B3nTime $m.WindowStart) bis $(Format-B3nTime $m.WindowEnd)$(if ($m.AlertTimeUtc) { " &middot; AV-Alarm $(Format-B3nTime $m.AlertTimeUtc)" }) &middot; Version $(ConvertTo-B3nHtmlText $m.ToolVersion)</div></header><main>")

    $recClass = ([string]$v.Recommendation.Level -split ' ')[0]

    # Auf einen Blick: Klartext fuer Leser ohne DFIR-Hintergrund.
    $sm = $Analysis.Summary
    if ($sm) {
        [void]$sb.Append("<section class=""glance""><h2>Auf einen Blick</h2><div class=""rec $recClass""><b>$(ConvertTo-B3nHtmlText $sm.Headline)</b></div>")
        foreach ($s in @($sm.Sentences)) { [void]$sb.Append("<p>$(ConvertTo-B3nHtmlText $s)</p>") }
        if (@($sm.TopFindings).Count) {
            [void]$sb.Append('<h3>Wichtigste Funde</h3><ol>')
            foreach ($tf in @($sm.TopFindings)) { [void]$sb.Append("<li>$(Get-B3nSevBadge $tf.Severity) <a href=""#$($tf.Id)"">$($tf.Id)</a> $(ConvertTo-B3nHtmlText $tf.Title) <span class=""muted"">(Score $($tf.Score))</span></li>") }
            [void]$sb.Append('</ol>')
        }
        [void]$sb.Append('<h3>N&auml;chste Schritte</h3><ol>')
        foreach ($s in @($sm.NextSteps)) { [void]$sb.Append("<li>$(ConvertTo-B3nHtmlText $s)</li>") }
        [void]$sb.Append('</ol></section>')
    }

    # Angriffsablauf: kritische Funde nach Stufen, zusammenhaengende Funde mit gleichem Buchstaben.
    $stageLabel = @{ 'Herkunft' = 'Herkunft'; 'Dateien' = 'Dateien'; 'Ausfuehrung' = 'Ausf&uuml;hrung'; 'Persistenz' = 'Persistenz'; 'Abwehr geschwaecht' = 'Abwehr geschw&auml;cht'; 'Weitere Manipulation' = 'Weitere Manipulation' }
    $ch = $Analysis.Chain
    [void]$sb.Append('<section class="chain"><h2>Angriffsablauf</h2>')
    if (-not $ch -or -not @($ch.Steps).Count) {
        [void]$sb.Append('<p class="muted">Keine kritischen Funde &ndash; kein Angriffsablauf ableitbar.</p>')
    }
    else {
        [void]$sb.Append('<p class="muted">Kritische Funde (und mit ihnen verkn&uuml;pfte oder auf die gemeldete Datei bezogene), geordnet nach Stufe und Zeit. Gleiche Buchstaben = gemeinsame Datei, gemeinsamer Hash oder Dateiname in der Befehlszeile. Keine Beweiskette: die Zuordnung ist ein Hinweis.</p>')
        $first = $true
        foreach ($stage in $script:B3nChainStages) {
            $st = @($ch.Steps | Where-Object { $_.Stage -eq $stage })
            if (-not $st.Count) { continue }
            if (-not $first) { [void]$sb.Append('<div class="arrow">&#9660;</div>') }
            $first = $false
            [void]$sb.Append("<div class=""stage""><div class=""stname"">$($stageLabel[$stage])</div><ul>")
            foreach ($x in $st) {
                $g = if ($x.Group) { " <span class=""badge grp"">$($x.Group)</span>" } else { '' }
                $tm = if ($x.Time) { "<span class=""muted"">$(Format-B3nTime $x.Time)</span> " } else { '' }
                $whyHtml = if ($x.Why) { ' <span class="muted">&ndash; ' + (ConvertTo-B3nHtmlText $x.Why) + '</span>' } else { '' }
                [void]$sb.Append("<li>$tm$(Get-B3nSevBadge $x.Severity)$g <a href=""#$($x.Id)"">$($x.Id)</a> $(ConvertTo-B3nHtmlText $x.Title)$whyHtml</li>")
            }
            [void]$sb.Append('</ul></div>')
        }
        foreach ($g in @($ch.Groups)) { [void]$sb.Append("<p class=""muted""><span class=""badge grp"">$($g.Group)</span> $(Get-B3nIdLinks $g.Ids)</p>") }
    }
    [void]$sb.Append('</section>')

    # Leitfragen: beantwortet die beiden Fragen und gibt die Empfehlung.
    [void]$sb.Append('<section><h2>Leitfragen und Empfehlung</h2><table class="kv">')
    [void]$sb.Append("<tr><th>1. Ausgef&uuml;hrt?</th><td class=""verdict"">$(ConvertTo-B3nHtmlText $v.Executed)</td></tr>")
    $vrows = [ordered]@{
        'Erste Ausfuehrung'  = (Format-B3nTime $v.FirstExecutionUtc)
        'Letzte Ausfuehrung' = (Format-B3nTime $v.LastExecutionUtc)
        'Benutzer'           = (@($v.Users) -join ', ')
        'Angegebener Benutzer' = $v.TargetUserNote
        'Ausgeloest durch'   = (@($v.Triggers) -join "`n")
    }
    [void]$sb.Append((Get-B3nKvRows $vrows))
    [void]$sb.Append("<tr><th>Belege der Ausf&uuml;hrung</th><td>$(Get-B3nIdLinks $v.ExecutionFindings)</td></tr>")
    [void]$sb.Append("<tr><th>2. Persistenz/Artefakte mit Bezug zur Datei</th><td>$(Get-B3nIdLinks $v.LinkedFindings)</td></tr>")
    [void]$sb.Append("<tr><th>Weitere auff&auml;llige Persistenz</th><td>$(Get-B3nIdLinks $v.OtherPersistence)</td></tr>")
    [void]$sb.Append("<tr><th>Weitere auff&auml;llige Artefakte</th><td>$(Get-B3nIdLinks $v.OtherArtifacts)</td></tr>")
    [void]$sb.Append("<tr><th>Befunde</th><td>$(Get-B3nSevBadge 'Kritisch') $($c.Kritisch) &nbsp; $(Get-B3nSevBadge 'Verdaechtig') $($c.Verdaechtig) &nbsp; $(Get-B3nSevBadge 'Info') $($c.Info) <span class=""muted"">(+ $($c.Inventar) unauff&auml;llige Inventareintr&auml;ge, nur im JSON)</span></td></tr></table>")
    [void]$sb.Append("<div class=""rec $recClass""><b>Empfehlung: $(ConvertTo-B3nHtmlText $v.Recommendation.Level)</b><br>$(ConvertTo-B3nHtmlText $v.Recommendation.Text)<ul>")
    foreach ($r in @($v.Recommendation.Reasons)) { [void]$sb.Append("<li>$(ConvertTo-B3nHtmlText $r)</li>") }
    [void]$sb.Append('</ul></div></section>')

    # Gemeldete Datei
    [void]$sb.Append('<section><h2>Gemeldete Datei</h2><table class="kv">')
    $ti = $t.Info
    $trows = [ordered]@{
        'Pfad (Eingabe)'       = $t.InputPath
        'SHA256 (Eingabe)'     = $t.InputSha256
        'Dateiname (Eingabe)'  = $t.InputName
        'Gesuchte Hashes'      = (@($t.Sha256) -join "`n")
        'Gesuchte Namen'       = (@($t.Names) -join ', ')
        'Datei vorhanden'      = $(if ($ti) { if ($ti.Exists) { 'ja' } else { 'nein' } })
        'Datei'                = (Get-B3nFileInfoText $ti)
        'Angelegt / geaendert' = $(if ($ti -and $ti.Exists) { "$(Format-B3nTime $ti.CreatedUtc) / $(Format-B3nTime $ti.ModifiedUtc)" })
        'Besitzer'             = $(if ($ti) { $ti.Owner })
        'Download-Herkunft'    = $(if ($ti) { (@($ti.HostUrl, $ti.ReferrerUrl) | Where-Object { $_ }) -join ' | ' })
        'Gefundene Kopien'     = (@($t.Copies) -join "`n")
    }
    [void]$sb.Append((Get-B3nKvRows $trows))
    [void]$sb.Append('</table></section>')

    if (@($Analysis.VirusTotal).Count) {
        [void]$sb.Append('<section><h2>VirusTotal (nur Hash-Abfrage)</h2><table><tr><th>SHA256</th><th>Status</th><th>Malicious</th><th>Suspicious</th><th>Undetected</th><th>Name / Label</th></tr>')
        foreach ($x in @($Analysis.VirusTotal)) {
            if (-not $x) { continue }
            [void]$sb.Append("<tr><td>$(ConvertTo-B3nHtmlText $x.Sha256)</td><td>$(ConvertTo-B3nHtmlText $x.Status)</td><td>$($x.Malicious)</td><td>$($x.Suspicious)</td><td>$($x.Undetected)</td><td>$(ConvertTo-B3nHtmlText "$($x.Name) $($x.Label)")</td></tr>")
        }
        [void]$sb.Append('</table></section>')
    }

    # Filterleiste + Befunde
    [void]$sb.Append('<div class="toolbar"><input type="search" id="q" placeholder="Filtern (Text)"> ')
    foreach ($s in 'Kritisch', 'Verdaechtig', 'Info') { [void]$sb.Append("<label><input type=""checkbox"" data-sev=""$s"" checked> $($script:B3nSevLabel[$s])</label> ") }
    [void]$sb.Append('</div>')
    foreach ($s in 'Kritisch', 'Verdaechtig') {
        $list = @($findings | Where-Object { $_.Severity -eq $s })
        [void]$sb.Append("<section><h2>Befunde: $($script:B3nSevLabel[$s]) ($($list.Count))</h2>")
        if (-not $list.Count) { [void]$sb.Append('<p class="muted">Keine.</p>') }
        foreach ($f in $list) { [void]$sb.Append((Get-B3nFindingCard $f)) }
        [void]$sb.Append('</section>')
    }

    # Timeline
    $tl = @($Analysis.Timeline)
    [void]$sb.Append("<section><h2>Timeline ($($tl.Count) Eintr&auml;ge: Zeitfenster sowie alle Funde mit Zielbezug oder ab Verd&auml;chtig)</h2><table><tr><th>Zeit (UTC)</th><th>Bewertung</th><th>Ereignis</th><th>Titel</th><th>Fund</th></tr>")
    foreach ($e in $tl) {
        if (-not $e) { continue }
        $id = if ($e.Id) { "<a href=""#$($e.Id)"">$($e.Id)</a>" } else { '' }
        $mark = if ($e.TargetMatch) { ' <span class="badge target">Ziel</span>' } else { '' }
        [void]$sb.Append("<tr data-filter data-s=""$(ConvertTo-B3nHtmlText $e.Severity)""><td>$(Format-B3nTime $e.TimeUtc)</td><td>$(Get-B3nSevBadge $e.Severity)$mark</td><td>$(ConvertTo-B3nHtmlText $e.Kind)</td><td>$(ConvertTo-B3nHtmlText $e.Title)</td><td>$id</td></tr>")
    }
    [void]$sb.Append('</table></section>')

    # Indikatoren (IOC)
    $iocRows = @($Analysis.Iocs)
    if ($iocRows.Count) {
        [void]$sb.Append("<section><details><summary><h2 style=""display:inline"">Indikatoren (IOC) &ndash; $($iocRows.Count) Eintr&auml;ge f&uuml;r die Suche auf weiteren Rechnern</h2></summary>")
        [void]$sb.Append('<p class="muted">Aus kritischen und verd&auml;chtigen Funden. Als Datei <code>*_iocs.csv</code> neben dem Bericht; kritische Hashes zus&auml;tzlich als <code>*_ioc-hashes.txt</code> im Format von <code>config\ioc-hashes.txt</code>. Hashes g&uuml;ltig signierter Dateien fehlen absichtlich.</p>')
        [void]$sb.Append('<table><tr><th>Typ</th><th>Wert</th><th>Bewertung</th><th>Fund</th><th>Kontext</th></tr>')
        foreach ($i in $iocRows) {
            [void]$sb.Append("<tr><td>$(ConvertTo-B3nHtmlText $i.Typ)</td><td>$(ConvertTo-B3nHtmlText $i.Wert)</td><td>$(Get-B3nSevBadge $i.Bewertung)</td><td><a href=""#$($i.Fund)"">$($i.Fund)</a></td><td>$(ConvertTo-B3nHtmlText $i.Kontext)</td></tr>")
        }
        [void]$sb.Append('</table></details></section>')
    }

    # Abdeckung und Grenzen
    [void]$sb.Append('<section><h2>Abdeckung und Grenzen der Aussage</h2><ul>')
    foreach ($l in @($Analysis.Limits)) { [void]$sb.Append("<li>$(ConvertTo-B3nHtmlText $l)</li>") }
    [void]$sb.Append('</ul>')
    $envFacts = $Collection.Environment
    if ($envFacts) {
        [void]$sb.Append('<table class="kv">')
        $erows = [ordered]@{
            'Betriebssystem'                      = $envFacts.OS
            'Installiert'                         = (Format-B3nTime $envFacts.InstallDateUtc)
            'Letzter Start'                       = (Format-B3nTime $envFacts.LastBootUtc)
            'Domaene'                             = $envFacts.Domain
            'Zeitzone'                            = $envFacts.TimeZone
            'Prefetch'                            = "EnablePrefetcher=$($envFacts.EnablePrefetcher), SysMain=$($envFacts.SysMainStatus), Dateien=$($envFacts.PrefetchFiles)"
            '4688 vorhanden / mit Befehlszeile'   = "$($envFacts.Has4688Events) / $($envFacts.CmdLineInProcessEvents)"
            'Sysmon'                              = $envFacts.SysmonInstalled
            'PowerShell-Logging (Block/Modul/Transkript)' = "$($envFacts.ScriptBlockLogging) / $($envFacts.ModuleLogging) / $($envFacts.Transcription)"
        }
        [void]$sb.Append((Get-B3nKvRows $erows))
        [void]$sb.Append('</table><table><tr><th>Protokoll</th><th>Aktiv</th><th>Eintr&auml;ge</th><th>Max. MB</th><th>&Auml;ltester Eintrag</th><th>Deckt Zeitfenster</th></tr>')
        foreach ($l in @($envFacts.Logs)) {
            if (-not $l) { continue }
            [void]$sb.Append("<tr><td>$(ConvertTo-B3nHtmlText $l.Log)</td><td>$(if ($l.Exists) { $l.Enabled } else { 'fehlt' })</td><td>$($l.RecordCount)</td><td>$($l.MaxSizeMB)</td><td>$(Format-B3nTime $l.OldestUtc)</td><td>$($l.CoversWindow)</td></tr>")
        }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append('<h2 style="margin-top:14px">Durchgef&uuml;hrte Pr&uuml;fungen</h2><table><tr><th>Bereich</th><th>Pr&uuml;fung</th><th>Status</th><th>Funde</th><th>Sek.</th><th>Hinweise</th></tr>')
    foreach ($cv in @($Collection.Coverage)) {
        if (-not $cv) { continue }
        [void]$sb.Append("<tr><td>$(ConvertTo-B3nHtmlText $cv.Area)</td><td>$(ConvertTo-B3nHtmlText $cv.Check)</td><td class=""st-$(ConvertTo-B3nHtmlText $cv.Status)"">$(ConvertTo-B3nHtmlText $cv.Status)</td><td>$($cv.Count)</td><td>$($cv.Seconds)</td><td>$(ConvertTo-B3nHtmlText $cv.Message)</td></tr>")
    }
    [void]$sb.Append('</table><h2 style="margin-top:14px">Benutzerprofile</h2><table><tr><th>Benutzer</th><th>SID</th><th>Profil</th><th>Registry</th><th>Hinweis</th></tr>')
    foreach ($u in @($Collection.Users)) {
        if (-not $u) { continue }
        [void]$sb.Append("<tr><td>$(ConvertTo-B3nHtmlText $u.User)</td><td>$(ConvertTo-B3nHtmlText $u.Sid)</td><td>$(ConvertTo-B3nHtmlText $u.ProfilePath)</td><td>$(ConvertTo-B3nHtmlText $u.Mode)</td><td>$(ConvertTo-B3nHtmlText $u.Note)</td></tr>")
    }
    [void]$sb.Append('</table></section>')

    # Info-Befunde kompakt (Inventar)
    $infos = @($findings | Where-Object { $_.Severity -eq 'Info' -and ($_.Score -gt 0 -or $_.TargetMatch) })
    [void]$sb.Append("<section><details><summary><h2 style=""display:inline"">Info-Eintr&auml;ge ($($infos.Count)) &ndash; nur schwache Merkmale, f&uuml;r sich unauff&auml;llig</h2></summary>")
    [void]$sb.Append('<table><tr><th>Fund</th><th>Pr&uuml;fung</th><th>Titel</th><th>Zeit</th><th>Pfad</th><th>Score-Gr&uuml;nde</th></tr>')
    foreach ($f in $infos) {
        $why = (@($f.Reasons) | Where-Object { $_ } | ForEach-Object { "$($_.Points) $($_.Text)" }) -join '; '
        [void]$sb.Append("<tr id=""$($f.Id)"" data-filter data-s=""Info""><td>$($f.Id)</td><td>$(ConvertTo-B3nHtmlText $f.Check)</td><td>$(ConvertTo-B3nHtmlText $f.Title)</td><td>$(Format-B3nTime $f.Time)</td><td>$(ConvertTo-B3nHtmlText $f.Path)</td><td>$(ConvertTo-B3nHtmlText $why)</td></tr>")
    }
    [void]$sb.Append('</table></details></section>')

    if (@($RemediationLog).Count) {
        [void]$sb.Append('<section><h2>Bereinigungsprotokoll</h2><table><tr><th>Zeit (UTC)</th><th>Fund</th><th>Aktion</th><th>Ergebnis</th><th>Sicherung</th><th>Meldung</th></tr>')
        foreach ($r in @($RemediationLog)) {
            if (-not $r) { continue }
            [void]$sb.Append("<tr><td>$(Format-B3nTime $r.TimeUtc)</td><td>$(ConvertTo-B3nHtmlText $r.FindingId)</td><td>$(ConvertTo-B3nHtmlText $r.Action)</td><td>$(ConvertTo-B3nHtmlText $r.Result)</td><td>$(ConvertTo-B3nHtmlText $r.Backup)</td><td>$(ConvertTo-B3nHtmlText $r.Message)</td></tr>")
        }
        [void]$sb.Append('</table></section>')
    }

    [void]$sb.Append("<section><details><summary><h2 style=""display:inline"">Protokoll der Sammlung</h2></summary><pre>$(ConvertTo-B3nHtmlText (@($Collection.Log) -join "`n"))</pre></details></section>")
    [void]$sb.Append("</main><script>$js</script></body></html>")
    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object Text.UTF8Encoding $false))
}

# Schreibt alle Berichte und gibt die Pfade zurueck.
function Export-B3nReport {
    param([Parameter(Mandatory)]$Collection, [Parameter(Mandatory)]$Analysis, $RemediationLog, [Parameter(Mandatory)][string]$OutputDirectory, [switch]$Csv)
    if (-not (Test-Path -LiteralPath $OutputDirectory)) { $null = New-Item -ItemType Directory -Path $OutputDirectory -Force }
    $safeName = ([string]$Collection.Meta.ComputerName) -replace '[^\w\-]', '_'
    $base = Join-Path $OutputDirectory ('CleanerFish_{0}_{1}' -f $safeName, ([datetime]$Collection.Meta.StartedUtc).ToUniversalTime().ToString('yyyyMMdd_HHmmss'))
    $paths = [ordered]@{ Html = "$base.html"; Json = "$base.json"; Csv = $null; Ioc = $null; IocHashes = $null }
    $iocPaths = Export-B3nIocFiles -Analysis $Analysis -Collection $Collection -BasePath $base
    $paths.Ioc = $iocPaths.Ioc; $paths.IocHashes = $iocPaths.IocHashes
    Export-B3nJson -Collection $Collection -Analysis $Analysis -RemediationLog $RemediationLog -Path $paths.Json
    Export-B3nHtml -Collection $Collection -Analysis $Analysis -RemediationLog $RemediationLog -Path $paths.Html
    if ($Csv) { $paths.Csv = "$($base)_timeline.csv"; Export-B3nTimelineCsv -Analysis $Analysis -Path $paths.Csv }
    return [pscustomobject]$paths
}
