# CleanerFish – Konzept

Triage-Werkzeug für einen einzelnen Windows-Rechner nach einem AV-Alarm (Defender, Sophos, ESET …). Es beantwortet zwei Fragen:

1. **Wurde die gemeldete Datei ausgeführt?** Falls ja: wann, durch wen und auf welchem Weg?
2. **Hat sie Persistenz oder andere Schadspuren hinterlassen?**

CleanerFish ist ein Triage-Werkzeug, kein Ersatz für eine forensische Sicherung. Es arbeitet nur lesend, solange die Bereinigung nicht ausdrücklich eingeschaltet und jede einzelne Aktion bestätigt wird.

---

## 1. Architektur

```
CleanerFish.ps1  (Konfiguration als Variablen oben, Prüfungen, Ablaufsteuerung)
   │
   ├─ Phase 1  SAMMELN    lib\Collector.ps1 + lib\Collect-*.ps1  → Sammlung (rohe Artefakte, keine Bewertung)
   │                      lokal  ODER  per WinRM auf dem Zielrechner (Code als Text übertragen,
   │                      Ergebnis als CLIXML zurück)
   ├─ Phase 2  ANALYSE    lib\Analyze.ps1   (immer lokal)  → Score, Begründungen, Allowlist, Urteil, Timeline, VirusTotal
   ├─ Phase 3  BERICHT    lib\Report.ps1    → HTML (eigenständig, CSP) + JSON (vollständig) + CSV (Timeline)
   └─ Phase 4  OPTIONAL   lib\Remediate.ps1 → je Fund Rückfrage (j/N), vorher Sicherung (.reg / XML / Quarantäne)
```

| Datei | Inhalt |
|---|---|
| `lib\Native.ps1` | C#-Interop über `Add-Type`: `RtlDecompressBufferEx` (Prefetch-MAM/Xpress-Huffman), `QueryDosDevice`, `RegQueryInfoKey` (LastWrite-Zeit von Schlüsseln), SQLite-Lesen über die Windows-eigene `winsqlite3.dll` |
| `lib\Common.ps1` | Artefaktmodell, Registry (64-Bit-Sicht, nur lesend), Offline-Hives (`reg load` auf Kopie), gesperrte Dateien (FileShare / `esentutl /y /vss`), Dateifakten (Hash, Signatur, Zone.Identifier, ADS), Pfadklassen, LOLBins, Befehlsmuster, `-EncodedCommand`-Dekodierung, Zielabgleich, Ereignisabfragen |
| `lib\Collector.ps1` | Ablauf der Sammlung, Zielinitialisierung, Benutzer/Hives, Umgebungsfakten (Logging-Status, Log-Abdeckung), Coverage-Protokoll |
| `lib\Collect-Execution.ps1` | Bereich A – Ausführungsspuren |
| `lib\Collect-Persistence.ps1` | Bereich B – Persistenz |
| `lib\Collect-System.ps1` | Bereich C – Dateisystem, Prozesse, Konten, Netzwerk, Sicherheitskonfiguration, Ereignisse |
| `lib\Analyze.ps1` | Regelkatalog (`$B3nFlagRules`), Scoring, Allowlist, Urteil und Empfehlung, Timeline, VirusTotal |
| `lib\Report.ps1` | HTML/JSON/CSV |
| `lib\Remediate.ps1` | Bereinigungsaktionen mit Sicherung |
| `config\allowlist.json` | vertrauenswürdige Herausgeber und bekannte, gutartige Einträge |
| `tests\Selftest.ps1` | Selbsttest (Parser-Fixtures, Scoring, Bericht, Bereinigung in HKCU/TEMP, Rauchtest aller Sammler) |

**Designentscheidungen**

- **PowerShell 5.1 ohne Zusatzmodule.** Sie ist auf jedem Windows 10/11 und Server 2016+ vorhanden; es gibt nichts zu installieren und keine Laufzeit nachzuladen.
- **Sammeln und Bewerten sind getrennt.** Die Sammler liefern Fakten (`B3n.Artifact`) mit *Flags*. Erst der Analyzer vergibt Punkte. So ist jede Bewertung im Bericht nachvollziehbar, und Regeln lassen sich ändern, ohne die Sammler anzufassen.
- **Jeder Check läuft isoliert** (`Invoke-B3nCheck`). Ein Fehler beendet nur diesen Check. Status (`OK`/`Partial`/`NotAvailable`/`Error`), Anzahl, Hinweise und Dauer landen in der Coverage-Table des Berichts. Lücken bleiben dadurch sichtbar und werden nicht stillschweigend als „nichts gefunden“ gewertet.
- **Locked Files** (Amcache, Hives, Browser-DBs) werden zuerst mit `FileShare.ReadWrite|Delete` gelesen, dann per `esentutl /y /vss` (Volume Shadow Copy) kopiert. Die Analyse läuft ausschließlich auf der Kopie im TEMP-Arbeitsordner, der am Ende gelöscht wird.
- **Registry** wird über .NET mit `RegistryView.Registry64` und `DoNotExpandEnvironmentNames` gelesen, also ohne WOW64-Umleitung und mit Rohwerten. Hives abgemeldeter Benutzer werden als Kopie geladen (`HKU\B3N_*`) und danach wieder entladen.
- **Remote** (`$ComputerName`): Nur die Sammelbibliotheken laufen auf dem Zielrechner. Analyse, Allowlist, VirusTotal und Bericht laufen lokal; auf dem Zielrechner wird nichts installiert.

### Artefaktmodell (`B3n.Artifact`)

`Check, Category (Execution|Persistence|System|FileSystem|Detection), Title, Name, Time, TimeKind, ExtraTimes[{Time,Kind}], User, Path, CommandLine, Location, Flags[], FileInfo, ArgFiles[], Urls[], Sha256, Text, ExecEvidence (Strong|Medium|Weak), Details{}, Remediation`

Die Analyse ergänzt: `Id, Score, Severity, Reasons[{Points,Text}], TargetMatch (Hash|Path|Name), Allowlisted, VirusTotal`.

`FileInfo`: `Path, Exists, Size, CreatedUtc, ModifiedUtc, Sha256, Sha1, IsPE, SigStatus, Signer, SignerOrg, Company, OriginalName, Owner, ZoneId, HostUrl, ReferrerUrl, Streams[], Hidden`.

---

## 2. Priorisierte Checkliste: MVP und später

**MVP = umgesetzt.** Die Spalte „Beweiskraft“ gibt an, wie stark ein Treffer belegt, dass die Datei *ausgeführt* wurde.

### A) Ausführung

| Prio | Check | Fundort | Beweiskraft |
|---|---|---|---|
| 1 | Defender-Erkennungen | `Microsoft-Windows-Windows Defender/Operational` 1006–1008, 1015, 1116–1119, 1121/1122; `Get-MpThreatDetection` | Alarm (Kontext) |
| 1 | Prefetch | `C:\Windows\Prefetch\*.pf` (v26/30/31, MAM-komprimiert) | stark |
| 1 | Prozessstart | Security 4688 (mit Befehlszeile, falls Richtlinie aktiv); Sysmon 1, 11, 15, 13 | stark |
| 1 | PowerShell | PowerShell/Operational 4104 (Script Block), 4103 (Module); Windows PowerShell 400 (Host-Befehlszeile, auch ohne Script Block Logging) | stark |
| 1 | BAM/DAM | `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>` | stark (letzte Ausführung je Benutzer) |
| 1 | UserAssist | `NTUSER\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` (ROT13) | stark (Explorer-Start) |
| 1 | RunMRU | `NTUSER\…\Explorer\RunMRU` | stark (Win+R) |
| 2 | Amcache | `C:\Windows\appcompat\Programs\Amcache.hve` → `Root\InventoryApplicationFile` | mittel (vorhanden ≠ ausgeführt) |
| 2 | Shimcache | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache` | schwach (ab Win10 kein Ausführungsflag) |
| 2 | LNK / RecentDocs / JumpLists | `%APPDATA%\Microsoft\Windows\Recent\*.lnk`, `…\AutomaticDestinations`, `…\CustomDestinations`, `NTUSER\…\Explorer\RecentDocs` | mittel (geöffnet) |
| 2 | PSReadLine-History, Transkripte | `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`; Transkript-Verzeichnis aus der Richtlinie | stark (keine Zeitstempel!) |
| 2 | MSI | Application-Log `MsiInstaller` 1033/1040/11707 | stark |
| 2 | Browser-Downloads | Chromium `History` (`downloads`), Firefox `places.sqlite` (`moz_annos`) | schwach (Herkunft) |
| 2 | PCA (Windows 11 22H2+) | `C:\Windows\appcompat\pca\PcaAppLaunchDic.txt`, `PcaGeneralDb*.txt` | stark (LaunchDic) bzw. mittel |
| 2 | Zone.Identifier | ADS der Datei: `ZoneId`, `HostUrl`, `ReferrerUrl` | Herkunft |
| später | SRUM | `C:\Windows\System32\sru\SRUDB.dat` (ESE) – Laufzeit/Netzbytes je App | → SrumECmd |
| später | Timeline-DB, Windows Search, `$MFT`/`$UsnJrnl` | ActivitiesCache.db, Windows.edb, NTFS-Metadaten | → KAPE + MFTECmd |

### B) Persistenz

| Prio | Check | Fundort |
|---|---|---|
| 1 | Run/RunOnce/Policies\Explorer\Run, `Windows\Load`/`Run` | HKLM + jedes NTUSER, inkl. WOW6432Node |
| 1 | Geplante Aufgaben | `C:\Windows\System32\Tasks\**` (XML) **und** `HKLM\…\Schedule\TaskCache\Tree/Tasks` – versteckte Aufgaben ohne `SD`, nur in der Registry oder nur als XML |
| 1 | Dienste und Treiber | `HKLM\SYSTEM\CurrentControlSet\Services` (ImagePath, ServiceDll, FailureCommand, Start, Typ) |
| 1 | WMI-Subscriptions | `root\subscription` (und `root\default`): `__EventFilter`, `CommandLineEventConsumer`, `ActiveScriptEventConsumer`, `__FilterToConsumerBinding` |
| 1 | Autostart-Ordner | `%APPDATA%\…\Start Menu\Programs\Startup`, `%ProgramData%\…\StartUp`, Umleitung über `User Shell Folders` |
| 1 | Winlogon / IFEO | `Winlogon` (Shell, Userinit, Taskman, Notify), `Image File Execution Options` (Debugger, VerifierDlls), `SilentProcessExit` |
| 2 | COM-Hijacking | `HKU\<SID>_Classes\CLSID\*\InprocServer32`/`LocalServer32` gegen HKLM |
| 2 | Shell-Erweiterungen, Active Setup | `Shell Extensions\Approved`, `ShellServiceObjects`, `ShellServiceObjectDelayLoad`; `Active Setup\Installed Components` (StubPath) |
| 2 | AppInit/AppCert, Netsh, LSA, Print Monitors | `Windows\AppInit_DLLs`, `Session Manager\AppCertDlls`, `Microsoft\NetSh`, `Control\Lsa` (Authentication/Notification/Security Packages, `OSConfig`), `Control\Print\Monitors` |
| 2 | Office | `Software\Microsoft\Office test\Special\Perf`, Excel `OPEN*`/XLL, `XLSTART`/`STARTUP`-Ordner |
| 2 | Browser-Erweiterungen | Chromium `Preferences`/`Secure Preferences` (`extensions.settings`), Manifest; Firefox `extensions.json`; Richtlinien `ExtensionInstallForcelist` |
| 2 | GPO-Skripte | `HKLM\…\Group Policy\Scripts`, `C:\Windows\System32\GroupPolicy\*\Scripts\*.ini` |
| 2 | BITS | `Get-BitsTransfer -AllUsers`; Notification Command Line über `bitsadmin /list /allusers /verbose`; BITS-Client-Log 3/59 |
| später | Weitere Autostart-Orte (Autoruns-Vollumfang: Kontextmenü-/Overlay-Handler, Codecs, Winsock-LSP, BootExecute, Terminal Server InitialProgram, Screensaver, KnownDLLs, DLL-Search-Order-Hijacking) | → Sysinternals Autoruns (`autorunsc -a * -c -h -s`) |

### C) Weitere Indikatoren

| Prio | Check | Fundort |
|---|---|---|
| 1 | Datei-Sweep im Zeitfenster | `%APPDATA%`, `%LOCALAPPDATA%`, Downloads je Profil, `%ProgramData%`, `%PUBLIC%`, `C:\Windows\Temp`, systemprofile, Ordner der gemeldeten Datei |
| 1 | Hash-Kopien der Datei | gleicher SHA256 an anderem Ort (Größenvorfilter, dann Hash) |
| 1 | Laufende Prozesse | `Win32_Process` (Pfad, Befehlszeile, Eltern, Signatur) + `Get-NetTCPConnection` |
| 1 | Defender-Zustand | `Get-MpComputerStatus`, `Get-MpPreference` (Ausnahmen!), Richtlinien, Events 5001/5007/5010/5012/5013 |
| 1 | Konten | `Get-LocalUser`, lokale Administratoren; Security 4720/4722/4726/4728/4732/4756 |
| 1 | Anmeldungen | Security 4624/4625, nur Typ 3 (Netzwerk) und 10 (RDP), schon im Protokoll per XPath gefiltert; zusammengefasst je Konto/Quelle/Typ. Merkmale: öffentliche Quell-IP, lokales Konto per Netzwerk (Pass-the-Hash), ≥ 10 Fehlversuche je Quelle (Brute Force), Erfolg nach Brute Force (Kritisch) |
| 1 | Log gelöscht | Security 1102, System 104 |
| 2 | Firewall / UAC / WDigest | `Get-NetFirewallProfile`, `Policies\System` (EnableLUA, ConsentPromptBehaviorAdmin, LocalAccountTokenFilterPolicy), `WDigest\UseLogonCredential` |
| 2 | hosts / Proxy / DNS | `hosts` (+ `DataBasePath`), `Internet Settings` je Benutzer, `WinHttpSettings`, statische `NameServer` |
| 2 | Fernwartungstools | `config\remote-tools.json` gegen alle Funde; `connection_trace.txt` (AnyDesk), `Connections_incoming.txt` (TeamViewer) |
| 2 | DNS-Cache / Gegenstellen | `Get-DnsClientCache`, `Get-NetTCPConnection` gegen `config\ioc-domains.txt` |
| 2 | Angreifbare Treiber | `config\ioc-drivers.txt` (loldrivers.io) gegen die Hashes aller Funde |
| 2 | Stammzertifikate | Root-Speicher (Rechner, Richtlinie, Benutzer) ohne AuthRoot und Windows-Standard |
| 2 | Ransomware-Vorzeichen | Dokumente/Desktop/Bilder/OneDrive: Notiz-Dateinamen, angehaengte Endungen; `Win32_ShadowCopy` |
| 2 | USB-Speicher | `Enum\USBSTOR`, `Get-PnpDeviceProperty` (erstes/letztes Anschliessen, Entfernen) |
| 2 | Gespeicherte Zugangsdaten | Chromium `Login Data`, Firefox `logins.json`: nur Hostnamen |
| 2 | Dienst-/Task-Erzeugung | System 7045, Security 4697/4698/4699/4702, TaskScheduler 106/141/200, WMI-Activity 5861 |
| 2 | VirusTotal | nur Hash-Abfrage (`GET /api/v3/files/{sha256}`), **niemals Upload** |
| später | Speicheranalyse, Named Pipes, geladene Module/Injektion | → Volatility 3 / Sysinternals (Process Explorer, `listdlls`) |

---

## 3. Je Check: Auslesen, Felder, was ist verdächtig

Die Punktwerte stehen in `lib\Analyze.ps1` (`$B3nFlagRules`). Hier ist die fachliche Begründung.

### Bereich A – Ausführung

**Prefetch.** Datei lesen (auch gesperrt) → `MAM\x04`-Header erkennen → `RtlDecompressBufferEx` (Format 4 = Xpress-Huffman) → `SCCA`-Struktur. Felder: Name, Pfad-Hash, Laufzähler, bis zu 8 letzte Laufzeiten, referenzierte Dateien. Die `\VOLUME{…-serial}`-Präfixe werden über die Volume-Seriennummer auf Laufwerksbuchstaben abgebildet. *Verdächtig:* gemeldete Datei (Name, bei Kürzung auf 29 Zeichen per Präfix) oder deren Pfad in den referenzierten Dateien; Ausführung aus `AppData`/`Temp`/`ProgramData`/`Public`. *Grenze:* Auf Servern ist Prefetch standardmäßig aus (`EnablePrefetcher` wird im Bericht ausgewiesen). Es gibt höchstens 1024 Einträge, ältere werden überschrieben.

**Amcache.** Hive kopieren (VSS) → `reg load` → `Root\InventoryApplicationFile`. Felder: `LowerCaseLongPath`, `FileId` (SHA1 mit `0000`-Präfix → Abgleich mit dem SHA1 der gemeldeten Datei), `LinkDate`, `Publisher`, LastWrite des Schlüssels. *Verdächtig:* SHA1 oder Pfad wie die gemeldete Datei. *Grenze:* Ein Eintrag belegt, dass die Datei vorhanden bzw. inventarisiert war, nicht zwingend die Ausführung.

**Shimcache (AppCompatCache).** Binärwert, Format Win10/11 (`10ts`-Einträge): Pfad + Änderungszeit der Datei, Reihenfolge = Aktualität. *Verdächtig:* Pfad der gemeldeten Datei. *Grenze:* kein Ausführungsnachweis, wird erst beim Herunterfahren geschrieben.

**UserAssist.** Je Benutzer-Hive, Wertnamen ROT13-dekodiert, KnownFolder-GUIDs aufgelöst. Felder: Laufzähler, Fokuszähler, Fokuszeit, letzter Start. Belegt einen Start über den Explorer (Doppelklick, Startmenü).

**BAM/DAM.** `UserSettings\<SID>`: Wertname = Gerätepfad (`\Device\HarddiskVolumeN\…` → über `QueryDosDevice` auf `C:\…` umgesetzt), Wert = FILETIME der letzten Ausführung. Belegt Ausführung durch genau diesen Benutzer.

**RecentDocs / LNK / JumpLists.** LNK: Zielpfad, Arbeitsverzeichnis, Argumente, Zeiten. JumpLists: Pfad-Strings aus den Containern. Belegen, dass die Datei *geöffnet* wurde, zum Beispiel ein `.js`/`.hta` per Doppelklick.

**Ereignisse 4688 / Sysmon 1.** Felder: `NewProcessName`/`Image`, `CommandLine`, `ParentProcessName`/`ParentImage`, Benutzer, Integrität, Hashes (Sysmon). *Verdächtig:* gemeldete Datei als Prozess **oder in der Befehlszeile eines LOLBins** (`wscript x.js`, `rundll32 x.dll,…`, `mshta x.hta`, `msiexec /i x.msi`); Office als Elternprozess (`OfficeChildProcess` +50); Befehlsmuster (siehe unten). Sysmon 11/15 (Datei erzeugt / ADS) liefern das Ablageereignis.

**PowerShell 4104/4103/400.** 4104: `ScriptBlockText`, `Path`, Level 3 = von PowerShell selbst als verdächtig markiert (+15, Anwendungsfall: jedes Skript mit Add-Type/P/Invoke). 400: `HostApplication` = komplette Befehlszeile, auch ohne Script Block Logging, `EngineVersion=2.*` = Downgrade (+40). `-EncodedCommand` wird dekodiert, im Bericht angezeigt und in Muster- und Zielabgleich einbezogen. Eigene Ereignisse des Scans (eigene PID, Skripte im Tool-Ordner) werden ausgeblendet.

**Defender.** Felder: Bedrohungsname, Pfade (`file:_…`, `containerfile:_…`), Prozess, Benutzer, Aktion und Ergebnis. 1008/1118/1119 = Aktion fehlgeschlagen (+70, die Bedrohung ist evtl. noch aktiv). Die Erkennungszeit wird in der Timeline als AV-Alarm geführt.

**PSReadLine-History.** Jede Zeile mit Zielbezug oder Befehlsmuster wird ein Fund. *Grenze:* ohne Zeitstempel; `Set-PSReadLineOption -HistorySaveStyle SaveNothing` verhindert die Aufzeichnung.

**Browser-Downloads.** Kopie der SQLite-DB → `winsqlite3`. Chromium: `downloads` (`target_path`, `tab_url`, `referrer`, `start_time` in WebKit-Zeit). Firefox: `moz_annos` (`downloads/destinationFileURI`) + `moz_places`. *Verdächtig:* Ziel- oder Dateiname wie die gemeldete Datei; liefert die Download-URL.

### Bereich B – Persistenz

Für **jeden** Autostart-Eintrag gilt dieselbe Kette:

1. Befehlszeile zerlegen (`Resolve-B3nCommand`: Exe, Argumente, Argument-Pfade, URLs; Systempfad-Auflösung für `rundll32`, `cmd` usw.).
2. Dateifakten (Existenz, SHA256, Authenticode, Herausgeber, Zone.Identifier).
3. Bewertung: Zielbezug, Pfadklasse, Signatur, LOLBin mit Datei- oder URL-Argument, Befehlsmuster, Zeitstempel (LastWrite) im Fenster.

| Check | Besonders verdächtig |
|---|---|
| Run-Schlüssel | Ziel in `AppData`/`Temp`/`Public`; LOLBin + Skript/URL; `Windows\Load`/`Run` (+40) |
| Geplante Aufgaben | `TaskHiddenNoSD` (+70, Tarrask: `SD` gelöscht → für `schtasks` unsichtbar), `TaskNoXml` (+50), `TaskNoRegistry` (+40), Hidden-Flag (+20), Action auf LOLBin/Benutzerpfad, angelegt im Zeitfenster |
| Dienste/Treiber | `ImagePath`/`ServiceDll` außerhalb von System32/Programme, unsigniert, unquoted path mit Leerzeichen (+15), `FailureCommand` (+20), Treiber aus Benutzerpfad |
| WMI | `CommandLineEventConsumer`/`ActiveScriptEventConsumer` (+60) – praktisch immer bösartig außer bekannten Herstellern (Allowlist) |
| Winlogon/IFEO | Shell ≠ `explorer.exe` (+70), Userinit mit Zusatz (+70), IFEO-Debugger (+50), auf `sethc`/`utilman`/`osk`/`narrator`/`magnify`/`displayswitch`/`atbroker` (+80), `VerifierDlls` (+60), `SilentProcessExit` (+60) |
| COM | Benutzerregistrierung biegt eine HKLM-Klasse auf einen **anderen** Server um (+40); `scrobj.dll`-Scriptlet (+60). Gleicher Server in HKCU und HKLM (pro Benutzer installierte Apps) gilt nicht als Hijack |
| AppInit/AppCert/LSA/Netsh/Print | jede nicht von Microsoft signierte DLL (+30); AppCert (+50) |
| Office | `Office test` (+70), XLL/OPEN (+30), Dateien in Startordnern (+30) |
| Browser-Erweiterungen | entpackt/Entwicklermodus (+35), Zwangsinstallation aus fremder Update-URL (+40), unsigniert (Firefox, +30), weitreichende Rechte auf allen Seiten (+15); keine Pfadklassen-Punkte (liegen immer im Profil) |
| BITS | Job mit Notification Command Line (+50) |

### Bereich C – Weitere Indikatoren

| Check | Felder | Verdächtig |
|---|---|---|
| Datei-Sweep | Pfad, Zeiten, Größe, MZ-Header, ADS, Signatur | gleiche SHA256 an anderem Ort (+80), MZ mit fremder Endung (+40), Doppelendung `rechnung.pdf.exe` (+50), ausführbarer Inhalt in ADS (+50), versteckte ausführbare Datei (+15), unsignierte PE in Temp im Zeitfenster |
| Prozesse | Pfad, Befehlszeile, PID/PPID (PID-Wiederverwendung geprüft), Signatur, Verbindungen | Prozess der gemeldeten Datei läuft (→ isolieren), unsignierte Prozesse aus Benutzerpfaden, Office-Kinder, LOLBin-Befehlszeilen |
| Konten | Name, aktiv, Kennwort gesetzt, Admin-Mitgliedschaft | neues Konto (+40), Admin-Gruppe erweitert (+50), Konto mit `$` (+40) |
| Defender | Echtzeitschutz, Tamper Protection, Ausnahmen, Richtlinien | Ausnahme deckt die gemeldete Datei ab (+50), sehr weite Ausnahmen (+30), per Richtlinie deaktiviert (+50), Ausnahme hinzugefügt (Event 5007, +50) |
| Netzwerk | hosts, Proxy, PAC, WinHTTP, DNS | hosts blockiert AV- oder Update-Domains (+50), Proxy auf localhost (+35), umgeleiteter hosts-Pfad (+50) |
| UAC/WDigest/Firewall | Registrywerte, Profile | WDigest an (+60), UAC aus (+50), Firewall aus ohne Drittprodukt (+30) |
| Log gelöscht | 1102/104 (ganzer Zeitraum) | +60, Anti-Forensik |

### Befehlsmuster (`config\patterns.json`, geladen in `$B3nSuspiciousPatterns`, Summe gedeckelt bei 60; als Daten ausgelagert, damit AMSI das Skript nicht selbst blockiert)

| Punkte | Muster |
|---|---|
| 50 | Löschen von Schattenkopien/Backups, Reverse Shell (`TCPClient`+`GetStream`, `nc -e`), bekannte Angriffswerkzeuge (ConPtyShell, powercat, Rubeus, SharpHound … – Namen von Credential-Dumping-Tools fehlen bewusst, sonst blockiert AMSI das Skript selbst) |
| 30 | Download-Cradle (herunterladen **und** per IEX ausführen – auch ClickFix; offizielle Installer-Einzeiler stehen exakt in der Allowlist) |
| 40 | Squiblydoo (`regsvr32`/`scrobj`), `mshta` aus dem Internet, AMSI-Umgehung, `net user /add` bzw. Gruppenaufnahme |
| 35 | Defender-Konfiguration per Befehl, Browser mit `--load-extension` |
| 30 | `-EncodedCommand`, `javascript:`/`vbscript:`, Autostart-Registry per Befehl |
| 25 | `certutil -decode`, Freigabe per IP/WebDAV, Assembly-Laden aus dem Speicher |
| 20 | IEX allein, Download-Funktion allein, `FromBase64String`, URL mit nackter IP, geplante Aufgabe per Befehl (in Autostart-Befehlen eigenständig, sonst schwach) |
| 15 | `-WindowStyle Hidden`, Verschleierung (char-Arrays, `-join`, Caret-Escaping) |
| 10 | `-ExecutionPolicy Bypass`, `attrib +h` |

---

## 4. Scoring und Allowlisting

**Ein Score je Fund, nur additive und benannte Gründe.** Jeder Punkt steht als Begründung im Bericht (`+40 Pfad der gemeldeten Datei`, `-40 Gültig signiert (Microsoft Windows)` …).

| Baustein | Punkte |
|---|---|
| Zielbezug Hash/Pfad (Name allein) | Persistenz 80 (50) · Ausführung 60 (40) · Dateisystem 50 (30) · System 40 (20) |
| Flags | laut Regelkatalog, z. B. IFEO auf Bedienungshilfe 80, versteckte Aufgabe 70 |
| Pfadklasse | benutzerbeschreibbar: Persistenz/System 25, Ausführung 15, Datei-Sweep 5 · Netzlaufwerk 30 · ungewöhnlicher Ort 10 (Datei-Sweep 5) |
| Signatur | gültig + vertrauenswürdiger Herausgeber −40 (nicht bei LOLBins) · sonst gültig −10 · unsigniert +15 (PE/Skript) · Hash passt nicht +40 · nicht vertrauenswürdig +25 · Datei fehlt (Persistenz) +10 |
| Unsignierte Datei in Malware-Ablageort (Public, Papierkorb, Windows\Temp, Wurzel von ProgramData/AppData) | +25 |
| Proxy-Lader (rundll32, regsvr32, mshta …) lädt Datei aus Benutzerpfad · Interpreter (powershell -File, node …) dto. | +25 (Indikator) · +25 (schwach) |
| LOLBin lädt unsignierte Datei / URL in der Befehlszeile | +15 / +25 |
| Befehlsmuster | ab 25 Punkten je Muster: Summe, max. 60 · darunter (Bypass, Hidden, IP-URL …): schwach. `-EncodedCommand` zählt nur 10, wenn der Inhalt dekodiert werden konnte – der Inhalt wird selbst geprüft |
| Zeitstempel im Untersuchungszeitraum (Persistenz/System/Datei) | +10 |
| Gleicher Ordner wie die gemeldete Datei | +20 |

**Schwache Merkmale werden gedeckelt.** Jeder Grund unter 25 Punkten (Benutzerpfad, unsigniert, Zeitraum, BITS-Job, Netzwerkverbindung, Bypass …) ist für sich auf jedem Rechner alltäglich. Zusammen zählen diese Gründe höchstens **20 Punkte** (Begründung „Schwache Merkmale zusammen auf 20 Punkte begrenzt“). „Verdächtig“ braucht damit immer mindestens ein eigenständiges Merkmal (ab 25 Punkten) oder einen Zielbezug. Ausnahme: Startet ein Autostart (Persistenz/System) eine **nicht signierte** Datei aus einem Benutzer- oder Netzpfad, zählt die Pfadklasse als eigenständiges Merkmal. Ausführungsspuren mit Zeitstempel außerhalb des Untersuchungszeitraums und ohne Zielbezug erhalten keine schwachen Punkte (Shimcache/Amcache reichen Jahre zurück).

**Zusammenfassen.** Funde mit gleicher Prüfung, gleichem Pfad, gleicher Befehlszeile und gleicher Stufe werden zu einem Fund mit „Vorkommen: N“ und allen Zeitpunkten zusammengefasst (z. B. 150 identische PowerShell-Starts eines Tools). Funde mit Zielbezug bleiben einzeln.

**Stufen:** `≥ 60 Kritisch` · `≥ 25 Verdächtig` · sonst `Info`. Im Bericht stehen Info-Funde mit Score > 0 eingeklappt; unauffälliges Inventar (Score 0) steht nur im JSON. Die Timeline enthält unauffällige Einträge nur bei bekanntem Alarmzeitpunkt.

**Weniger Rauschen an der Quelle:** TaskCache-Einträge ohne Aufgabendefinition (Windows-Reste) werden nicht gemeldet, XML ohne Registry-Eintrag zählt nur +10 (wird nicht ausgeführt). Defender-Historie: erfolgreich behandelte Funde vor dem Zeitraum und PUA/Adware zählen +10 statt +40. Der Datei-Sweep meldet ohne eigenes Merkmal nur nicht gültig signierten Code, prüft Inhalte (MZ, ADS) nur in Temp/Downloads/Desktop und Ablageorten und überspringt `node_modules`, `.git`, `__pycache__`, `site-packages`.

**Allowlist** (`config\allowlist.json`):

- `trustedPublishers`: Organisation (O=) aus dem Zertifikat. Nur bei *gültiger* Signatur −40.
- `entries`: Kriterien, die alle zutreffen müssen: `check`, `name`, `pathRegex`, `commandLineRegex`, `titleRegex`, `signer` (verlangt gültige Signatur mit dieser Organisation), `sha256`.
- Ein Treffer setzt den Score auf 0 (Begründung „Allowlist: …“). **Ausnahme:** Bezieht sich der Fund auf die gemeldete Datei (Hash, Pfad oder Name), greift die Allowlist nie, damit sich Malware nicht hinter einem gutartigen Namen verstecken kann.
- Pfad-Einträge möglichst mit `signer` kombinieren. Reine Pfad-Allowlists in benutzerbeschreibbaren Ordnern hebeln die Erkennung aus.

**Urteil und Empfehlung** (`Get-B3nVerdict`):

- *Ausgeführt:* stärkster Ausführungsbeleg mit Zielbezug (Strong/Medium/Weak), erste und letzte Ausführung, Benutzer, Auslöser (Elternprozess, Office, Explorer, MSI, Task, Download-Herkunft).
- **Neuaufsetzen**, wenn eine der folgenden Bedingungen zutrifft:
  - kritische Manipulation (`$B3nCompromiseFlags`: Log gelöscht, IFEO-Bedienungshilfe, WDigest, neues Konto oder Admin-Gruppe, versteckte Task, Defender per Richtlinie/Event abgeschaltet, WMI-Consumer, COM-Hijack, Winlogon …);
  - Datei **stark** belegt ausgeführt **und** verdächtige Persistenz mit Zielbezug;
  - Prozess der Datei läuft noch;
  - mindestens 3 kritische Befunde und mindestens mittlerer Ausführungsbeleg.
- **Vertiefte Analyse:** Ausführung wahrscheinlich (mittel/stark) oder kritische Funde ohne eindeutigen Kompromittierungsnachweis.
- **Bereinigung:** kein Hinweis auf Ausführung oder Persistenz der gemeldeten Datei.

---

## 5. Berichtsstruktur

**HTML** (eine Datei, offline, Content-Security-Policy mit Hash des einzigen Inline-Skripts, alle Werte HTML-kodiert):

1. **Kopf:** Rechner, Zeitpunkt, Tool-Version, Zeitfenster, AV-Alarmzeit, angegebener Benutzer.
2. **Zusammenfassung:** Ausgeführt? (Belegstärke, erste/letzte Ausführung, Benutzer, Auslöser) · Persistenz mit Zielbezug · weitere Persistenz/Artefakte · Empfehlung mit Begründungen · Zähler Kritisch/Verdächtig/Info.
3. **Gemeldete Datei:** Pfad, Hashes, Signatur, Zone.Identifier/Download-URL, gefundene Kopien.
4. **VirusTotal** (falls aktiviert).
5. **Filterleiste** (Schweregrad, Volltext).
6. **Kritische und verdächtige Funde als Karten:** Titel, Score, Begründungen, Fundort, Befehlszeile, Inhalt (z. B. dekodiertes `-EncodedCommand`), Dateifakten, Zeiten, Bereinigungsvorschlag.
7. **Timeline** (UTC und Ortszeit, Quelle, Fund-Id).
8. **Grenzen dieser Untersuchung:** Umgebungsfakten (Prefetch an/aus, Logging-Richtlinien, Sysmon, Log-Größen und ältester Eintrag je Log, deckt das Fenster ab?), **Coverage je Check**, Benutzer/Hives.
9. **Info-Funde** (eingeklappte Tabelle).
10. **Bereinigungsprotokoll** und **Sammelprotokoll**.

**JSON:** vollständiges Objekt (Meta, Target, Environment, Users, Coverage, Findings mit allen Feldern, Verdict, Timeline, Limits, VirusTotal), Zeiten als ISO 8601 UTC. Gedacht für SIEM, Ticket und Weiterverarbeitung.

**CSV (optional):** Timeline, `;`-getrennt, UTF-8 mit BOM (Excel), mit Formel-Injektionsschutz.

---

## 6. Grenzen

| Grenze | Auswirkung | Gegenmaßnahme |
|---|---|---|
| **Neustart** | Laufende Prozesse und Netzverbindungen weg; Shimcache wird erst beim Herunterfahren geschrieben; Speicher-Malware (fileless) verloren | Vor dem Neustart scannen; bei Verdacht Speicherabbild (WinPmem/Magnet RAM Capture) |
| **Logging nicht aktiv** | Ohne Prozess-Audit (4688 + Befehlszeile), Script Block Logging und Sysmon fehlen die stärksten Belege. Prefetch auf Servern standardmäßig aus | Der Bericht weist jede Lücke aus. Prävention: Audit-Richtlinie, PS-Logging, Sysmon |
| **Log-Rotation** | Security-Log oft nur Stunden bis Tage | Der Bericht zeigt den ältesten Eintrag je Log und ob das Fenster abgedeckt ist |
| **Anti-Forensik** | Logs gelöscht (wird erkannt), Prefetch/Amcache-Einträge entfernt, **Timestomping** (`$STANDARD_INFORMATION` gefälscht; der Datei-Sweep nach Zeitfenster sieht die Datei dann nicht, der Hash-/Namensabgleich schon) | Bei Verdacht `$MFT` mit `$FILE_NAME`-Zeiten vergleichen (MFTECmd), `$UsnJrnl` |
| **Rootkits / Kernel** | Ein Kernel-Rootkit kann Registry, Dateisystem und Prozesslisten für alle Usermode-Werkzeuge fälschen | Offline-Analyse (Datenträger an Analyse-PC, KAPE), Neuaufsetzen |
| **Heuristik** | Scoring ist kein Malware-Urteil: legitime Admin- und Entwicklerwerkzeuge erzeugen „Verdächtig“ (z. B. `-EncodedCommand` von IDE-Erweiterungen), gut getarnte Malware kann unter 25 bleiben | Begründungen lesen; Allowlist pflegen (`commandLineRegex` + `signer`); Info-Funde bei starkem Verdacht durchsehen |
| **Remote** | Analyse nutzt lokale Pfadauflösung (Umgebungsvariablen weichen selten ab); WinRM muss erreichbar sein | Bei Abweichungen lokal auf dem Zielrechner starten |
| **Große Dateien** | Hash und Signatur nur bis `$MaxHashSizeMB` (Standard 200 MB), darüber `SigStatus = NotChecked` | Wert erhöhen |
| **Datei-Sweep** | Obergrenzen für Einträge und Dateien (Laufzeit) | Im Bericht als `Partial` ausgewiesen; Grenzen erhöhen |

---

## 7. Neuaufsetzen statt Bereinigen

Neu aufsetzen, wenn **eine** der folgenden Bedingungen zutrifft (CleanerFish empfiehlt das automatisch, siehe 4):

- Ausführung belegt **und** Persistenz vorhanden. Man weiß nie, was die Malware zusätzlich nachgeladen hat (Loader → zweite Stufe).
- Sicherheitsfunktionen manipuliert: Defender-Ausnahmen oder -Abschaltung, Tamper-Versuch, Firewall/UAC aus, WDigest an.
- Neue oder erhöhte Konten, gelöschte Logs, versteckte Aufgaben, WMI-Consumer, IFEO auf Bedienungshilfen, Winlogon-Änderung, Treiber unbekannter Herkunft.
- Ein Prozess der Malware läuft oder lief mit Adminrechten bzw. als SYSTEM.
- Familie bekannt als Infostealer, RAT, Ransomware-Vorläufer oder Banking-Trojaner (VirusTotal-/AV-Name). Dann zusätzlich **alle Kennwörter, Sitzungen und Tokens** der Benutzer dieses Rechners von einem sauberen Gerät aus erneuern.

Bereinigen ist vertretbar, wenn die Datei nur heruntergeladen bzw. von AV entfernt wurde, **keine** Ausführungsbelege vorliegen, die Coverage dafür ausreichend ist (Prefetch an, Logs decken das Fenster ab) und keine weiteren Funde auftreten.

---

## 8. Ergänzende Werkzeuge (optional, nicht erforderlich)

| Werkzeug | Wofür |
|---|---|
| **KAPE** (Kroll) | Triage-Sicherung vor Änderungen (`!SANS_Triage`), Offline-Analyse |
| **EZ Tools** (Eric Zimmerman): PECmd, AmcacheParser, AppCompatCacheParser, JLECmd, LECmd, MFTECmd, **SrumECmd**, EvtxECmd | Vertiefung bzw. Gegenprüfung einzelner Artefakte; SRUM ist in CleanerFish nicht umgesetzt |
| **Sysinternals Autoruns / Sigcheck / Process Explorer** | vollständige Autostart-Inventur, Signatur- und VT-Abgleich, Live-Analyse |
| **Hayabusa / Chainsaw** | Sigma-Regeln über alle EVTX |
| **Volatility 3**, WinPmem | Speicheranalyse (fileless, Injektion) |
| **Sysmon** (z. B. SwiftOnSecurity- oder olafhartong-Konfiguration) | Prävention: künftige Vorfälle mit Prozess-, Netz- und Dateiereignissen |
