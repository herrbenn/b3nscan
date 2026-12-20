# ToDos – CleanerFish

Offene Punkte und Ideen. Beiträge willkommen.

## Erledigt (2026-12)
- [x] Sysmon-Installation (2026-12-12): `tools\Install-Sysmon.ps1` lädt Sysmon von Sysinternals (oder `-ZipPath` offline), prüft die Authenticode-Signatur (gültig, Microsoft Corporation), installiert mit `config\sysmon.xml` (Ereignisse 1/3/8/10/11/13/15/22, Rauschen gefiltert) oder `-ConfigFile`, aktualisiert bei vorhandenem Sysmon nur die Konfiguration, setzt das Protokoll auf 256 MB. Offen: echte Installation auf einem Testrechner/VM, dabei prüfen, ob Sysmon `config\sysmon.xml` ohne Fehler annimmt und wie viel Rauschen 1/11/15 erzeugen.
- [x] Anmeldeereignisse (2026-12-12): Security 4624/4625, nur Netzwerk- (3) und RDP-Anmeldungen (10), schon im Protokoll per XPath gefiltert und je Konto/Quelle/Typ zusammengefasst. Merkmale: RDP (10), öffentliche Quell-IP (30), lokales Konto per Netzwerk (20, Pass-the-Hash), ≥ 10 Fehlversuche je Quelle (25, Brute Force; aus dem Internet +15), Erfolg nach Brute Force (60, Kompromittierung), RDP über Loopback/Tunnel (40), lokales Konto mit `$` wird nicht als Computerkonto verworfen. Selftest mit synthetischen Ereignissen; XPath-Filter gegen das echte Ereignisprotokoll geprüft. Offen: Lauf mit Adminrechten auf einem echten Rechner (Rauschen bei Typ 3 in Domänen prüfen).
- [x] Erstes GitHub-Release v1.0.0 (2026-12-11) mit Grund- und YARA-Paket samt `.sha256`; Installation per `Install-CleanerFish.ps1 -WithYara` aus dem Release getestet.
- [x] Lehren aus KT14WKS03 (übersehene Python-Loader-Infektion): `UnknownError` ohne Zertifikat gilt als nicht signiert (.bat/.py), `.py`/`.pyw` sind Skripte, Interpreter mit Profil-Skript im Autostart ist ein starkes Merkmal, mitgebrachte Interpreter-Kopie im Profil (+35), neues Muster `DefenderExclusionLoader`, kritischer Autostart führt zu „Neuaufsetzen“, `Recent\*.lnk` ist keine Doppelendung, gelöschte Anwendungsprotokolle nur noch `LogClearedApp` (20, keine Kompromittierung), doppelt vergebenes Sideload-Flag entfernt. Regressionstests im Selftest.
- [x] Dateisystem-Sweep: `.py/.pyw/.bat/.cmd/.ps1/.vbs/.hta` im Zeitfenster unter `C:\Users\` auch außerhalb der Ablageorte (`.js` bewusst nicht). Auf einem sauberen Rechner noch auf Rauschen prüfen.
- [x] Offline-Neuanalyse: `$SaveCollection` speichert die Rohsammlung als `.clixml`, `$FromCollection` analysiert sie ohne Sammeln neu (Regeländerungen gegen echte Datensätze prüfen).
- [x] Erkennungsmuster aus `lib/Common.ps1` nach `config/patterns.json` verschoben. Die Signatur-Strings im Skriptcode haben AMSI-basierte Scanner (z. B. Trend Micro „Fileless AMSI“) dazu gebracht, das Tool selbst zu blockieren.
- [x] Neue Befehlsmuster: Credential-Dumping (LSASS/SAM), Löschen von Ereignisprotokollen, deaktivierte Firewall, `sc create/config binPath`, Prozessstart über WMI, WMI-Ereignisabonnements, Tunnel (ngrok/cloudflared/`ssh -R`), Speicher-Injektion über die Win32-API, PowerShell-2.0-Downgrade.
- [x] `.gitignore` für `Reports/` angelegt. Berichte enthalten Hostdaten und gehören nicht ins Repo.
- [x] Lokaler IOC-Hashabgleich (`config/ioc-hashes.txt`, offline, +80 Punkte je Treffer).
- [x] Sysmon 8 (Remote-Thread/Injektion) und 10 (Zugriff auf LSASS) aus Benutzer- und Fremdpfaden.
- [x] Musterdatei wird beim Start geprüft (Pflichtfelder, gültiger Regex).
- [x] CI: GitHub Actions führt den Selftest unter Windows PowerShell 5.1 aus.
- [x] Optionaler YARA-Scan (`config/yara/*.yar`, `yara64.exe` in `tools/`), nur für auffällige Dateien und Dateien in Benutzerpfaden, +60 Punkte je Treffer.
- [x] `tools/Import-B3nIoc.ps1`: MalwareBazaar-CSV oder Hashlisten in die IOC-Liste übernehmen (Familienname als Bezeichnung, ohne Duplikate).
- [x] DLL-Sideloading: unsignierte DLL neben signierter EXE in Benutzerpfad (stark, wenn sie den Namen einer System32-DLL trägt).
- [x] YARA-Regeln erweitert auf 322 Dateien (ca. 2.300 Regeln: gen/crime/mal/hktl/Webshells), 0 Fehlalarme auf 750 sauberen Dateien; Regeln werden über eine Index-Datei eingebunden (Befehlszeilenlimit).
- [x] YARA-Startpaket: 7 Regeldateien (69 Regeln) aus Neo23x0/signature-base unter `config/yara/signature-base/` (DRL 1.1).
- [x] `tools/Build-Release.ps1`: Release-ZIPs (Grundpaket + separates YARA-Paket) mit `.sha256`.
- [x] `tools/Install-CleanerFish.ps1`: Installer/Downloader aus GitHub-Releases, SHA256-Pflichtprüfung, Ziel `%ProgramFiles%\CleanerFish`, Updates behalten Allowlist/IOC-Liste, `-WithYara` lädt Regelpaket + offizielles `yara64.exe` (geprüft über GitHub-Digest).
- [x] ClickFix/Fake-CAPTCHA: Win+R-Befehle mit Interpreter + URL (+35) und Köder-Kommentar `# I am not a robot … Verification ID` (Muster `ClickFixLure`, +40).
- [x] DLL-Sideloading in laufenden Prozessen: geladene, unsignierte DLLs aus Benutzerpfaden (nur Sideloading-Merkmale bzw. DLLs in Prozessen aus Windows/Programme; Plugin-DLLs von Profil-Apps werden nicht gemeldet).
- [x] Selbsttest verlangt ein Positivbeispiel für jede Muster-ID und prüft Alltagsbefehle als Negativfälle.
- [x] Laufende Prozesse, deren Programmdatei gelöscht wurde (Selbstlöschung), werden mit 50 Punkten gemeldet.
- [x] YARA end-to-end mit echtem `yara64.exe` 4.6.0 getestet (alle 7 Regeldateien laden). Dabei zwei Fehler behoben: Dateiliste muss UTF-16LE sein, und unter PS 5.1 wurden auch .txt-Dateien als Regeln übergeben.
- [x] Bereits vorhanden: VirusTotal-Lookup (Opt-in mit API-Key), Sysmon 1/3/11/13/15/22, ScriptBlock-Logs 4104, RunMRU (ClickFix).

## Erkennung
- [ ] Prüfen, ob AMSI/EDR nach der Umstellung noch anschlagen (Trend Micro, weitere). Bleibt ein Block, das Skript signieren (Authenticode) und den Hash beim Hersteller als False Positive melden.
  - Defender geprüft (2026-12-11, Signaturen 1.465.48.0, Echtzeitschutz an): Repo, YARA-Regeln und Release-Zips ohne Fund; Selftest läuft unter AMSI ohne Block. Offen: Trend Micro.
- [ ] Process Hollowing im engeren Sinn (Speicherabbild weicht von Datei ab) – braucht Speicherzugriff per Win32-API; prüfen, ob das ohne AV-Alarm machbar ist.
  - Einschätzung: braucht `OpenProcess(PROCESS_VM_READ)` + `ReadProcessMemory` auf fremde Prozesse. Genau dieses Muster werten EDRs als Credential-Theft-/Injection-Vorstufe (ASR-Regeln, Trend „Fileless“) – hohes Risiko, dass CleanerFish selbst blockiert wird. Empfehlung: nicht einbauen, bei Verdacht pe-sieve/hollows_hunter separat einsetzen.

- [ ] **YARA auch bei Remote-Lauf und Offline-Neuanalyse:** Bisher nur lokal (`CleanerFish.ps1`, `-not $isRemote -and -not $FromCollection`). Ein Remote-Lauf prüft dadurch schwächer, ohne dass es auffällt. Kleinste Lösung: Kandidatendateien über `\\ziel\C$\…` lokal scannen. Mindestens die Lücke in „Abdeckung und Grenzen“ ausweisen.
- [ ] **Mehrere Rechner in einem Lauf:** `$ComputerName` als Liste, dazu eine Übersicht (Rechner → Urteil → Bericht). Damit schließt sich der Kreis „analysieren → IOCs exportieren → Netz absuchen“.
- [ ] Anmeldungen ergänzen: TerminalServices 1149/21/25 (RDP-Spuren, auch wenn die Security-Überwachung aus ist), Anmeldungen in den Angriffsablauf als Stufe „Zugang“ aufnehmen.

## Berichtsqualität (Ideen, nach Nutzen sortiert)
1. [x] **Infektionskette statt Fundliste:** Funde zu einem Angriffsablauf verknüpfen (Auslöser → Download → Loader → Autostart → Defender-Ausnahme), mit Pfeilen und Zeitstempeln. KT14WKS03 bestand aus vier einzelnen Funden, die erst zusammen die Geschichte ergaben. Technisch: Verknüpfung über gemeinsame Pfade/Hashes/Argumentdateien, die `Analyze.ps1` schon kennt. Umgesetzt (2026-12-11): Abschnitt „Angriffsablauf“, Verknüpfung über gemeinsame Dateien/Hashes/Dateinamen.
2. [x] **Management-Zusammenfassung oben:** drei Sätze Klartext („Rechner ist sehr wahrscheinlich kompromittiert, weil …“), danach die „Top 5 Funde“ und die nächsten Schritte als Checkliste (isolieren, Passwörter, Beweise sichern). Der Technikteil bleibt darunter. Umgesetzt (2026-12-11): „Auf einen Blick“.
3. [ ] **MITRE-ATT&CK-Zuordnung:** jedem Befehlsmuster/Flag eine Technik-ID geben (z. B. `T1053.005` Geplante Aufgabe, `T1562.001` Defender deaktivieren). Im Bericht als Badge am Fund und als Übersicht „abgedeckte Taktiken“. Hilft bei Meldungen an Versicherung, Kunden oder Behörden.
4. [x] **IOC-Export:** alle Hashes, Pfade, Domains/IPs, Aufgaben-/Run-Key-Namen der kritischen Funde als `iocs.csv` und im Format von `config/ioc-hashes.txt`. Damit lassen sich weitere Rechner im Netz gezielt prüfen. Umgesetzt (2026-12-11): `*_iocs.csv` und `*_ioc-hashes.txt`; Hashes gültig signierter Dateien bewusst ausgenommen.
5. [ ] **Filter und Suche im HTML:** Schweregrad-Schalter, Volltextsuche, Kategorien einklappen, Funde nach Benutzer filtern. Der Bericht wird bei 1000+ Funden sonst unhandlich. Muss mit der CSP-Hash-Prüfung des eingebetteten Skripts vereinbar bleiben.
6. [ ] **Interaktive Timeline:** grafische Zeitachse mit Alarm-Marker und Zeitfenster, Funde als Punkte nach Kategorie. Reines SVG, kein Nachladen von Fremdcode.
7. [ ] **Vergleich zweier Läufe:** `-Compare alt.json neu.json` zeigt neue, verschwundene und veränderte Funde. Nützlich nach Bereinigung („ist es wirklich weg?“) und für Wiederholungsprüfungen. Baut auf `$FromCollection` auf.
8. [ ] **Konfidenz je Fund und Urteil:** neben dem Score angeben, wie sicher die Aussage ist (Beleg direkt/indirekt, Datei noch vorhanden, Zeitstempel verlässlich). Die „Abdeckung und Grenzen“ werden so im Urteil sichtbar statt nur am Ende.
9. [ ] **Erklärungstexte pro Fundtyp:** ein bis zwei Sätze „Was ist das, warum ist es gefährlich, was tun?“, aufklappbar. Für Leser ohne DFIR-Hintergrund.
10. [ ] **Allowlist-Vorschläge:** unter Info-Funden einen Button/Textblock „Als bekannt-gut übernehmen“, der den fertigen `allowlist.json`-Eintrag erzeugt. Senkt Rauschen bei Wiederholungsläufen.
11. [ ] **Druck-/PDF-Fassung:** eigene Print-CSS (Funde aufgeklappt, Umbrüche), damit der Bericht als PDF an Dritte geht. Dazu Kopf mit Rechner, Zeitpunkt, Version und SHA256 des JSON als Integritätsnachweis.
12. [ ] **Kettenbeweis (Chain of Custody):** Hash des Berichts, der Rohsammlung (`.clixml`) und der Tool-Version in einer `MANIFEST.txt`; optional Signatur. Wichtig, falls der Bericht später rechtlich verwendet wird.
13. [ ] **Berichtsqualität testen:** Selftest-Prüfung, dass jeder Fund eine Begründung, einen Titel, eine Technik-ID und eine Empfehlung hat (verhindert leere oder unverständliche Karten bei neuen Mustern).

## Qualität
- [x] **Ausgefallene Quellen sichtbar machen (2026-12-12):** Alle 24 leeren `catch { }` und die `SilentlyContinue`-Stellen durchgesehen. 13 Ordner-Auflistungen (Autostart, PS-History/Transkripte, LNK/JumpLists, Browser-Profile, Office-Start, GPO-Skripte) laufen jetzt über `Get-B3nChildItem`: nicht lesbare Einträge erscheinen als Hinweis und setzen die Prüfung auf „Partial“; fehlende Ordner bleiben still. Ebenso gemeldet: Laufwerkszuordnung für Prefetch, `bitsadmin` (auch Exit-Code), Registry-Unterschlüssel, ADS-Inhalt. Die übrigen `catch { }` sind gewollte Ausweichwerte für Einzelwerte (Zahl, SID, Verknüpfung). Effekt ohne Admin: BITS-Prüfung stand trotz „Zugriff verweigert“ auf OK, jetzt Partial.
- [ ] **Laufprotokoll zum Bericht:** `Start-Transcript` neben dem JSON. Hilft bei der Fehlersuche auf fremden Rechnern und passt zur Chain of Custody.
- [ ] Englische Fassung des Berichts und der Konsolenausgabe (README ist übersetzt: `README.en.md`).

## Betrieb
- [x] **Exit-Code nach Urteil (2026-12-12):** 0 = unauffällig, 2 = vertiefte Analyse, 3 = neu aufsetzen (1 bleibt Fehler). Damit können RMM, geplante Aufgaben und Sammelskripte das Ergebnis auswerten, ohne das JSON zu lesen. Per Offline-Neuanalyse geprüft (0 und 3).
- [x] **`param()`-Block mit den Konfigurationsvariablen als Standardwerte (2026-12-12):** Die Bedienung „Variablen oben anpassen“ bleibt, zusätzlich geht `.\CleanerFish.ps1 -ComputerName PC01 -AlertTime '…'`. `[CmdletBinding()]` lehnt Tippfehler ab. Schalter sind bewusst nicht `[bool]` (über `-File` unbrauchbar) und werden selbst umgewandelt; sonst wäre z. B. `-RemediationMode 0` als Text wahr gewesen. Dabei gefunden und behoben: Remote-Modus scheiterte seit v1.0.0 an `-MaximumReceivedDataSizePerCommand 2GB` (Int32-Überlauf). Offen: echter Remote-Lauf gegen einen Rechner mit WinRM.
- [x] **VirusTotal-Schlüssel nicht im Klartext (2026-12-12):** `$env:B3N_VT_KEY` als Quelle; `-VirusTotalApiKey …` wird in allen gesammelten Befehlszeilen/Texten geschwärzt. Eigene Aufrufe von `CleanerFish.ps1` (Prozess, 4688, Sysmon 1, PS-History) werden nicht mehr als Fund gewertet (sonst traf `-TargetFileName` die gemeldete Datei).
- [ ] Website (eigenes Projekt): Download-Seite, die `Install-CleanerFish.ps1` und die Release-Assets ausliefert; Installer und Skripte signieren (Authenticode).
- [ ] Optional signierte Release-Version.
