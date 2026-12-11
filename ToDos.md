# ToDos – B3nHunt

Offene Punkte und Ideen. Beiträge willkommen.

## Erledigt (2026-12)
- [x] Erstes GitHub-Release v1.0.0 (2026-12-11) mit Grund- und YARA-Paket samt `.sha256`; Installation per `Install-B3nHunt.ps1 -WithYara` aus dem Release getestet.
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
- [x] `tools/Install-B3nHunt.ps1`: Installer/Downloader aus GitHub-Releases, SHA256-Pflichtprüfung, Ziel `%ProgramFiles%\B3nHunt`, Updates behalten Allowlist/IOC-Liste, `-WithYara` lädt Regelpaket + offizielles `yara64.exe` (geprüft über GitHub-Digest).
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
  - Einschätzung: braucht `OpenProcess(PROCESS_VM_READ)` + `ReadProcessMemory` auf fremde Prozesse. Genau dieses Muster werten EDRs als Credential-Theft-/Injection-Vorstufe (ASR-Regeln, Trend „Fileless“) – hohes Risiko, dass B3nHunt selbst blockiert wird. Empfehlung: nicht einbauen, bei Verdacht pe-sieve/hollows_hunter separat einsetzen.

## Qualität
- [ ] Englische Fassung des Berichts und der Konsolenausgabe (README ist übersetzt: `README.en.md`).

## Betrieb
- [ ] Website (eigenes Projekt): Download-Seite, die `Install-B3nHunt.ps1` und die Release-Assets ausliefert; Installer und Skripte signieren (Authenticode).
- [ ] Optional signierte Release-Version.
