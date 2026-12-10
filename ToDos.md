# ToDos – B3nHunt

Offene Punkte und Ideen. Beiträge willkommen.

## Erledigt (2026-12)
- [x] Erkennungsmuster aus `lib/Common.ps1` nach `config/patterns.json` verschoben. Die Signatur-Strings im Skriptcode haben AMSI-basierte Scanner (z. B. Trend Micro „Fileless AMSI“) dazu gebracht, das Tool selbst zu blockieren.
- [x] Neue Befehlsmuster: Credential-Dumping (LSASS/SAM), Löschen von Ereignisprotokollen, deaktivierte Firewall, `sc create/config binPath`, Prozessstart über WMI, WMI-Ereignisabonnements, Tunnel (ngrok/cloudflared/`ssh -R`), Speicher-Injektion über die Win32-API, PowerShell-2.0-Downgrade.
- [x] `.gitignore` für `Reports/` angelegt. Berichte enthalten Hostdaten und gehören nicht ins Repo.

## Erkennung
- [ ] Prüfen, ob AMSI/EDR nach der Umstellung noch anschlagen (Trend Micro, Defender, weitere). Bleibt ein Block, das Skript signieren (Authenticode) und den Hash beim Hersteller als False Positive melden.
- [ ] YARA-Regeln optional einbinden (`yara64.exe`, falls vorhanden) für verdächtige Dateien in Drop-/Staging-Ordnern.
- [ ] Hash-Abgleich gegen lokale IOC-Listen (z. B. MalwareBazaar-Export als CSV) ohne Netzwerkzwang.
- [ ] Optionaler VirusTotal-Hash-Lookup (nur Hash, nur mit API-Key und ausdrücklichem Opt-in).
- [ ] Sysmon-Ereignisse auswerten, wenn Sysmon installiert ist (Event-IDs 1, 3, 8, 10, 11, 13).
- [ ] PowerShell-ScriptBlock-Logs (4104) gegen `patterns.json` prüfen.
- [ ] Browser-Erweiterungen über alle Profile inventarisieren (Chrome, Edge, Firefox) inklusive Berechtigungen.
- [ ] Erkennung unsignierter DLLs neben signierten EXEs (DLL-Sideloading) ausbauen.
- [ ] Prozesse mit entladenem/gelöschtem Image (Process Hollowing) heuristisch erkennen.
- [ ] Muster für ClickFix/Fake-CAPTCHA (`mshta`/`powershell` aus RunMRU) verfeinern.

## Qualität
- [ ] Musterdatei beim Start validieren (Pflichtfelder, Regex kompilierbar) und Fehler klar melden.
- [ ] Testfälle für alle Muster-IDs in `tests/Selftest.ps1`, auch Negativfälle (keine False Positives).
- [ ] CI (GitHub Actions, `windows-latest`), die den Selftest ausführt.
- [ ] Englische Fassung von README und Bericht.

## Betrieb
- [ ] Release-Paket als ZIP mit SHA256-Prüfsumme.
- [ ] Optional signierte Release-Version.
