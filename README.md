# CleanerFish

Deutsch | [English](README.en.md)

DFIR-Triage für Windows nach einem AV-Alarm. CleanerFish beantwortet für **eine gemeldete Datei** (Pfad, SHA256 und/oder Dateiname):

1. **Wurde sie ausgeführt?** Wann, von wem und wodurch (Prefetch, BAM, UserAssist, 4688/Sysmon, PowerShell-Logs, LNK/JumpLists, Amcache/Shimcache …)?
2. **Hat sie Persistenz oder andere Schadspuren hinterlassen?** (Run-Keys, Aufgaben inkl. versteckter, Dienste, WMI, COM, IFEO/Winlogon, Office, Browser-Erweiterungen, Defender-Ausnahmen, Konten, hosts/Proxy …)

Das Ergebnis ist ein HTML-Bericht mit Urteil, Empfehlung (Bereinigung / Vertiefte Analyse / Neuaufsetzen), begründetem Score je Fund, Timeline und einer Liste der nicht prüfbaren Bereiche. Oben steht „Auf einen Blick“ (Urteil in Klartext, wichtigste Funde, nächste Schritte), darunter der Angriffsablauf: kritische Funde nach Stufen (Herkunft, Dateien, Ausführung, Persistenz, Abwehr geschwächt) mit Verknüpfung über gemeinsame Dateien. Dazu kommen JSON (vollständig), optional eine CSV-Timeline und IOC-Dateien (`*_iocs.csv`, `*_ioc-hashes.txt` im Format von `config\ioc-hashes.txt`) für die Suche auf weiteren Rechnern.

**Standardmäßig wird nichts verändert.** Konzept, Checkliste, Scoring und Grenzen stehen in [docs/KONZEPT.md](docs/KONZEPT.md).

## Voraussetzungen

- Windows 10/11 oder Windows Server 2016+, **Windows PowerShell 5.1 (64 Bit)**, nicht PowerShell 7
- **Administratorrechte** (das Skript prüft das beim Start)
- Keine Zusatzmodule und keine Installation; alles läuft mit Bordmitteln (`esentutl`, `reg`, `winsqlite3.dll`, `ntdll`)
- Remote: WinRM auf dem Ziel aktiv, Adminrechte auf dem Ziel

## Bedienung

1. Ordner auf den Analyse- oder Zielrechner kopieren (z. B. vom USB-Stick).
2. `CleanerFish.ps1` öffnen und den Block **KONFIGURATION** oben anpassen **oder** dieselben Namen beim Start als Parameter übergeben (Parameter überstehen Updates, im Skript geänderte Werte nicht). Schalter nehmen `1`/`0` oder `$true`/`$false`:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\CleanerFish.ps1 -TargetFileName 'rechnung.pdf.exe' -AlertTime '08.12.2026 14:30' -AllowVssCopy 0
   ```


   | Variable | Bedeutung | Standard |
   |---|---|---|
   | `$ComputerName` | Zielrechner (leer = dieser Rechner) | `''` |
   | `$Credential` | WinRM-Anmeldung, z. B. `Get-Credential` | aktuelles Konto |
   | `$TargetPath` | Pfad der gemeldeten Datei | `''` |
   | `$TargetSha256` | SHA256 (64 Hex) | `''` |
   | `$TargetFileName` | nur Name, falls gelöscht oder in Quarantäne | `''` |
   | `$AlertTime` | Alarmzeit, Ortszeit dieses Rechners (`'08.12.2026 14:30'`) oder ISO mit Zone | `''` |
   | `$WindowHours` | Zeitfenster ± Stunden um den Alarm | `24` |
   | `$LookbackDaysWithoutAlert` | Rückblick ohne Alarmzeit | `7` |
   | `$TargetUser` | betroffener Benutzer (optional) | `''` |
   | `$OutputDirectory` | Berichtsordner | `.\Reports` |
   | `$ExportCsvTimeline` | zusätzlich CSV-Timeline | `$true` |
   | `$AllowlistFile` | Allowlist | `.\config\allowlist.json` |
   | `$VirusTotalApiKey` | VT-Key, **nur Hash-Abfrage, kein Upload** (leer = aus) | `''` |
   | `$AllowVssCopy` | gesperrte Dateien über Schattenkopie lesen | `$true` |
   | `$SaveCollection` | Rohsammlung als `.clixml` neben dem Bericht speichern | `$true` |
   | `$FromCollection` | gespeicherte `.clixml` neu analysieren, ohne zu sammeln (keine Adminrechte, kein YARA, keine Bereinigung) | `''` |
   | `$MaxHashSizeMB`, `$FileSweepMaxFiles`, `$FileSweepMaxEntries`, `$MaxEventsPerQuery` | Laufzeitgrenzen | 200 / 3000 / 1,5 Mio / 20000 |
   | `$RemediationMode` | Bereinigung anbieten | `$false` |
   | `$RemediationMinSeverity` | ab welcher Stufe anbieten | `'Kritisch'` |

3. PowerShell **als Administrator** starten:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\CleanerFish.ps1
   ```

4. Bericht öffnen: `Reports\CleanerFish_<Rechner>_<Zeit>.html`. Zuerst „Zusammenfassung“ lesen, danach „Grenzen dieser Untersuchung“: Was dort als nicht verfügbar steht, ist **nicht** geprüft.

Ohne jede Zielangabe läuft eine allgemeine Kompromittierungsprüfung der letzten 7 Tage.

Exit-Code (für RMM, geplante Aufgaben, Sammelskripte): `0` unauffällig, `2` Vertiefte Analyse, `3` Neuaufsetzen, `1` Fehler.

## Bereinigung (optional)

Mit `$RemediationMode = $true` bietet CleanerFish nach dem Bericht für jeden Fund ab `$RemediationMinSeverity` eine passende Aktion an. **Jede Aktion wird einzeln mit `j` bestätigt**; Enter bedeutet Nein. Vorher wird gesichert:

| Aktion | Sicherung |
|---|---|
| Registry-Wert/-Schlüssel löschen oder zurücksetzen | `reg export` (.reg) |
| Geplante Aufgabe deaktivieren (nicht löschen) | Aufgaben-XML |
| Dienst/Treiber deaktivieren (`Start = 4`) | `reg export` |
| WMI-Subscription entfernen | `Export-Clixml` |
| Datei in Quarantäne verschieben (`.b3nq` + JSON-Metadaten) | die Datei selbst |
| Defender-Ausnahme entfernen | JSON |

Sicherungen liegen in `Reports\Backup_<Zeit>` (remote: `%ProgramData%\CleanerFish\Backup_<Zeit>` auf dem Ziel). Laufende Prozesse beendet CleanerFish nicht; dafür steht ein Hinweis im Bericht. Bei Empfehlung **Neuaufsetzen** ersetzt eine Bereinigung das Neuaufsetzen nicht.

## Sysmon installieren (optional, vorab)

Sysmon protokolliert Prozessstarts mit Befehlszeile und Hash, Netzwerk, DNS, LSASS-Zugriffe und Autostart-Änderungen – die stärksten Belege, die CleanerFish auswerten kann. Es zeichnet nur **ab der Installation** auf, gehört also vorab auf alle Rechner, nicht erst nach dem Alarm.

```powershell
.\tools\Install-Sysmon.ps1                                   # lädt Sysmon von Sysinternals, prüft die Microsoft-Signatur
.\tools\Install-Sysmon.ps1 -ConfigFile .\eigene.xml -LogSizeMB 1024
.\tools\Install-Sysmon.ps1 -ZipPath .\Sysmon.zip             # offline
```

Mitgeliefert ist `config\sysmon.xml`: schlank, genau die Ereignisse 1/3/8/10/11/13/15/22, die CleanerFish liest. Ist Sysmon schon installiert, wird nur die Konfiguration aktualisiert. Das Protokoll wird auf 256 MB vergrößert. Mit der Installation wird die Sysinternals-Lizenz akzeptiert. Auf einem Rechner, der gerade untersucht wird, **erst CleanerFish laufen lassen**: Die Installation hinterlässt selbst Dienst- und Registry-Spuren. Deinstallation: `Sysmon64.exe -u`.

## Allowlist

`config\allowlist.json` enthält vertrauenswürdige Herausgeber (`trustedPublishers`, nur bei gültiger Signatur) und Einträge mit den Kriterien `check`, `name`, `pathRegex`, `commandLineRegex`, `titleRegex`, `signer`, `sha256` (alle angegebenen müssen zutreffen). Funde mit Bezug zur gemeldeten Datei werden nie ausgeblendet. Pfad-Einträge möglichst mit `signer` absichern.

`config\patterns.json` enthält die Befehlsmuster (Id, Points, Label, Regex). Sie liegen bewusst als Daten vor und nicht im Skriptcode, damit AMSI-Scanner das Tool nicht selbst als Schadcode einstufen. `config\ioc-hashes.txt` ist eine optionale, lokale Liste bekannter Schadcode-Hashes (eine SHA256 pro Zeile, optional `;Bezeichnung`). Treffer werden offline abgeglichen und geben +80 Punkte. Befüllen mit `.\tools\Import-B3nIoc.ps1 -Path <MalwareBazaar-CSV oder Hashliste>`. Optional: YARA-Regeln in `config\yara\` und `yara64.exe` in `tools\` (siehe `config\yara\README.txt`).

`config\ioc-domains.txt` ist eine lokale Liste bekannter Schadserver (Domain oder IP pro Zeile, optional `;Bezeichnung`; eine Domain trifft auch Subdomains). Abgeglichen werden DNS-Cache, offene Verbindungen, Sysmon-DNS/-Netzwerk und URLs aus Funden; Treffer geben +80 Punkte. Die Liste ist anfangs leer. Sysmon-Ereignisse von Windows-eigenen Prozessen sind dabei nicht erfasst.

`config\remote-tools.json` nennt Fernwartungstools (AnyDesk, TeamViewer, ScreenConnect, RustDesk u. a.). Ein installiertes Tool allein ist nur „Info“; in einem benutzerbeschreibbaren Ordner oder mit eingehender Verbindung im Zeitfenster ist es „Verdächtig“. Verbindungslogs werden nur von AnyDesk und TeamViewer gelesen. Bekannte, gewollte Tools lassen sich über die Allowlist ausblenden.

`config\ioc-drivers.txt` enthält Hashes bekannter schädlicher (Kritisch) und angreifbarer (Verdächtig) Treiber. Sie ist anfangs leer; `.\tools\Update-Drivers.ps1` lädt den aktuellen Stand von loldrivers.io.

Stammzertifikate außerhalb der Microsoft-Liste werden gemeldet: „Verdächtig“, wenn sie im Zeitfenster dazukamen oder ihr privater Schlüssel auf dem Rechner liegt (auch Entwickler-Zertifikate wie `localhost`), sonst „Info“. In Dokumente, Desktop, Bilder und OneDrive sucht CleanerFish nach Lösegeldnotizen und massenhaft angehängten Dateiendungen (nur Dateinamen, keine Inhalte).

**USB und Zugangsdaten:** Angeschlossene USB-Speicher erscheinen mit Seriennummer und Zeitpunkten in der Timeline. Je Browserprofil listet der Bericht, für welche Webseiten Zugangsdaten gespeichert sind (nur Hostnamen, keine Benutzernamen oder Kennwörter).

**Baseline:** `-BaselineFile <früherer Bericht.json>` markiert neue Autostarts, Dateien und Einstellungen mit „NEU“ und stuft bekannte ab. „Kritisch“, Funde zur gemeldeten Datei und Ereignisse (Ausführung, Anmeldungen) werden nie abgestuft. Die Baseline auf einem sauberen Rechner erstellen.

Unter Windows 11 (ab 22H2) liest CleanerFish außerdem die PCA-Dateien (`C:\Windows\appcompat\pca`) als zusätzlichen Ausführungsnachweis.

## Selbsttest

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Selftest.ps1
```

Läuft ohne Adminrechte. Der Test prüft:

- Syntax und Kodierung aller Skripte
- Vollständigkeit der Bewertungsregeln
- Parser mit synthetischen Testdaten (Prefetch inkl. MAM-Roundtrip über `ntdll`, Shimcache, UserAssist)
- Scoring und Urteil, Allowlist, CLIXML-Roundtrip (Remote-Pfad)
- Bericht (HTML-Kodierung, CSP-Hash, JSON, CSV-Formelschutz), SQLite
- Bereinigungsaktionen (nur in einem eigenen HKCU-Testschlüssel und TEMP)
- einen lesenden Rauchtest aller Sammler auf dem aktuellen Rechner

Ohne Adminrechte meldet der Rauchtest einige Quellen erwartungsgemäß als gesperrt (Prefetch, Security-Log, Amcache).

## Struktur

```
CleanerFish.ps1              Einstieg + Konfiguration
lib\                     Native, Common, Collector, Collect-Execution/-Persistence/-System, Analyze, Report, Remediate
config\allowlist.json    Allowlist
docs\KONZEPT.md          Architektur, Checkliste, Scoring, Bericht, Grenzen, Neuaufsetzen vs. Bereinigen
tests\Selftest.ps1       Selbsttest
```

## Installation / Update

Als Administrator:

```powershell
.\tools\Install-CleanerFish.ps1            # neueste Version nach %ProgramFiles%\CleanerFish
.\tools\Install-CleanerFish.ps1 -WithYara  # zusaetzlich YARA-Regeln und yara64.exe
```

Der Installer prueft jede Datei per SHA256 und bricht bei Abweichung ab. Bei Updates bleiben `config\allowlist.json` und `config\ioc-hashes.txt` erhalten; die alte `CleanerFish.ps1` wird als `CleanerFish.ps1.bak` gesichert. Release bauen: `.\tools\Build-Release.ps1 -Version x.y.z`.
