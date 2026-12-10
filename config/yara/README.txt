YARA-Regeldateien (*.yar, *.yara, auch in Unterordnern) hier ablegen.
Sie werden nur genutzt, wenn yara64.exe in tools\ liegt oder $YaraExe in B3nHunt.ps1 gesetzt ist
(Download: https://github.com/VirusTotal/yara/releases, Datei yara-*-win64.zip, yara64.exe nach tools\ kopieren).
Gescannt werden nur auffaellige Dateien und Dateien in Benutzer-/Fremdpfaden; ein Treffer gibt +60 Punkte.
Regeln mit externen Variablen (filename, filepath, extension ...) werden nicht unterstuetzt.

Mitgeliefert: signature-base\ - Auswahl aus https://github.com/Neo23x0/signature-base
(Commit a64d7083c60480dac8771b5b8ed3f156c193d93c, unveraendert), Lizenz: Detection Rule License 1.1,
siehe signature-base\LICENSE.txt. Autoren und Referenzen stehen in den Metadaten jeder Regel.
Enthalten: Cobalt Strike, Sliver, Metasploit-Payloads, Invoke-Mimikatz, generische Ransomware-
und Credential-Stealer-Merkmale, RAT-Konfigurationen (69 Regeln).
