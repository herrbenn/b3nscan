YARA-Regeldateien (*.yar, *.yara, auch in Unterordnern) hier ablegen.
Sie werden nur genutzt, wenn yara64.exe in tools\ liegt oder $YaraExe in CleanerFish.ps1 gesetzt ist
(Download: https://github.com/VirusTotal/yara/releases, Datei yara-*-win64.zip, yara64.exe nach tools\ kopieren).
Gescannt werden nur auffaellige Dateien und Dateien in Benutzer-/Fremdpfaden; ein Treffer gibt +60 Punkte.
Regeln mit externen Variablen (filename, filepath, extension ...) werden nicht unterstuetzt.

Mitgeliefert: signature-base\ - 322 Regeldateien (ca. 2.300 Regeln) aus https://github.com/Neo23x0/signature-base
(Commit a64d7083c60480dac8771b5b8ed3f156c193d93c, unveraendert): alle gen_*, crime_*, mal_*, hktl_* und Webshell-Dateien,
die mit yara64 4.6.0 ohne externe Variablen laden. Nicht enthalten: apt_* (sehr spezifisch) und 5 Dateien mit
externen Variablen. Lizenz: Detection Rule License 1.1, siehe signature-base\LICENSE.txt; Autoren/Referenzen in den Metadaten.
Getestet: 750 saubere Programme/DLLs ohne Treffer, Scan in ca. 2 s.
