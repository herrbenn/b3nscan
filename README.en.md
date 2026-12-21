# CleanerFish

[Deutsch](README.md) | English

DFIR triage for Windows after an antivirus alert. For **one reported file** (path, SHA256 and/or file name), CleanerFish answers:

1. **Was it executed?** When, by whom and how (Prefetch, BAM, UserAssist, 4688/Sysmon, PowerShell logs, LNK/JumpLists, Amcache/Shimcache …)?
2. **Did it leave persistence or other traces?** (Run keys, scheduled tasks including hidden ones, services, WMI, COM, IFEO/Winlogon, Office, browser extensions, Defender exclusions, accounts, hosts/proxy …)

The result is an HTML report with a verdict and a recommendation (clean up / deeper analysis / reinstall). Each finding gets a score with reasons, and the report also contains a timeline and a list of the areas that could not be checked. The report opens with an at-a-glance summary (verdict in plain language, top findings, next steps), followed by an attack flow that groups critical findings by stage (origin, files, execution, persistence, defense weakened) and links those sharing files. A full JSON export, an optional CSV timeline and IOC files (`*_iocs.csv`, `*_ioc-hashes.txt` in the format of `config\ioc-hashes.txt`, for hunting on other machines) are written alongside it.

**By default, nothing on the system is changed.** Design, checklist, scoring and limits are described in [docs/KONZEPT.md](docs/KONZEPT.md) (German).

> The report and console output are currently in German only.

## Detection overview

- Execution and persistence artifacts (see above), file system sweep around the alert time (Mark of the Web, alternate data streams, double extensions, PE files with the wrong extension)
- Command line patterns in [`config/patterns.json`](config/patterns.json) (download cradles, encoded commands, credential dumping, log clearing, WMI persistence, tunnels, ClickFix/fake CAPTCHA …)
- DLL sideloading: unsigned DLLs next to signed EXEs in user paths, and unsigned DLLs from user paths that are loaded into running processes
- Running processes whose executable has been deleted
- Sysmon events 1/3/8/10/11/13/15/22 when Sysmon is installed (including LSASS access and remote thread injection)
- Optional: local IOC hash list, VirusTotal hash lookup (hashes only, no uploads) and YARA (about 2,300 rules from signature-base)

## Requirements

- Windows 10/11 or Windows Server 2016+, **Windows PowerShell 5.1 (64-bit)**, not PowerShell 7
- **Administrator rights** (checked at startup)
- No extra modules and no installation needed: only built-in Windows tools (`esentutl`, `reg`, `winsqlite3.dll`, `ntdll`)
- Remote: WinRM enabled on the target and admin rights on the target

## Installation / update

As administrator:

```powershell
.\tools\Install-CleanerFish.ps1            # latest release to %ProgramFiles%\CleanerFish
.\tools\Install-CleanerFish.ps1 -WithYara  # additionally YARA rules and yara64.exe
```

The installer checks every download against its SHA256 and stops if they differ. On update, `config\allowlist.json` and `config\ioc-hashes.txt` are kept, and the previous `CleanerFish.ps1` is saved as `CleanerFish.ps1.bak`. Alternatively, copy the folder to the machine (for example from a USB stick).

## Usage

1. Open `CleanerFish.ps1` and edit the **KONFIGURATION** block at the top, **or** pass the same names as parameters (parameters survive updates, values edited in the script do not). Switches take `1`/`0` or `$true`/`$false`:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\CleanerFish.ps1 -TargetFileName 'invoice.pdf.exe' -AlertTime '2026-12-08T13:30:00Z' -AllowVssCopy 0
   ```


   | Variable | Meaning | Default |
   |---|---|---|
   | `$ComputerName` | Target computer (empty = this computer) | `''` |
   | `$Credential` | WinRM credentials, e.g. `Get-Credential` | current account |
   | `$TargetPath` | Path of the reported file | `''` |
   | `$TargetSha256` | SHA256 (64 hex characters) | `''` |
   | `$TargetFileName` | Name only, if the file was deleted or quarantined | `''` |
   | `$AlertTime` | Alert time in this computer's local time (`'08.12.2026 14:30'`) or ISO with time zone | `''` |
   | `$WindowHours` | Time window ± hours around the alert | `24` |
   | `$LookbackDaysWithoutAlert` | Look-back period without an alert time | `7` |
   | `$TargetUser` | Affected user (optional) | `''` |
   | `$OutputDirectory` | Report folder | `.\Reports` |
   | `$ExportCsvTimeline` | Additional CSV timeline | `$true` |
   | `$AllowlistFile` | Allowlist | `.\config\allowlist.json` |
   | `$VirusTotalApiKey` | VirusTotal key, **hash lookups only, no uploads** (empty = off) | `''` |
   | `$YaraExe` | Path to `yara64.exe` (empty = `tools\yara64.exe`) | `''` |
   | `$AllowVssCopy` | Read locked files through a shadow copy | `$true` |
   | `$SaveCollection` | Save the raw collection as `.clixml` next to the report | `$true` |
   | `$FromCollection` | Re-analyze a saved `.clixml` without collecting (no admin rights, no YARA, no remediation) | `''` |
   | `$MaxHashSizeMB`, `$FileSweepMaxFiles`, `$FileSweepMaxEntries`, `$MaxEventsPerQuery` | Runtime limits | 200 / 3000 / 1.5 M / 20000 |
   | `$RemediationMode` | Offer cleanup actions | `$false` |
   | `$RemediationMinSeverity` | Minimum severity for cleanup offers (`'Kritisch'` = critical, `'Verdaechtig'` = suspicious) | `'Kritisch'` |

2. Start PowerShell **as administrator**:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\CleanerFish.ps1
   ```

3. Open the report `Reports\CleanerFish_<computer>_<time>.html`. Read the summary first, then the section on the limits of the investigation: anything listed there as unavailable was **not** checked.

Without any target, CleanerFish runs a general compromise assessment of the last 7 days.

Exit code (for RMM, scheduled tasks, wrapper scripts): `0` nothing notable, `2` further analysis needed, `3` rebuild the machine, `1` error.

## Cleanup (optional)

With `$RemediationMode = $true`, CleanerFish offers a matching action after the report for every finding at or above `$RemediationMinSeverity`. **Each action has to be confirmed separately with `j`** ("ja" = yes); Enter means no. A backup is made first:

| Action | Backup |
|---|---|
| Delete or reset a registry value/key | `reg export` (.reg) |
| Disable a scheduled task (not delete) | Task XML |
| Disable a service/driver (`Start = 4`) | `reg export` |
| Remove a WMI subscription | `Export-Clixml` |
| Move a file to quarantine (`.b3nq` + JSON metadata) | The file itself |
| Remove a Defender exclusion | JSON |

Backups are stored in `Reports\Backup_<time>` (remote: `%ProgramData%\CleanerFish\Backup_<time>` on the target). CleanerFish does not kill running processes; the report contains a note instead. If the recommendation is **reinstall**, a cleanup does not replace reinstalling.

## Installing Sysmon (optional, in advance)

Sysmon logs process starts with command line and hash, network, DNS, LSASS access and autostart changes: the strongest evidence CleanerFish can use. It only records **from installation onward**, so deploy it to all machines in advance, not after the alert.

```powershell
.\tools\Install-Sysmon.ps1                                   # downloads Sysmon from Sysinternals, verifies the Microsoft signature
.\tools\Install-Sysmon.ps1 -ConfigFile .\custom.xml -LogSizeMB 1024
.\tools\Install-Sysmon.ps1 -ZipPath .\Sysmon.zip             # offline
```

The bundled `config\sysmon.xml` is lean and covers exactly the events CleanerFish reads (1/3/8/10/11/13/15/22). If Sysmon is already installed, only the configuration is updated. The log is enlarged to 256 MB. Installing accepts the Sysinternals license. On a machine under investigation, **run CleanerFish first**: the installation itself leaves service and registry traces. Uninstall: `Sysmon64.exe -u`.

## Configuration files

- `config\allowlist.json`: trusted publishers (`trustedPublishers`, only with a valid signature) and entries with the criteria `check`, `name`, `pathRegex`, `commandLineRegex`, `titleRegex`, `signer`, `sha256` (all given criteria must match). Findings related to the reported file are never hidden. Secure path entries with `signer` where possible.
- `config\patterns.json`: command line patterns (Id, Points, Label, Regex). They are kept as data, not in the script code, so that AMSI-based scanners do not flag the tool itself as malware.
- `config\ioc-hashes.txt`: optional local list of known malware hashes (one SHA256 per line, optionally `;label`). Matches are checked offline and add 80 points. Fill it with `.\tools\Import-B3nIoc.ps1 -Path <MalwareBazaar CSV or hash list>`.
- `config\ioc-domains.txt`: optional local list of known malicious servers (one domain or IP per line, optionally `;label`; a domain also matches its subdomains). Checked against the DNS cache, open connections, Sysmon DNS/network events and URLs in findings; a hit adds 80 points. Empty by default. Sysmon events from Windows' own processes are not covered.
- `config\remote-tools.json`: remote access tools (AnyDesk, TeamViewer, ScreenConnect, RustDesk and others). An installed tool alone is "Info"; in a user-writable folder or with an incoming connection inside the time window it is "Suspicious". Connection logs are read for AnyDesk and TeamViewer only.
- `config\ioc-drivers.txt`: hashes of known malicious (critical) and vulnerable (suspicious) drivers. Empty at first; `.\tools\Update-Drivers.ps1` downloads the current list from loldrivers.io.
- Root certificates outside Microsoft's list are reported: "Suspicious" if added inside the time window or if their private key is on the machine (this includes developer certificates such as `localhost`), otherwise "Info".
- Documents, Desktop, Pictures and OneDrive are searched for ransom notes and mass-appended file extensions (file names only, no contents).
- Connected USB storage devices are listed with serial number and times. For each browser profile the report lists the websites with saved credentials (host names only, no user names or passwords).
- `-BaselineFile <earlier report.json>` marks new autostarts, files and settings as "NEU" and downgrades known ones. Critical findings, findings about the reported file and events (execution, logons) are never downgraded. Create the baseline on a clean machine.
- On Windows 11 (22H2 and later) the PCA files (`C:\Windows\appcompat\pca`) are read as additional execution evidence.
- `config\yara\`: YARA rules (`*.yar`, `*.yara`), used when `tools\yara64.exe` exists (download from [VirusTotal/yara releases](https://github.com/VirusTotal/yara/releases)). Included: 322 rule files from [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) under the Detection Rule License 1.1. Only suspicious files and files in user paths are scanned; a match adds 60 points.

## Self-test

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Selftest.ps1
```

Runs without admin rights and also runs on every push via GitHub Actions. It checks:

- syntax and encoding of all scripts
- completeness of the scoring rules
- parsers with synthetic test data
- scoring, verdict and allowlist
- report output (HTML encoding, CSP hash, JSON, CSV formula protection)
- cleanup actions (only in its own HKCU test key and TEMP)
- that every pattern ID has a positive example, and that everyday commands do not trigger strong indicators
- a read-only smoke test of all collectors on the current computer

Without admin rights, the smoke test reports some sources as locked, as expected (Prefetch, Security log, Amcache).

## Structure

```
CleanerFish.ps1              entry point + configuration
lib\                     Native, Common, Collector, Collect-Execution/-Persistence/-System, Analyze, Report, Remediate
config\                  allowlist.json, patterns.json, ioc-hashes.txt, ioc-domains.txt, remote-tools.json, yara\
tools\                   Install-CleanerFish.ps1, Build-Release.ps1, Import-B3nIoc.ps1
docs\KONZEPT.md          design, checklist, scoring, report, limits (German)
tests\Selftest.ps1       self-test
```

Release build: `.\tools\Build-Release.ps1 -Version x.y.z`. Open items: [ToDos.md](ToDos.md) (German).
