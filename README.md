# SENTRY

SENTRY is an **educational antivirus prototype** written in Python with a Tkinter dashboard. It detects files by comparing their SHA-256 hash with a local list of signatures. It is not a replacement for real antivirus software.

## Features

- Dashboard with files scanned, threats detected and quarantined files
- Quick, Full System and Custom scans with progress and cancel
- Quarantine, restore and permanent deletion
- Scan history and text reports
- Folder monitoring with threat alerts (watchdog)

The Settings page is a placeholder.

## Requirements

- Python 3.9 or newer, with Tkinter
- watchdog (`python -m pip install watchdog`)

Developed for Windows.

## How to run

Open PowerShell in the `SENTRY` folder:

```powershell
python -m gui.dashboard
```

The command-line version is still available with `python main.py`.

## Project structure

| Folder | Purpose |
|---|---|
| `engine/` | Hashing, scanning and signature loading |
| `gui/` | Dashboard and its connections to the backend |
| `logs/` | Scan history, monitor log and report writing |
| `monitor/` | Real-time folder monitor |
| `quarantine/` | Quarantine, restore and delete |
| `signatures/` | `malware_hashes.json` |
| `reports/` | Generated scan reports |

## Safe testing

Never use real malware. Create your own harmless text file, then get its hash:

```powershell
(Get-FileHash .\my_test.txt -Algorithm SHA256).Hash.ToLower()
```

Add the hash and a test name to `signatures/malware_hashes.json`, keeping the JSON commas correct:

```json
"paste_the_hash_here": "MY_HARMLESS_TEST"
```

Scanning that file should now report a threat.

## Limitations

- Only files whose exact hash is in the signature list are detected. Changing one byte avoids detection.
- "Clean" means "no matching signature", not "safe".
- Monitoring covers one chosen folder and only while SENTRY is open.
- No scanning of memory, running processes or behaviour.
- Full scans can be slow and may download online-only OneDrive files.

## Privacy note

Logs, reports and quarantine records contain file paths, which may include your user name. Remove them, and any quarantined files, before sharing the project.
