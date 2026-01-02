# winlog-exporter

`winlog-exporter` is a Python-based command-line tool for exporting Windows Event Logs to CSV or JSON.  
It is designed to support SOC, NOC, and incident response workflows where analysts need to collect, review, or preserve Windows event data outside a SIEM.

The tool focuses on safe defaults, controlled output, and clear filtering to avoid accidental exposure of sensitive information.

---

## Features

- Export Windows Event Logs to CSV or JSON
- Filter by:
  - Log name (System, Application, Security, and Microsoft-Windows-* Operational logs)
  - Time range (hours back)
  - Event ID
  - Event level
- Optional console output (`--stdout`) for quick inspection
- Sensible limits to prevent excessive log extraction
- Defaults to excluding the Event Message field to reduce PII exposure

---

## Supported Logs

Common logs:
- System
- Application
- Security
- Setup
- ForwardedEvents
- Windows PowerShell

Operational logs:
- Microsoft-Windows-*/Operational (for example: Sysmon)

---

## Usage

### Export warnings from the System log (last 24 hours)

```powershell
python winlog_exporter.py --log System --hours 24 --level Warning --format csv
```

### Preview results in the console (no file written)

```powershell
python winlog_exporter.py --log System --hours 24 --level Warning --stdout
```

### Export a specific Event ID to JSON

```powershell
python winlog_exporter.py --log Security --event-id 4625 --hours 24 --format json
```
> **Note:** Accessing the Security log typically requires running PowerShell as Administrator.

---

## Output

By default, output files are written to the current working directory using a timestamped filename.

When no matching events are found:

- Console output displays a clear informational message
- File output still creates a valid empty CSV or JSON file

---

## Example Output

A sanitized example file is included in the repository:

```
examples/system_warnings_sample.csv
```

Example contents:

```csv
"TimeCreated","Id","LevelDisplayName","ProviderName","MachineName","RecordId","ProcessId","ThreadId"
"1/2/2026 6:19:53 AM","17","Warning","Microsoft-Windows-WHEA-Logger","HOST-REDACTED","XXXXX","XXXX","XXXXX"
"1/2/2026 6:19:53 AM","17","Warning","Microsoft-Windows-WHEA-Logger","HOST-REDACTED","XXXXX","XXXX","XXXXX"
```

All example data has been intentionally modified to remove hostnames and internal system identifiers.

---

## Security Considerations

- No use of `shell=True`
- Strict validation of log names
- Controlled limits on time range and event count
- Output files are not overwritten unless explicitly allowed
- Event Message field is excluded by default due to potential sensitivity

---

## Requirements

- Windows
- Python 3.10 or newer
- PowerShell (Windows PowerShell or PowerShell Core)

---

## Use Cases

- SOC alert investigation support
- Incident response evidence collection
- Troubleshooting system and application issues
- Supplemental log export alongside SIEM tools

## Project Structure

```
winlog-exporter/
├── winlog_exporter.py
├── README.md
├── .gitignore
└── examples/
    └── system_warnings_sample.csv
```
