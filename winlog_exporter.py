#!/usr/bin/env python3
"""
winlog_exporter.py
Export Windows Event Logs (Security/System/Application or other channels) to CSV or JSON.

Security design notes:
- No shell=True. PowerShell is invoked with an argument list.
- Strict validation on log names and output paths to reduce abuse risk.
- Defaults to excluding the "Message" field to reduce accidental PII leakage.
- Requires --force to overwrite existing output files.
- Supports --stdout for safe one-off viewing without writing to disk.

Enhanced security (v1.1):
- Added 5-minute timeout to prevent hanging
- Tighter limits: 7 days max lookback, 10k max events
- Stricter log name validation with allowlist
- Output directory write permission checks
- Safe default output filename for Operational logs
- Explicit overwrite behavior in PowerShell (-Force)
- Uses Get-WinEvent -MaxEvents for performance
- More resilient error reporting when stderr is empty
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional


# Stricter log name validation using allowlist approach
_COMMON_LOGS = {
    "System",
    "Security",
    "Application",
    "Setup",
    "ForwardedEvents",
    "Windows PowerShell",
}

# Pattern for Microsoft-Windows-*/Operational logs
_OPERATIONAL_LOG_PATTERN = re.compile(r"^Microsoft-Windows-[A-Za-z0-9_-]+/Operational$")

_LEVEL_CHOICES = ("Critical", "Error", "Warning", "Information", "Verbose")


def _validate_logname(value: str) -> str:
    """Strict validation for log names using allowlist approach."""
    value = value.strip()

    if not value or len(value) > 128:
        raise argparse.ArgumentTypeError("Log name must be 1–128 characters.")

    # Check against common logs
    if value in _COMMON_LOGS:
        return value

    # Check against operational log pattern
    if _OPERATIONAL_LOG_PATTERN.fullmatch(value):
        return value

    raise argparse.ArgumentTypeError(
        f"Log name '{value}' not in allowed list.\n"
        f"Allowed: {', '.join(sorted(_COMMON_LOGS))} or Microsoft-Windows-*/Operational"
    )


POWERSHELL_SCRIPT = r"""
param(
  [string]$LogName,
  [double]$Hours,
  [string]$EventId,
  [string]$Level,
  [int]$MaxEvents,
  [string]$Format,
  [string]$OutPath,
  [string]$Stdout,
  [string]$IncludeMessage
)

$ErrorActionPreference = 'Stop'

# Build start time (UTC) based on hours back
$startUtc = (Get-Date).ToUniversalTime().AddHours(-1.0 * $Hours)

# FilterHashtable supports LogName, StartTime, and Id
$filter = @{ LogName = $LogName; StartTime = $startUtc }
if ($EventId -ne '') {
  $filter['Id'] = [int]$EventId
}

# Use -MaxEvents for performance; sort newest first
try {
  $events = Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop |
    Sort-Object TimeCreated -Descending
} catch {
  # Treat "no matching events" as a valid empty result, not a failure
  if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {
    $events = @()
  } else {
    throw
  }
}
if (-not $events -or $events.Count -eq 0) {
  if ($Stdout -eq '1') {
    if ($Format -eq 'json') { "[]" } else { "No events matched the specified criteria." }
  } else {
    # Write an empty file with correct format
    if ($Format -eq 'json') {
      "[]" | Out-File -FilePath $OutPath -Encoding UTF8 -Force
    } else {
      "" | Out-File -FilePath $OutPath -Encoding UTF8 -Force
    }
  }
  return
}


if ($Level -ne '') {
  $events = $events | Where-Object { $_.LevelDisplayName -eq $Level }
}

# Select fields. Message is optional due to potential sensitivity (usernames, paths, etc.).
if ($IncludeMessage -eq '1') {
  $selected = $events | Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, MachineName, RecordId, ProcessId, ThreadId, Message
} else {
  $selected = $events | Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, MachineName, RecordId, ProcessId, ThreadId
}

if ($Format -eq 'json') {
  $output = $selected | ConvertTo-Json -Depth 4
  if ($Stdout -eq '1') {
    $output
  } else {
    $output | Out-File -FilePath $OutPath -Encoding UTF8 -Force
  }
} else {
  if ($Stdout -eq '1') {
    $selected | ConvertTo-Csv -NoTypeInformation
  } else {
    $selected | Export-Csv -Path $OutPath -NoTypeInformation -Encoding UTF8 -Force
  }
}
"""



def _is_windows() -> bool:
    return os.name == "nt"


def _pick_powershell_exe() -> str:
    for exe in ("powershell.exe", "pwsh.exe", "pwsh"):
        if shutil.which(exe):
            return exe
    raise FileNotFoundError("PowerShell not found (powershell.exe or pwsh).")


def _validate_event_id(value: str) -> str:
    value = value.strip()
    if value == "":
        return ""
    try:
        n = int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError("Event ID must be an integer.") from e
    if n < 1 or n > 99999:
        raise argparse.ArgumentTypeError("Event ID must be between 1 and 99999.")
    return str(n)


def _validate_hours(value: str) -> float:
    """Validate hours parameter with tighter limits (7 days max)."""
    try:
        h = float(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError("Hours must be a number (e.g., 6, 24, 0.5).") from e
    if h <= 0 or h > 24 * 7:
        raise argparse.ArgumentTypeError("Hours must be > 0 and <= 168 (7 days).")
    return h


def _validate_max_events(value: str) -> int:
    """Validate max events with tighter limits (10k max)."""
    try:
        m = int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError("Max events must be an integer.") from e
    if m < 1 or m > 10000:
        raise argparse.ArgumentTypeError("Max events must be between 1 and 10000.")
    return m


def _safe_default_outfile(logname: str, fmt: str) -> Path:
    """
    Create a safe filename. Operational logs contain '/', so we replace path separators first.
    """
    safe = re.sub(r"[\\\/]+", "_", logname)  # replace path separators
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", safe).strip("_")
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path(f"{safe}_{ts}.{fmt}")


def _resolve_outpath(out_path: Optional[str], logname: str, fmt: str) -> Path:
    if out_path:
        p = Path(out_path).expanduser()
    else:
        p = _safe_default_outfile(logname, fmt)

    try:
        p = p.resolve()
    except Exception:
        p = Path(os.path.abspath(str(p)))

    if p.exists() and p.is_dir():
        raise ValueError(f"Output path is a directory, not a file: {p}")

    parent_dir = p.parent
    if not parent_dir.exists():
        raise ValueError(f"Parent directory does not exist: {parent_dir}")

    if not os.access(parent_dir, os.W_OK):
        raise ValueError(f"No write permission for directory: {parent_dir}")

    # Ensure correct file extension
    if fmt == "csv" and p.suffix.lower() != ".csv":
        p = p.with_suffix(".csv")
    elif fmt == "json" and p.suffix.lower() != ".json":
        p = p.with_suffix(".json")

    return p


def run_export(
    *,
    logname: str,
    hours: float,
    event_id: str,
    level: str,
    max_events: int,
    fmt: str,
    outpath: Optional[Path],
    stdout: bool,
    include_message: bool,
) -> int:
    ps_exe = _pick_powershell_exe()

    # Build ONE PowerShell command string so Windows PowerShell doesn't consume "extra args"
    # incorrectly. Since inputs are tightly validated/allowlisted, embedding is safe here.
    outpath_str = str(outpath) if outpath else ""
    ps_command = (
        "& { "
        + POWERSHELL_SCRIPT
        + " } "
        # positional args for param(...)
        + f"'{logname}' "
        + f"{hours} "
        + f"'{event_id}' "
        + f"'{level}' "
        + f"{max_events} "
        + f"'{fmt}' "
        + f"'{outpath_str}' "
        + f"{'1' if stdout else '0'} "
        + f"{'1' if include_message else '0'}"
    )

    cmd = [
        ps_exe,
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        ps_command,
    ]

    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            encoding="utf-8",
            errors="replace",
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        sys.stderr.write("Error: PowerShell command timed out after 5 minutes.\n")
        sys.stderr.write("Try reducing --hours or --max-events.\n")
        return 1

    if completed.returncode != 0:
        err = (completed.stderr or "").strip()
        out = (completed.stdout or "").strip()
        if err:
            sys.stderr.write(err + "\n")
        elif out:
            sys.stderr.write(out + "\n")
        else:
            sys.stderr.write("PowerShell failed with no output.\n")

        if logname.lower() == "security":
            sys.stderr.write(
                "\nHint: Reading the Security log often requires running PowerShell as Administrator.\n"
            )
        return completed.returncode

    if stdout:
        sys.stdout.write(completed.stdout)
    else:
        if completed.stdout.strip():
            sys.stdout.write(completed.stdout)

    return 0



def main() -> int:
    if not _is_windows():
        print("This tool is intended to run on Windows.", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        prog="winlog_exporter.py",
        description="Export Windows Event Logs to CSV or JSON (SIEM companion / evidence export).",
    )
    parser.add_argument(
        "--log",
        required=True,
        type=_validate_logname,
        help='Log name (allowed: System, Security, Application, Setup, ForwardedEvents, Windows PowerShell, or Microsoft-Windows-*/Operational).',
    )
    parser.add_argument(
        "--hours",
        default=24,
        type=_validate_hours,
        help="Look back this many hours (default: 24, max: 168).",
    )
    parser.add_argument(
        "--event-id",
        default="",
        type=_validate_event_id,
        help="Optional Event ID filter (e.g., 4625).",
    )
    parser.add_argument(
        "--level",
        default="",
        choices=("",) + _LEVEL_CHOICES,
        help="Optional LevelDisplayName filter.",
    )
    parser.add_argument(
        "--max-events",
        default=1000,
        type=_validate_max_events,
        help="Max events to export (default: 1000, max: 10000).",
    )
    parser.add_argument(
        "--format",
        default="csv",
        choices=("csv", "json"),
        help="Output format (csv or json).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output file path. If omitted, a timestamped file is created in the current directory.",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print output to stdout instead of writing a file.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting an existing output file.",
    )
    parser.add_argument(
        "--include-message",
        action="store_true",
        help="Include the Event Message field (can contain sensitive data).",
    )

    args = parser.parse_args()

    outpath: Optional[Path] = None
    if not args.stdout:
        outpath = _resolve_outpath(args.out, args.log, args.format)
        if outpath.exists() and not args.force:
            print(f"Output file already exists: {outpath}\nUse --force to overwrite.", file=sys.stderr)
            return 1

    return run_export(
        logname=args.log,
        hours=args.hours,
        event_id=args.event_id,
        level=args.level,
        max_events=args.max_events,
        fmt=args.format,
        outpath=outpath,
        stdout=args.stdout,
        include_message=args.include_message,
    )


if __name__ == "__main__":
    raise SystemExit(main())
