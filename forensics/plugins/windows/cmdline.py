"""windows.cmdline.CmdLine: the command line of each process.

Checked against volatility3 2.28.2: --pid is a list of numbers. Columns: PID, Process, Args.
Args is empty for processes whose command line can't be read (System, Registry, some apps).

On the 13Cubed Win11 dump this flags Notepad with encryption_log.txt open from the Desktop, and
DumpIt.exe (what captured the memory) running from the Desktop.
"""

import re

from forensics.common import PID_FILTER
from forensics.sdk import Baseline, HookContext, Next, Plugin

PLUGIN = Plugin(
    name="windows.cmdline.CmdLine",
    description="Show the command line used to start each process.",
    args=[PID_FILTER],
    baseline=Baseline(
        30,
        "Match each readable command line to its PID in the process list. "
        "Check whether the executable path and arguments fit the process and its parent. "
        "Record unreadable command lines as unknown.",
    ),
    next=[
        Next(
            "windows.filescan.FileScan",
            "A file that looks ransomware-related is open: look for other files like it.",
            when="tag:ransom-hint",
            priority=20,
        ),
    ],
)

# Folders normal programs don't run from but downloaded/dropped stuff does.
# Not AppData\Local because OneDrive and Teams run from there.
USER_FOLDERS = re.compile(r"\\(desktop|downloads|temp|users\\public)\\", re.IGNORECASE)

# PowerShell flags used to hide what it runs
SNEAKY_POWERSHELL = re.compile(
    r"\s-(e|enc|encodedcommand|w\s+hidden|windowstyle\s+hidden|nop)\b|downloadstring|iex\b",
    re.IGNORECASE,
)

RANSOM_WORDS = re.compile(r"encrypt|decrypt|ransom|recover_files|how_to_", re.IGNORECASE)


def _split(args: str) -> tuple[str, str]:
    """Split a command line into (program, rest). Handles quoted paths."""
    args = args.strip()
    if args.startswith('"'):
        program, _, rest = args[1:].partition('"')
    else:
        program, _, rest = args.partition(" ")
    return program, rest


@PLUGIN.post_run(version="1")
def flag_command_lines(ctx: HookContext) -> None:
    """Flag programs run from user folders, hidden PowerShell and ransomware looking files."""
    flagged = []
    for row in ctx.rows():
        args = str(row.data.get("Args") or "")
        if not args:
            continue
        program, rest = _split(args)
        tagged = False

        if USER_FOLDERS.search(program):
            ctx.annotate(
                row.row_idx,
                "runs-from-user-folder",
                severity="medium",
                note=f"runs from {program}",
            )
            tagged = True
        if "powershell" in program.lower() and SNEAKY_POWERSHELL.search(rest):
            ctx.annotate(
                row.row_idx, "sneaky-powershell", severity="high", note="hidden/encoded PowerShell"
            )
            tagged = True
        if RANSOM_WORDS.search(rest):
            ctx.annotate(
                row.row_idx,
                "ransom-hint",
                severity="medium",
                note="file name looks ransomware related",
            )
            tagged = True

        if tagged:
            flagged.append(row.row_idx)

    if flagged:
        ctx.add_finding(
            f"{len(flagged)} suspicious command line(s)",
            detail="Programs running from user folders, hidden PowerShell, or files that look "
            "ransomware related. Check who started them in pstree.",
            severity="medium",
            rows=flagged,
        )
