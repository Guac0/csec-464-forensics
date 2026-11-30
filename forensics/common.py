"""Pieces shared by several plugin files. Import them with:

from forensics.common import PID_FILTER
"""

from datetime import datetime

from forensics.sdk import Arg

# The --pid option many Windows plugins have (volatility3 2.28.2: a list of numbers).
# Analysts type one or more PIDs separated by spaces or commas.
PID_FILTER = Arg(
    name="pid",
    flag="--pid",
    type="int_list",
    help="Only include these process IDs",
)


# ---------------------------------------------------------------------------------------------
# Parent/child checks, used by the pslist and pstree hooks.
#
# Things learned from real output (13Cubed Windows 11 24H2 image, volatility3 2.28.2):
# - ImageFileName is cut to 14 characters ("RuntimeBroker." not "RuntimeBroker.exe"), so names
#   are compared on their first 14 characters.
# - PIDs get reused. wininit.exe's parent PID 548 belonged to an smss.exe that had exited, and
#   by the time of the capture PID 548 was a svchost.exe that started 2 seconds AFTER wininit.
#   A parent that started after its child can't be the real parent, so it is skipped.
# - pstree can't place processes that end up in a loop because of that reuse and leaves them
#   out (127 of 160 processes on that image), so the parent check also runs on pslist.

NAME_LEN = 14

# Core Windows processes and the parent they should always have (SANS "Hunt Evil" poster).
# Only checked when the parent is still running. smss.exe normally exits after starting
# wininit/csrss/winlogon, so those have no parent in a healthy image and aren't listed.
EXPECTED_PARENT = {
    "smss.exe": {"system", "smss.exe"},  # the first smss starts a copy per session
    "services.exe": {"wininit.exe"},
    "lsass.exe": {"wininit.exe"},
    "lsaiso.exe": {"wininit.exe"},
    "svchost.exe": {"services.exe"},
    "spoolsv.exe": {"services.exe"},
    "taskhostw.exe": {"svchost.exe"},
    "runtimebroker.exe": {"svchost.exe"},
}

# Office apps and browsers almost never need to start a shell or script host.
# When they do it's usually a malicious document or an exploit.
DOC_APPS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "msaccess.exe",
    "acrord32.exe",
    "acrobat.exe",
    "chrome.exe",
    "firefox.exe",
    "msedge.exe",
    "iexplore.exe",
}
SHELLS = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
}


def short_name(name) -> str:
    """Lowercase process name cut to the length volatility shows."""
    return str(name or "").lower()[:NAME_LEN]


def _started(row):
    try:
        return datetime.fromisoformat(row.data["CreateTime"])
    except (KeyError, TypeError, ValueError):
        return None


def check_parents(ctx) -> None:
    """Flag system processes with the wrong parent, and shells started by Office/browsers."""
    rows = list(ctx.rows())
    by_pid = {row.data.get("PID"): row for row in rows}
    expected = {short_name(k): {short_name(p) for p in v} for k, v in EXPECTED_PARENT.items()}
    doc_apps = {short_name(n) for n in DOC_APPS}
    shells = {short_name(n) for n in SHELLS}

    wrong_parent = []
    doc_shell = []
    for row in rows:
        parent_row = by_pid.get(row.data.get("PPID"))
        if parent_row is None or parent_row is row:
            continue  # parent already exited, nothing to compare against
        child_time, parent_time = _started(row), _started(parent_row)
        if child_time and parent_time and parent_time > child_time:
            continue  # PID was reused, this isn't the real parent

        name = short_name(row.data.get("ImageFileName"))
        parent = short_name(parent_row.data.get("ImageFileName"))
        if name in expected and parent not in expected[name]:
            ctx.annotate(
                row.row_idx,
                "suspicious-parent",
                severity="medium",
                note=f"{name} started by {parent}, expected {' or '.join(sorted(expected[name]))}",
            )
            wrong_parent.append(row.row_idx)
        if name in shells and parent in doc_apps:
            ctx.annotate(
                row.row_idx,
                "suspicious-parent",
                severity="high",
                note=f"{parent} started {name} (common for malicious documents)",
            )
            doc_shell.append(row.row_idx)

    if wrong_parent:
        ctx.add_finding(
            f"{len(wrong_parent)} system process(es) with the wrong parent",
            detail="Malware often names itself after a Windows process but can't fake the parent.",
            severity="medium",
            rows=wrong_parent,
        )
    if doc_shell:
        ctx.add_finding(
            f"{len(doc_shell)} shell(s) started by an Office app or browser",
            detail="Check the command line of these processes and what they connected to.",
            severity="high",
            rows=doc_shell,
        )
