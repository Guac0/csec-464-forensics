"""windows.pstree.PsTree: processes as a parent/child tree.

Checked against volatility3 2.28.2: columns are PID, PPID, ImageFileName, Offset(V), Threads,
Handles, SessionId, Wow64, CreateTime, ExitTime, Audit, Cmd, Path.

Careful: pstree leaves out processes it can't fit in the tree (see common.py), so it can show
far fewer processes than pslist. The parent check runs on pslist as well for that reason.
"""

from forensics.common import check_parents, short_name
from forensics.sdk import Baseline, HookContext, Next, Plugin

PLUGIN = Plugin(
    name="windows.pstree.PsTree",
    description="Show processes in a tree grouped by parent process.",
    baseline=Baseline(20, "Who started whom: look for unusual parent processes."),
    next=[
        Next(
            "windows.cmdline.CmdLine",
            "A process has an unusual parent: check how it was started.",
            when="tag:suspicious-parent",
            priority=20,
        ),
        Next(
            "windows.netscan.NetScan",
            "A process has an unusual parent: see if anything is talking to the network.",
            when="tag:suspicious-parent",
            priority=15,
        ),
    ],
)


# These should only ever run out of System32.
SYSTEM32_ONLY = {"smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe"}


@PLUGIN.post_run(version="2")
def flag_bad_parents(ctx: HookContext) -> None:
    """Flag system processes with the wrong parent, and shells started by Office/browsers."""
    check_parents(ctx)


@PLUGIN.post_run(version="1")
def flag_bad_paths(ctx: HookContext) -> None:
    """Flag core Windows processes that aren't running from System32."""
    flagged = []
    for row in ctx.rows():
        name = short_name(row.data.get("ImageFileName"))
        path = str(row.data.get("Path") or "").lower()
        if name not in SYSTEM32_ONLY or not path:
            continue  # path can be blank if the page wasn't in memory
        if "\\system32\\" not in path:
            ctx.annotate(
                row.row_idx,
                "wrong-path",
                severity="high",
                note=f"{name} running from {row.data.get('Path')}",
            )
            flagged.append(row.row_idx)

    if flagged:
        ctx.add_finding(
            f"{len(flagged)} Windows process(es) running outside System32",
            detail="A real svchost/lsass/etc. only runs from C:\\Windows\\System32.",
            severity="high",
            rows=flagged,
        )
