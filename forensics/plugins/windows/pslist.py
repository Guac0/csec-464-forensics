"""windows.pslist.PsList: processes from the active process list.

Checked against volatility3 2.28.2: --pid is a list of numbers; --dump is an on/off switch
("Extract listed processes"). Dumped files are named in the "File output" column.
--physical is not offered. Columns: PID, PPID, ImageFileName, Offset(V), Threads, Handles,
SessionId, Wow64, CreateTime, ExitTime, File output.
"""

from forensics.common import PID_FILTER, check_parents, short_name
from forensics.sdk import Arg, Baseline, HookContext, Next, Plugin, Preset

PLUGIN = Plugin(
    name="windows.pslist.PsList",
    description="List processes from the active process list.",
    args=[
        PID_FILTER,
        # Writes files: dumped processes are hashed, linked to their row and downloadable.
        Arg(
            name="dump",
            flag="--dump",
            type="bool",
            help="Extract the listed processes to files (can be large; combine with PID)",
            writes_files=True,
        ),
    ],
    presets=[Preset("PID 4 (System)", pid=[4])],
    # EXAMPLE comparison key - TODO(forensics): a better identity is name + path + parent name,
    # which needs pstree/cmdline data joined in.
    compare_keys=["ImageFileName"],
    # EXAMPLE guide steps - TODO(forensics): replace with the team's workflow.
    baseline=Baseline(10, "Which processes were running when memory was captured?"),
    next=[
        Next(
            "windows.pstree.PsTree",
            "Processes were found: check their parent/child relations.",
            when="has_rows",
            priority=10,
        ),
        Next(
            "windows.cmdline.CmdLine",
            "A hook flagged processes: see how they were started.",
            when="has_flags",
            priority=20,
        ),
        Next(
            "windows.pslist.PsList",
            "Dump the System process (PID 4) for offline analysis; files can be large.",
            args={"pid": [4], "dump": True},
        ),
    ],
)


# Processes that only ever run once on a normal system.
SINGLE_INSTANCE = {"wininit.exe", "services.exe", "lsass.exe", "lsaiso.exe"}

# Names malware likes to imitate. Anything one typo away from these gets flagged
# (svch0st.exe, lsas.exe, scvhost.exe, ...).
COMMON_NAMES = {
    "svchost.exe",
    "lsass.exe",
    "services.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "explorer.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "dllhost.exe",
    "conhost.exe",
    "rundll32.exe",
}


def _one_typo_apart(a: str, b: str) -> bool:
    """True if a and b differ by one changed, added or removed letter, or two swapped letters."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        # swapped neighbours, like scvhost vs svchost
        return (
            len(diff) == 2
            and diff[1] == diff[0] + 1
            and a[diff[0]] == b[diff[1]]
            and a[diff[1]] == b[diff[0]]
        )
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1 :] == short for i in range(len(long_)))


@PLUGIN.post_run(version="1")
def flag_bad_parents(ctx: HookContext) -> None:
    """Same parent check as pstree. pslist doesn't drop processes the way pstree can."""
    check_parents(ctx)


@PLUGIN.post_run(version="1")
def flag_fake_names(ctx: HookContext) -> None:
    """Flag lookalike process names and extra copies of processes that should run once."""
    rows = [r for r in ctx.rows() if not r.data.get("ExitTime")]  # still running
    lookalikes = []
    for row in rows:
        name = short_name(row.data.get("ImageFileName"))
        if name in COMMON_NAMES:
            continue
        real = next((c for c in COMMON_NAMES if _one_typo_apart(name, c)), None)
        if real:
            ctx.annotate(row.row_idx, "lookalike-name", severity="high", note=f"looks like {real}")
            lookalikes.append(row.row_idx)

    copies: dict[str, list[int]] = {}
    for row in rows:
        name = short_name(row.data.get("ImageFileName"))
        if name in SINGLE_INSTANCE:
            copies.setdefault(name, []).append(row.row_idx)
    extra = []
    for name, idxs in copies.items():
        if len(idxs) > 1:
            for idx in idxs:
                ctx.annotate(
                    idx,
                    "duplicate-process",
                    severity="medium",
                    note=f"{len(idxs)} copies of {name}",
                )
            extra += idxs

    if lookalikes:
        ctx.add_finding(
            f"{len(lookalikes)} process name(s) that imitate a Windows process",
            detail="Check where these are running from and what started them (pstree, cmdline).",
            severity="high",
            rows=lookalikes,
        )
    if extra:
        ctx.add_finding(
            "More than one copy of a process that should run once",
            detail="One of them is probably fake. Compare their parents and paths in pstree.",
            severity="medium",
            rows=extra,
        )
