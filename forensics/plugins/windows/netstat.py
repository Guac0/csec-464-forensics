"""windows.netstat.NetStat: network connections from the live network tables.

Checked against volatility3 2.28.2: only --include-corrupt, which isn't offered (it shows
garbage on purpose). Columns: Offset, Proto, LocalAddr, LocalPort, ForeignAddr, ForeignPort,
State, PID, Owner, Created.

netscan found nothing on the 13Cubed Win11 24H2 dump but netstat found 52 entries.
"""

from forensics.common import short_name
from forensics.sdk import HookContext, Next, Plugin

PLUGIN = Plugin(
    name="windows.netstat.NetStat",
    description="List TCP/UDP connections and listening ports from the network tables.",
    compare_keys=["Proto", "LocalAddr", "LocalPort", "ForeignAddr", "ForeignPort", "Owner"],
    next=[
        Next(
            "windows.cmdline.CmdLine",
            "A program that shouldn't use the network has a connection: check how it was started.",
            when="tag:unexpected-network",
            priority=20,
        ),
    ],
)

# Programs that shouldn't be making connections on their own. Malware likes to inject into
# these or run through them.
NO_NETWORK = {
    "notepad.exe",
    "calc.exe",
    "mspaint.exe",
    "cmd.exe",
    "powershell.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "winword.exe",
    "excel.exe",
}


@PLUGIN.post_run(version="1")
def flag_unexpected_network(ctx: HookContext) -> None:
    """Flag connections owned by programs that shouldn't be on the network."""
    no_network = {short_name(n) for n in NO_NETWORK}
    flagged = []
    for row in ctx.rows():
        owner = row.data.get("Owner")
        if short_name(owner) in no_network:
            ctx.annotate(
                row.row_idx,
                "unexpected-network",
                severity="high",
                note=f"{owner} has a network connection",
            )
            flagged.append(row.row_idx)

    if flagged:
        ctx.add_finding(
            f"{len(flagged)} connection(s) from programs that shouldn't use the network",
            detail="Could be injected code or a script talking to a C2 server. Check ForeignAddr.",
            severity="high",
            rows=flagged,
        )
