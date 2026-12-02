"""windows.netscan.NetScan: network connections and listening sockets.

Checked against volatility3 2.28.2: no plugin options.
Returned 0 rows on the 13Cubed Windows 11 24H2 image, where windows.netstat.NetStat worked.
"""

from forensics.sdk import Baseline, Next, Plugin

PLUGIN = Plugin(
    name="windows.netscan.NetScan",
    description="Scan for TCP connections, TCP listeners, and UDP endpoints.",
    compare_keys=["Proto", "LocalAddr", "LocalPort", "ForeignAddr", "ForeignPort", "Owner"],
    # EXAMPLE guide steps - TODO(forensics): replace with the team's workflow.
    baseline=Baseline(40, "Network connections and listening ports."),
    next=[
        Next(
            "windows.pstree.PsTree",
            "Connections were found: map their owner processes in the tree.",
            when="has_rows",
        ),
        Next(
            "windows.netstat.NetStat",
            "netscan can come back empty on newer Windows 11: try netstat too.",
            priority=5,
        ),
    ],
)
