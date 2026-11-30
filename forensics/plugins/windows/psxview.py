"""windows.psxview.PsXView: each process checked against several sources.

Checked against volatility3 2.28.2: columns Offset(Virtual), Name, PID, pslist, psscan,
thrdscan, csrss, Exit Time. Only option is --physical-offsets (not offered). Volatility marks
this plugin as deprecated but it still runs fine on 2.28.2.

How to read it: a process that's True for psscan/thrdscan/csrss but False for pslist was
unlinked from the process list on purpose (rootkit hiding).
"""

from forensics.sdk import Plugin

PLUGIN = Plugin(
    name="windows.psxview.PsXView",
    description="Cross-check processes across pslist, psscan, threads and csrss to spot hiding.",
)
