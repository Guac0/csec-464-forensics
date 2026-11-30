"""windows.psscan.PsScan: process objects found by scanning memory.

Checked against volatility3 2.28.2: same columns as pslist. Options --pid, --dump, --physical;
none offered yet (the hidden-process check needs the full list anyway).

The hidden-process check that compares this with pslist is in hooks/hidden_processes.py.
"""

from forensics.sdk import Baseline, Next, Plugin

PLUGIN = Plugin(
    name="windows.psscan.PsScan",
    description="Scan memory for process objects, including remnants of exited processes.",
    baseline=Baseline(15, "Compare with pslist to find processes hidden from the process list."),
    next=[
        Next(
            "windows.psxview.PsXView",
            "A process looks hidden: check it against every process source to confirm.",
            when="tag:hidden-process",
            priority=30,
        ),
    ],
)
