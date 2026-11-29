"""windows.cmdline.CmdLine: the command line of each process.

Checked against volatility3 2.28.2: --pid is a list of numbers.
"""

from forensics.common import PID_FILTER
from forensics.sdk import Baseline, Plugin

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
)
