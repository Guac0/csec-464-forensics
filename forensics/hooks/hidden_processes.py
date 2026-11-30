"""Hidden process check: compare psscan against pslist.

pslist walks Windows' own list of running processes. psscan searches all of memory for process
structures. Rootkits hide a process by unlinking it from that list (DKOM), so it disappears from
pslist and Task Manager but psscan still finds it. A process that psscan sees as still running
(no exit time, has threads) but pslist doesn't show is a strong lead.

Real example: the 13Cubed Windows 11 image has svchost.exe PID 2192 (parent services.exe)
in psscan with 5 threads and no exit time, missing from pslist. windows.psxview agrees
(pslist False, psscan True, thrdscan True, csrss True).

psscan also finds leftovers like processes that exited normally, and junk from before the last
boot (garbled name, 0 threads). Those aren't flagged as hidden.
"""

from forensics.sdk import HookContext, post_run

PSLIST = "windows.pslist.PsList"


@post_run("windows.psscan.PsScan", version="1")
def flag_hidden_processes(ctx: HookContext) -> None:
    """Flag processes psscan finds running that pslist doesn't list."""
    # Needs a full pslist (no --pid filter), otherwise everything filtered out looks hidden.
    # --dump doesn't change which processes are listed.
    full_runs = [ctx.latest_run(PSLIST, args=a) for a in ({}, {"dump": False}, {"dump": True})]
    full_runs = [r for r in full_runs if r is not None]
    pslist = max(full_runs, key=lambda r: r.id) if full_runs else None
    if pslist is None:
        ctx.queue_follow_up(PSLIST, {}, "Needed to check psscan for hidden processes.")
        return

    # PIDs get reused, so match on PID + start time.
    listed = {(r.data.get("PID"), r.data.get("CreateTime")) for r in ctx.rows(pslist.id)}

    hidden = []
    exited = 0
    for row in ctx.rows():
        d = row.data
        if (d.get("PID"), d.get("CreateTime")) in listed:
            continue
        if d.get("ExitTime"):
            ctx.annotate(row.row_idx, "exited", severity="info", note="exited before the capture")
            exited += 1
        elif (d.get("Threads") or 0) > 0:
            ctx.annotate(
                row.row_idx,
                "hidden-process",
                severity="high",
                note=f"running ({d.get('Threads')} threads) but missing from pslist",
            )
            hidden.append(row.row_idx)

    if hidden:
        ctx.add_finding(
            f"{len(hidden)} running process(es) hidden from pslist",
            detail=(
                "These are still running but were removed from Windows' process list, which is "
                "how rootkits hide processes. Confirm with windows.psxview. pslist-based plugins "
                "(cmdline, dlllist) won't find them by PID."
            ),
            severity="high",
            rows=hidden,
        )
    if exited:
        ctx.add_finding(
            f"{exited} process(es) that exited before the capture",
            detail="Not hidden, just finished. Short-lived processes can still matter (droppers).",
            severity="info",
        )
