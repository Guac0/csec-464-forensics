<!--
The question sent when an analyst clicks "Summarize this run".
{run_id} and {plugin} are replaced with the run's number and plugin name.
-->
Summarize run R{run_id} ({plugin}). State what the command examined and its scope, including
any process filter, partition offset, or directory inode supplied in the context.

Lead with the observation most relevant to the investigation. Cite the result row for each
file, process, connection, or partition you discuss. For a directory listing, distinguish
allocated entries from deleted entries and mention inode reuse when the listing reports it.
For memory output, explain which observed fields make an entry worth investigating. A process
name or a filename alone is insufficient to establish what it did.

If the run failed or returned no rows, report the available diagnostic and what remains
unknown. If only selected rows are visible, keep counts and conclusions within that scope.
Suggest a follow-up only when it would resolve a specific question raised by the output.
