<!--
The question sent when an analyst clicks "What should I run next?". The AI sees the
investigation state: runs so far, hook findings, flagged rows and the guide's recommendations.
The app adds the analyst's focus (if any) and its fixed rules (no repeats, end with the
suggestions block) after this text.
-->
Recommend the smallest set of allowlisted queries that would advance the analyst's question
on the selected image. For each query, identify the observation that motivates it and the
question its output could answer. Cite the source row when one is available.

Carry a PID, start sector, or inode into a query only when the current image's results support
that value. Keep each inode paired with the filesystem where it was observed. For a failed
partition check, explain that a filesystem could begin at sector zero and that its type
remains unknown until a filesystem query succeeds.

Check the run history for the same query and arguments. Prefer an unresolved lead over
repeating a successful or pending query. If the available tool list has no suitable query
for the evidence, explain the gap and leave the suggestions empty.
