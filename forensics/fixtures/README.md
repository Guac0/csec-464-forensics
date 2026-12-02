# Captured volatility output

One file per plugin, named like the plugin file: the output of `windows.pslist.PsList` goes in
`windows/pslist.jsonl` (next to `plugins/windows/pslist.py`). The checks in
`tests/test_forensics_content.py` parse every file here and fail if a plugin's `compare_keys`
or `ai_context` columns don't appear in its output. Evaluation cases (`../evals/cases/`) load
these files as run output.

To capture one, run this on a test image that holds no real case data:

```bash
docker compose run --rm app vol -q -r jsonl -f /evidence/<image> windows.pslist.PsList \
    > forensics/fixtures/windows/pslist.jsonl
```

Then add a line below with the volatility version and where the image came from.

| File | Source | volatility3 |
|---|---|---|
| `windows/pslist.jsonl` | 13Cubed Windows memory challenge (`memory.dmp` from https://cdn.13cubed.com/downloads/windows_challenge.zip, SHA-256 `ed03fdeb9add7d56868777d31608c0be471f492a8dd63f22d48172b90e375543`). Windows 11 24H2 (build 26100), x64, captured 2025-03-07 with DumpIt. 160 processes. | 2.28.2 |
| `windows/psscan.jsonl` | Same 13Cubed image. Has svchost.exe PID 2192 running but hidden from pslist (the test in `tests/test_forensics_content.py` relies on it). | 2.28.2 |
| `windows/psxview.jsonl` | Same 13Cubed image. PID 2192: pslist False, psscan/thrdscan/csrss True. | 2.28.2 |
| `windows/info.jsonl` | Same 13Cubed image. Local symbol path in the `Symbols` row shortened to `symbols/...`. | 2.28.2 |
| `windows/pstree.jsonl` | SYNTHETIC example, hand-written to mirror the format. TODO(forensics): replace with real output. | — |
| `windows/cmdline.jsonl` | Same 13Cubed image. Notepad.exe has `encryption_log.txt` open from the Desktop, and DumpIt.exe ran from the Desktop. | 2.28.2 |
| `windows/malware_malfind.jsonl` | Same 13Cubed image. 16 hits, all noise: 15 in MsMpEng.exe (Defender), 1 almost-empty block in OneDrive.exe. | 2.28.2 |
| `windows/netstat.jsonl` | Same 13Cubed image. 52 entries, listening ports only. (netscan returned nothing on this image.) | 2.28.2 |
