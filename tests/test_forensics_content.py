"""Checks of the forensics team's content in forensics/ (the only test that loads it).

Infrastructure tests use the frozen copy in tests/content/. If this file fails, the problem is in
forensics/: the message names the file and what is wrong.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterator
from pathlib import Path

import pytest

from app.tools import content, hooks
from app.tools.content import Plugin, expected_module
from app.tools.guide import check_guide
from app.tools.volatility.runner import VolatilityRunner, catalog_problems
from tests.conftest import TEST_CONTENT_ROOT

FORENSICS = Path(__file__).resolve().parents[1] / "forensics"


@pytest.fixture(scope="module")
def loaded() -> Iterator[content.Content]:
    try:
        yield content.use_root("forensics")
    finally:
        content.use_root(TEST_CONTENT_ROOT)


def test_every_plugin_file_loads(loaded: content.Content) -> None:
    assert loaded.problems == {}
    assert loaded.plugins, "no plugins found in forensics/plugins/"


def test_catalog_entries_are_valid(loaded: content.Content) -> None:
    assert catalog_problems(loaded.plugins) == {}


def test_guide_is_valid(loaded: content.Content) -> None:
    _, problems = check_guide(VolatilityRunner())
    assert [str(p) for p in problems] == []


def test_hooks_load(loaded: content.Content) -> None:
    assert hooks.load_errors() == {}


def test_files_are_named_after_their_plugin(loaded: content.Content) -> None:
    wrong = {
        name: f"forensics/plugins/{module.replace('.', '/')}.py should be "
        f"forensics/plugins/{expected_module(name).replace('.', '/')}.py"
        for name, module in loaded.modules.items()
        if module != expected_module(name)
    }
    assert wrong == {}


def test_template_is_valid(loaded: content.Content) -> None:
    """forensics/plugins/_template.py must stay a working example (it is never loaded)."""
    module = importlib.import_module("forensics.plugins._template")
    try:
        assert isinstance(module.PLUGIN, Plugin)
        assert catalog_problems([module.PLUGIN.spec]) == {}
        assert module.PLUGIN.baseline_entries() and list(module.PLUGIN.next)
    finally:
        hooks.unregister("_template.flag_interesting_rows")


def test_no_stray_files() -> None:
    """Every .py file in forensics/plugins/ is in an OS folder (or starts with "_")."""
    stray = [
        str(p.relative_to(FORENSICS))
        for p in (FORENSICS / "plugins").glob("*.py")
        if not p.name.startswith("_")
    ]
    assert stray == []


# --- prompts, citations, fixtures, eval cases ----------------------------------------------


def test_content_report_has_no_errors(loaded: content.Content) -> None:
    """Everything `python -m forensics check` checks: prompts, citation settings, fixtures
    (parse; compare_keys / ai_context columns exist), eval cases, file names, guide, hooks."""
    from app.tools.content_report import build_report

    assert build_report().errors == []


def test_eval_cases_load() -> None:
    from evals.cases import CASES_DIR, load_cases

    assert CASES_DIR == FORENSICS / "evals" / "cases"
    assert load_cases(cases_dir=CASES_DIR), "no eval cases in forensics/evals/cases/"


# ------------------------------------------------------------------ hooks on real captured output
# The fixtures are real output from the 13Cubed Windows 11 image (see forensics/fixtures/README.md).
# It has one process hidden from pslist (svchost.exe PID 2192) and a reused parent PID that
# makes wininit.exe look like a child of svchost.exe. The hooks must find the first and ignore
# the second.

FIXTURES = FORENSICS / "fixtures" / "windows"


def _fixture_run(session, evidence, plugin: str, fixture: str):  # noqa: ANN001, ANN202
    from app.models import ResultRow, Run, RunStatus

    rows = list(VolatilityRunner(offline=True).parse_output(FIXTURES / fixture))
    run = Run(
        evidence_id=evidence.id,
        plugin=plugin,
        args={},
        status=RunStatus.SUCCEEDED,
        row_count=len(rows),
    )
    session.add(run)
    session.flush()
    session.add_all(
        ResultRow(run_id=run.id, row_idx=i, depth=r.depth, parent_idx=r.parent_idx, data=r.data)
        for i, r in enumerate(rows)
    )
    session.commit()
    return run


def _flags(session, run) -> dict[int, list[str]]:  # noqa: ANN001
    from sqlalchemy import select

    from app.models import ResultRow

    out = {}
    for pid, anns in session.execute(
        select(ResultRow.data["PID"], ResultRow.annotations).where(ResultRow.run_id == run.id)
    ):
        if anns:
            out.setdefault(pid, []).extend(a["tag"] for a in anns)
    return out


@pytest.fixture
def real_hooks(loaded: content.Content) -> Iterator[None]:
    hooks.load_hooks()
    saved = dict(hooks._registry)
    yield
    hooks._registry.clear()
    hooks._registry.update(saved)


def test_pslist_hooks_quiet_on_clean_process_list(real_hooks, session) -> None:  # noqa: ANN001
    from app.services import evidence as evidence_service

    (ev,) = evidence_service.scan_evidence(session)
    run = _fixture_run(session, ev, "windows.pslist.PsList", "pslist.jsonl")
    results = hooks.run_hooks(session, run.id)
    assert {r["status"] for r in results} == {"ok"}
    assert _flags(session, run) == {}  # incl. wininit.exe whose parent PID was reused


def test_psscan_hook_finds_hidden_process(real_hooks, session) -> None:  # noqa: ANN001
    from app.services import evidence as evidence_service

    (ev,) = evidence_service.scan_evidence(session)
    _fixture_run(session, ev, "windows.pslist.PsList", "pslist.jsonl")
    run = _fixture_run(session, ev, "windows.psscan.PsScan", "psscan.jsonl")
    results = hooks.run_hooks(session, run.id)
    assert {r["status"] for r in results} == {"ok"}

    flags = _flags(session, run)
    hidden = [pid for pid, tags in flags.items() if "hidden-process" in tags]
    assert hidden == [2192]
    assert 2044 not in flags  # junk from before the boot (0 threads), not hidden
    session.refresh(run)
    assert any("hidden from pslist" in f["title"] for f in run.findings)


def test_malfind_hook_labels_defender_as_noise(real_hooks, session) -> None:  # noqa: ANN001
    from app.services import evidence as evidence_service

    (ev,) = evidence_service.scan_evidence(session)
    run = _fixture_run(session, ev, "windows.malware.malfind.Malfind", "malware_malfind.jsonl")
    results = hooks.run_hooks(session, run.id)
    assert {r["status"] for r in results} == {"ok"}

    flags = _flags(session, run)
    assert set(flags) == {3088, 1300}  # MsMpEng.exe (Defender) and OneDrive.exe
    assert "injected-code" not in flags[3088] + flags[1300]
    assert "expected-jit" in flags[3088]
    assert flags[1300] == ["empty-region"]


def test_cmdline_hook_flags_desktop_files(real_hooks, session) -> None:  # noqa: ANN001
    from app.services import evidence as evidence_service

    (ev,) = evidence_service.scan_evidence(session)
    run = _fixture_run(session, ev, "windows.cmdline.CmdLine", "cmdline.jsonl")
    results = hooks.run_hooks(session, run.id)
    assert {r["status"] for r in results} == {"ok"}

    flags = _flags(session, run)
    assert flags == {
        8860: ["ransom-hint"],  # Notepad.exe with encryption_log.txt open
        2164: ["runs-from-user-folder"],  # DumpIt.exe on the Desktop
    }


def test_netstat_hook_quiet_on_normal_ports(real_hooks, session) -> None:  # noqa: ANN001
    from app.services import evidence as evidence_service

    (ev,) = evidence_service.scan_evidence(session)
    run = _fixture_run(session, ev, "windows.netstat.NetStat", "netstat.jsonl")
    results = hooks.run_hooks(session, run.id)
    assert {r["status"] for r in results} == {"ok"}
    assert _flags(session, run) == {}
