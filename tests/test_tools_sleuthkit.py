import sys
import threading
from pathlib import Path

from app.tools.base import ToolRequest
from app.tools.executor import execute
from app.tools.sleuthkit import SleuthKitRunner


def test_split_siblings_are_invisible_to_launched_command(tmp_path, monkeypatch):
    first = tmp_path / "sample.001"
    first.write_bytes(b"first segment")
    first.with_suffix(".002").write_bytes(b"second segment")
    runner = SleuthKitRunner()
    original = runner.build_argv

    def probe(image, request, output):
        argv = original(image, request, output)
        script = (
            "from pathlib import Path; import sys; p = Path(sys.argv[1]); "
            "assert list(p.parent.iterdir()) == [p]; sys.stdout.buffer.write(p.read_bytes())"
        )
        return [sys.executable, "-c", script, argv[-1]]

    monkeypatch.setattr(runner, "build_argv", probe)
    result = execute(runner, first, ToolRequest("fsstat"), tmp_path / "run", 10, threading.Event())
    assert result.returncode == 0
    assert result.stdout_path.read_bytes() == first.read_bytes()
    assert not Path(result.argv[-1]).parent.exists()
