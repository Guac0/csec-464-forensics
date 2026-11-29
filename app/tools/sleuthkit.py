"""Read-only partition and filesystem listings for raw disk images."""

import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from app.tools.base import (
    ArgSpec,
    ArgValidationError,
    ParsedRow,
    PluginSpec,
    ToolRequest,
    ToolRunner,
)


class SleuthKitRunner(ToolRunner):
    name = "sleuthkit"

    @contextmanager
    def isolated_input(self, evidence: Path, run_dir: Path) -> Iterator[Path]:
        # Raw image autodetection can append neighboring segments, even with "-i raw".
        with TemporaryDirectory(prefix="tsk-input-", dir=run_dir) as directory:
            image = Path(directory) / "image.raw"
            try:
                image.symlink_to(evidence.resolve(strict=True))
            except OSError:
                # Windows installations may allow hard links but not symlinks.
                try:
                    image.hardlink_to(evidence)
                except OSError as exc:
                    raise ArgValidationError(
                        "Cannot isolate this image. Enable file symlinks or place the run "
                        "directory on the same volume as the evidence for hard-link support."
                    ) from exc
            yield image

    def plugins(self) -> list[PluginSpec]:
        offset = ArgSpec("offset", "-o", "int", "Start sector")
        inode = ArgSpec("inode", "", "int", "Inode number", required=True)
        return [
            PluginSpec("mmls", "List partitions", args=(offset,)),
            PluginSpec("fsstat", "Show filesystem details", args=(offset,)),
            PluginSpec("fls", "List directory entries", args=(offset, ArgSpec("inode", "", "int"))),
            PluginSpec("istat", "Inspect inode metadata", args=(offset, inode)),
            PluginSpec("ffind", "Find paths for an inode", args=(offset, inode)),
        ]

    def validate(self, request: ToolRequest) -> dict[str, Any]:
        spec = self.get_plugin(request.plugin)
        if request.args.keys() - {arg.name for arg in spec.args}:
            raise ArgValidationError(f"unsupported argument for {spec.name}")
        for arg in spec.args:
            if arg.name not in request.args:
                if arg.required:
                    raise ArgValidationError(f"{spec.name} requires an {arg.name} number")
                continue
            value = request.args[arg.name]
            if type(value) is not int or not 0 <= value < 2**63:
                raise ArgValidationError(f"{arg.name} must be a non-negative 63-bit integer")
        return dict(request.args)

    def build_argv(self, evidence_path: Path, request: ToolRequest, output_dir: Path) -> list[str]:
        args = self.validate(request)
        argv = [request.plugin, "-i", "raw"]
        if "offset" in args:
            argv.extend(["-o", str(args["offset"])])
        if request.plugin == "ffind":
            argv.append("-a")
        argv.append(str(evidence_path.absolute()))
        if "inode" in args:
            argv.append(str(args["inode"]))
        return argv

    def version(self) -> str | None:
        try:
            argv = ["mmls", "-V"]
            return subprocess.check_output(argv, text=True, timeout=5).strip()
        except (OSError, subprocess.SubprocessError):
            return None

    def parse_output(self, stdout_path: Path) -> Iterator[ParsedRow]:
        with stdout_path.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if line.strip():
                    yield ParsedRow({"Text": line.rstrip("\r\n")})
