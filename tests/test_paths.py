from pathlib import Path

import pytest

from scanguard.exceptions import SafetyError
from scanguard.utils.paths import ensure_safe_project_path, resolve_report_output
from tests.helpers import cleanup_scratch_dir, make_scratch_dir


def test_paths_block_path_traversal(monkeypatch: pytest.MonkeyPatch) -> None:
    scratch = make_scratch_dir("paths-block")
    original_cwd = Path.cwd()
    try:
        project_root = scratch / "college-site"
        project_root.mkdir()
        monkeypatch.chdir(project_root)

        with pytest.raises(SafetyError):
            resolve_report_output(project_root, "../outside.md")
    finally:
        monkeypatch.chdir(original_cwd)
        cleanup_scratch_dir(scratch)


def test_paths_allow_safe_project_relative_output(monkeypatch: pytest.MonkeyPatch) -> None:
    scratch = make_scratch_dir("paths-allow")
    original_cwd = Path.cwd()
    try:
        project_root = scratch / "college-site"
        project_root.mkdir()
        monkeypatch.chdir(project_root)

        output = resolve_report_output(project_root, "reports/report.md")

        assert output == project_root / "reports" / "report.md"
        assert ensure_safe_project_path(project_root, output) == output.resolve()
    finally:
        monkeypatch.chdir(original_cwd)
        cleanup_scratch_dir(scratch)
