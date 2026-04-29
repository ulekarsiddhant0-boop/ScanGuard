from __future__ import annotations

import shutil
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRATCH_ROOT = ROOT / ".test-scratch"


def make_scratch_dir(prefix: str) -> Path:
    SCRATCH_ROOT.mkdir(exist_ok=True)
    path = SCRATCH_ROOT / f"{prefix}-{uuid.uuid4().hex[:8]}"
    path.mkdir()
    return path


def cleanup_scratch_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
