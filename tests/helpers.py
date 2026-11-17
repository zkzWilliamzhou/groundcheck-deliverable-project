"""Shared CLI test helpers."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_cli(args, stdin=b"", timeout=30):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PYTHONHASHSEED"] = "0"
    return subprocess.run(
        [sys.executable, "-m", "groundcheck"] + list(args),
        cwd=str(ROOT),
        env=env,
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
