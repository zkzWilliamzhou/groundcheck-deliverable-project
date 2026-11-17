#!/usr/bin/env python3
"""Freeze and verify the externally observable CLI contract.

Usage:
  python tools/contract_baseline.py baseline
  python tools/contract_baseline.py verify

The baseline records exit code plus SHA-256 of stdout and stderr. It runs on
Python 3.9 with the standard library only. A refactor may change module names,
control flow, and private helpers. It may not change any of these artifacts.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
FIX = REPO / "tests" / "fixtures"
BASELINE = FIX / "baseline.json"
DEMO_SNIPPET = "tests/fixtures/demo.snippet.txt"
DEMO_CERT = "tests/fixtures/demo.cert.json"
BAD_CERT = "tests/fixtures/bad.cert.json"
CORPUS = "tests/fixtures/corpus.txt"

SCHEMA = "groundcheck-contract-baseline/v1"


def _env():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PYTHONHASHSEED"] = "0"
    return env


def run(argv: List[str], stdin: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "groundcheck"] + argv,
        cwd=str(REPO), env=_env(), input=stdin,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
    )


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fixtures() -> List[Dict[str, object]]:
    corpus = (FIX / "corpus.txt").read_bytes()
    return [
        {"id": "version", "argv": ["--version"], "stdin": b""},
        {"id": "rules-json", "argv": ["rules", "--format", "json", "-o", "-"], "stdin": b""},
        {"id": "doctor-json", "argv": ["doctor", "--format", "json", "-o", "-"], "stdin": b""},
        {"id": "check-text", "argv": ["check", "-", "--no-probe", "--format", "text"], "stdin": corpus},
        {"id": "check-json", "argv": ["check", "-", "--no-probe", "--format", "json"], "stdin": corpus},
        {"id": "check-sarif", "argv": ["check", "-", "--no-probe", "--format", "sarif"], "stdin": corpus},
        {"id": "certify-stdout", "argv": ["certify", "-", "--no-probe", "-o", "-"], "stdin": corpus},
        {"id": "verify-text", "argv": ["verify", DEMO_CERT, "--no-probe", "--format", "text"], "stdin": b""},
        {"id": "verify-json", "argv": ["verify", DEMO_CERT, "--no-probe", "--format", "json"], "stdin": b""},
        {"id": "verify-sarif", "argv": ["verify", DEMO_CERT, "--no-probe", "--format", "sarif"], "stdin": b""},
        {"id": "bad-cert", "argv": ["verify", BAD_CERT, "--format", "json"], "stdin": b""},
        {"id": "usage-error", "argv": ["frobnicate"], "stdin": b""},
    ]


def make_demo_cert() -> None:
    proc = run(["certify", DEMO_SNIPPET, "--no-probe", "-o", DEMO_CERT])
    if proc.returncode != 0:
        raise RuntimeError("could not build demo certificate: " + proc.stderr.decode("utf-8", "replace"))
    if not (FIX / "demo.cert.json").is_file():
        raise RuntimeError("certify did not write " + DEMO_CERT)


def capture() -> Dict[str, object]:
    records = []
    for item in fixtures():
        proc = run(list(item["argv"]), bytes(item["stdin"]))
        records.append({
            "id": item["id"],
            "argv": list(item["argv"]),
            "exit_code": proc.returncode,
            "stdout_sha256": digest(proc.stdout),
            "stderr_sha256": digest(proc.stderr),
            "stdout_len": len(proc.stdout),
            "stderr_len": len(proc.stderr),
        })
    return {"schema": SCHEMA, "records": records}


def cmd_baseline() -> int:
    make_demo_cert()
    data = capture()
    BASELINE.write_text(json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print("baseline written: %d records -> %s" % (len(data["records"]), BASELINE))
    return 0


def cmd_verify() -> int:
    if not BASELINE.is_file():
        print("baseline missing: run baseline first")
        return 1
    expected = json.loads(BASELINE.read_text(encoding="utf-8"))
    actual = capture()
    exp_records = {r["id"]: r for r in expected["records"]}
    for record in actual["records"]:
        before = exp_records.get(record["id"])
        if before is None:
            print("new contract artifact: %s" % record["id"])
            return 1
        for key in ("exit_code", "stdout_sha256", "stderr_sha256", "stdout_len", "stderr_len"):
            if before[key] != record[key]:
                print("contract changed: %s.%s %r -> %r" % (record["id"], key, before[key], record[key]))
                return 1
    if len(exp_records) != len(actual["records"]):
        print("contract artifact count changed")
        return 1
    print("contract unchanged: %d records match" % len(actual["records"]))
    return 0


def main(argv: List[str]) -> int:
    if len(argv) != 1 or argv[0] not in ("baseline", "verify"):
        print("usage: contract_baseline.py baseline|verify")
        return 2
    return cmd_baseline() if argv[0] == "baseline" else cmd_verify()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
