"""Deterministic renderers. All untrusted text is sanitised before display."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence

from . import safety
from .rules import Finding, REGISTRY
from . import __version__

RESULT_SCHEMA_VERSION = "groundcheck-result/v1"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/groundcheck/groundcheck"

_LEVEL_TO_SARIF = {"error": "error", "warning": "warning", "note": "note"}
_DISCLAIMER = "A clean report lists what was checked. It does not say a command is safe to run."
_TEXT_LIMIT = 20000


def make_result(
    findings: Sequence[Finding],
    coverage: Dict[str, Any],
    certificate: Optional[Dict[str, Any]] = None,
    verdict: Optional[Dict[str, Any]] = None,
    source: str = "stdin",
) -> dict:
    return {
        "schema": RESULT_SCHEMA_VERSION,
        "tool": {"name": "groundcheck", "version": __version__},
        "source": safety.safe_relative_uri(source),
        "coverage": dict(coverage),
        "findings": [f.to_dict() for f in findings],
        "verdict": dict(verdict) if verdict else None,
        "certificate_fingerprint": certificate.get("fingerprint") if certificate else None,
    }


def _bounded_text(lines: List[str]) -> str:
    """Keep the safety disclaimer even when a report hits the output ceiling."""
    tail = safety.sanitize_display(_DISCLAIMER, 2000)
    kept: List[str] = []
    used = len(tail) + 1
    for line in lines[:-1]:
        clean = safety.sanitize_display(line, 2000)
        if used + len(clean) + 1 > _TEXT_LIMIT:
            kept.append("... output truncated ...")
            break
        kept.append(clean)
        used += len(clean) + 1
    kept.append(tail)
    return "\n".join(kept) + "\n"


def render_text(result: dict) -> str:
    cov = result["coverage"]
    lines: List[str] = []
    lines.append("groundcheck %s  source=%s" % (__version__, result["source"]))
    lines.append("commands=%s  evidence=%s  unverifiable=%s  rejected=%s" % (
        cov.get("commands", 0), cov.get("evidence_available", 0),
        cov.get("unverifiable", 0), cov.get("rejected", 0)))
    if cov.get("probe_disabled"):
        lines.append("probe disabled: local capabilities were not inspected")
    findings = result["findings"]
    if not findings:
        lines.append("no findings in the checks that ran; %s command(s) lack evidence" % cov.get("unverifiable", 0))
    for item in findings:
        lines.append("[%s] %s line %s  %s  %s" % (
            item["level"], item["rule_id"], item["line_no"], item["command"], item["message"]))
    verdict = result.get("verdict")
    if verdict:
        lines.append("verdict=%s  differences=%s" % (verdict.get("verdict"), len(verdict.get("differences", []))))
        for diff in verdict.get("differences", [])[:20]:
            lines.append("  %s %s: %s -> %s" % (diff.get("command"), diff.get("kind"), diff.get("before"), diff.get("after")))
    lines.append(_DISCLAIMER)
    return _bounded_text(lines)


def render_json(result: dict) -> str:
    return safety.canonical_json(result) + "\n"


def render_sarif(result: dict) -> str:
    rules = REGISTRY.metadata()
    index = {rule["id"]: i for i, rule in enumerate(rules)}
    results: List[dict] = []
    uri = result["source"]
    for item in result["findings"]:
        rule_id = item["rule_id"]
        if rule_id not in index:
            continue
        results.append({
            "ruleId": rule_id,
            "ruleIndex": index[rule_id],
            "level": _LEVEL_TO_SARIF.get(item["level"], "note"),
            "message": {"text": item["message"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": max(1, int(item["line_no"]))},
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": safety.sha256_text(
                    "%s|%s|%s|%s" % (rule_id, uri, item["line_no"], item["message"])
                )[:16]
            },
        })
    verdict = result.get("verdict")
    if verdict and "GC009" in index:
        name = str(verdict.get("verdict", ""))
        level = "error" if name == "incompatible" else ("warning" if name == "missing_evidence" else "note")
        message = "certificate verdict: %s; %d differences" % (name, len(verdict.get("differences", [])))
        results.append({
            "ruleId": "GC009",
            "ruleIndex": index["GC009"],
            "level": level,
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": safety.sha256_text("GC009|%s|%s" % (uri, message))[:16]
            },
        })
    log = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "groundcheck",
                "version": __version__,
                "informationUri": INFORMATION_URI,
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(log, sort_keys=True, ensure_ascii=True, indent=2) + "\n"


def render(result: dict, fmt: str) -> str:
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    return render_text(result)


def exit_code(findings: Sequence[Finding], strict: bool = False) -> int:
    for item in findings:
        if item.level in ("error", "warning"):
            return 1
    if strict and findings:
        return 1
    return 0
