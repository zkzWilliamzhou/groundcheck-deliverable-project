"""Portable grounding certificates and cross-host comparison.

A certificate records what a host observed. It is not a guarantee that a
command will run elsewhere. See ADR 0002.
"""
from __future__ import annotations

import platform
import unicodedata
from typing import Any, Dict, List, Sequence

from . import safety
from .parser import ParsedCommand, is_valid_command_name
from .probe import Capability
from . import __version__

CERT_SCHEMA_VERSION = "groundcheck-certificate/v1"
VERDICTS = ("identical", "compatible", "missing_evidence", "incompatible")
_ALLOWED_TOP_KEYS = frozenset(
    ("schema", "tool", "host", "snippets", "commands", "capabilities", "coverage", "findings", "fingerprint")
)
_ALLOWED_HOST_KEYS = frozenset(("platform", "machine", "python"))
_ALLOWED_TOOL_KEYS = frozenset(("name", "version"))
_ALLOWED_SNIPPET_KEYS = frozenset(("line_no", "raw"))
_ALLOWED_COMMAND_KEYS = frozenset(("line_no", "raw", "command", "normalized", "flags", "args", "opaque_args"))
_ALLOWED_CAP_KEYS = frozenset(
    ("name", "available", "reason", "resolved_path", "sha256", "version", "flags",
     "subcommands", "help_hash", "timed_out", "truncated")
)
_ALLOWED_FINDING_KEYS = frozenset(("rule_id", "level", "message", "line_no", "command", "evidence"))
_LEVELS = frozenset(("error", "warning", "note"))
_HEX64 = frozenset("0123456789abcdef")
_MAX_CAPABILITIES = 256
_MAX_COVERAGE_KEYS = 32
_MAX_EVIDENCE_KEYS = 32


class CertificateError(Exception):
    pass


def host_facts() -> Dict[str, str]:
    return {
        "platform": platform.system(),
        "machine": platform.machine(),
        "python": platform.python_version(),
    }


def capability_dict(cap: Capability) -> dict:
    return cap.to_dict()


def build_certificate(
    snippets: Sequence[Dict[str, Any]],
    commands: Sequence[ParsedCommand],
    capabilities: Dict[str, Capability],
    coverage: Dict[str, Any],
    findings: Sequence[Dict[str, Any]],
) -> dict:
    cert: Dict[str, Any] = {
        "schema": CERT_SCHEMA_VERSION,
        "tool": {"name": "groundcheck", "version": __version__},
        "host": host_facts(),
        "snippets": [dict(item) for item in snippets],
        "commands": [cmd.to_dict() for cmd in commands],
        "capabilities": {name: capability_dict(cap) for name, cap in sorted(capabilities.items())},
        "coverage": dict(coverage),
        "findings": [dict(item) for item in findings],
    }
    cert["fingerprint"] = fingerprint(cert)
    return cert


def fingerprint(cert: dict) -> str:
    """Hash only the evidence. Findings, host, and the stored fingerprint are excluded."""
    material = {
        "schema": cert.get("schema"),
        "commands": cert.get("commands", []),
        "capabilities": cert.get("capabilities", {}),
        "coverage": cert.get("coverage", {}),
        "snippets": cert.get("snippets", []),
    }
    return safety.sha256_text(safety.canonical_json(material))


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CertificateError(message)


def _check_text(value: Any, label: str, allow_format: bool = False) -> None:
    _require(isinstance(value, str), "%s must be a string" % label)
    _require(len(value) <= safety.MAX_CERTIFICATE_STR, "%s is too long" % label)
    for ch in value:
        code = ord(ch)
        if ch in ("\t", "\n"):
            continue
        _require(code >= 32 and code != 127, "%s contains a C0 control" % label)
        category = unicodedata.category(ch)
        _require(category not in ("Cc", "Cs", "Co", "Cn"), "%s contains a control category" % label)
        if not allow_format:
            _require(category != "Cf", "%s contains a format character" % label)


def _check_str_list(value: Any, label: str, cap: int, allow_format: bool = False) -> None:
    _require(isinstance(value, list), "%s must be a list" % label)
    _require(len(value) <= cap, "%s is too long" % label)
    for item in value:
        _check_text(item, label, allow_format)


def _check_int(value: Any, label: str) -> None:
    _require(isinstance(value, int) and not isinstance(value, bool), "%s must be an integer" % label)


def _check_bool(value: Any, label: str) -> None:
    _require(isinstance(value, bool), "%s must be a bool" % label)


def _check_hex(value: Any, label: str, allow_empty: bool = False) -> None:
    _check_text(value, label)
    if allow_empty and value == "":
        return
    _require(len(value) == 64 and set(value) <= _HEX64, "%s must be a SHA-256 hex digest" % label)


def _check_string_map(value: Any, label: str, allowed_keys: frozenset, cap: int) -> None:
    _require(isinstance(value, dict), "%s must be an object" % label)
    _require(len(value) <= cap, "%s has too many keys" % label)
    for key, item in value.items():
        _check_text(key, label + " key")
        _require(key in allowed_keys, "%s has an unknown key" % label)
        _check_text(item, label + " value")


def _check_coverage_value(value: Any, label: str) -> None:
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        return
    if isinstance(value, str):
        _check_text(value, label)
        return
    if isinstance(value, list):
        _check_str_list(value, label, 64)
        return
    raise CertificateError("%s has an unsupported value type" % label)


def _validate_snippets(value: Any) -> None:
    _require(isinstance(value, list), "snippets must be a list")
    _require(len(value) <= safety.MAX_LINES, "snippets is too long")
    for item in value:
        _require(isinstance(item, dict), "snippet must be an object")
        _require(set(item.keys()) <= _ALLOWED_SNIPPET_KEYS, "snippet has unknown keys")
        _check_int(item.get("line_no"), "snippet line_no")
        _check_text(item.get("raw"), "snippet raw", allow_format=True)


def _validate_commands(value: Any) -> None:
    _require(isinstance(value, list), "commands must be a list")
    _require(len(value) <= safety.MAX_LINES, "commands is too long")
    for item in value:
        _require(isinstance(item, dict), "command must be an object")
        _require(set(item.keys()) <= _ALLOWED_COMMAND_KEYS, "command has unknown keys")
        _check_int(item.get("line_no"), "command line_no")
        _check_text(item.get("raw"), "command raw", allow_format=True)
        _check_text(item.get("command"), "command name")
        _require(is_valid_command_name(str(item.get("command", ""))), "command name is not a plain basename")
        _check_text(item.get("normalized"), "normalized command", allow_format=True)
        _check_str_list(item.get("flags"), "command flags", safety.MAX_TOKENS, allow_format=True)
        _check_str_list(item.get("args"), "command args", safety.MAX_TOKENS, allow_format=True)
        _check_str_list(item.get("opaque_args"), "command opaque_args", safety.MAX_TOKENS, allow_format=True)


def _validate_capabilities(value: Any) -> None:
    _require(isinstance(value, dict), "capabilities must be an object")
    _require(len(value) <= _MAX_CAPABILITIES, "capabilities is too large")
    for name, cap in value.items():
        _check_text(name, "capability name")
        _require(is_valid_command_name(name), "capability name is not a plain basename")
        _require(isinstance(cap, dict), "capability must be an object")
        _require(set(cap.keys()) <= _ALLOWED_CAP_KEYS, "capability has unknown keys")
        _check_text(cap.get("name"), "capability name field")
        _require(str(cap.get("name")) == name, "capability name does not match its key")
        _check_bool(cap.get("available"), "capability available")
        _check_text(cap.get("reason"), "capability reason")
        _check_text(cap.get("resolved_path"), "capability resolved_path")
        _check_text(cap.get("version"), "capability version")
        _check_hex(cap.get("sha256"), "capability sha256", allow_empty=True)
        _check_hex(cap.get("help_hash"), "capability help_hash", allow_empty=True)
        _check_bool(cap.get("timed_out"), "capability timed_out")
        _check_bool(cap.get("truncated"), "capability truncated")
        _check_str_list(cap.get("flags"), "capability flags", 400)
        _check_str_list(cap.get("subcommands"), "capability subcommands", 200)


def _validate_coverage(value: Any) -> None:
    _require(isinstance(value, dict), "coverage must be an object")
    _require(len(value) <= _MAX_COVERAGE_KEYS, "coverage has too many keys")
    for key, item in value.items():
        _check_text(key, "coverage key")
        _require(len(key) <= 64, "coverage key is too long")
        _check_coverage_value(item, "coverage value")


def _validate_findings(value: Any) -> None:
    _require(isinstance(value, list), "findings must be a list")
    _require(len(value) <= safety.MAX_FINDINGS, "findings is too long")
    for item in value:
        _require(isinstance(item, dict), "finding must be an object")
        _require(set(item.keys()) <= _ALLOWED_FINDING_KEYS, "finding has unknown keys")
        _check_text(item.get("rule_id"), "finding rule_id")
        _check_text(item.get("level"), "finding level")
        _require(item.get("level") in _LEVELS, "finding level is unknown")
        _check_text(item.get("message"), "finding message")
        _check_int(item.get("line_no"), "finding line_no")
        _check_text(item.get("command"), "finding command")
        evidence = item.get("evidence")
        _require(isinstance(evidence, dict), "finding evidence must be an object")
        _require(len(evidence) <= _MAX_EVIDENCE_KEYS, "finding evidence has too many keys")
        for key, val in evidence.items():
            _check_text(key, "finding evidence key")
            _check_text(val, "finding evidence value")


def validate_certificate(obj: Any) -> dict:
    """Strict, type-checked validation of untrusted certificate JSON."""
    _require(isinstance(obj, dict), "certificate must be a JSON object")
    _require(set(obj.keys()) <= _ALLOWED_TOP_KEYS, "certificate has unknown top-level keys")
    _require(obj.get("schema") == CERT_SCHEMA_VERSION, "unsupported certificate schema")
    fp = obj.get("fingerprint")
    _require(isinstance(fp, str) and len(fp) == 64 and set(fp) <= _HEX64, "invalid fingerprint")
    _check_string_map(obj.get("host"), "host", _ALLOWED_HOST_KEYS, 8)
    _check_string_map(obj.get("tool"), "tool", _ALLOWED_TOOL_KEYS, 8)
    _validate_snippets(obj.get("snippets"))
    _validate_commands(obj.get("commands"))
    _validate_capabilities(obj.get("capabilities"))
    _validate_coverage(obj.get("coverage"))
    _validate_findings(obj.get("findings"))
    _require(fingerprint(obj) == fp, "fingerprint does not match certificate contents")
    return obj


def verify_certificate(stored: dict, local: dict) -> Dict[str, Any]:
    """Compare two validated certificates. Returns a verdict plus differences."""
    validate_certificate(stored)
    validate_certificate(local)
    if stored["fingerprint"] == local["fingerprint"]:
        return {"verdict": "identical", "differences": [], "checked": len(stored["commands"])}

    stored_caps = stored["capabilities"]
    local_caps = local["capabilities"]
    differences: List[Dict[str, str]] = []
    missing = 0
    if stored.get("coverage") != local.get("coverage"):
        differences.append({
            "command": "*",
            "kind": "coverage-changed",
            "before": safety.sanitize_display(safety.canonical_json(stored["coverage"]), 200),
            "after": safety.sanitize_display(safety.canonical_json(local["coverage"]), 200),
        })
    for name, before in sorted(stored_caps.items()):
        after = local_caps.get(name)
        if after is None:
            differences.append({"command": name, "kind": "capability-absent", "before": "present", "after": "absent"})
            missing += 1
            continue
        if not after.get("available"):
            differences.append({"command": name, "kind": "evidence-missing", "before": "available", "after": after.get("reason", "unavailable")})
            missing += 1
            continue
        if before.get("version") != after.get("version"):
            differences.append({"command": name, "kind": "version-changed", "before": str(before.get("version", "")), "after": str(after.get("version", ""))})
        before_flags = set(before.get("flags", []))
        after_flags = set(after.get("flags", []))
        lost = sorted(before_flags - after_flags)
        gained = sorted(after_flags - before_flags)
        if lost:
            differences.append({"command": name, "kind": "flags-lost", "before": ",".join(lost[:8]), "after": ""})
        if gained:
            differences.append({"command": name, "kind": "flags-gained", "before": "", "after": ",".join(gained[:8])})
    if stored["commands"] != local["commands"]:
        differences.append({"command": "*", "kind": "command-list-changed", "before": str(len(stored["commands"])), "after": str(len(local["commands"]))})

    hard = [d for d in differences if d["kind"] in ("flags-lost", "version-changed", "capability-absent", "command-list-changed")]
    if missing and not hard:
        verdict = "missing_evidence"
    elif hard or missing:
        verdict = "incompatible"
    else:
        verdict = "compatible"
    return {
        "verdict": verdict,
        "differences": differences[: safety.MAX_FINDINGS],
        "checked": len(stored["commands"]),
        "stored_fingerprint": stored["fingerprint"],
        "local_fingerprint": local["fingerprint"],
    }
