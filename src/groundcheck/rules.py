"""Versioned rule registry. Rules read evidence; they never cause effects."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Sequence, Tuple

from . import safety
from .parser import ParsedCommand, ParseRejection
from .probe import Capability

LEVELS = ("error", "warning", "note")

DANGEROUS_COMMANDS = frozenset(
    ("rm", "mkfs", "dd", "shred", "fdisk", "chmod", "chown", "sudo", "su", "eval", "exec")
)
DANGEROUS_FLAGS = frozenset(
    ("--force", "-f", "--recursive", "-r", "-rf", "--delete", "--prune", "--no-preserve-root", "--upload-pack")
)
NETWORK_COMMANDS = frozenset(("curl", "wget", "ssh", "scp", "rsync", "nc", "ncat", "telnet"))
_FLAG_PREFIXES = frozenset("\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe63\uff0d")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    level: str
    message: str
    line_no: int
    command: str
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "level": self.level,
            "message": safety.sanitize_display(self.message, 500),
            "line_no": self.line_no,
            "command": safety.sanitize_display(self.command, 128),
            "evidence": {str(k): safety.sanitize_display(str(v), 200) for k, v in sorted(self.evidence.items())},
        }

    def stable_fingerprint(self) -> str:
        material = (self.rule_id, self.command, str(self.line_no), self.message)
        return safety.sha256_text("|".join(material))[:16]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    title: str
    description: str
    default_level: str
    evaluate: Callable[["AnalysisContext"], List[Finding]]

    def metadata(self) -> dict:
        return {
            "id": self.rule_id,
            "name": self.name,
            "shortDescription": {"text": self.title},
            "fullDescription": {"text": self.description},
            "defaultConfiguration": {"level": self.default_level},
            "helpUri": "https://github.com/groundcheck/groundcheck/blob/main/docs/RULES.md#" + self.rule_id.lower(),
            "properties": {"tags": ["groundcheck", "grounding"]},
        }


@dataclass
class AnalysisContext:
    commands: List[ParsedCommand]
    rejections: List[Tuple[int, str, ParseRejection]]
    capabilities: Dict[str, Capability]
    snippets: List[Dict[str, Any]]
    coverage: Dict[str, Any]
    probe_disabled: bool = False


@dataclass
class AnalysisResult:
    findings: List[Finding]
    coverage: Dict[str, Any]
    commands: List[ParsedCommand]
    capabilities: Dict[str, Capability]
    snippets: List[Dict[str, Any]]


def _mk(rule_id: str, level: str, message: str, line_no: int, command: str, **evidence: Any) -> Finding:
    return Finding(rule_id, level, message, line_no, command, dict(evidence))


def _is_flag_like(token: str) -> bool:
    return bool(token) and (token[0] == "-" or token[0] in _FLAG_PREFIXES)


def _suspicious_tokens(raw: str) -> List[str]:
    """Check command and flag tokens. Leave ordinary argument text alone."""
    traps: List[str] = []
    for index, token in enumerate(raw.split()):
        if index == 0 or _is_flag_like(token):
            traps.extend(safety.suspicious_codepoints(token))
    return traps


def _is_subcommand_context(cmd: ParsedCommand, cap: Capability) -> bool:
    return bool(cmd.args and cap.subcommands and cmd.args[0] in cap.subcommands)


def _gc001(ctx: AnalysisContext) -> List[Finding]:
    out = []
    for cmd in ctx.commands:
        cap = ctx.capabilities.get(cmd.command)
        if cap is None or (not cap.available and cap.reason != "probe-disabled"):
            out.append(_mk("GC001", "error", "%s has no local capability evidence" % cmd.command,
                           cmd.line_no, cmd.command, reason=cap.reason if cap else "missing"))
    return out


def _gc002(ctx: AnalysisContext) -> List[Finding]:
    out = []
    for cmd in ctx.commands:
        cap = ctx.capabilities.get(cmd.command)
        if cap is None or not cap.available or not cap.flags:
            continue
        if _is_subcommand_context(cmd, cap):
            continue
        known = set(cap.flags)
        for flag in cmd.flags:
            if flag not in known and flag not in ("-h", "--help"):
                out.append(_mk("GC002", "warning", "%s: flag %s not found in installed help" % (cmd.command, flag),
                               cmd.line_no, cmd.command, flag=flag, version=cap.version))
    return out


def _gc003(ctx: AnalysisContext) -> List[Finding]:
    out = []
    for cmd in ctx.commands:
        cap = ctx.capabilities.get(cmd.command)
        if cap is None or not cap.available or not cap.subcommands or not cmd.args:
            continue
        first = cmd.args[0]
        if first not in cap.subcommands:
            out.append(_mk("GC003", "warning", "%s: subcommand %s not listed in installed help" % (cmd.command, first),
                           cmd.line_no, cmd.command, subcommand=first))
    return out


def _gc005(ctx: AnalysisContext) -> List[Finding]:
    out = []
    for line_no, raw, exc in ctx.rejections:
        out.append(_mk("GC005", "error", "unsupported shell syntax (%s): %s" % (exc.code, exc.message),
                       line_no, safety.sanitize_display(raw[:64], 64), code=exc.code))
    return out


def _gc006(ctx: AnalysisContext) -> List[Finding]:
    out = []
    for item in ctx.snippets:
        raw = str(item.get("raw", ""))
        traps = _suspicious_tokens(raw)
        if traps:
            out.append(_mk("GC006", "error", "copy-paste characters present: %s" % ", ".join(traps[:6]),
                           int(item.get("line_no", 0)), safety.sanitize_display(raw[:48], 48),
                           count=len(traps)))
    return out


def _gc007(ctx: AnalysisContext) -> List[Finding]:
    out = []
    for cmd in ctx.commands:
        if cmd.command in DANGEROUS_COMMANDS:
            out.append(_mk("GC007", "warning", "%s can destroy or escalate state; grounding is not safety" % cmd.command,
                           cmd.line_no, cmd.command, intent="destructive"))
        for flag in cmd.flags:
            if flag in DANGEROUS_FLAGS:
                out.append(_mk("GC007", "warning", "%s: flag %s has destructive intent" % (cmd.command, flag),
                               cmd.line_no, cmd.command, intent="destructive", flag=flag))
        if cmd.command in NETWORK_COMMANDS:
            out.append(_mk("GC007", "note", "%s reaches the network" % cmd.command, cmd.line_no, cmd.command, intent="network"))
    return out


def _gc008(ctx: AnalysisContext) -> List[Finding]:
    out = []
    if ctx.probe_disabled:
        out.append(_mk("GC008", "note", "probe disabled: no local capability evidence was collected", 0, "*",
                       coverage="unverifiable"))
    for cmd in ctx.commands:
        cap = ctx.capabilities.get(cmd.command)
        if cap is None or not cap.available:
            continue
        if not cap.flags:
            out.append(_mk("GC008", "note", "%s: help text contained no recognisable flags" % cmd.command,
                           cmd.line_no, cmd.command, coverage="partial"))
        if _is_subcommand_context(cmd, cap):
            out.append(_mk("GC008", "note", "%s: flags for subcommand %s were not checked against top-level help" % (cmd.command, cmd.args[0]),
                           cmd.line_no, cmd.command, coverage="partial", subcommand=cmd.args[0]))
    return out


def _gc009(ctx: AnalysisContext) -> List[Finding]:
    """SARIF emits the certificate verdict as its own result."""
    return []


def _gc011(ctx: AnalysisContext) -> List[Finding]:
    out = []
    for cmd in ctx.commands:
        if cmd.opaque_args:
            out.append(_mk("GC011", "note", "%s: %d argument(s) after -- were not validated" % (cmd.command, len(cmd.opaque_args)),
                           cmd.line_no, cmd.command, count=len(cmd.opaque_args)))
    return out


class RuleRegistry:
    def __init__(self) -> None:
        self._rules: List[Rule] = []

    def register(self, rule: Rule) -> None:
        if any(existing.rule_id == rule.rule_id for existing in self._rules):
            raise ValueError("duplicate rule id %s" % rule.rule_id)
        self._rules.append(rule)

    def metadata(self) -> List[dict]:
        return [rule.metadata() for rule in self._rules]

    def evaluate_all(self, ctx: AnalysisContext) -> List[Finding]:
        found: List[Finding] = []
        for rule in self._rules:
            found.extend(rule.evaluate(ctx))
        found.sort(key=lambda f: (f.line_no, f.rule_id, f.command, f.message))
        return found[: safety.MAX_FINDINGS]


def build_registry() -> RuleRegistry:
    registry = RuleRegistry()
    registry.register(Rule("GC001", "command-unavailable", "Command has no local capability evidence",
                           "The binary was not found in a non-writable allowlisted directory, or its help call failed.",
                           "error", _gc001))
    registry.register(Rule("GC002", "flag-unsupported", "Flag not found in installed help",
                           "A flag in the snippet does not appear in the --help output of the installed binary.",
                           "warning", _gc002))
    registry.register(Rule("GC003", "subcommand-unknown", "Subcommand not listed in installed help",
                           "The first positional argument does not appear among the subcommands in the installed help.",
                           "warning", _gc003))
    registry.register(Rule("GC005", "unsafe-syntax", "Unsupported shell syntax",
                           "The parser rejected syntax that could imply evaluation, redirection, or expansion.",
                           "error", _gc005))
    registry.register(Rule("GC006", "unicode-trap", "Copy-paste Unicode trap",
                           "A command token or flag token contains invisible, bidirectional, or confusable characters.",
                           "error", _gc006))
    registry.register(Rule("GC007", "destructive-intent", "Destructive or network intent",
                           "The command tokens indicate destructive, privilege, or network intent. Grounding is not safety.",
                           "warning", _gc007))
    registry.register(Rule("GC008", "evidence-unavailable", "Evidence unavailable",
                           "A check could not run. The report must not present this as a pass.",
                           "note", _gc008))
    registry.register(Rule("GC009", "certificate-verdict", "Certificate verdict",
                           "SARIF output from verify records the cross-host certificate comparison.",
                           "note", _gc009))
    registry.register(Rule("GC011", "opaque-argument", "Unvalidated argument after separator",
                           "Arguments after a -- separator are not checked against installed flags.",
                           "note", _gc011))
    return registry


REGISTRY = build_registry()


def analyze(
    commands: Sequence[ParsedCommand],
    rejections: Sequence[Tuple[int, str, ParseRejection]],
    capabilities: Dict[str, Capability],
    snippets: Sequence[Dict[str, Any]],
    probe_disabled: bool,
) -> AnalysisResult:
    with_evidence = sum(1 for c in capabilities.values() if c.available and c.flags)
    subcommand_skipped = 0
    for cmd in commands:
        cap = capabilities.get(cmd.command)
        if cap is not None and cap.available and _is_subcommand_context(cmd, cap):
            subcommand_skipped += 1
    coverage = {
        "commands": len(commands),
        "rejected": len(rejections),
        "probed": len(capabilities),
        "evidence_available": with_evidence,
        "unverifiable": len(commands) - with_evidence,
        "subcommand_flags_unchecked": subcommand_skipped,
        "probe_disabled": probe_disabled,
        "rules_run": [r.rule_id for r in REGISTRY._rules],
    }
    ctx = AnalysisContext(list(commands), list(rejections), dict(capabilities), list(snippets), coverage, probe_disabled)
    findings = REGISTRY.evaluate_all(ctx)
    return AnalysisResult(findings, coverage, ctx.commands, ctx.capabilities, ctx.snippets)
