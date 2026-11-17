"""Analysis pipeline: one interface for the evidence chain.

The cli adapter reads bytes and chooses output. This module owns parse, probe,
analysis, certificate construction, and certificate comparison. The deletion
test earns its place: deleting this module would push the chain back into three
cli call sites.
"""
from __future__ import annotations

from typing import Any, Dict, List, Sequence, Tuple

from . import evidence, rules
from . import parser as snippet_parser


def _snippet_records(snippets: Sequence[Tuple[int, str]]) -> List[Dict[str, Any]]:
    return [{"line_no": no, "raw": raw} for no, raw in snippets]


def _collect_capabilities(commands: Sequence[snippet_parser.ParsedCommand], probe: Any) -> Dict[str, Any]:
    capabilities: Dict[str, Any] = {}
    for cmd in commands:
        if cmd.command not in capabilities:
            capabilities[cmd.command] = probe.inspect(cmd.command)
    return capabilities


def run_pipeline(
    snippets: Sequence[Tuple[int, str]],
    probe: Any,
    disabled: bool,
) -> Tuple[rules.AnalysisResult, dict]:
    """Snippets to commands to capabilities to analysis to certificate."""
    commands, rejections = snippet_parser.parse_all(snippets)
    capabilities = _collect_capabilities(commands, probe)
    analysis = rules.analyze(commands, rejections, capabilities, _snippet_records(snippets), disabled)
    certificate = evidence.build_certificate(
        analysis.snippets,
        analysis.commands,
        analysis.capabilities,
        analysis.coverage,
        [f.to_dict() for f in analysis.findings],
    )
    return analysis, certificate


def run_verification(
    stored: dict,
    probe: Any,
    disabled: bool,
) -> Tuple[rules.AnalysisResult, dict, dict]:
    """Recompute local evidence and compare it with a validated certificate."""
    snippets = [(int(item["line_no"]), str(item["raw"])) for item in stored["snippets"]]
    analysis, local = run_pipeline(snippets, probe, disabled)
    verdict = evidence.verify_certificate(stored, local)
    return analysis, local, verdict
