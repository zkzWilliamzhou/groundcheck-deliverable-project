"""CLI adapter. Data goes to stdout, diagnostics to stderr, status to the exit code."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from . import __version__
from . import parser as snippet_parser
from . import pipeline, report, safety
from .evidence import CertificateError, validate_certificate
from .parser import is_valid_command_name
from .probe import (
    DEFAULT_ALLOWED_BASENAMES,
    DEFAULT_SEARCH_DIRS,
    CapabilityProbe,
    NullProbe,
    SubprocessProbeRunner,
)
from .rules import REGISTRY

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_RUNTIME = 3
EXIT_TIMEOUT = 124
EXIT_INTERRUPTED = 130


class CliFailure(Exception):
    pass


def _add_output(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--output", "-o", default="-", help="output path, or - for stdout")


def _add_common(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("source", nargs="?", default="-", help="file to read, or - for stdin")
    sub.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    _add_output(sub)
    sub.add_argument("--markdown", action="store_true", help="read only fenced code blocks")
    sub.add_argument("--no-probe", action="store_true", help="skip introspection; report missing evidence")
    sub.add_argument("--allow", action="append", default=[], metavar="NAME", help="add a basename to the probe allowlist")
    sub.add_argument("--probe-dir", action="append", default=[], metavar="DIR", help="add a non-writable search directory")
    sub.add_argument("--strict", action="store_true", help="exit 1 on informational findings too")


def build_arg_parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="groundcheck", description="Verify a shell snippet against this machine's toolchain.")
    top.add_argument("--version", action="version", version="groundcheck %s" % __version__)
    sub = top.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("check", "check snippets against local capability evidence"),
        ("certify", "write a portable grounding certificate"),
    ):
        _add_common(sub.add_parser(name, help=help_text))
    verify = sub.add_parser("verify", help="re-verify a certificate on this machine")
    verify.add_argument("certificate", help="path to a grounding certificate")
    verify.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    _add_output(verify)
    verify.add_argument("--no-probe", action="store_true")
    verify.add_argument("--strict", action="store_true")
    verify.add_argument("--allow", action="append", default=[])
    verify.add_argument("--probe-dir", action="append", default=[])
    doctor = sub.add_parser("doctor", help="show limits, allowlist and sandbox facts")
    doctor.add_argument("--format", choices=("text", "json"), default="text")
    _add_output(doctor)
    rules = sub.add_parser("rules", help="list rule ids")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    _add_output(rules)
    return top


def read_source(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read(safety.MAX_INPUT_BYTES + 1)
    try:
        with open(path, "rb") as handle:
            return handle.read(safety.MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise CliFailure("cannot read %s: %s" % (safety.sanitize_display(path, 200), type(exc).__name__))


def read_certificate(path: str) -> bytes:
    """Certificates get their own 256 KiB ceiling. Snippets stay at 64 KiB."""
    if path == "-":
        data = sys.stdin.buffer.read(safety.MAX_CERTIFICATE_BYTES + 1)
    else:
        try:
            with open(path, "rb") as handle:
                data = handle.read(safety.MAX_CERTIFICATE_BYTES + 1)
        except OSError as exc:
            raise CliFailure("cannot read %s: %s" % (safety.sanitize_display(path, 200), type(exc).__name__))
    if len(data) > safety.MAX_CERTIFICATE_BYTES:
        raise CliFailure("certificate exceeds %d bytes" % safety.MAX_CERTIFICATE_BYTES)
    return data


def write_output(text: str, path: str) -> None:
    if path == "-":
        sys.stdout.write(text)
        return
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except OSError as exc:
        raise CliFailure("cannot write %s: %s" % (safety.sanitize_display(path, 200), type(exc).__name__))


def _build_probe(args: argparse.Namespace):
    if getattr(args, "no_probe", False):
        return NullProbe(), True
    allowed = set(DEFAULT_ALLOWED_BASENAMES)
    for name in getattr(args, "allow", []):
        if not is_valid_command_name(name):
            raise CliFailure("invalid --allow value %r" % name)
        allowed.add(name)
    dirs = list(DEFAULT_SEARCH_DIRS) + list(getattr(args, "probe_dir", []))
    runner = SubprocessProbeRunner()
    return CapabilityProbe(runner, allowed, dirs), False


def _run_pipeline(args: argparse.Namespace, markdown_default: bool = False):
    data = read_source(args.source)
    text = safety.validate_input(data)
    markdown = getattr(args, "markdown", False) or (markdown_default and args.source.lower().endswith(".md"))
    snippets = snippet_parser.extract_snippets(text, markdown=markdown)
    probe, disabled = _build_probe(args)
    return pipeline.run_pipeline(snippets, probe, disabled)


def _cmd_check(args: argparse.Namespace) -> int:
    analysis, certificate = _run_pipeline(args, markdown_default=True)
    result = report.make_result(analysis.findings, analysis.coverage, certificate, source=args.source)
    write_output(report.render(result, args.format), args.output)
    return report.exit_code(analysis.findings, args.strict)


def _cmd_certify(args: argparse.Namespace) -> int:
    _analysis, certificate = _run_pipeline(args, markdown_default=True)
    payload = safety.canonical_json(certificate) + "\n"
    write_output(payload, args.output)
    findings = _analysis.findings
    if args.output != "-":
        sys.stderr.write("certificate written to %s\n" % safety.sanitize_display(args.output, 200))
    return report.exit_code(findings, args.strict)


def _cmd_verify(args: argparse.Namespace) -> int:
    raw = read_certificate(args.certificate)
    try:
        stored = validate_certificate(json.loads(raw.decode("utf-8")))
    except (ValueError, UnicodeDecodeError, CertificateError) as exc:
        raise CliFailure("invalid certificate: %s" % safety.sanitize_display(str(exc), 200))
    probe, disabled = _build_probe(args)
    analysis, local, verdict = pipeline.run_verification(stored, probe, disabled)
    result = report.make_result(analysis.findings, analysis.coverage, local, verdict, source=args.certificate)
    write_output(report.render(result, args.format), args.output)
    if verdict["verdict"] in ("incompatible", "missing_evidence"):
        return EXIT_FINDINGS
    return report.exit_code(analysis.findings, args.strict)


def _cmd_doctor(args: argparse.Namespace) -> int:
    probe, _ = _build_probe(argparse.Namespace(no_probe=False, allow=[], probe_dir=[]))
    facts = {
        "version": __version__,
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "limits": {
            "max_input_bytes": safety.MAX_INPUT_BYTES,
            "max_lines": safety.MAX_LINES,
            "max_probe_output_bytes": safety.MAX_PROBE_OUTPUT_BYTES,
            "probe_timeout_seconds": safety.PROBE_TIMEOUT_SECONDS,
        },
        "allowed_basenames": sorted(probe.allowed),
        "search_dirs": list(probe.search_dirs),
        "unsafe_dirs": list(probe.unsafe_dirs),
        "network_calls": "none",
        "runtime_dependencies": "none",
    }
    if args.format == "json":
        write_output(safety.canonical_json(facts) + "\n", args.output)
    else:
        lines = ["groundcheck %s doctor" % __version__]
        for key, value in facts.items():
            lines.append("%s: %s" % (key, safety.sanitize_display(str(value), 500)))
        write_output("\n".join(lines) + "\n", args.output)
    return EXIT_CLEAN


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = REGISTRY.metadata()
    if args.format == "json":
        write_output(safety.canonical_json(rules) + "\n", args.output)
    else:
        lines = ["%-8s %-28s %-9s %s" % ("ID", "NAME", "LEVEL", "TITLE")]
        for rule in rules:
            lines.append("%-8s %-28s %-9s %s" % (
                rule["id"], rule["name"], rule["defaultConfiguration"]["level"], rule["shortDescription"]["text"]))
        write_output("\n".join(lines) + "\n", args.output)
    return EXIT_CLEAN


def main(argv: Optional[Sequence[str]] = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    try:
        args = build_arg_parser().parse_args(args_list)
        if args.command == "check":
            return _cmd_check(args)
        if args.command == "certify":
            return _cmd_certify(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "doctor":
            return _cmd_doctor(args)
        if args.command == "rules":
            return _cmd_rules(args)
        return EXIT_USAGE
    except SystemExit as exc:
        code = exc.code
        return EXIT_CLEAN if code == 0 else EXIT_USAGE
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        return EXIT_CLEAN
    except (CliFailure, safety.SafetyError, CertificateError) as exc:
        sys.stderr.write("groundcheck: %s\n" % safety.sanitize_display(str(exc), 500))
        return EXIT_RUNTIME
    except Exception as exc:  # fail closed, never leak a traceback to untrusted input
        sys.stderr.write("groundcheck: unexpected %s\n" % type(exc).__name__)
        return EXIT_RUNTIME
