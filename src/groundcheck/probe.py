"""Bounded, read-only introspection of allowlisted local binaries.

Two rules hold here. The argv is always a fixed constant chosen by this module.
No token from the untrusted snippet ever reaches it. The child process runs
with a minimal environment, a private cwd, a wall-clock deadline, an output
cap, and a process group that gets killed on timeout.
"""
from __future__ import annotations

import os
import re
import selectors
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import typing
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from . import safety

DEFAULT_ALLOWED_BASENAMES: Tuple[str, ...] = (
    "awk", "cargo", "cat", "cmake", "curl", "docker", "ffmpeg", "find", "git", "go",
    "grep", "head", "java", "jq", "kubectl", "ls", "make", "node", "npm", "openssl",
    "pip", "pip3", "python", "python3", "rsync", "rustc", "sed", "sort", "ssh", "tar",
    "uniq", "wc", "wget",
)
DEFAULT_SEARCH_DIRS: Tuple[str, ...] = ("/usr/bin", "/bin", "/usr/local/bin")
DISCOVERY_ENV: Dict[str, str] = {
    "PATH": "/usr/bin:/bin",
    "LC_ALL": "C",
    "LANG": "C",
    "HOME": "/nonexistent",
}

_FLAG_TOKEN_RE = re.compile(r"(?<![\w-])--?[A-Za-z][A-Za-z0-9-]{0,63}")
_SUBCOMMAND_RE = re.compile(r"^\s{2,}([a-z][a-z0-9-]{1,31})\s{2,}\S")


@dataclass(frozen=True)
class ProbeOutcome:
    stdout: bytes
    stderr: bytes
    returncode: int
    timed_out: bool = False
    truncated: bool = False
    error: str = ""
    duration_ms: int = 0

    @property
    def ok(self) -> bool:
        return not self.timed_out and not self.error and self.returncode == 0


class ProbeRunner(typing.Protocol):
    def run(
        self,
        executable: str,
        args: Sequence[str],
        *,
        timeout_s: float,
        env: Mapping[str, str],
        cwd: str,
        max_output_bytes: int,
    ) -> "ProbeOutcome":
        ...


@dataclass(frozen=True)
class Capability:
    name: str
    available: bool
    reason: str
    resolved_path: str = ""
    sha256: str = ""
    version: str = ""
    flags: Tuple[str, ...] = ()
    subcommands: Tuple[str, ...] = ()
    help_hash: str = ""
    timed_out: bool = False
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "available": self.available,
            "reason": self.reason,
            "resolved_path": self.resolved_path,
            "sha256": self.sha256,
            "version": self.version,
            "flags": list(self.flags),
            "subcommands": list(self.subcommands),
            "help_hash": self.help_hash,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Capability":
        return cls(
            name=str(data["name"]),
            available=bool(data["available"]),
            reason=str(data["reason"]),
            resolved_path=str(data.get("resolved_path", "")),
            sha256=str(data.get("sha256", "")),
            version=str(data.get("version", "")),
            flags=tuple(str(x) for x in data.get("flags", [])),
            subcommands=tuple(str(x) for x in data.get("subcommands", [])),
            help_hash=str(data.get("help_hash", "")),
            timed_out=bool(data.get("timed_out", False)),
            truncated=bool(data.get("truncated", False)),
        )


def _limit_child_resources() -> None:
    """POSIX only. Bound CPU, address space, and file writes for the child."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
        try:
            resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
        except (ValueError, OSError):
            pass
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    except (ImportError, ValueError, OSError):
        pass


def _ensure_single_threaded() -> bool:
    """preexec_fn is unsafe in a threaded parent. The CLI runs one thread."""
    return threading.active_count() <= 1


def _kill_group(proc: "subprocess.Popen") -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            import signal

            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            proc.kill()
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except OSError:
            pass


def _read_bounded(
    proc: "subprocess.Popen", timeout_s: float, cap: int
) -> Tuple[bytes, bytes, bool, bool]:
    """Read stdout and stderr with a hard byte ceiling and a wall-clock deadline."""
    buffers = {"out": bytearray(), "err": bytearray()}
    total = 0
    truncated = False
    timed_out = False
    deadline = time.monotonic() + timeout_s
    sel = selectors.DefaultSelector()
    if proc.stdout is not None:
        sel.register(proc.stdout, selectors.EVENT_READ, "out")
    if proc.stderr is not None:
        sel.register(proc.stderr, selectors.EVENT_READ, "err")
    try:
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(min(remaining, 0.1))
            if not events:
                if proc.poll() is not None:
                    break
                continue
            for key, _ in events:
                try:
                    chunk = os.read(key.fileobj.fileno(), 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    try:
                        sel.unregister(key.fileobj)
                    except (KeyError, ValueError):
                        pass
                    continue
                room = cap - total
                if room <= 0:
                    truncated = True
                    break
                if len(chunk) > room:
                    chunk = chunk[:room]
                    truncated = True
                buffers[key.data] += chunk
                total += len(chunk)
                if truncated:
                    break
            if truncated:
                break
    finally:
        sel.close()
    return bytes(buffers["out"]), bytes(buffers["err"]), truncated, timed_out


class SubprocessProbeRunner:
    """Production adapter. Every call is bounded and isolated."""

    def run(
        self,
        executable: str,
        args: Sequence[str],
        *,
        timeout_s: float,
        env: Mapping[str, str],
        cwd: str,
        max_output_bytes: int,
    ) -> ProbeOutcome:
        _ = cwd  # the runner owns the private cwd; callers do not choose it
        argv = [executable] + [str(a) for a in args]
        started = time.monotonic()
        private = tempfile.mkdtemp(prefix="gc-probe-")
        os.chmod(private, 0o700)
        child_env = dict(env)
        child_env["TMPDIR"] = private
        kwargs: Dict[str, object] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "env": child_env,
            "cwd": private,
            "close_fds": True,
        }
        use_preexec = False
        if os.name == "posix":
            kwargs["start_new_session"] = True
            use_preexec = _ensure_single_threaded()
            if use_preexec:
                kwargs["preexec_fn"] = _limit_child_resources
        try:
            try:
                proc = subprocess.Popen(argv, **kwargs)
            except (OSError, ValueError) as exc:
                return ProbeOutcome(b"", b"", -1, error="spawn-failed: %s" % type(exc).__name__)
            timed_out = False
            truncated = False
            try:
                if os.name == "posix":
                    out, err, truncated, timed_out = _read_bounded(proc, timeout_s, max_output_bytes)
                else:
                    raw_out, raw_err = proc.communicate(timeout=timeout_s)
                    out = raw_out[:max_output_bytes]
                    err = raw_err[:max_output_bytes]
                    truncated = len(raw_out) + len(raw_err) > max_output_bytes
            except subprocess.TimeoutExpired:
                timed_out = True
                out, err = b"", b""
            finally:
                if timed_out or truncated:
                    _kill_group(proc)
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    _kill_group(proc)
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
            duration = int((time.monotonic() - started) * 1000)
            return ProbeOutcome(out, err, proc.returncode or 0, timed_out, truncated, "", duration)
        finally:
            shutil.rmtree(private, ignore_errors=True)


class MappingProbeRunner:
    """Deterministic test double. Keys are (basename, tuple(args))."""

    def __init__(self, outcomes: Mapping[Tuple[str, Tuple[str, ...]], ProbeOutcome]):
        self.outcomes = dict(outcomes)
        self.calls: List[Tuple[str, Tuple[str, ...]]] = []

    def run(
        self,
        executable: str,
        args: Sequence[str],
        *,
        timeout_s: float,
        env: Mapping[str, str],
        cwd: str,
        max_output_bytes: int,
    ) -> ProbeOutcome:
        key = (os.path.basename(executable), tuple(str(a) for a in args))
        self.calls.append(key)
        return self.outcomes.get(key, ProbeOutcome(b"", b"", 127, error="no-scripted-outcome"))


def _dir_is_safe(path: str) -> bool:
    try:
        if not os.path.isdir(path):
            return False
        mode = os.stat(path).st_mode
        if mode & (stat.S_IWOTH | stat.S_IWGRP):
            return False
        return True
    except OSError:
        return False


def _expand_flag(token: str) -> List[str]:
    if token.startswith("--"):
        return [token]
    if token.startswith("-") and len(token) > 2:
        return [token] + ["-" + c for c in token[1:]]
    return [token]


def parse_help_flags(text: str) -> Tuple[str, ...]:
    """Linear scan. No nested quantifiers, no backtracking risk."""
    clipped = safety.sanitize_display(text, safety.MAX_HELP_TEXT_CHARS)
    found: Set[str] = set()
    for match in _FLAG_TOKEN_RE.finditer(clipped):
        for flag in _expand_flag(match.group(0)):
            found.add(flag)
        if len(found) >= 400:
            break
    return tuple(sorted(found))


def parse_help_subcommands(text: str) -> Tuple[str, ...]:
    found: Set[str] = set()
    for line in safety.sanitize_display(text, safety.MAX_HELP_TEXT_CHARS).split("\n"):
        match = _SUBCOMMAND_RE.match(line)
        if match:
            found.add(match.group(1))
            if len(found) >= 200:
                break
    return tuple(sorted(found))


def parse_version(text: str) -> str:
    first = text.split("\n", 1)[0].strip()
    return safety.sanitize_display(first, 120)


def file_sha256(path: str) -> str:
    import hashlib

    digest = hashlib.sha256()
    remaining = safety.MAX_BINARY_HASH_BYTES
    try:
        with open(path, "rb") as handle:
            while remaining > 0:
                chunk = handle.read(min(65536, remaining))
                if not chunk:
                    break
                digest.update(chunk)
                remaining -= len(chunk)
    except OSError:
        return ""
    return digest.hexdigest()


class CapabilityProbe:
    """Resolve allowlisted binaries and derive capabilities from bounded help output."""

    def __init__(
        self,
        runner: ProbeRunner,
        allowed: Iterable[str] = DEFAULT_ALLOWED_BASENAMES,
        search_dirs: Iterable[str] = DEFAULT_SEARCH_DIRS,
    ):
        self.runner = runner
        self.allowed = frozenset(str(name) for name in allowed)
        self.search_dirs = tuple(str(d) for d in search_dirs)
        self.unsafe_dirs = tuple(d for d in self.search_dirs if not _dir_is_safe(d))
        self._resolved: Dict[str, Optional[str]] = {}
        self._cache: Dict[str, Capability] = {}

    def resolve(self, name: str) -> Optional[str]:
        if name in self._resolved:
            return self._resolved[name]
        result: Optional[str] = None
        safe_roots = [os.path.realpath(d) for d in self.search_dirs if _dir_is_safe(d)]
        for directory in self.search_dirs:
            if not _dir_is_safe(directory):
                continue
            candidate = os.path.join(directory, name)
            try:
                if not os.path.isfile(candidate):
                    continue
                real = os.path.realpath(candidate)
                info = os.stat(real)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if info.st_mode & (stat.S_IWOTH | stat.S_IWGRP):
                continue
            if not any(real == root or real.startswith(root + os.sep) for root in safe_roots):
                continue
            if not os.access(real, os.X_OK):
                continue
            result = real
            break
        self._resolved[name] = result
        return result

    def inspect(self, name: str) -> Capability:
        if name in self._cache:
            return self._cache[name]
        cap = self._inspect_uncached(name)
        self._cache[name] = cap
        return cap

    def _inspect_uncached(self, name: str) -> Capability:
        if name not in self.allowed:
            return Capability(name, False, "not-allowlisted")
        path = self.resolve(name)
        if path is None:
            return Capability(name, False, "not-found-in-safe-dirs")
        common = dict(
            timeout_s=safety.PROBE_TIMEOUT_SECONDS,
            env=DISCOVERY_ENV,
            cwd="",
            max_output_bytes=safety.MAX_PROBE_OUTPUT_BYTES,
        )
        help_out = self.runner.run(path, ["--help"], **common)
        version_out = self.runner.run(path, ["--version"], **common)
        help_text = safety.sanitize_display(help_out.stdout.decode("utf-8", "replace"), safety.MAX_HELP_TEXT_CHARS)
        version_text = version_out.stdout.decode("utf-8", "replace")
        if not version_text.strip():
            version_text = version_out.stderr.decode("utf-8", "replace")
        cap = Capability(
            name=name,
            available=help_out.ok and bool(help_text.strip()),
            reason="ok" if help_out.ok else "help-unavailable",
            resolved_path=path,
            sha256=file_sha256(path),
            version=parse_version(version_text),
            flags=parse_help_flags(help_text),
            subcommands=parse_help_subcommands(help_text),
            help_hash=safety.sha256_text(help_text),
            timed_out=help_out.timed_out or version_out.timed_out,
            truncated=help_out.truncated or version_out.truncated,
        )
        if cap.timed_out:
            cap = Capability(**{**cap.to_dict(), "available": False, "reason": "probe-timeout"})
        if cap.truncated:
            cap = Capability(**{**cap.to_dict(), "available": False, "reason": "output-cap-exceeded"})
        return cap


class NullProbe:
    """Used when --no-probe is set. Reports missing evidence, never a pass."""

    def __init__(self):
        self.allowed = frozenset()
        self.unsafe_dirs: Tuple[str, ...] = ()
        self._cache: Dict[str, Capability] = {}

    def inspect(self, name: str) -> Capability:
        if name not in self._cache:
            self._cache[name] = Capability(name, False, "probe-disabled")
        return self._cache[name]
