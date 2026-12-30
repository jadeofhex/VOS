"""Standalone C/C++ PoC harness execution — compile with sanitizers, run, observe.

Full builds of large C++ targets (Bitcoin-family nodes need boost, libevent,
BerkeleyDB, ...) are not feasible on research hosts, so PoC harnesses are
standalone: the harness source embeds the target's extracted function plus
minimal documented stubs, compiles with ``g++ -fsanitize=address,undefined``,
and runs against hostile input. Verdicts come from machine-readable
``VOS_POC_*`` markers and sanitizer reports — never assumed.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

CPP_RUN_TIMEOUT = 300.0
CPP_COMPILE_TIMEOUT = 120.0
HARNESS_BASENAME = "harness.cpp"

_MARKER_RE = re.compile(r"VOS_POC_(CONFIRMED|NOT_EXPLOITABLE|ERROR|SANITY_OK)[^\n]*")
_SANITIZER_MARKERS = (
    "ERROR: AddressSanitizer",
    "ERROR: LeakSanitizer",
    "runtime error:",
)


def has_cpp_toolchain() -> bool:
    """True when a g++ compiler is available."""
    return shutil.which("g++") is not None


def _parse_output(output: str) -> dict:
    """Parse machine-readable VOS_POC_* markers from harness output."""
    result: dict[str, Any] = {"markers": [], "confirmed": False, "dismissed": False}
    for match in _MARKER_RE.finditer(output or ""):
        line = match.group(0)
        result["markers"].append(line)
        kind = match.group(1)
        if kind == "CONFIRMED":
            result["confirmed"] = True
        elif kind == "NOT_EXPLOITABLE":
            result["dismissed"] = True
    return result


def _sanitizer_summary(output: str) -> Optional[str]:
    for line in (output or "").splitlines():
        stripped = line.strip()
        if (
            stripped.startswith("SUMMARY: ")
            or "ERROR: AddressSanitizer" in stripped
            or "runtime error:" in stripped
        ):
            return stripped[:300]
    return None


def _has_sanitizer_crash(output: str, exit_code: Optional[int]) -> bool:
    text = output or ""
    if any(marker in text for marker in _SANITIZER_MARKERS):
        return True
    # Killed by a signal (ASan/UBSan abort) => negative returncode.
    return exit_code is not None and exit_code < 0


async def run_cpp_harness(
    source: str,
    target_path: Optional[Path | str] = None,
    include_dirs: Optional[list] = None,
    stdin_data: Optional[str] = None,
    timeout: float = CPP_RUN_TIMEOUT,
) -> dict:
    """Compile and run a standalone C++ PoC harness. Never raises.

    Returns a result dict with: output, exit_code, error, build_error,
    markers, confirmed, dismissed, sanitizer_crash, sanitizer_summary,
    compile_seconds, run_seconds, binary.
    """
    result: dict[str, Any] = {
        "output": "", "exit_code": None, "error": None, "build_error": None,
        "markers": [], "confirmed": False, "dismissed": False,
        "sanitizer_crash": False, "sanitizer_summary": None,
        "compile_seconds": 0.0, "run_seconds": 0.0, "binary": None,
    }
    if not (source or "").strip():
        result["error"] = "empty harness source"
        return result
    if not has_cpp_toolchain():
        result["error"] = "g++ toolchain not available"
        return result

    workdir = Path(tempfile.mkdtemp(prefix="vos-cpp-poc-"))
    try:
        src_path = workdir / HARNESS_BASENAME
        src_path.write_text(source, encoding="utf-8")
        bin_path = workdir / "harness"

        includes = list(include_dirs or [])
        if target_path is not None:
            tp = Path(target_path)
            for cand in (tp / "src", tp / "include", tp):
                if cand.is_dir():
                    includes.append(str(cand))

        cmd = [
            "g++", "-std=c++17", "-O0", "-g",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            "-x", "c++", str(src_path), "-o", str(bin_path),
        ]
        cmd += [f"-I{d}" for d in includes]
        cmd += ["-pthread", "-ldl"]

        started = time.monotonic()
        try:
            proc = await asyncio.wait_for(
                asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=str(workdir),
                ),
                timeout=CPP_COMPILE_TIMEOUT,
            )
            _stdout, stderr = await proc.communicate()
        except asyncio.TimeoutError:
            result["build_error"] = (
                f"compilation timed out after {CPP_COMPILE_TIMEOUT:.0f}s"
            )
            return result
        result["compile_seconds"] = round(time.monotonic() - started, 2)
        if proc.returncode != 0:
            result["build_error"] = (stderr.decode("utf-8", errors="replace") or "")[-1500:]
            return result

        env = dict(os.environ)
        env.setdefault(
            "ASAN_OPTIONS", "detect_leaks=0:abort_on_error=0:print_stacktrace=1"
        )
        env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=0")

        started = time.monotonic()
        try:
            proc = await asyncio.wait_for(
                asyncio.create_subprocess_exec(
                    str(bin_path),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=str(workdir),
                    env=env,
                    stdin=asyncio.subprocess.PIPE if stdin_data is not None else None,
                ),
                timeout=timeout,
            )
            stdout, stderr = await proc.communicate(
                input=stdin_data.encode() if stdin_data is not None else None
            )
        except asyncio.TimeoutError:
            result["error"] = f"harness run timed out after {timeout:.0f}s"
            try:
                proc.kill()  # type: ignore[union-attr]
            except Exception:
                pass
            return result
        result["run_seconds"] = round(time.monotonic() - started, 2)

        output = stdout.decode("utf-8", errors="replace") + stderr.decode(
            "utf-8", errors="replace"
        )
        result["output"] = output[-8000:]
        result["exit_code"] = proc.returncode
        result["binary"] = str(bin_path)
        result.update(_parse_output(output))
        result["sanitizer_summary"] = _sanitizer_summary(output)
        result["sanitizer_crash"] = _has_sanitizer_crash(output, proc.returncode)
        return result
    except Exception as exc:
        result["error"] = f"harness execution failed: {exc}"
        return result
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
