"""Exercise the public build CLI against real SDKs, one temporary project at a time."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from toolchains import apple, extras, managed, native, web


SUITES = {"extras": extras.run, "native": native.run, "arm64": native.arm64, "managed": managed.run,
          "web": web.run, "apple": apple.run}
SAMPLES = {("gcc", "build"): "01", ("make", "build"): "02", ("bash", "check"): "03",
           ("python", "check"): "04", ("cargo", "build"): "05"}


def write_files(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")


def artifact_path(root, pattern):
    for path in root.glob(pattern):
        if path.is_file() and path.stat().st_size:
            return path
    raise AssertionError(f"missing or empty artifact {pattern}")


class MissingTool(Exception):
    """Only a local suite can skip an unavailable SDK."""


class Matrix:
    def __init__(self, ctx, local):
        self.ctx = ctx
        self.local = local
        self.passed = self.skipped = self.failed = 0
        self.samples = None
        if local and os.environ.get("CTX_MATRIX_SAMPLES"):
            folder = Path(os.environ["CTX_MATRIX_SAMPLES"])
            if not folder.is_absolute():
                raise ValueError("CTX_MATRIX_SAMPLES must be an absolute path")
            folder.mkdir(parents=True, exist_ok=True)
            self.samples = Path(tempfile.mkdtemp(prefix="run-", dir=folder))
            print(f"Samples in {self.samples}", flush=True)

    def skip(self, label, reason):
        self.skipped += 1
        print(f"SKIP {label} ({reason})", flush=True)

    def command(self, root, *args):
        env = dict(os.environ, LC_ALL="C", AGENT_CTX_INPROC="1", AGENT_CTX_NO_UPDATE_CHECK="1",
                   AGENT_CTX_HOME=str(root.parent / "ctx-home"), CARGO_BUILD_JOBS="1",
                   GOMAXPROCS="1", GOFLAGS="-p=1", GOWORK="off", CMAKE_BUILD_PARALLEL_LEVEL="1")
        env.pop("CARGO_TARGET_DIR", None)
        env.pop("CTX_MATRIX_SAMPLES", None)
        return subprocess.run([str(self.ctx), *args], cwd=root, stdin=subprocess.DEVNULL, timeout=300,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              encoding="utf-8", errors="replace", env=env)

    def invoke(self, root, path, system, action, normal, *, error=None, output=None,
               status=None, optional=False):
        cmd = ["build", path, "--system", system, "--action", action, "--run"]
        if normal:
            cmd += ["--deps", "normal"]
        result = self.command(root, *cmd)
        log = result.stdout
        code = result.returncode
        if optional and self.local and code > 0:
            if code == 127 and "tool_missing:" in log:
                raise MissingTool("tool_missing")
            if system in ("python", "pytest"):
                missing = re.search(r"No module named ['\"]?(build|pytest|wheel|setuptools)\b", log)
                if missing:
                    raise MissingTool(f"missing Python module {missing[1]}")
        expected = error or output
        valid = code > 0 if error else code == 0
        if status is not None:
            valid = valid and code == status
        if not valid or (expected and not re.search(expected, log, re.IGNORECASE)):
            wanted = status if status is not None else ("nonzero" if error else 0)
            raise AssertionError(
                f"{system} {action} expected exit {wanted}, pattern {expected!r}, "
                f"got exit {code}\n{log[-3000:]}"
            )
        return result

    def inspect_asm(self, root, listing, source, arch):
        write_files(root, {"listing.s": listing})
        audit = self.command(root, "asm", "listing.s", "--arch", arch)
        if audit.returncode or not re.search(r"- matrix_probe: [1-9]\d*\b", audit.stdout):
            raise AssertionError(f"missing matrix_probe in ASM audit\n{audit.stdout[-2000:]}")
        if arch == "aarch64":
            for expected in (r"^arch: aarch64$", r"^insns=2\b", r"\binteger_divisions=1\b",
                             r"^- matrix_probe: 2$"):
                if not re.search(expected, audit.stdout, re.MULTILINE):
                    raise AssertionError(f"expected {expected} in ASM audit\n{audit.stdout[-2000:]}")
        if self.samples and not (self.samples / "asm").exists():
            write_files(self.samples / "asm", {
                **source, "probe.o": (root / "probe.o").read_bytes(),
                "listing.s": listing, "audit.txt": audit.stdout,
            })

    def save_diagnostic(self, key, result, error, files):
        if not self.samples or key not in SAMPLES:
            return
        number = SAMPLES[key]
        # Keep expected answers and source files out of the blind review input.
        write_files(self.samples / "diagnostics", {number + ".txt": result.stdout})
        answers = self.samples / "expected" / number
        write_files(answers / "source", files)
        write_files(answers, {"result.json": json.dumps({
            "argv": result.args[1:], "expected_failure": True, "exit": result.returncode,
            "expected_diagnostic": error,
        }, indent=2)})

    def case(self, system, files, broken, error, *, path=".", action="build",
             artifact=None, magic=None, output=None, absent=None, status=None,
             tests=None, normal=False, name="", asm_source=None, asm_arch="x86_64"):
        label = f"{system} {action} {name or path}"
        if self.local and normal:
            self.skip(label, "CI only, requires --deps normal")
            return
        print(f"RUN  {label}", flush=True)
        try:
            with tempfile.TemporaryDirectory(prefix="ctx-matrix-") as folder:
                good = Path(folder) / "good"
                bad = Path(folder) / "bad"
                write_files(good, files)
                success = self.invoke(good, path, system, action, normal,
                                      output=output, optional=True)
                if asm_source:
                    self.inspect_asm(good, success.stdout, asm_source, asm_arch)
                data = None
                if artifact:
                    produced = artifact_path(good, artifact)
                    if magic:
                        data = produced.read_bytes()
                        if not data.startswith(magic):
                            raise AssertionError(f"wrong file format for {artifact}")
                if absent and (good / absent).exists():
                    raise AssertionError(f"check executed the script and created {absent}")

                # A fresh directory excludes stale objects and incremental build hits.
                invalid = {**files, **broken}
                write_files(bad, invalid)
                result = self.invoke(bad, path, system, action, normal, error=error, status=status)
                self.save_diagnostic((system, action), result, error, invalid)
                if action == "test":
                    artifact_path(bad, "**/tested.ok")
                if tests:
                    # Keep the configured build tree for ctest and meson test.
                    for expected in ("17", "1800"):
                        write_files(good, {n: s.replace("__EXPECTED__", expected)
                                           for n, s in tests.items()})
                        self.invoke(good, path, system, "test", normal,
                                    error=None if expected == "17" else "matrix_mismatch")
                        artifact_path(good, "**/tested.ok").unlink()
        except MissingTool as exc:
            self.skip(label, exc)
            return
        except (AssertionError, OSError, subprocess.TimeoutExpired) as exc:
            self.failed += 1
            print(f"FAIL {label} {exc}", flush=True)
            return
        self.passed += 1
        print(f"PASS {label}" + (" + test" if tests else ""), flush=True)
        return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ctx", required=True, type=Path)
    parser.add_argument("--suite", required=True, choices=["local", *SUITES])
    parser.add_argument("--jobs", type=int, choices=[1], default=1)
    args = parser.parse_args()
    ctx = args.ctx.resolve(strict=True)
    matrix = Matrix(ctx, args.suite == "local")
    if matrix.local:
        from build_contract import run
        run(ctx)
        for suite in SUITES.values():
            suite(matrix)
    else:
        SUITES[args.suite](matrix)
    print(f"{args.suite}: {matrix.passed} passed, {matrix.failed} failed, {matrix.skipped} skipped")
    return int(bool(matrix.failed) or not matrix.passed)


if __name__ == "__main__":
    raise SystemExit(main())
