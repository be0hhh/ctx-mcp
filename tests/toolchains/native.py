"""Linux compiler, assembler, build system, shell and Python fixtures."""

import platform
import sys


ELF = b"\x7fELF"
PROGRAM = {"probe.c": "int main(void) { return 0; }\n"}
BROKEN = {"probe.c": "int value(int n) { return n; }\nint main(void) { return value(); }\n"}
TEST = {"verify.py": """\
from pathlib import Path
Path(__file__).with_name("tested.ok").write_text("ran")
assert 17 == __EXPECTED__, "matrix_mismatch"
"""}


def assembly(matrix, compiled):
    gas = ".text\n.globl matrix_probe\nmatrix_probe:\n  ret\n"
    obj, origin = compiled
    for system, source in (("as", "probe.s"), ("cc", "probe.S"),
                           ("clang", "probe.S"), ("nasm", "probe.asm")):
        if system == "nasm":
            program = "section .text\nglobal matrix_probe\nmatrix_probe:\n  ret\n"
            invalid = "%error matrix_rejected\n"
        else:
            program = gas
            invalid = '.error "matrix_rejected"\n'
        data = matrix.case(system, {source: program}, {source: invalid}, "matrix_rejected",
                           path=source, action="assemble", artifact="probe.o", magic=ELF)
        if data and not obj:
            obj, origin = data, {source: program}
    if obj is None:
        if matrix.local:
            matrix.skip("disassembly", "no assembler produced an object")
            return
        raise AssertionError("disassembly requires an assembled fixture")
    disassemble(matrix, obj, origin, "x86_64")


def disassemble(matrix, obj, origin, arch):
    instructions = r"\budiv\s+x0,\s*x0,\s*x1\b.*\bret\b" if arch == "aarch64" else r"\bretq?\b"
    for tool in ("objdump", "llvm-objdump"):
        matrix.case(tool, {"probe.o": obj}, {"probe.o": b"not an object"},
                    "file format not recognized|not recognized as a valid object|unknown file format",
                    path="probe.o", action="disassemble", output=r"(?s)<matrix_probe>:.*" + instructions,
                    asm_source=origin, asm_arch=arch, name=f"{arch} from {next(iter(origin))}")


def arm64(matrix):
    if sys.platform != "linux" or platform.machine() not in ("aarch64", "arm64"):
        if matrix.local:
            matrix.skip("AArch64 ELF fixtures", "requires ARM64 Linux")
            return
        raise RuntimeError("arm64 suite requires ARM64 Linux")
    program = """\
.text
.globl matrix_probe
.type matrix_probe, %function
matrix_probe:
    udiv x0, x0, x1
    ret
.size matrix_probe, .-matrix_probe
"""
    for system, source in (("as", "probe.s"), ("clang", "probe.S")):
        files = {source: program}
        obj = matrix.case(system, files, {source: '.error "matrix_rejected"\n'}, "matrix_rejected",
                          path=source, action="assemble", artifact="probe.o", magic=ELF)
        if obj is None:
            continue  # Already recorded as failed or locally unavailable.
        # ELF64 little-endian, e_machine at byte 18 must be EM_AARCH64.
        if len(obj) < 64 or obj[4:6] != b"\x02\x01" or int.from_bytes(obj[18:20], "little") != 183:
            raise AssertionError(f"{system} did not emit an AArch64 ELF64 object")
        disassemble(matrix, obj, files, "aarch64")


def compilers(matrix):
    obj, origin = None, None
    for system in ("gcc", "g++", "clang", "clang++"):
        path = "probe.cpp" if system.endswith("++") else "probe.c"
        files = {path: "int matrix_probe(int n) { return n > 0 ? n + 1 : 0; }\n"}
        data = matrix.case(system, files,
                           {path: "int matrix_probe(int n) { return n + increment; }\n"},
                           "undeclared|not declared in this scope",
                           path=path, artifact="probe.o", magic=ELF)
        if data and not obj and path == "probe.c":
            obj, origin = data, files
    return obj, origin


def builders(matrix):
    matrix.case("make", {**PROGRAM, "Makefile": """\
all:
	cc probe.c -o probe
test:
	python3 verify.py
"""}, BROKEN, "too few arguments", artifact="probe", magic=ELF, tests=TEST)
    matrix.case("ninja", {**PROGRAM, "build.ninja": """\
rule compile
  command = cc $in -o $out
rule verify
  command = python3 verify.py
build probe: compile probe.c
build test: verify
default probe
"""}, BROKEN, "too few arguments", artifact="probe", magic=ELF, tests=TEST)
    matrix.case("cmake", {**PROGRAM, "CMakeLists.txt": """\
cmake_minimum_required(VERSION 3.16)
project(probe LANGUAGES C)
add_executable(probe probe.c)
enable_testing()
add_test(NAME probe COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/verify.py")
"""}, BROKEN, "too few arguments", artifact="build/probe", magic=ELF, tests=TEST)
    matrix.case("meson", {**PROGRAM, "meson.build": """\
project('probe', 'c')
executable('probe', 'probe.c')
test('probe', find_program('python3'), args: [join_paths(meson.current_source_dir(), 'verify.py')])
"""}, BROKEN, "too few arguments", artifact="build/probe", magic=ELF, tests=TEST)


def scripts(matrix):
    for shell in ("bash", "sh", "zsh", "fish", "ksh"):
        path = f"probe.{shell}"
        script = {path: "echo ran > script.ok\n"}
        matrix.case(shell, script, {path: "if true\n    echo incomplete\n"},
                    "syntax error|parse error|unexpected|missing end|expected end",
                    path=path, action="check", absent="script.ok")
        matrix.case(shell, script, {path: "echo matrix_rejected >&2\nexit 23\n"},
                    "matrix_rejected", path=path, action="script", status=23,
                    artifact="script.ok")
    matrix.case("shellcheck", {"probe.sh": '#!/bin/sh\necho "$1" > script.ok\n'},
                {"probe.sh": "#!/bin/sh\necho $1\n"}, "SC2086",
                path="probe.sh", action="check", absent="script.ok")
    matrix.case("python", {"probe.py": "open('ran', 'w').close()\n"},
                {"probe.py": "if :\n"}, "SyntaxError|invalid syntax",
                path="probe.py", action="check", artifact="__pycache__/probe.*.pyc", absent="ran")
    test = """\
from pathlib import Path
def test_probe():
    Path("tested.ok").write_text("ran")
    assert 17 == __EXPECTED__, "matrix_mismatch"
"""
    matrix.case("pytest", {"pyproject.toml": "[tool.pytest.ini_options]\n",
                           "test_probe.py": test.replace("__EXPECTED__", "17")},
                {"test_probe.py": test.replace("__EXPECTED__", "18")}, "matrix_mismatch",
                action="test", artifact="tested.ok")


def run(matrix):
    if sys.platform == "linux" and platform.machine() in ("x86_64", "amd64"):
        assembly(matrix, compilers(matrix))
        builders(matrix)
    elif matrix.local:
        matrix.skip("ELF fixtures", "requires x86-64 Linux")
    else:
        raise RuntimeError("native suite requires x86-64 Linux")
    scripts(matrix)
