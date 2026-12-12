"""Additional project profiles, installed only on ephemeral CI workers."""


def run(matrix):
    matrix.case("just", {"justfile": "build:\n    echo ok > built.ok\n"},
                {"justfile": "build:\n    echo 'error: matrix_rejected' >&2 && exit 1\n"},
                "matrix_rejected", artifact="built.ok")
    matrix.case("task", {"Taskfile.yml": "version: '3'\ntasks:\n  build:\n    - echo ok > built.ok\n"},
                {"Taskfile.yml": "version: '3'\ntasks:\n  build:\n    - \"echo 'error: matrix_rejected' >&2 && exit 1\"\n"},
                "matrix_rejected", artifact="built.ok")
    matrix.case("zig", {"build.zig": """\
const std = @import("std");
pub fn build(b: *std.Build) void {
    const exe = b.addExecutable(.{
        .name = "probe",
        .root_source_file = b.path("main.zig"),
        .target = b.standardTargetOptions(.{}),
        .optimize = .Debug,
    });
    b.installArtifact(exe);
}
""", "main.zig": "pub fn main() void {}\n"},
                {"main.zig": 'comptime { @compileError("matrix_rejected"); }\npub fn main() void {}\n'},
                "matrix_rejected", artifact="zig-out/bin/probe", normal=True)
    matrix.case("dart", {"pubspec.yaml": "name: probe\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\n",
                         "bin/main.dart": "void main() { print(17); }\n"},
                {"bin/main.dart": "void main() { matrix_rejected(); }\n"},
                "matrix_rejected", artifact="main.exe", normal=True)
    manifest = """\
[tool.poetry]
name = "probe"
version = "1.0.0"
description = "Fixture"
authors = ["Example <dev@example.org>"]

[tool.poetry.dependencies]
python = ">=3.10,<4.0"

[build-system]
requires = ["poetry-core"]
build-backend = "poetry.core.masonry.api"
"""
    matrix.case("poetry", {"pyproject.toml": manifest, "probe/__init__.py": "VALUE = 1\n"},
                {"pyproject.toml": manifest.replace('version = "1.0.0"', 'version = "not_a_version"')},
                "invalid.*version|not_a_version", artifact="dist/probe-1.0.0-*.whl", normal=True)
    matrix.case("bundler", {"Gemfile": "source 'https://rubygems.org'\ngem 'rake'\n"},
                {"Gemfile": "source 'https://rubygems.org'\ngem 'not_a_real_matrix_dependency'\n"},
                "not_a_real_matrix_dependency|dependencies.*not.*satisfied|missing gem",
                action="check", artifact="Gemfile.lock", normal=True)
    test = r"""<?php
class ProbeTest extends PHPUnit\Framework\TestCase {
    public function testValue(): void {
        file_put_contents("tested.ok", "ran");
        $this->assertSame(17, EXPECTED, "matrix_mismatch");
    }
}
"""
    matrix.case("phpunit", {"composer.json": "{}", "tests/ProbeTest.php": test.replace("EXPECTED", "17")},
                {"tests/ProbeTest.php": test.replace("EXPECTED", "18")},
                "matrix_mismatch", action="test", artifact="tested.ok", normal=True)
