"""Package scripts, TypeScript, Python distributions, Ruby and PHP."""

import json


def javascript(matrix):
    package = {"name": "probe", "version": "1.0.0", "private": True,
               "scripts": {"build": "node build.js", "test": "node verify.js"}}
    files = {"package.json": json.dumps(package),
             "build.js": 'require("fs").writeFileSync("built.ok", "built");\n'}
    tests = {"verify.js": """\
require("fs").writeFileSync("tested.ok", "ran");
require("assert").strictEqual(17, __EXPECTED__, "matrix_mismatch");
"""}
    for tool in ("npm", "pnpm", "yarn", "bun"):
        matrix.case(tool, files, {"build.js": 'throw new Error("matrix_rejected");\n'},
                    "matrix_rejected", artifact="built.ok", tests=tests, normal=tool == "bun")
    source = {"probe.ts": "const value: number = 17;\n"}
    broken = {"probe.ts": "const value: number = MissingProbe;\n"}
    matrix.case("tsc", {**source, "tsconfig.json": '{"files":["probe.ts"]}'},
                broken, "TS2304|Cannot find name .MissingProbe", artifact="probe.js")
    matrix.case("deno", source, broken, "TS2304|Cannot find name .MissingProbe",
                path="probe.ts", action="check", absent="probe.js")


def python(matrix):
    files = {"pyproject.toml": """\
[build-system]
requires = ["setuptools", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "probe"
version = "1.0.0"
""", "setup.py": "from setuptools import setup\nsetup(py_modules=['probe'])\n",
             "probe.py": "value = 17\n"}
    for tool in ("python", "uv"):
        matrix.case(tool, files, {"setup.py": 'raise RuntimeError("matrix_rejected")\n'},
                    "matrix_rejected", artifact="dist/probe-1.0.0-*.whl", magic=b"PK",
                    normal=tool == "uv")


def run(matrix):
    javascript(matrix)
    python(matrix)
    matrix.case("rake", {"Rakefile": """\
task :default do
  File.write('built.ok', 'built')
end
task :test do
  load './verify.rb'
end
"""}, {"Rakefile": "task(:default) { raise 'matrix_rejected' }\n"},
                "matrix_rejected", artifact="built.ok", tests={"verify.rb": """\
File.write('tested.ok', 'ran')
raise 'matrix_mismatch' unless 17 == __EXPECTED__
"""})
    package = {"name": "example/probe",
               "scripts": {"build": "@php build.php", "test": "@php verify.php"}}
    matrix.case("composer", {"composer.json": json.dumps(package),
                             "build.php": '<?php file_put_contents("built.ok", "built");\n'},
                {"build.php": '<?php throw new Exception("matrix_rejected");\n'},
                "matrix_rejected", artifact="built.ok", normal=True, tests={"verify.php": """\
<?php
file_put_contents("tested.ok", "ran");
if (17 !== __EXPECTED__) { throw new Exception("matrix_mismatch"); }
"""})
