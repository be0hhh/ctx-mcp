"""Black-box CLI authority and passive MCP regressions for Linux."""

import argparse
import json
from pathlib import Path
import shlex
import subprocess
from tempfile import TemporaryDirectory


def executable(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o700)


def make_selection(build, repo: Path, trap: str) -> None:
    for name in ("first", "second project", "mixed"):
        directory = repo / name
        directory.mkdir()
        (directory / "Makefile").write_text("all:\n\t@pwd >> visited\nbuild: all\n")
    (repo / "mixed/build.ninja").write_text(
        "rule record\n  command = pwd >> visited\nbuild all: record\ndefault all\n"
    )
    result = build("mixed", "--deps", "normal", "--run", "--json", exit_code=2)
    error = json.loads(result.stdout)
    assert error["status"] == "ambiguous", error
    assert all(name in error["error"].lower() for name in ("make", "ninja")), error
    assert not list(repo.rglob("visited")), "ambiguous project executed"
    build("mixed", "--system", "make", "--deps", "normal", "--run")
    assert (repo / "mixed/visited").read_text().splitlines() == [str(repo / "mixed")]

    duplicate = repo / "two-makes"
    duplicate.mkdir()
    for filename in ["Makefile", "GNUmakefile"]:
        (duplicate / filename).write_text(f"all:\n\t@echo {filename} >> visited\n")
    for options in [(), ("--system", "make")]:
        build("two-makes", *options, "--run", exit_code=2)
    build("two-makes/Makefile", "--run")
    assert (duplicate / "visited").read_text() == "Makefile\n"

    for tool, names in [("just", ("justfile", "Justfile")), ("task", ("Taskfile.yml", "Taskfile.yaml"))]:
        folder = repo / tool
        folder.mkdir()
        for filename in names:
            (folder / filename).write_text("build: echo one")
        for options in [(), ("--system", tool)]:
            build(tool, *options, "--run", exit_code=2)
        for filename in names:
            chosen = json.loads(build(str(folder / filename), "--json").stdout)
            assert chosen["steps"][0]["args"][1] == "./" + filename
    (repo / "pyproject.toml").write_text("[tool.poetry]")
    (repo / "first/setup.py").write_text("")
    build("first", "--system", "poetry", "--deps", "normal", "--run", exit_code=2)
    php = repo / "php"
    php.mkdir()
    (php / "composer.json").write_text("{}")
    (php / "tests").symlink_to(repo / "first", target_is_directory=True)
    build("php", "--system", "phpunit", "--deps", "normal", "--run", exit_code=2)
    (php / "tests").unlink()
    (php / "tests").mkdir()
    build("php", "--system", "phpunit", "--deps", "normal")
    js = repo / "web"
    js.mkdir()
    (js / "package.json").write_text("{}")
    (js / "pnpm-lock.yaml").symlink_to(repo / "first/Makefile")
    assert json.loads(build("web", "--json").stdout)["system"] == "npm"

    # Both relative and absolute PATH entries can point back into the workspace.
    shadow = repo / "bin"
    shadow.mkdir()
    executable(shadow / "make", trap)
    selected = repo / "second project"
    path = f"bin:{shadow}:/usr/bin:/bin"
    args = (selected.name, "--deps", "normal")
    preview = json.loads(build(*args, "--json", PATH=path).stdout)
    assert preview["status"] == "preview" and preview["system"] == "make", preview
    assert Path(preview["cwd"]) == selected, preview
    assert not (selected / "visited").exists(), "preview executed Makefile"
    missing = build(*args, "--run", PATH=str(shadow), exit_code=127)
    assert "tool_missing" in missing.stdout + missing.stderr, missing
    build(*args, "--run", PATH=path)
    assert (selected / "visited").read_text().splitlines() == [str(selected)]
    assert not (repo / "first/visited").exists(), "sibling Makefile executed"


def gradle_selection(build, repo: Path, spies: Path) -> None:
    root = repo / "jvm"
    nested = root / "apps/server"
    nested.mkdir(parents=True)
    (root / "settings.gradle.kts").write_text('include(":apps:server")\n')
    (nested / "build.gradle.kts").write_text("plugins { java }\n")
    wrapper = root / "gradlew"
    executable(wrapper, 'printf "%s\\n" "$PWD" "$@" >> invoked\n')
    args = ("jvm/apps/server", "--action", "test")
    plan = json.loads(build(*args, "--json").stdout)
    assert plan["status"] == "preview" and plan["system"] == "gradle", plan
    assert Path(plan["cwd"]) == root and ":apps:server" in plan["modules"], plan
    step, = plan["steps"]
    assert Path(step["program"]).name == "gradle", step
    assert ":apps:server:test" in step["args"] and "--offline" in step["args"], step
    explicit = (*args, "--wrapper", "--deps", "normal")
    plan = json.loads(build(*explicit, "--json").stdout)
    assert Path(plan["steps"][0]["program"]) == wrapper, plan
    log = root / "invoked"
    assert not log.exists(), "wrapper executed during preview"
    alternative = nested / "build.gradle"
    alternative.write_text("plugins { id 'java' }\n")
    for selected in (nested, alternative, nested / "build.gradle.kts"):
        build(str(selected), "--wrapper", "--deps", "normal", "--run", exit_code=2)
    assert not log.exists(), "ambiguous Gradle inputs executed a wrapper"
    alternative.unlink()
    # A real --run with a local SDK stand-in must leave the wrapper untouched.
    executable(spies / "gradle", 'printf "%s\\n" "$@" > sdk-args\n')
    build(*args, "--run", PATH=str(spies))
    sdk_args = (root / "sdk-args").read_text().splitlines()
    assert "--offline" in sdk_args and ":apps:server:test" in sdk_args, sdk_args
    assert not log.exists(), "wrapper ran without --wrapper"
    build(*explicit, "--run")
    calls = log.read_text().splitlines()
    assert calls[0] == str(root) and calls.count(":apps:server:test") == 1, calls
    assert "--offline" not in calls, calls
    log.unlink()
    executable(wrapper, 'printf "%s\\n" called >> invoked\nexit 19\n')
    build(*explicit, "--run", exit_code=19)
    assert log.read_text() == "called\n", "failed wrapper was retried"


def shell_authority(build, repo: Path, spies: Path, trap: str) -> None:
    scripts = repo / "scripts"
    scripts.mkdir()
    script = scripts / "release λ"
    script.write_text("#!/usr/bin/env bash\n# syntax_body_canary\nprintf '%s\\0' \"$@\" > received\n")
    script.chmod(0o700)
    name = str(script.relative_to(repo))
    alias = repo / "linked-scripts"
    alias.symlink_to(scripts, target_is_directory=True)
    build(str(alias / script.name), "--action", "script", "--run", exit_code=2)
    assert not (scripts / "received").exists()
    startup = repo / "startup.sh"
    startup.write_text(trap)
    # Bash -n can ignore startup files itself. Observe the environment before Bash starts.
    executable(spies / "bash",
               'if [ -n "$BASH_ENV$ENV$SHELLOPTS" ]; then\n' + trap +
               'fi\nprintf checked > syntax-check\nexec /bin/bash "$@"\n')
    checked = build(name, "--action", "check", "--run", PATH=f"{spies}:/usr/bin:/bin",
                    BASH_ENV=str(startup), ENV=str(startup), SHELLOPTS="verbose:invalid_startup_option")
    assert (scripts / "syntax-check").read_text() == "checked"
    for canary in ("syntax_body_canary", "invalid_startup_option"):
        assert canary not in checked.stdout + checked.stderr, checked
    build("scripts", "--action", "script", "--run", exit_code=2)
    args = (name, "--action", "script")
    build(*args)
    assert not list(repo.rglob("received")), "script ran without both authorizations"
    injection = shlex.quote(str(repo / "substitution"))
    values = ["two words", "*", "--run", f"$(printf x > {injection})", "a;b", ""]
    build(*args, "--run", "--", *values)
    assert not (repo / "substitution").exists(), "shell command substitution ran"
    assert (scripts / "received").read_bytes() == b"".join(arg.encode() + b"\0" for arg in values)


def passive_inspection(ctx: Path, repo: Path, env: dict, spies: Path, trap: str) -> None:
    # The explicit MCP root is narrower than the enclosing git workspace.
    scope = repo / "scope"
    scope.mkdir()
    (repo / "jvm").rename(scope / "jvm")
    executable(scope / "jvm/gradlew", trap)
    executable(scope / "probe.sh", trap)
    for name in ("git", "rg", "gradle", "make", "cargo", "bash", "sh", "java"):
        executable(spies / name, trap)
    for directory in (scope / ".secrets", repo / "outside", scope / "neighbor"):
        directory.mkdir()
        (directory / "Cargo.toml").write_text('[package]\nname = "forbidden_canary"\nversion = "0.1.0"\n')
    (scope / "escape").symlink_to(repo / "outside", target_is_directory=True)
    (scope / "alias").symlink_to(scope / ".secrets", target_is_directory=True)
    (scope / "linked").mkdir()
    (scope / "linked/Cargo.toml").symlink_to(scope / "neighbor/Cargo.toml")

    frames = [
        {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list"},
    ]
    selected = {"view": "build", "paths": ["jvm"], "system": "gradle", "wrapper": True, "deps": "normal"}
    requests = [selected, {"view": "build", "paths": ["probe.sh"], "action": "script"}]
    for path in (".secrets/Cargo.toml", "alias/Cargo.toml", "escape", "../outside", "linked"):
        requests.append({"view": "build", "paths": [path]})
    for bad in ({"paths": "jvm"}, {"paths": []}, {"paths": ["jvm", 3]}, {"run": True},
                {"wrapper": "true"}, {"unknown": 1}, {"duplicate_view": "build"}):
        requests.append({**selected, **bad})
    for index, arguments in enumerate(requests, 3):
        frames.append({"id": index, "method": "tools/call",
                       "params": {"name": "ctx_inspect", "arguments": arguments}})
    # Preserve duplicate object members on the wire.
    wire = "".join(json.dumps({"jsonrpc": "2.0", **frame}) + "\n" for frame in frames)
    result = subprocess.run(
        [ctx, "mcp", "--repo-root", scope], cwd=repo, env={**env, "PATH": str(spies)},
        input=wire.replace('"duplicate_view"', '"view"'), text=True, capture_output=True, timeout=20,
    )
    assert result.returncode == 0, result.stderr
    assert "forbidden_canary" not in result.stdout + result.stderr, "manifest outside scope disclosed"
    replies = {row["id"]: row["result"] for row in map(json.loads, result.stdout.splitlines())}
    assert replies[1]["protocolVersion"] == "2025-06-18", replies[1]
    tools = replies[2]["tools"]
    assert len(tools) == 11 and sum(t["name"] == "ctx_inspect" for t in tools) == 1, tools
    for index in (3, 4):
        reply = replies[index]
        assert not reply.get("isError"), reply
        plan = reply["structuredContent"]
        assert plan == json.loads(reply["content"][0]["text"]), reply
        assert plan["status"] == "preview", plan
    gradle = replies[3]["structuredContent"]
    assert ":apps:server" in gradle["modules"], gradle
    assert Path(gradle["steps"][0]["program"]) == scope / "jvm/gradlew", gradle
    for index, request in enumerate(requests[2:], 5):
        assert replies[index].get("isError") is True, (request, replies[index])


def run(ctx: Path) -> None:
    ctx = ctx.resolve(strict=True)
    with TemporaryDirectory(prefix="build-contract-") as work:
        base = Path(work).resolve()
        repo = base / "repo"
        (repo / ".git").mkdir(parents=True)
        home = base / "home"
        spies = home / ".local/bin"
        spies.mkdir(parents=True)
        # Disable initialize's background warm-up and updater for this stdio session.
        env = {
            "PATH": "/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C.UTF-8",
            "AGENT_CTX_HOME": str(home), "AGENT_CTX_INPROC": "1", "AGENT_CTX_NO_UPDATE_CHECK": "1",
            "AGENT_CTX_RUNTIME_DIR": str(base / "runtime"), "AGENT_CTX_SNAPSHOT_PATH": str(base / "snapshot"),
        }
        marker = base / "unexpected"
        trap = f'printf "%s\\n" "$0" >> {shlex.quote(str(marker))}\nexit 88\n'

        def build(*args: str, exit_code: int = 0, **variables: str) -> subprocess.CompletedProcess:
            result = subprocess.run([ctx, "build", *args], cwd=repo, env={**env, **variables},
                                    capture_output=True, text=True, timeout=20)
            assert not marker.exists(), marker.read_text()
            assert result.returncode == exit_code, result
            return result

        make_selection(build, repo, trap)
        gradle_selection(build, repo, spies)
        shell_authority(build, repo, spies, trap)
        passive_inspection(ctx, repo, env, spies, trap)
        assert not marker.exists(), marker.read_text()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ctx", required=True, type=Path)
    run(parser.parse_args().ctx)
