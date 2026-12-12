//! File names and executable profiles shared by discovery, prewarm and impact.
use std::path::Path;

pub(super) fn manifest(name: &str) -> Option<&'static str> {
    Some(match name {
        "Cargo.toml" => "cargo",
        "go.mod" | "go.work" => "go",
        "settings.gradle" | "settings.gradle.kts" | "build.gradle" | "build.gradle.kts" => "gradle",
        "pom.xml" => "maven",
        "CMakeLists.txt" => "cmake",
        "Makefile" | "makefile" | "GNUmakefile" => "make",
        "build.ninja" => "ninja",
        "meson.build" => "meson",
        "package.json" => "npm",
        "tsconfig.json" => "tsc",
        "deno.json" | "deno.jsonc" => "deno",
        "pyproject.toml" | "setup.py" | "setup.cfg" => "python",
        "Package.swift" => "swift",
        "Rakefile" => "rake",
        "composer.json" => "composer",
        "build.zig" => "zig",
        "pubspec.yaml" => "dart",
        "Gemfile" => "bundler",
        "WORKSPACE" | "WORKSPACE.bazel" | "MODULE.bazel" | "BUILD" | "BUILD.bazel" => "bazel",
        "justfile" | "Justfile" => "just",
        "Taskfile.yaml" | "Taskfile.yml" => "task",
        "build.sbt" => "sbt",
        "mix.exs" => "mix",
        "dune-project" => "dune",
        "stack.yaml" | "cabal.project" => "cabal",
        "Project.toml" => "julia",
        "Dockerfile" | "compose.yaml" | "compose.yml" | "docker-compose.yml" => "docker",
        "Cargo.lock" | "rust-toolchain.toml" | "go.sum" | "go.work.sum" | "libs.versions.toml"
        | "gradle.properties" | "Directory.Build.props" | "Directory.Build.targets"
        | "Directory.Packages.props" | "global.json" | "requirements.txt" | "Pipfile"
        | "poetry.lock" | "uv.lock" | "package-lock.json" | "yarn.lock" | "bun.lock"
        | "pnpm-lock.yaml" | "pnpm-workspace.yaml" | "build.zig.zon" | "CMakePresets.json"
        | "compile_commands.json" | "composer.lock" | "Gemfile.lock" => "",
        _ => match Path::new(name).extension()?.to_str()? {
            "sln" | "slnx" | "csproj" | "fsproj" | "vbproj" => "dotnet",
            "props" | "targets" | "cabal" => "",
            _ => return None,
        },
    })
}

pub(super) fn profiles(system: &'static str, name: &str) -> Vec<&'static str> {
    match system {
        "npm" => vec!["npm", "pnpm", "yarn", "bun"],
        "python" if name == "pyproject.toml" => vec!["python", "pytest", "uv", "poetry"],
        "python" => vec!["python", "pytest"],
        "dotnet" => vec!["dotnet", "msbuild"],
        "composer" => vec!["composer", "phpunit"],
        "" => match Path::new(name).extension().and_then(|x| x.to_str()).unwrap_or("") {
            "rs" => vec!["rustc"], "java" => vec!["javac"], "kt" => vec!["kotlinc"],
            "py" => vec!["python", "pytest"], "ts" | "tsx" | "js" | "jsx" => vec!["deno"],
            "c" => vec!["gcc", "clang"], "cc" | "cpp" | "cxx" => vec!["g++", "clang++"],
            "s" => vec!["as", "clang"], "S" => vec!["cc", "clang"],
            "asm" | "nasm" => vec!["nasm"], "o" | "obj" => vec!["objdump", "llvm-objdump"],
            _ => vec![],
        },
        _ => vec![system],
    }
}

pub(super) fn language(system: &str) -> &'static str {
    match system {
        "cargo" | "rustc" => "Rust",
        "gradle" | "maven" | "sbt" => "JVM",
        "javac" => "Java", "kotlinc" => "Kotlin", "dotnet" | "msbuild" => ".NET", "go" => "Go",
        "npm" | "pnpm" | "bun" | "yarn" | "tsc" | "deno" => "JavaScript/TypeScript",
        "python" | "pytest" | "uv" | "poetry" => "Python", "swift" => "Swift",
        "composer" | "phpunit" => "PHP", "rake" | "bundler" => "Ruby",
        "zig" => "Zig", "dart" => "Dart", "mix" => "Elixir", "cabal" => "Haskell",
        "dune" => "OCaml", "julia" => "Julia",
        "bash" | "sh" | "zsh" | "ksh" | "fish" | "shellcheck" | "cmd" | "pwsh" => "Shell",
        "as" | "cc" | "nasm" | "objdump" | "llvm-objdump" => "Assembly",
        "gcc" | "g++" | "clang" | "clang++" | "cmake" | "meson" => "C/C++",
        _ => "multi",
    }
}
