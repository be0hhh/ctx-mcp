//! Construct argv only. External programs are resolved and run exclusively by the CLI.
use super::*;

fn step(program: &str, args: &[&str]) -> Step {
    Step { program: program.into(), args: args.iter().map(|s| s.to_string()).collect() }
}

impl Step {
    fn option(&mut self, flag: &str, value: Option<&str>) {
        if let Some(s) = value { self.args.extend([flag.into(), s.into()]); }
    }
}

fn actions(system: &str, extension: &str) -> Vec<&'static str> {
    match system {
        "cargo" | "go" => vec!["build", "test", "check"],
        "gradle" | "maven" | "dotnet" | "cmake" | "make" | "ninja" | "meson"
        | "swift" | "rake" | "composer" | "npm" | "pnpm" | "yarn" | "bun" => vec!["build", "test"],
        "bash" | "sh" | "zsh" | "ksh" | "fish" => vec!["check", "script"],
        "shellcheck" | "deno" | "bundler" => vec!["check"],
        "just" | "task" | "zig" | "dart" | "poetry" | "msbuild" => vec!["build"],
        "pytest" | "phpunit" => vec!["test"],
        "python" if extension == "py" => vec!["check"],
        "clang" if matches!(extension, "s" | "S") => vec!["assemble"],
        "as" | "cc" | "nasm" => vec!["assemble"],
        "objdump" | "llvm-objdump" => vec!["disassemble"],
        "javac" | "kotlinc" | "rustc" | "gcc" | "g++" | "clang" | "clang++" | "tsc"
        | "uv" | "python" => vec!["build"],
        _ => vec![],
    }
}

fn output(plan: &Plan, path: &Path, suffix: &str) -> Result<String, String> {
    let file = path.with_extension(suffix);
    let dest = plan.cwd.join(&file);
    if !dest.starts_with(&plan.cwd) || dest.is_symlink()
        || is_sensitive_path_with_ws(&dest, Some(&plan.cwd), true)
    {
        return Err("unsafe artifact path".into());
    }
    if let Ok(m) = dest.metadata() {
        if !m.is_file() { return Err("invalid artifact destination".into()) }
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&m) != 1 { return Err("linked artifact".into()) }
    }
    Ok(file.to_string_lossy().into_owned())
}

pub(super) fn prepare(plan: &mut Plan, req: &Request, root: &Path) -> Result<Option<Recipe>, String> {
    let system = plan.system.as_str();
    let name = plan.files.first().and_then(|p| p.file_name()).and_then(|n| n.to_str())
        .ok_or("unsupported file name")?;
    // A relative operand beginning with ./ also protects files named like flags or @response files.
    let input = format!("./{name}");
    let path = Path::new(&input);
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    plan.actions = actions(system, ext);
    if plan.actions.is_empty() {
        plan.limitations.push("navigation only, no verified executable profile".into());
        return Ok(None);
    }
    let action = req.action.as_deref().unwrap_or(plan.actions[0]);
    if !plan.actions.contains(&action) { return Err(format!("unsupported action for {system}")) }
    let module = plan.module.as_deref();
    let profile = req.profile.as_deref();
    let target = req.target.as_deref();
    let offline = !req.normal_deps;
    if module.is_some() && !matches!(system, "gradle" | "cargo" | "go" | "maven" | "dotnet")
        || profile.is_some() && !matches!(system, "cargo" | "cmake" | "dotnet" | "swift")
        || target.is_some() && !matches!(system, "cargo" | "gradle" | "ninja" | "make" | "cmake" | "meson" | "swift" | "rake" | "npm" | "pnpm" | "yarn" | "bun")
        || target.is_some() && action != "build"
        || req.wrapper && !matches!(system, "gradle" | "maven")
    {
        return Err(format!("unsupported selector for {system} {action}"));
    }
    if offline && (req.wrapper || matches!(system, "swift" | "bun" | "uv" | "composer" | "zig" | "poetry" | "dart" | "bundler" | "phpunit")) {
        plan.limitations.push("select --deps normal to allow this dependency mode or wrapper".into());
        return Ok(None);
    }
    if offline {
        plan.limitations.push("offline options where available, project code can still access the network".into());
    }
    let mut steps = Vec::new();
    let mut cmd = match system {
        "cargo" => {
            let mut cmd = step("cargo", &[action]);
            if offline { cmd.args.push("--offline".into()) }
            cmd.option("-p", module);
            cmd.option("--profile", profile);
            cmd.option("--target", target);
            cmd
        }
        "go" => {
            if name == "go.work" && module.is_none() {
                plan.limitations.push("choose --module DIR in the Go workspace".into());
                return Ok(None);
            }
            let op = if action == "check" { "vet" } else { action };
            let pkg = module.map(|s| format!("./{}/...", s.trim_start_matches("./")))
                .unwrap_or_else(|| "./...".into());
            step("go", &[op, &pkg])
        }
        "gradle" => {
            let task = target.unwrap_or(action);
            let task = match module {
                Some(id) => format!(":{}:{task}", id.trim_start_matches(':')),
                None => task.into(),
            };
            let mut cmd = step("gradle", &["--no-daemon", "-Porg.gradle.java.installations.auto-download=false"]);
            if offline { cmd.args.push("--offline".into()) }
            cmd.args.push(task);
            cmd
        }
        "maven" => {
            let mut cmd = step("mvn", &["-B"]);
            if offline { cmd.args.push("-o".into()) }
            cmd.option("-pl", module);
            cmd.args.push(if action == "test" { "test" } else { "package" }.into());
            cmd
        }
        "msbuild" => {
            let mut cmd = step("dotnet", &["msbuild", &input]);
            if !offline { cmd.args.push("-restore".into()) }
            cmd
        }
        "dotnet" => {
            if module.is_some_and(|m| m != name && Some(m) != path.file_stem().and_then(|s| s.to_str())) {
                return Err("select the .NET project by file name".into());
            }
            let mut cmd = step("dotnet", &[action, &input]);
            if offline { cmd.args.push("--no-restore".into()) }
            cmd.option("--configuration", profile);
            cmd
        }
        "cmake" if action == "test" => {
            let mut cmd = step("ctest", &["--test-dir", "build", "--output-on-failure"]);
            cmd.option("-C", profile);
            cmd
        }
        "cmake" => {
            let mut configure = step("cmake", &["-S", ".", "-B", "build"]);
            if offline { configure.args.push("-DFETCHCONTENT_FULLY_DISCONNECTED=ON".into()) }
            if let Some(p) = profile { configure.args.push(format!("-DCMAKE_BUILD_TYPE={p}")) }
            steps.push(configure);
            let mut cmd = step("cmake", &["--build", "build"]);
            cmd.option("--target", target);
            cmd.option("--config", profile);
            cmd
        }
        "meson" if action == "test" => step("meson", &["test", "-C", "build", "--print-errorlogs"]),
        "meson" => {
            let mut setup = step("meson", &["setup", "build"]);
            if offline { setup.args.push("--wrap-mode=nodownload".into()) }
            steps.push(setup);
            let mut cmd = step("meson", &["compile", "-C", "build"]);
            cmd.args.extend(target.map(String::from));
            cmd
        }
        "make" | "ninja" | "rake" => {
            let mut cmd = step(system, &["-f", &input]);
            cmd.args.extend(target.or((action == "test").then_some("test")).map(String::from));
            cmd
        }
        "python" if action == "check" => step("python3", &["-I", "-m", "py_compile", &input]),
        "python" => step("python3", &["-m", "build", "--no-isolation"]),
        "pytest" => step("python3", &["-m", "pytest", if ext == "py" { &input } else { "." }]),
        "uv" | "poetry" => step(system, &["build"]),
        "just" => step("just", &["--justfile", &input, "build"]),
        "task" => step("task", &["--taskfile", &input, "build"]),
        "zig" => step("zig", &["build", "-j1"]),
        "dart" => {
            let entry = plan.cwd.join("bin/main.dart");
            if !entry.is_file() || !allowed(&entry, root) {
                plan.limitations.push("executable profile requires bin/main.dart".into());
                return Ok(None);
            }
            step("dart", &["compile", "exe", "bin/main.dart", "-o", &output(plan, Path::new("./main.dart"), "exe")?])
        }
        "bundler" => step("bundle", &["check"]),
        "phpunit" => {
            if !plan.tests.iter().any(|p| p == "tests") {
                return Err("PHPUnit requires a local tests directory".into());
            }
            step("phpunit", &["tests"])
        }
        "composer" => step("composer", &["run-script", action]),
        "swift" => {
            let mut cmd = step(system, &[action]);
            cmd.option("--configuration", profile);
            cmd.option("--target", target);
            cmd
        }
        "npm" | "pnpm" | "bun" | "yarn" => {
            let mut cmd = step(system, &[]);
            if offline && matches!(system, "yarn" | "npm") { cmd.args.push("--offline".into()) }
            cmd.args.extend(["run".into(), target.unwrap_or(action).into()]);
            cmd
        }
        "tsc" => step(system, &["-p", &input]),
        "deno" => {
            let mut cmd = step(system, &["check"]);
            if offline { cmd.args.push("--cached-only".into()) }
            if !matches!(ext, "json" | "jsonc") { cmd.args.push(input.clone()) }
            cmd
        }
        "bash" | "sh" | "ksh" | "zsh" | "fish" => {
            let mut cmd = step(system, &[]);
            if action == "check" {
                if system == "zsh" { cmd.args.push("-f".into()) }
                if system == "fish" { cmd.args.push("--no-config".into()) }
                cmd.args.push("-n".into());
            }
            cmd.args.push(input);
            cmd.args.extend(req.args.iter().cloned());
            cmd
        }
        "shellcheck" | "javac" => step(system, &[&input]),
        "kotlinc" => step(system, &[&input, "-d", &output(plan, path, "jar")?]),
        "rustc" => step(system, &[&input, "-o", &output(plan, path, std::env::consts::EXE_EXTENSION)?]),
        "objdump" | "llvm-objdump" => step(system, &["-d", &input]),
        "as" => step(system, &["-o", &output(plan, path, "o")?, &input]),
        "nasm" => step(system, &["-f", "elf64", "-o", &output(plan, path, "o")?, &input]),
        "gcc" | "g++" | "clang" | "clang++" | "cc" => {
            step(system, &["-c", &input, "-o", &output(plan, path, "o")?])
        }
        _ => return Err("unavailable build profile".into()),
    };
    if matches!(system, "cmake" | "meson") && plan.cwd.join("build").is_symlink() {
        return Err("linked build directory refused".into());
    }
    if req.wrapper {
        let filename = if system == "gradle" { "gradlew" } else { "mvnw" };
        if cfg!(windows) || !plan.wrappers.iter().any(|s| s == filename) {
            return Err("requested wrapper unavailable or unsupported".into());
        }
        cmd.program = plan.cwd.join(filename).to_str().ok_or("invalid wrapper path")?.into();
    }
    steps.push(cmd);
    Ok(Some(Recipe {
        system: system.into(), action: action.into(), root: root.to_owned(),
        cwd: plan.cwd.clone(), steps, normal_deps: req.normal_deps,
    }))
}
