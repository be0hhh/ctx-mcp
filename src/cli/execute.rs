//! Launch only an explicit CLI recipe. We trust the OS, installed SDKs, the user's
//! home and their contents. Filtering PATH protects initial tool selection, not
//! against a compromised installation, concurrent replacement or project code
//! executed by a build system. Offline options are not a network sandbox.

use super::diag;
use crate::base::platform::hidden_command;
use crate::project::Recipe;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

// Do not use platform::resolve_tool here. Its unrestricted PATH lookup, process
// cache and bare-name fallback are unsuitable for project-dependent execution.
fn sdk_path(path: &Path, home: Option<&Path>) -> bool {
    #[cfg(windows)]
    let path = path.to_str().and_then(|s| s.strip_prefix(r"\\?\")).map(Path::new).unwrap_or(path);
    let direct = |p: &Path, dir: &str| p == Path::new(dir) || p.parent() == Some(Path::new(dir));
    if let Some(relative) = home.and_then(|h| path.strip_prefix(h).ok()) {
        if [".cargo/bin", ".dotnet", ".bun/bin", ".deno/bin", ".local/bin", "go/bin", "scoop/shims"]
            .iter().any(|dir| direct(relative, dir))
            || [".rustup/toolchains", ".sdkman/candidates", ".nvm/versions/node", ".local/lib/node_modules", "AppData/Local/Programs/Python"]
                .iter().any(|dir| relative.starts_with(dir)) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        let text = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        let local = Path::new(&text);
        ["c:/windows/system32", "c:/program files", "c:/program files (x86)",
         "c:/hostedtoolcache/windows", "c:/programdata/chocolatey/bin"]
            .iter().any(|dir| local.starts_with(dir))
    }
    #[cfg(not(windows))]
    {
        ["/bin", "/usr/bin", "/usr/local/bin"].iter().any(|dir| direct(path, dir))
            || ["/opt/hostedtoolcache", "/opt/gradle",
         "/opt/homebrew", "/home/linuxbrew/.linuxbrew", "/usr/local/go", "/usr/local/swift",
         "/usr/share/dotnet", "/usr/share/gradle", "/usr/share/kotlinc", "/usr/share/maven",
         "/usr/lib/jvm", "/Library/Developer/CommandLineTools", "/Library/Java/JavaVirtualMachines"]
            .iter().any(|dir| path.starts_with(dir))
            || (path.starts_with("/Applications")
                && path.to_string_lossy().starts_with("/Applications/Xcode")
                && path.to_string_lossy().contains(".app/Contents/Developer/Toolchains/"))
    }
}

fn search_dirs(path: &OsStr, home: Option<&Path>, recipe: &Recipe, libraries: bool) -> Vec<PathBuf> {
    let trusted = |dir: &Path| {
        if libraries {
            // setup-python puts libpython alongside the hosted SDK.
            return dir.starts_with("/opt/hostedtoolcache") && dir.ends_with("lib");
        }
        sdk_path(dir, home) && (cfg!(windows) || dir.ends_with("bin")
            || dir.ends_with("dotnet") || dir.ends_with(".dotnet"))
    };
    let mut dirs = Vec::new();
    let current = env::current_dir().and_then(|dir| dir.canonicalize()).ok();
    for dir in env::split_paths(path) {
        if !dir.is_absolute() || !trusted(&dir) { continue; }
        let Ok(real) = dir.canonicalize() else { continue; };
        if !trusted(&real) || current.as_ref() == Some(&real) || real.starts_with(&recipe.root)
            || real.starts_with(&recipe.cwd) || !real.is_dir() || dirs.contains(&real) {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(meta) = real.metadata() else { continue };
            // Private home directories also protect SDK directories on filesystems
            // reporting permissive modes for all their children.
            if meta.mode() & 0o002 != 0 && !home.is_some_and(|h| {
                real.starts_with(h) && h.metadata().is_ok_and(|m|
                    m.uid() == meta.uid() && m.mode() & 0o077 == 0)
            }) { continue; }
        }
        dirs.push(real);
    }
    dirs
}

fn executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else { return false; };
    if !meta.is_file() { return false; }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 || mode & 0o002 != 0 { return false; }
    }
    let ext = path.extension().and_then(OsStr::to_str).unwrap_or_default();
    if ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat") { return false; }
    // Refuse executable text without an interpreter. execvp can otherwise
    // silently hand it to /bin/sh on ENOEXEC, even with an absolute path.
    let mut head = [0; 4];
    if fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_err() { return false; }
    if cfg!(windows) { return ext.eq_ignore_ascii_case("exe") && head.starts_with(b"MZ"); }
    head.starts_with(b"#!") || &head == b"\x7fELF"
        || matches!(u32::from_be_bytes(head), 0xfeedface | 0xfeedfacf | 0xcefaedfe
            | 0xcffaedfe | 0xcafebabe | 0xcafebabf | 0xbebafeca | 0xbfbafeca)
}

fn resolve(program: &str, recipe: &Recipe, dirs: &[PathBuf], home: Option<&Path>) -> Option<PathBuf> {
    let path = Path::new(program);
    if path.is_absolute() {
        // Only an explicitly selected wrapper or a policy-provided project
        // driver reaches this branch. Do not follow a changed project symlink.
        return (path.starts_with(&recipe.cwd) && path.canonicalize().ok()? == path
            && executable(path)).then(|| path.to_owned());
    }
    if program.is_empty() || program.starts_with('.')
        || !program.bytes().all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b)) {
        return None;
    }
    let ext = path.extension().and_then(OsStr::to_str).unwrap_or_default();
    if ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat") { return None; }
    let suffix = if ext.eq_ignore_ascii_case("exe") { "" } else { env::consts::EXE_SUFFIX };
    let name = format!("{program}{suffix}");
    dirs.iter().find_map(|dir| {
        let candidate = dir.join(&name);
        let real = candidate.canonicalize().ok()?;
        if real.starts_with(&recipe.root) || real.starts_with(&recipe.cwd) { return None; }
        // Distro symlinks (e.g. npm -> /usr/share/nodejs/.../npm-cli.js).
        let installed = sdk_path(&real, home) || (!cfg!(windows)
            && ["/usr/share", "/usr/lib", "/usr/libexec", "/usr/local/lib"]
                .iter().any(|prefix| real.starts_with(prefix)));
        // Validate the destination but preserve the invoked name for proxies
        // such as cargo -> rustup, clang++ -> clang and sh -> dash.
        (installed && executable(&real)).then_some(candidate)
    })
}

fn environment(cmd: &mut Command, path: &OsStr, normal_deps: bool) {
    cmd.env("PATH", path);
    for name in ["BASH_ENV", "ENV", "BASHOPTS", "SHELLOPTS", "CDPATH", "FPATH", "ZDOTDIR",
                 "PROMPT_COMMAND", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
                 "DYLD_LIBRARY_PATH", "NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "RUBYOPT",
                 "PERL5OPT", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
                 "MAKEFILES", "MAKEFLAGS", "GNUMAKEFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"] {
        cmd.env_remove(name);
    }
    for (name, _) in env::vars_os() {
        if name.to_string_lossy().starts_with("BASH_FUNC_") { cmd.env_remove(name); }
    }
    cmd.env("GOTOOLCHAIN", "local").env("RUSTUP_AUTO_INSTALL", "0")
        .env("UV_PYTHON_DOWNLOADS", "never").env("COREPACK_ENABLE_NETWORK", "0")
        .env("COREPACK_ENABLE_AUTO_PIN", "0").env("COREPACK_DEFAULT_TO_LATEST", "0")
        .env("DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE", "1").env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DENO_NO_UPDATE_CHECK", "1").env("PIP_DISABLE_PIP_VERSION_CHECK", "1");
    if !normal_deps {
        cmd.env("GOPROXY", "off").env("GONOPROXY", "none").env("GOSUMDB", "off")
            .env("CARGO_NET_OFFLINE", "true").env("npm_config_offline", "true")
            .env("YARN_ENABLE_NETWORK", "0").env("PIP_NO_INDEX", "1")
            .env("UV_OFFLINE", "1").env("COMPOSER_DISABLE_NETWORK", "1");
    }
}

pub(crate) fn execute(recipe: &Recipe) -> (i32, String) {
    let home = env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from).filter(|p| p.is_absolute());
    let dirs = search_dirs(&env::var_os("PATH").unwrap_or_default(), home.as_deref(), recipe, false);
    let libs = env::var_os("LD_LIBRARY_PATH").and_then(|value| {
        let dirs = search_dirs(&value, None, recipe, true);
        env::join_paths(dirs).ok().filter(|p| !p.is_empty())
    });
    // An empty PATH can search the working directory.
    let Ok(path) = env::join_paths(&dirs) else { return (2, "invalid SDK search path".into()); };
    let mut result = (2, "empty build recipe".into());
    for step in &recipe.steps {
        let Some(program) = resolve(&step.program, recipe, &dirs, home.as_deref()).filter(|_| !path.is_empty()) else {
            return (127, format!("tool_missing: {}. Configure a trusted executable SDK on PATH or check wrapper permissions.", step.program));
        };
        let mut cmd = hidden_command(program);
        cmd.args(&step.args);
        environment(&mut cmd, &path, recipe.normal_deps);
        if let Some(value) = &libs { cmd.env("LD_LIBRARY_PATH", value); }
        result = if recipe.action == "disassemble" {
            diag::run_listing(&mut cmd, &recipe.cwd, diag::DEFAULT_MAX_BYTES)
        } else {
            diag::run_prepared(&mut cmd, &recipe.cwd, diag::DEFAULT_MAX_BYTES)
        };
        if result.0 != 0 { break; }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::Step;

    fn recipe(root: &Path) -> Recipe {
        Recipe {
            root: root.to_owned(), cwd: root.join("selected project"),
            system: "gradle".into(), action: "build".into(), normal_deps: false,
            steps: Vec::new(),
        }
    }

    #[test]
    fn malformed_programs_never_reach_command_and_missing_tool_is_actionable() {
        let mut r = recipe(&env::temp_dir());
        for name in ["./tool", "tools/tool", "..\\tool", "npm.CmD", "test.bAT", "sh -c"] {
            assert!(resolve(name, &r, &[], None).is_none());
        }
        r.steps.push(Step { program: "no-such-ctx-sdk-270".into(), args: vec![] });
        let (code, text) = execute(&r);
        assert_eq!(code, 127);
        assert!(text.contains("tool_missing: no-such-ctx-sdk-270") && text.contains("PATH"));
    }

    #[test]
    fn startup_hooks_are_removed_and_normal_dependencies_do_not_enable_sdk_installs() {
        for normal in [false, true] {
            let mut cmd = Command::new("unused");
            environment(&mut cmd, OsStr::new("trusted"), normal);
            let vars: std::collections::HashMap<_, _> = cmd.get_envs().collect();
            for name in ["BASH_ENV", "ENV", "SHELLOPTS", "NODE_OPTIONS", "LD_PRELOAD"] {
                assert_eq!(vars[OsStr::new(name)], None);
            }
            for (name, value) in [("PATH", "trusted"), ("GOTOOLCHAIN", "local"),
                                  ("RUSTUP_AUTO_INSTALL", "0"), ("COREPACK_ENABLE_NETWORK", "0")] {
                assert_eq!(vars[OsStr::new(name)], Some(OsStr::new(value)));
            }
            assert_eq!(vars.get(OsStr::new("GOPROXY")).copied().flatten(),
                       (!normal).then_some(OsStr::new("off")));
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_installed_tools_or_selected_executable_wrappers_can_run() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let token = crate::base::security::generate_csprng_token().unwrap();
        let temp = env::temp_dir().join(format!("ctx-execute-{token}"));
        fs::create_dir(&temp).unwrap();
        let home = temp.canonicalize().unwrap();
        let mut r = recipe(&home.join("workspace"));
        let bin = home.join(".cargo/bin");
        let rogue = home.join("rogue/bin");
        let wrapper = r.cwd.join("gradlew");
        for dir in [&r.cwd, &bin, &rogue] { fs::create_dir_all(dir).unwrap(); }
        fs::write(&wrapper, "#!/bin/sh\nprintf '%s' \"$1\" > result\nexit 23\n").unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        fs::copy(&wrapper, bin.join("rustup")).unwrap();
        symlink("rustup", bin.join("cargo")).unwrap();
        symlink(&wrapper, bin.join("fake")).unwrap();
        symlink(&r.cwd, home.join(".dotnet")).unwrap();
        fs::copy(&wrapper, rogue.join("cargo")).unwrap();
        fs::write(bin.join("plain"), "exit 0\n").unwrap();
        fs::set_permissions(bin.join("plain"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::copy(&wrapper, bin.join("tool.cmd")).unwrap();
        symlink("tool.cmd", bin.join("tool")).unwrap();
        let path = env::join_paths([Path::new(""), Path::new("."), &r.cwd, &rogue,
                                    &home.join(".dotnet"), &bin]).unwrap();
        let dirs = search_dirs(&path, Some(&home), &r, false);
        assert_eq!(dirs, [bin.clone()]);
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(search_dirs(&path, Some(&home), &r, false).is_empty());
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(search_dirs(&path, Some(&home), &r, false), dirs);
        assert!(search_dirs(&path, Some(&home), &recipe(&bin), false).is_empty());
        assert_eq!(resolve("cargo", &r, &dirs, Some(&home)), Some(bin.join("cargo")));
        for name in ["tool", "fake", "plain", "tool.cmd", "gradlew", "./gradlew"] {
            assert!(resolve(name, &r, &dirs, Some(&home)).is_none());
        }
        assert!(resolve(bin.join("rustup").to_str().unwrap(), &r, &dirs, Some(&home)).is_none());

        let arg = "$(touch injected); 'literal' *";
        r.steps.push(Step { program: wrapper.to_str().unwrap().into(), args: vec![arg.into()] });
        r.steps.push(Step { program: "must-not-run-after-failure".into(), args: vec![] });
        let (status, output) = execute(&r);
        assert_eq!(status, 23, "{output}");
        assert_eq!(fs::read_to_string(r.cwd.join("result")).unwrap(), arg);
        assert!(!r.cwd.join("injected").exists());
        fs::remove_dir_all(temp).unwrap();
    }
}
