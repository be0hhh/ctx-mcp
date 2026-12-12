//! Universal zero-dependency CLI diagnostic compressor (`ctx diag`).
//! Dispatches structured compiler/linker/test diagnostics -> large JSON/NDJSON ->
//! template-deduplicated generic logs, with ANSI/CR cleanup and exit-0 summary collapse.

mod capture;
pub mod compiler;
pub mod json_compact;
pub mod logs;

pub use capture::compress_reader;
pub(crate) use capture::{run_listing, run_prepared};
use capture::run_diag_command;

use crate::base::security::is_sensitive_path_with_ws;
use crate::base::simd::push_usize;
use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const MAX_LOG_BYTES: u64 = 8 << 20;
pub const DEFAULT_MAX_BYTES: usize = 8192;

pub fn run_diag_cli(args: &[String]) -> i32 {
    let (opt_args, cmd_slice) = match args.iter().position(|a| a == "--") {
        Some(pos) => (&args[..pos], Some(&args[pos + 1..])),
        None => (args, None),
    };
    let (mut file_path, mut hashes, mut max_errors, mut ctx, mut max_bytes, mut i) =
        (None::<String>, false, 15usize, 2usize, DEFAULT_MAX_BYTES, 0usize);

    while i < opt_args.len() {
        match opt_args[i].as_str() {
            "-h" | "--help" => {
                eprintln!(
                    "Usage: ctx diag [--file <path>] [--hashes] [--max-errors 15] [--context 2] [--max-bytes 8192]\n       \
                     ctx diag [--hashes] [--max-errors 15] [--context 2] [--max-bytes 8192] -- <cmd> [args...]"
                );
                return 0;
            }
            "--hashes" => hashes = true,
            "--file" | "-f" => {
                i += 1;
                let Some(p) = opt_args.get(i) else { eprintln!("ctx diag: missing value for --file"); return 2; };
                file_path = Some(p.clone());
            }
            "--max-errors" | "--context" | "--max-bytes" => {
                let flag = opt_args[i].as_str();
                i += 1;
                let Some(v) = opt_args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                    eprintln!("ctx diag: {flag} expects a non-negative integer"); return 2;
                };
                match flag {
                    "--max-errors" => max_errors = v.clamp(1, 60),
                    "--context" => ctx = v.clamp(0, 4),
                    _ => max_bytes = v.clamp(512, 32768),
                }
            }
            other if !other.starts_with('-') && file_path.is_none() => file_path = Some(other.to_string()),
            other => { eprintln!("ctx diag: unknown option `{other}`"); return 2; }
        }
        i += 1;
    }

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if let Some(cmd_parts) = cmd_slice {
        if file_path.is_some() { eprintln!("ctx diag: cannot combine --file with `-- <cmd>`"); return 2; }
        if cmd_parts.is_empty() || cmd_parts[0].is_empty() {
            eprintln!("ctx diag: missing command after `--`"); return 2;
        }
        let (code, out) = run_diag_command(cmd_parts, &cwd, max_errors, ctx, hashes, max_bytes);
        print_with_nl(&out);
        return code;
    }

    let read_res = match file_path.as_deref() {
        Some(p) if is_sensitive_path_with_ws(Path::new(p), Some(&cwd), false) => Err(format!("REFUSED sensitive log path `{p}`")),
        Some(p) => fs::File::open(p)
            .map_err(|e| format!("cannot open `{p}`: {e}"))
            .and_then(|f| compress_reader(f, &cwd, max_errors, ctx, hashes, max_bytes).map_err(|e| format!("read `{p}`: {e}"))),
        None => compress_reader(io::stdin().lock(), &cwd, max_errors, ctx, hashes, max_bytes).map_err(|e| format!("read stdin: {e}")),
    };
    match read_res {
        Ok(out) => { print_with_nl(&out); 0 }
        Err(e) => { eprintln!("ctx diag: {e}"); 1 }
    }
}

fn print_with_nl(out: &str) {
    print!("{out}");
    if !out.is_empty() && !out.ends_with('\n') { println!(); }
}

#[allow(dead_code)]
pub fn compress_diagnostics(
    raw: &str, cwd: &Path, max_errors: usize, context_lines: usize, hashes: bool,
) -> String {
    compress_diagnostics_capped(raw, cwd, max_errors, context_lines, hashes, DEFAULT_MAX_BYTES)
}

pub fn compress_diagnostics_capped(
    raw: &str, cwd: &Path, max_errors: usize, context_lines: usize, hashes: bool, max_bytes: usize,
) -> String {
    let cap = max_bytes.max(256);
    if raw.len() > MAX_LOG_BYTES as usize {
        return compress_reader(raw.as_bytes(), cwd, max_errors, context_lines, hashes, cap)
            .unwrap_or_else(|e| format!("ctx diag: {e}"));
    }
    if let Some(out) = compiler::try_compress_compiler_and_tests(raw, cwd, max_errors, context_lines, hashes, cap) {
        return out;
    }
    compress_unstructured(raw, cap)
}

fn compress_unstructured(raw: &str, cap: usize) -> String {
    if json_compact::looks_like_large_json_or_ndjson(raw) {
        return json_compact::compress_json_output(raw, cap);
    }
    logs::compress_generic_logs(raw, cap)
}

fn is_ok_test_summary(t: &str) -> bool {
    t.starts_with("test result: ok") || t.contains(" passed")
        || (t.starts_with("Ran ") && t.contains(" test"))
        || t == "PASS" || t.starts_with("PASS ") || t.starts_with("PASS:")
        || t.starts_with("--- PASS:") || t.starts_with("ok  \t")
}

fn format_ok_summary(combined: &str, total_lines: usize, max_bytes: usize) -> String {
    let (mut summaries, mut tail) = (Vec::<String>::new(), VecDeque::with_capacity(6));
    for raw_line in combined.lines() {
        let clean = logs::strip_ansi_and_cr(raw_line);
        let trimmed_end = logs::clip_str(clean.trim_end(), 512);
        let trimmed = trimmed_end.trim();
        if trimmed.is_empty() { continue; }
        if is_ok_test_summary(trimmed) && summaries.len() < 12 && !summaries.iter().any(|s| s == trimmed_end) {
            summaries.push(trimmed_end.to_string());
        }
        if tail.len() == 5 { tail.pop_front(); }
        tail.push_back(trimmed_end.to_string());
    }
    let mut out = String::with_capacity(256);
    out.push_str("[ctx diag: OK (exit 0), "); push_usize(&mut out, total_lines); out.push_str(" lines]\n");
    for s in summaries {
        if !tail.iter().any(|t| t == &s) && out.len().saturating_add(s.len() + 1) <= max_bytes {
            out.push_str(&s); out.push('\n');
        }
    }
    for line in tail {
        if out.len().saturating_add(line.len() + 1) > max_bytes { break; }
        out.push_str(&line); out.push('\n');
    }
    logs::truncate_utf8_bytes(&mut out, max_bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::simd::line_hash3;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let tok = crate::base::security::generate_csprng_token().unwrap();
            let dir = std::env::temp_dir().join(format!("ctx-diag-test-{tok}"));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    fn sv(xs: &[&str]) -> Vec<String> { xs.iter().map(|s| (*s).to_string()).collect() }

    #[test]
    fn clang_cascade_dedup_hashes_and_sensitive_skip() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.0.join("src")).unwrap();
        fs::write(tmp.0.join("src/vec.hpp"), "int a = 1;\nint b = 2;\nint c = bad();\nint d = 4;\n").unwrap();
        fs::write(tmp.0.join(".env"), "TOP_SECRET=do_not_leak\n").unwrap();
        let log = "src/vec.hpp:3:9: error: undeclared 'bad'\nsrc/vec.hpp:10:5: note: in instantiation\n\
                   src/vec.hpp:3:9: error: undeclared 'bad'\nsrc/vec.hpp:12:5: note: requested here\n\
                   \x1b[1;31m.env:1:1: error:\x1b[0m parse failed\n";
        let out = compress_diagnostics(log, &tmp.0, 15, 1, true);
        assert!(out.contains("Diagnostics: 2 unique errors (from 3 raw, 2 notes collapsed)"));
        assert!(out.contains("src/vec.hpp:3:9: undeclared 'bad' (+1 similar)"));
        let h3 = line_hash3("int c = bad();");
        assert!(out.contains(&format!("> 3:{}| int c = bad();", std::str::from_utf8(&h3).unwrap())));
        assert!(out.contains("  2:") && out.contains("  4:") && !out.contains("TOP_SECRET"));
    }

    #[test]
    fn rust_and_python_tracebacks_extract_context() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.0.join("src")).unwrap();
        fs::write(tmp.0.join("src/lib.rs"), "fn demo() {\n    let x: u32 = \"no\";\n}\n").unwrap();
        fs::write(tmp.0.join("src/app.py"), "def run():\n    x = 1\n    raise ValueError('boom')\n").unwrap();

        let rust_log = "error[E0308]: mismatched types\n --> src/lib.rs:2:20\n  |\n  = note: expected u32\nerror: could not compile `demo`\n";
        let rust_out = compress_diagnostics(rust_log, &tmp.0, 15, 1, false);
        assert!(rust_out.contains("Diagnostics: 1 unique errors (from 1 raw, 1 notes collapsed)"));
        assert!(rust_out.contains("src/lib.rs:2:20: error[E0308]: mismatched types") && rust_out.contains("> 2:     let x: u32 = \"no\";"));

        let py_log = "Traceback (most recent call last):\n  File \"/external/runner.py\", line 99, in dispatch\n    run()\n  File \"src/app.py\", line 3, in run\n    raise ValueError('boom')\nValueError: boom\n";
        let py_out = compress_diagnostics(py_log, &tmp.0, 15, 1, true);
        assert!(py_out.contains("Diagnostics: 1 unique errors (from 1 raw, 1 notes collapsed)"));
        assert!(py_out.contains("src/app.py:3: ValueError: boom (in run)"));
        let h3 = line_hash3("    raise ValueError('boom')");
        assert!(py_out.contains(&format!("> 3:{}|     raise ValueError('boom')", std::str::from_utf8(&h3).unwrap())));
    }

    #[test]
    fn fallback_dedups_generic_logs_and_rejects_bad_cli() {
        let mut raw = String::new();
        for i in 1..=20 { raw.push_str(&format!("plain line {i}\n\n")); }
        let out = compress_diagnostics(&raw, Path::new("."), 15, 2, false);
        assert!(out.starts_with("[ctx diag: logs, 20 lines -> 1 unique templates]\n"));
        assert!(out.contains("(\u{00d7}20)") && out.contains("plain line 16\n") && out.contains("plain line 20\n"));
        assert_eq!(run_diag_cli(&sv(&["--file", "a.log", "--", "true"])), 2);
        assert_eq!(run_diag_cli(&sv(&["--"])), 2);
    }

    #[test]
    fn grouping_preserves_distinct_messages_and_columns_at_one_location() {
        let log = "src/a.c:3:8: error: missing type\nsrc/a.c:3:8: error: missing name\n\
                   src/a.c:3:9: error: missing type\n./src/a.c:3:8: error: missing type\n";
        let out = compress_diagnostics(log, Path::new("."), 15, 0, false);
        assert!(out.contains("3 unique errors (from 4 raw"));
        assert!(out.contains("src/a.c:3:8: missing type (+1 similar)"));
        assert!(out.contains("src/a.c:3:8: missing name"));
        assert!(out.contains("src/a.c:3:9: missing type"));
    }

    #[test]
    fn streaming_keeps_the_middle_and_final_error_past_eight_mib() {
        use std::io::Read;
        let padding = || io::repeat(b'x').take((MAX_LOG_BYTES >> 1) + 1024);
        let log = b"a.c:3:1: error: first cause\n".as_slice()
            .chain(padding())
            .chain(b"\ne: src/b.kt:4:5 Middle cause\n".as_slice())
            .chain(padding())
            .chain(b"\nlast.s:7: Error: bad operand".as_slice());
        let out = compress_reader(log, Path::new("."), 15, 0, false, 512).unwrap();
        assert!(out.len() <= 512 && out.contains("3 unique errors"));
        assert!(out.contains("a.c:3:1: first cause") && out.contains("src/b.kt:4:5: Middle cause"));
        assert!(out.contains("last.s:7: bad operand"));
    }

    #[test]
    fn structured_reports_keep_gradle_and_make_causes_after_large_progress_logs() {
        use std::io::Read;
        let tmp = TempDir::new();
        for (suffix, expected) in [
            ("* What went wrong:\nExecution failed for task ':compileJava'.\n> Could not resolve dependency xyz",
             "> Could not resolve dependency xyz"),
            ("make: *** [Makefile:24: app] Error 2", "make: *** [Makefile:24: app] Error 2"),
        ] {
            let log = b"a.c:2: error: first failure\n".as_slice()
                .chain(io::repeat(b'x').take(MAX_LOG_BYTES + 1024))
                .chain(b"\n".as_slice()).chain(suffix.as_bytes())
                .chain(b"\n\nPRIVATE_SOURCE_LINE=do_not_print\n".as_slice());
            let out = compress_reader(log, &tmp.0, 15, 2, false, 512).unwrap();
            assert!(out.contains("a.c:2: first failure") && out.contains(expected), "{out}");
            assert!(out.len() <= 512 && !out.contains("PRIVATE_SOURCE_LINE"));
        }
    }

    #[test]
    fn failed_make_target_does_not_double_count_a_compiler_error() {
        for target in ["Makefile:2: all", "all"] {
            let log = format!("x.c:2: error: too few arguments\nmake: *** [{target}] Error 1\n");
            let out = compress_diagnostics_capped(&log, Path::new("."), 1, 2, false, 512);
            assert!(out.contains("1 unique errors") && out.contains("too few arguments"), "{out}");
            assert!(out.contains(&format!("Failed target: make: *** [{target}] Error 1")));
        }
    }

    #[test]
    fn gradle_test_name_and_deepest_cause_survive_the_task_summary() {
        let log = "ProbeTest > matrix_mismatch FAILED\n\n* What went wrong:\n\
                   Execution failed for task ':test'.\n> There were failing tests.\n> Test assertion failed";
        let out = compress_diagnostics_capped(log, Path::new("."), 15, 2, false, 512);
        assert!(out.contains("ProbeTest > matrix_mismatch FAILED") && out.contains("Execution failed for task ':test'."), "{out}");
        assert!(out.contains("> Test assertion failed") && out.len() <= 512);
    }

    #[test]
    fn final_error_survives_index_and_render_limits() {
        let mut raw = String::new();
        for i in 1..=1100 { raw.push_str(&format!("x.c:{i}: error: previous\n")); }
        raw.push_str("x.c:1: error: final cause\n");
        let out = compress_diagnostics_capped(&raw, Path::new("."), 1, 0, false, 512);
        assert!(out.len() <= 512 && out.contains("x.c:1: final cause") && !out.contains("previous"));
    }

    #[test]
    fn reader_reports_io_failure() {
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> { Err(io::Error::other("test read failure")) }
        }
        let err = compress_reader(Broken, Path::new("."), 15, 2, false, 512).unwrap_err();
        assert!(err.to_string().contains("test read failure"));
    }

    #[cfg(unix)]
    #[test]
    fn prepared_and_diag_share_status_context_and_safe_sources() {
        let tmp = TempDir::new();
        fs::write(tmp.0.join("entry.kt"), "fun main() = bad()\n").unwrap();
        fs::write(tmp.0.join(".env"), "NO_CONTEXT_FOR_THIS_VALUE\n").unwrap();
        std::os::unix::fs::symlink(".env", tmp.0.join("alias.kt")).unwrap();
        let script = r#"test -f entry.kt || exit 9
printf 'e: entry.kt:1:14 missing symbol\n' >&2
printf 'e: alias.kt:1:2 ignored context\n' >&2
exit 37"#;
        let args = sv(&["/bin/sh", "-c", script]);
        let expected = run_diag_command(&args, &tmp.0, 15, 2, false, 8192);
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(&args[1..]);
        for actual in [run_prepared(&mut cmd, &tmp.0, 8192), run_listing(&mut cmd, &tmp.0, 8192)] {
            assert_eq!(actual, expected);
            assert_eq!(actual.0, 37);
            assert!(actual.1.contains("entry.kt:1:14: missing symbol") && actual.1.contains("fun main() = bad()"));
            assert!(!actual.1.contains("NO_CONTEXT_FOR_THIS_VALUE"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn prepared_drains_full_pipes_and_listing_returns_only_stdout() {
        let tmp = TempDir::new();
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.arg("-c").arg(r#"printf '%09000000d\n' 0
printf 'fail.asm:11: error: invalid instruction\n' >&2
exit 29"#);
        let (code, out) = run_prepared(&mut cmd, &tmp.0, 512);
        assert_eq!(code, 29);
        assert!(out.contains("fail.asm:11: invalid instruction"), "{out}");

        let mut listing = std::process::Command::new("/bin/sh");
        listing.env("SYMBOL", "assemble").args(["-c", r#"read line && exit 5
printf 'warning\n' >&2
printf '%s %s\n%0500d' "$SYMBOL" "$1" 0"#, "test", "$(exit 28)"]);
        let (code, out) = run_listing(&mut listing, &tmp.0, 128);
        assert_eq!(code, 0);
        assert!(out.starts_with("assemble $(exit 28)\n"));
        assert!(out.len() <= 128 && out.ends_with("[listing truncated]\n") && !out.contains("warning"));
    }

    #[cfg(unix)]
    #[test]
    fn diag_cli_command_wrapper_handles_ok_and_nonzero_exit() {
        let tmp = TempDir::new();
        fs::create_dir_all(tmp.0.join("src")).unwrap();
        fs::write(tmp.0.join("src/fail.cpp"), "int ok = 1;\nint bad = missing();\nint tail = 3;\n").unwrap();

        let ok_cmd = sv(&["sh", "-c", "printf 'test result: ok. 4 passed\\nl1\\n\\033[32ml2\\033[0m\\n\\nl3\\nl4\\nl5\\nl6\\n\\033[1ml7\\033[0m\\n'"]);
        let (ok_code, ok_out) = run_diag_command(&ok_cmd, &tmp.0, 15, 2, false, DEFAULT_MAX_BYTES);
        assert_eq!(ok_code, 0);
        assert!(ok_out.starts_with("[ctx diag: OK (exit 0), 9 lines]\n") && ok_out.contains("test result: ok. 4 passed\n"));
        assert!(!ok_out.contains("l2\n") && ok_out.contains("l3\n") && ok_out.contains("l7\n") && !ok_out.contains('\x1b'));
        assert_eq!(run_diag_cli(&sv(&["--", "true"])), 0);

        let fail_cmd = sv(&["sh", "-c", "printf 'src/fail.cpp:2:11: error: undeclared missing\\nsrc/fail.cpp:2:11: note: detail\\n' >&2; exit 7"]);
        let (fail_code, fail_out) = run_diag_command(&fail_cmd, &tmp.0, 15, 1, true, DEFAULT_MAX_BYTES);
        assert_eq!(fail_code, 7);
        assert!(fail_out.contains("Diagnostics: 1 unique errors (from 1 raw, 1 notes collapsed)"));
        let h3 = line_hash3("int bad = missing();");
        assert!(fail_out.contains(&format!("> 2:{}| int bad = missing();", std::str::from_utf8(&h3).unwrap())));
        assert_eq!(run_diag_cli(&sv(&["--hashes", "--max-bytes", "4096", "--", "sh", "-c", "exit 7"])), 7);
    }
}
