//! Build tools that do not use the usual path:line:column: error: message.
use super::{clip_str, is_valid_diag_path, parse_path_line_col, parse_pos_usize, DiagState, Location, Parser};
use std::borrow::Cow;

/// Kotlin emits local file URIs. Decode before normalizing or checking source access.
pub(super) fn source_path(raw: &str) -> Option<Cow<'_, str>> {
    let Some(path) = raw.strip_prefix("file://") else { return Some(Cow::Borrowed(raw)); };
    if !path.starts_with('/') || path.starts_with("//") { return None; }
    let path = if path.as_bytes().get(2) == Some(&b':') { &path[1..] } else { path };
    if !path.contains('%') { return Some(Cow::Borrowed(path)); }
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.as_bytes().iter().copied();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let pair = [bytes.next()?, bytes.next()?];
            decoded.push(u8::from_str_radix(std::str::from_utf8(&pair).ok()?, 16).ok()?);
        } else { decoded.push(b); }
    }
    String::from_utf8(decoded).ok().map(Cow::Owned)
}

/// Bun and Deno can end a multi-line error with just the runner's exit
/// status. Keep the first source location, skipping displayed source and carets.
pub(super) fn script_diagnostic(parser: &mut Parser, st: &mut DiagState<'_>, text: &str) -> bool {
    if text == "error: Type checking failed." ||
        text.starts_with("error: script ") && text.contains(" exited with code ") {
        parser.flush_script(st);
        st.push_summary(text);
        return true;
    }
    let ts = text.strip_prefix("TS").is_some_and(|rest|
        rest.as_bytes().get(..4).is_some_and(|n| n.iter().all(u8::is_ascii_digit))
            && rest[4..].starts_with([':', ' ']));
    let js = text.starts_with("Error: ") || text.starts_with("TypeError: ")
        || text.starts_with("ReferenceError: ") || text.starts_with("AssertionError [ERR_ASSERTION]: ");
    if parser.script_error.is_none() && !ts && !js { return false }
    if let Some((msg, left)) = parser.script_error.take() {
        if let Some(frame) = text.strip_prefix("at ") {
            let loc = frame.strip_suffix(')').and_then(|s| s.rsplit_once('(')).map_or(frame, |(_, p)| p);
            if let Some((p, ln, col)) = parse_path_line_col(loc).filter(|(p, _, _)| !p.starts_with("node:")) {
                st.push_error(&p, ln, col, msg);
                return true;
            }
        }
        if left > 1 && !ts && !js && !text.is_empty() {
            parser.script_error = Some((msg, left - 1));
        } else { st.push_error("JS/TS", 0, None, msg); }
    }
    if (ts || js) && parser.py_frames.is_empty() {
        parser.script_error = Some((clip_str(text, 4096).to_owned(), 4));
        return true;
    }
    false
}

/// Only adjacent Gradle cause lines belong to the task. Keep its headline
/// and the deepest cause together even when the chain exceeds the byte budget.
pub(super) fn gradle_continuation(parser: &mut Parser, st: &mut DiagState<'_>, text: &str) -> bool {
    let Some((path, ln, msg)) = parser.pending_gradle.take() else { return false; };
    if text.starts_with("> ") && !text.starts_with("> Task ") {
        let headline = msg.split_once('\n').map_or(msg.as_str(), |(head, _)| head);
        let combined = format!("{}\n{}", clip_str(headline, 128), clip_str(text, 256));
        parser.pending_gradle = Some((path, ln, combined));
        return true;
    }
    st.push_error(&path, ln, None, msg);
    false
}

pub(super) fn multiline(parser: &mut Parser, st: &mut DiagState<'_>, line: &str, text: &str) -> bool {
    // ShellCheck's default report includes a source line between the header
    // and the caret. Never echo that line as the diagnostic.
    if let Some((file, number)) = text.strip_prefix("In ").and_then(|s| s.strip_suffix(':'))
        .and_then(|s| s.rsplit_once(" line "))
    {
        if let Some(ln) = parse_pos_usize(number) {
            parser.shellcheck = Some((file.to_owned(), ln));
            return true;
        }
    }
    if let Some((file, ln)) = &parser.shellcheck {
        if let Some((indicator, msg)) = line.split_once(" SC") {
            if indicator.contains('^') && msg.as_bytes().get(..4).is_some_and(|n| n.iter().all(u8::is_ascii_digit)) {
                let col = indicator.find('^').map(|i| indicator[..i].chars().count() + 1);
                st.push_error(file, *ln, col, format!("SC{msg}"));
                return true;
            }
        }
    }
    // Gradle emits the location under "* Where:" and the cause under
    // "* What went wrong:". Project and task errors may omit the location.
    if let Some((prefix, number)) = text.rsplit_once("' line: ") {
        if let Some((kind, path)) = prefix.split_once(" '") {
            if matches!(kind, "Build file" | "Settings file" | "Script" | "Initialization script") {
                if let Some(ln) = parse_pos_usize(number) {
                    parser.gradle = Some((path.to_owned(), ln));
                    return true;
                }
            }
        }
    }
    if text == "* What went wrong:" {
        parser.gradle.get_or_insert_with(|| ("Gradle".to_owned(), 0));
        return true;
    }
    if let Some((path, ln)) = parser.gradle.take() {
        if !text.starts_with('*') {
            parser.pending_gradle = Some((path, ln, text.to_owned()));
            return true;
        }
    }
    if text.strip_suffix(" FAILED").and_then(|s| s.split_once(" > "))
        .is_some_and(|(suite, test)| !suite.is_empty() && !test.is_empty())
    {
        st.push_error("Gradle", 0, None, text.to_owned());
        return true;
    }
    // A target reporting the compiler's failure is context, even without a file:line.
    if !st.unique.is_empty() && text.split_once(": *** [").is_some_and(|(owner, detail)| {
        matches!(owner.split('[').next(), Some("make" | "gmake" | "mingw32-make"))
            && detail.contains("] Error ")
    }) {
        st.push_summary(&format!("Failed target: {text}"));
        return true;
    }
    if text.starts_with("ninja: build stopped:") || text.starts_with("FAILURE: Build failed") {
        st.push_summary(text);
        return true;
    }
    false
}

pub(super) fn single_line(text: &str) -> Option<(Location, String)> {
    if let Some(rest) = text.strip_prefix("[ERROR] ") {
        if let Some((path, rest)) = rest.split_once(":[") {
            let (coords, msg) = rest.split_once(']')?;
            let (line, col) = coords.split_once(',')?;
            let path = source_path(path.trim())?;
            return Some(((path.into_owned(), parse_pos_usize(line)?, Some(parse_pos_usize(col)?)), msg.trim().to_owned()));
        }
        if let Some(error) = jvm_message(rest) { return Some(error); }
        if rest.starts_with("Failed to execute goal ") || rest.starts_with("Could not ") {
            return Some((("Maven".into(), 0, None), rest.to_owned()));
        }
    }
    if let Some(rest) = text.strip_prefix("e: ") { return jvm_message(rest); }
    if text.starts_with("error - ") || text.starts_with("error • ") || text.starts_with("ERROR|") {
        return dart_message(text);
    }
    if let Some((path, rest)) = text.split_once(": line ") {
        let (ln, msg) = rest.split_once(':')?;
        return Some(((path.to_owned(), parse_pos_usize(ln)?, None), msg.trim().to_owned()));
    }
    if text.contains("[SC") {
        let (loc, msg) = text.split_once(": ")?;
        return Some((parse_path_line_col(loc)?, msg.to_owned()));
    }
    if let Some(rest) = text.strip_prefix("Sorry: ") {
        let (msg, loc) = rest.strip_suffix(')')?.rsplit_once(" (")?;
        let (path, number) = loc.rsplit_once(", line ")?;
        return Some(((path.to_owned(), parse_pos_usize(number)?, None), msg.to_owned()));
    }
    if let Some((owner, msg)) = text.split_once(": *** ") {
        if let Some(pos) = parse_path_line_col(owner) { return Some((pos, format!("*** {msg}"))); }
        let command = if let Some((name, level)) = owner.split_once('[') {
            parse_pos_usize(level.strip_suffix(']')?)?;
            name
        } else { owner };
        if matches!(command, "make" | "gmake" | "mingw32-make") {
            if let Some((target, _)) = msg.strip_prefix('[').and_then(|s| s.split_once(']')) {
                if let Some(pos) = target.split_once(": ").and_then(|(loc, _)| parse_path_line_col(loc)) {
                    return Some((pos, text.to_owned()));
                }
            }
            return Some(((owner.to_owned(), 0, None), format!("*** {msg}")));
        }
    }
    if let Some(rest) = text.strip_prefix("ninja: error: ") {
        if let Some((loc, msg)) = rest.split_once(": ") {
            if let Some(pos) = parse_path_line_col(loc) { return Some((pos, msg.to_owned())); }
        }
        return Some((("ninja".into(), 0, None), rest.to_owned()));
    }
    for (prefix, owner) in [("CMake Error: ", "CMake"), ("CMake Error in ", "CMake"),
                            ("javac: error: ", "javac"), ("nasm: fatal: ", "nasm"),
                            ("Fatal error: ", "Fatal error"), ("fatal: ", "fatal"),
                            ("ERROR: ", "ERROR"), ("FATAL: ", "FATAL")] {
        if let Some(rest) = text.strip_prefix(prefix) {
            return Some(((owner.into(), 0, None), rest.to_owned()));
        }
    }
    // MSBuild and Roslyn also report project-wide failures without coordinates.
    if let Some((owner, msg)) = text.split_once(": error ") {
        if msg.starts_with("MSB") || msg.starts_with("CS") || msg.starts_with("NETSDK") || msg.starts_with("NU") {
            return Some(((owner.trim().to_owned(), 0, None), msg.to_owned()));
        }
    }
    None
}

fn jvm_message(text: &str) -> Option<(Location, String)> {
    // Kotlin versions use either "file.kt: (line, col): ..." or
    // "file:///full/path.kt:line:col ...". Paths can contain spaces.
    if let Some((loc, msg)) = text.split_once("): ") {
        if let Some(pos) = parse_path_line_col(&format!("{loc})")) { return Some((pos, msg.to_owned())); }
    }
    for (i, _) in text.match_indices(' ') {
        let loc = text[..i].trim_end_matches(':');
        if !loc.as_bytes().last().is_some_and(u8::is_ascii_digit) { continue; }
        if let Some(pos) = parse_path_line_col(loc) {
            return Some((pos, text[i..].trim().to_owned()));
        }
    }
    None
}

fn dart_message(text: &str) -> Option<(Location, String)> {
    if let Some(rest) = text.strip_prefix("error - ") {
        let (loc, desc) = rest.split_once(" - ")?;
        return Some((parse_path_line_col(loc)?, desc.to_owned()));
    }
    if let Some(rest) = text.strip_prefix("error • ") {
        let (msg, rest) = rest.split_once(" • ")?;
        let (loc, code) = rest.split_once(" • ")?;
        return Some((parse_path_line_col(loc)?, format!("{msg} ({code})")));
    }
    let mut fields = text.splitn(8, '|');
    let code = fields.nth(2)?;
    let path = fields.next()?;
    if !is_valid_diag_path(path) { return None; }
    let line = parse_pos_usize(fields.next()?)?;
    let col = parse_pos_usize(fields.next()?)?;
    let msg = fields.nth(1)?;
    Some(((path.to_owned(), line, Some(col)), format!("{msg} ({code})")))
}

#[cfg(test)]
mod tests {
    use super::super::try_compress_compiler_and_tests;
    use std::path::Path;

    #[test]
    fn runner_status_cannot_replace_node_or_deno_errors() {
        for (log, wanted) in [
            ("Error: build failed\n    at Object.<anonymous> (build.js:1:7)\nerror: script \"build\" exited with code 1", "build.js:1:7: Error: build failed"),
            ("AssertionError [ERR_ASSERTION]: bad value\nerror: script \"test\" exited with code 1", "bad value"),
            ("TS2304 [ERROR]: Cannot find name 'absent'.\nsource_canary\n~~~~\n    at file:///pkg/app.ts:2:10\nerror: Type checking failed.", "app.ts:2:10: TS2304"),
        ] {
            let out = try_compress_compiler_and_tests(log, Path::new("."), 1, 0, false, 512).unwrap();
            assert!(out.contains(wanted) && !out.contains("source_canary"), "{out}");
        }
    }

    #[test]
    fn tool_diagnostics_yield_normalized_locations_and_reasons() {
        let cases = [
            ("[ERROR] src/Hello.java:[5,12] cannot find symbol", "src/Hello.java:5:12: cannot find symbol"),
            ("src/Hello.java:22: error: ';' expected", "src/Hello.java:22: ';' expected"),
            ("e: file:///project/sample%20app/Test.kt:3:17 Unresolved reference: x", "project/sample app/Test.kt:3:17: Unresolved reference: x"),
            ("e: module/Main.kt: (7, 14): Type mismatch", "module/Main.kt:7:14: Type mismatch"),
            ("* Where:\nBuild file 'module/build.gradle' line: 4\n\n* What went wrong:\nUnknown property", "module/build.gradle:4: Unknown property"),
            ("src\\Code.cs(3,7): error CS0001: Missing name [app.csproj]", "src/Code.cs:3:7: CS0001: Missing name"),
            ("MSBUILD : error MSB1009: Project missing.", "MSBUILD: MSB1009: Project missing."),
            ("foo.swift:2:4: error: missing member", "foo.swift:2:4: missing member"),
            ("foo.zig:1:6: error: unknown identifier", "foo.zig:1:6: unknown identifier"),
            ("error - lib/a.dart:11:9 - Bad name - undefined_identifier", "lib/a.dart:11:9: Bad name"),
            ("ERROR|COMPILE_TIME_ERROR|BAD|lib/a.dart|11|9|6|Bad name", "lib/a.dart:11:9: Bad name (BAD)"),
            ("Sorry: IndentationError: bad indent (app.py, line 5)", "app.py:5: IndentationError: bad indent"),
            ("build.sh: line 8: syntax error near token", "build.sh:8: syntax error near token"),
            ("demo.sh:6:8: warning: Double quote [SC2086]", "demo.sh:6:8: warning: Double quote [SC2086]"),
            ("In demo.sh line 5:\necho $x\n     ^-- SC2086 (info): Double quote.", "demo.sh:5:6: SC2086 (info): Double quote."),
            ("meson.build:5:0: ERROR: missing dependency", "meson.build:5:0: missing dependency"),
            ("ninja: error: build.ninja:6: expected newline", "build.ninja:6: expected newline"),
            ("ninja: error: missing input", "ninja: missing input"),
            ("make[2]: *** [pkg/Makefile:9: compile] Error 1", "pkg/Makefile:9: make[2]: *** [pkg/Makefile:9: compile] Error 1"),
            ("make: *** No rule to make target 'output'.  Stop.", "make: *** No rule to make target 'output'.  Stop."),
            ("Makefile:7: *** missing separator.  Stop.", "Makefile:7: *** missing separator.  Stop."),
            ("kernel.s:15: Error: bad register", "kernel.s:15: bad register"),
            ("kernel.asm:8: error: parser: instruction expected", "kernel.asm:8: parser: instruction expected"),
            ("kernel.asm(8) : error A2008: syntax error", "kernel.asm:8: A2008: syntax error"),
        ];
        for (log, expected) in cases {
            let out = try_compress_compiler_and_tests(log, Path::new("."), 15, 0, false, 8192)
                .unwrap_or_else(|| panic!("no diagnostic for {log}"));
            assert!(out.contains(expected), "expected {expected} in {out}");
        }
    }
}
