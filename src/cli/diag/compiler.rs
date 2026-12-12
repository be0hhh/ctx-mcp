//! Structured compiler, linker, and test-runner root-cause extractor (`ctx diag`).
//! Parser state is local to an input pipe. Deduplication and display are shared.

mod formats;

use super::logs::{clip_str, strip_ansi_and_cr, truncate_utf8_bytes, MAX_UNIQUE_TEMPLATES};
use crate::base::security::is_sensitive_path_with_ws;
use crate::base::simd::{fast_hash64, line_hash3, push_usize, FastHashMap};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_SRC_BYTES: u64 = 1 << 20;

struct UniqueError {
    norm_path: String, raw_path: String, line: usize, col: Option<usize>, msg: String, dup_count: usize,
    message_hash: u64,
}

pub(super) struct DiagState<'a> {
    cwd: &'a Path, canon_cwd: Option<PathBuf>, unique: Vec<UniqueError>,
    index: FastHashMap<(String, usize, Option<usize>, u64), usize>, summary_lines: Vec<String>,
    raw_errors: usize, notes_collapsed: usize, latest: usize, saturated: bool,
}

impl<'a> DiagState<'a> {
    pub(super) fn new(cwd: &'a Path) -> Self {
        Self {
            cwd, canon_cwd: fs::canonicalize(cwd).ok(), unique: Vec::new(),
            index: FastHashMap::default(), summary_lines: Vec::new(), raw_errors: 0, notes_collapsed: 0,
            latest: 0, saturated: false,
        }
    }
    fn candidate(&self, raw: &str) -> PathBuf {
        let p = Path::new(raw); if p.is_absolute() { p.to_path_buf() } else { self.cwd.join(p) }
    }
    fn resolves_in_cwd(&self, raw: &str) -> bool {
        self.canon_cwd.as_deref().is_some_and(|r| fs::canonicalize(self.candidate(raw)).ok().is_some_and(|c| c.starts_with(r) && c.is_file()))
    }
    fn push_error(&mut self, raw_path: &str, line: usize, col: Option<usize>, msg: String) {
        self.raw_errors += 1;
        let norm_path = if raw_path.len() > 4096 { format!("{}...", clip_str(raw_path, 256)) }
            else if line == 0 && !raw_path.contains(['/', '\\', '.']) { raw_path.to_string() }
            else { normalize_diag_path(raw_path, self.cwd, self.canon_cwd.as_deref()) };
        let message_hash = fast_hash64(msg.as_bytes());
        let key = (norm_path.clone(), line, col, message_hash);
        if let Some(&slot) = self.index.get(&key) {
            self.latest = slot;
            self.unique[slot].dup_count += 1;
            return;
        }
        // Keep one rolling slot even after the index fills, so that the final
        // cause is still eligible for display after a large error cascade.
        if self.unique.len() == MAX_UNIQUE_TEMPLATES {
            self.saturated = true;
            let old = self.unique.pop().unwrap();
            self.index.remove(&(old.norm_path, old.line, old.col, old.message_hash));
        }
        self.latest = self.unique.len();
        self.index.insert(key, self.latest);
        self.unique.push(UniqueError {
            norm_path, raw_path: if raw_path.len() > 4096 { String::new() } else { raw_path.to_string() }, line, col,
            msg: clip_str(&msg, 4096).to_owned(), dup_count: 0, message_hash,
        });
    }
    pub(super) fn format(&self, max_errors: usize, ctx: usize, hashes: bool, max_bytes: usize) -> Option<String> {
        (!self.unique.is_empty()).then(|| format_diag_output(self, max_errors.clamp(1, 60), ctx.min(4), hashes, max_bytes))
    }
    fn push_summary(&mut self, line: &str) {
        if self.summary_lines.len() < 8 && !self.summary_lines.iter().any(|s| s == line) {
            self.summary_lines.push(clip_str(line, 200).to_string());
        }
    }
    fn flush_py(&mut self, frames: &mut Vec<(String, usize, Option<String>)>, exc: &str) {
        if frames.is_empty() { return; }
        let idx = frames.iter().rposition(|(p, _, _)| self.resolves_in_cwd(p)).unwrap_or(frames.len() - 1);
        self.notes_collapsed += frames.len().saturating_sub(1);
        let (path, line, func) = frames[idx].clone();
        frames.clear();
        let msg = func.filter(|f| !f.is_empty()).map_or_else(|| exc.to_string(), |f| format!("{exc} (in {f})"));
        self.push_error(&path, line, None, msg);
    }
    fn load_safe_lines<'c>(&self, raw: &str, cache: &'c mut FastHashMap<PathBuf, Option<String>>) -> Option<&'c str> {
        let root = self.canon_cwd.as_deref()?;
        let cand = self.candidate(raw);
        if is_sensitive_path_with_ws(&cand, Some(root), false) { return None; }
        let canon = fs::canonicalize(&cand).ok()?;
        if !canon.starts_with(root) || is_sensitive_path_with_ws(&canon, Some(root), false) { return None; }
        cache.entry(canon.clone()).or_insert_with(|| {
            let meta = fs::metadata(&canon).ok()?;
            if !meta.is_file() || meta.len() > MAX_SRC_BYTES { return None; }
            fs::read_to_string(&canon).ok()
        }).as_deref()
    }
}

pub fn try_compress_compiler_and_tests(
    raw: &str, cwd: &Path, max_errors: usize, context_lines: usize, hashes: bool, max_bytes: usize,
) -> Option<String> {
    let mut st = DiagState::new(cwd);
    let mut parser = Parser::default();
    for line in raw.lines() { parser.line(&mut st, line); }
    parser.finish(&mut st);
    st.format(max_errors, context_lines, hashes, max_bytes)
}

type Location = (String, usize, Option<usize>);

#[derive(Default)]
pub(super) struct Parser {
    pending_rust: Option<String>,
    last_py_e: Option<String>,
    pending_cmake: Option<(String, usize, String)>,
    pending_panic: Option<(String, usize, Option<usize>, String)>,
    py_frames: Vec<(String, usize, Option<String>)>,
    cargo_failed: Vec<String>,
    go_test: Option<(String, bool)>,
    in_ctest: bool,
    gradle: Option<(String, usize)>,
    pending_gradle: Option<(String, usize, String)>,
    shellcheck: Option<(String, usize)>,
    script_error: Option<(String, u8)>,
}

impl Parser {
    fn flush_script(&mut self, st: &mut DiagState<'_>) {
        if let Some((msg, _)) = self.script_error.take() {
            st.push_error("JS/TS", 0, None, msg);
        }
    }

    fn flush_rust(&mut self, st: &mut DiagState<'_>) {
        if let Some(msg) = self.pending_rust.take() {
            if !msg.starts_with("could not compile ") && !msg.starts_with("aborting due to ") {
                st.push_error("error", 0, None, msg);
            }
        }
    }

    pub(super) fn line(&mut self, st: &mut DiagState<'_>, raw_line: &str) {
        let clean = strip_ansi_and_cr(raw_line);
        let (line, trimmed) = (clean.as_ref(), clean.trim());
        if formats::script_diagnostic(self, st, trimmed) { return; }
        if formats::gradle_continuation(self, st, trimmed) { return; }
        if trimmed.is_empty() { self.in_ctest = false; return; }
        if matches!(trimmed.as_bytes().first(), Some(b'{' | b'"')) || trimmed.starts_with("[{") { return; }
        if !trimmed.starts_with("--> ") { self.flush_rust(st); }
        if let Some((p, ln, col, thr)) = self.pending_panic.take() {
            let msg = if thr.is_empty() { format!("panicked: {trimmed}") } else { format!("test {thr} panicked: {trimmed}") };
            st.push_error(&p, ln, col, msg); return;
        }
        if let Some((p, ln, pfx)) = self.pending_cmake.take() {
            st.push_error(&p, ln, None, format!("{pfx}{trimmed}")); return;
        }
        if self.in_ctest {
            if let Some(entry) = parse_ctest_entry(trimmed) { st.push_error("ctest", 0, None, entry); return; }
            self.in_ctest = false;
        }
        if let Some(frame) = parse_python_frame(trimmed) {
            if self.py_frames.len() == 64 { self.py_frames.remove(0); st.notes_collapsed += 1; }
            self.py_frames.push(frame);
            self.pending_rust = None;
            return;
        }
        if !self.py_frames.is_empty() && handle_py_cont(st, &mut self.py_frames, line, trimmed) { return; }

        if let Some((p, ln, col)) = trimmed.strip_prefix("--> ").and_then(parse_path_line_col) {
            if let Some(msg) = self.pending_rust.take() { st.push_error(&p, ln, col, msg); }
        } else if trimmed.starts_with("error[") && trimmed.contains("]: ") {
            self.pending_rust = Some(trimmed.to_string());
        } else if let Some(msg) = trimmed.strip_prefix("error: ").map(str::trim).filter(|s| !s.is_empty()) {
            self.pending_rust = Some(msg.to_string());
        } else if is_note_line(trimmed) {
            st.notes_collapsed += 1; self.pending_rust = None;
        } else if trimmed.starts_with("warning:") || trimmed.starts_with("warning[") {
            self.pending_rust = None;
        } else if let Some(cm) = parse_cmake_error(trimmed) {
            self.pending_cmake = Some(cm);
        } else if let Some((p, ln, col, thr, inline_msg)) = parse_rust_panic(trimmed) {
            if let Some(m) = inline_msg {
                let msg = if thr.is_empty() { format!("panicked: {m}") } else { format!("test {thr} panicked: {m}") };
                st.push_error(&p, ln, col, msg);
            } else { self.pending_panic = Some((p, ln, col, thr)); }
        } else if let Some(name) = trimmed.strip_prefix("test ").and_then(|s| s.strip_suffix(" ... FAILED")).filter(|s| !s.is_empty() && !s.contains(' ')) {
            if self.cargo_failed.len() < 60 && !self.cargo_failed.iter().any(|n| n == name) { self.cargo_failed.push(name.to_string()); }
        } else if is_summary_line(trimmed) {
            st.push_summary(trimmed);
        } else if trimmed == "The following tests FAILED:" {
            self.in_ctest = true;
        } else if let Some(name) = trimmed.strip_prefix("--- FAIL: ").and_then(|s| s.split_whitespace().next()).filter(|s| !s.is_empty()) {
            if let Some((prev, false)) = self.go_test.take() { st.push_error("go test", 0, None, format!("FAIL: {prev}")); }
            self.go_test = Some((name.to_string(), false));
        } else if let Some((p, msg)) = parse_pytest_failed(trimmed, self.last_py_e.as_deref()) {
            self.last_py_e = None; st.push_error(&p, 0, None, msg);
        } else if let Some(exc) = trimmed.strip_prefix("E   ").map(str::trim).filter(|s| !s.is_empty()) {
            if self.last_py_e.is_none() { self.last_py_e = Some(exc.to_string()); }
        } else if let Some((p, ln, msg)) = parse_pytest_loc(trimmed, self.last_py_e.as_deref()) {
            self.last_py_e = None; st.push_error(&p, ln, None, msg);
        } else if formats::multiline(self, st, line, trimmed) {
            self.pending_rust = None;
        } else if let Some((p, ln, col, is_note, msg)) = parse_colon_diag(trimmed) {
            self.pending_rust = None;
            if is_note { st.notes_collapsed += 1; } else { st.push_error(&p, ln, col, msg); }
        } else if let Some((p, ln, col, msg)) = parse_go_loc(trimmed) {
            let full = match &mut self.go_test { Some((n, h)) => { *h = true; format!("{n}: {msg}") } None => msg };
            st.push_error(&p, ln, col, full);
        } else if let Some((p, ln, msg)) = parse_linker_error(trimmed) {
            st.push_error(&p, ln, None, msg);
        } else if let Some(((p, ln, col), msg)) = formats::single_line(trimmed) {
            st.push_error(&p, ln, col, msg);
        }
    }

    pub(super) fn finish(mut self, st: &mut DiagState<'_>) {
        self.flush_script(st);
        formats::gradle_continuation(&mut self, st, "");
        self.flush_rust(st);
        if let Some((p, ln, col, thr)) = self.pending_panic { st.push_error(&p, ln, col, format!("test {thr} panicked")); }
        if let Some((p, ln, pfx)) = self.pending_cmake { st.push_error(&p, ln, None, pfx.trim_end_matches(": ").to_string()); }
        if !self.py_frames.is_empty() { st.flush_py(&mut self.py_frames, "python traceback"); }
        if let Some((prev, false)) = self.go_test { st.push_error("go test", 0, None, format!("FAIL: {prev}")); }
        for name in self.cargo_failed {
            if !st.unique.iter().any(|e| e.msg.contains(&name)) { st.push_error("cargo test", 0, None, format!("test {name} FAILED")); }
        }
    }
}
fn handle_py_cont(st: &mut DiagState<'_>, frames: &mut Vec<(String, usize, Option<String>)>, line: &str, trimmed: &str) -> bool {
    let indented = line.starts_with(' ') || line.starts_with('\t');
    if trimmed.starts_with("Traceback (most recent call last):") { st.flush_py(frames, "python traceback"); return true; }
    if !indented && !trimmed.starts_with('^') && !trimmed.starts_with('~') {
        if let Some((p, ln, col, is_note, msg)) = parse_colon_diag(trimmed) {
            st.flush_py(frames, "python traceback");
            if is_note { st.notes_collapsed += 1; } else { st.push_error(&p, ln, col, msg); }
            return true;
        }
        if !trimmed.starts_with("During handling of the above") && !trimmed.starts_with("The above exception was the direct") {
            st.flush_py(frames, trimmed); return true;
        }
    } else if let Some(exc) = trimmed.strip_prefix("E   ") { st.flush_py(frames, exc.trim()); return true; }
    indented
}
fn is_note_line(t: &str) -> bool {
    ["note:", "= note:", "help:", "= help:", ">>> referenced by ", "Call Stack (most recent call first):"]
        .iter().any(|p| t.starts_with(p))
}
fn is_summary_line(t: &str) -> bool {
    t.starts_with("test result: FAILED") || t.contains("% tests passed,") || t.starts_with("FAIL\t")
        || (t.starts_with("===") && t.ends_with("===") && t.contains(" failed"))
}
fn heading(err: &UniqueError) -> String {
    let mut out = err.norm_path.clone();
    if err.line > 0 {
        out.push(':'); push_usize(&mut out, err.line);
        if let Some(c) = err.col { out.push(':'); push_usize(&mut out, c); }
    }
    out.push_str(": "); out.push_str(&err.msg);
    if err.dup_count > 0 { out.push_str(" (+"); push_usize(&mut out, err.dup_count); out.push_str(" similar)"); }
    out.push('\n');
    out
}

fn format_diag_output(st: &DiagState<'_>, max_errors: usize, ctx: usize, hashes: bool, max_bytes: usize) -> String {
    let summary_reserve: usize = st.summary_lines.iter().map(|s| s.len() + 1).sum();
    let body_limit = max_bytes.saturating_sub(summary_reserve.min(max_bytes >> 2));
    let mut out = String::with_capacity(max_bytes.min(2048));
    out.push_str("Diagnostics: "); push_usize(&mut out, st.unique.len());
    if st.saturated { out.push('+'); }
    out.push_str(" unique errors (from "); push_usize(&mut out, st.raw_errors);
    out.push_str(" raw, "); push_usize(&mut out, st.notes_collapsed); out.push_str(" notes collapsed)\n");

    // Reserve a slot and a byte budget for the last error before adding source
    // excerpts: one generated source line may itself exceed the output limit.
    let latest = &st.unique[st.latest];
    let last_heading = heading(latest);
    let earlier_limit = body_limit.saturating_sub(last_heading.len());
    let mut cache = FastHashMap::default();
    let mut shown = 0;
    for (slot, err) in st.unique.iter().enumerate() {
        if slot == st.latest { continue; }
        if shown + 1 == max_errors { break; }
        let title = heading(err);
        if out.len() + title.len() > earlier_limit { break; }
        out.push_str(&title);
        append_context(&mut out, st, &mut cache, err, ctx, hashes, earlier_limit);
        shown += 1;
    }
    out.push_str(&last_heading);
    append_context(&mut out, st, &mut cache, latest, ctx, hashes, body_limit);
    shown += 1;
    if st.unique.len() > shown && out.len().saturating_add(48) <= body_limit {
        out.push_str("... (+"); push_usize(&mut out, st.unique.len() - shown); out.push_str(" more unique errors omitted)\n");
    }
    for s in &st.summary_lines {
        if out.len().saturating_add(s.len() + 1) > max_bytes { break; }
        out.push_str(s); out.push('\n');
    }
    truncate_utf8_bytes(&mut out, max_bytes);
    out
}

fn append_context(
    out: &mut String, st: &DiagState<'_>, cache: &mut FastHashMap<PathBuf, Option<String>>,
    err: &UniqueError, ctx: usize, hashes: bool, limit: usize,
) {
    if err.line == 0 || out.len() + 12 >= limit { return; }
    let Some(source) = st.load_safe_lines(&err.raw_path, cache) else { return; };
    let start = err.line.saturating_sub(ctx).max(1);
    let lines = source.lines().enumerate().skip(start - 1).take(err.line - start + ctx + 1);
    let mut last = 0;
    for (idx, raw) in lines {
        let ln = idx + 1;
        last = ln;
        let text = if ln == 1 { raw.strip_prefix('\u{FEFF}').unwrap_or(raw) } else { raw };
        if out.len() + 32 + text.len().min(512) > limit { continue; }
        out.push_str(if ln == err.line { "> " } else { "  " }); push_usize(out, ln);
        if hashes {
            let h = line_hash3(text);
            out.extend([':', h[0] as char, h[1] as char, h[2] as char]); out.push_str("| ");
        } else { out.push_str(": "); }
        out.push_str(clip_str(text, 512)); out.push('\n');
    }
    if last > 0 && last + 1 == err.line && err.msg.contains("end of file") && out.len() + 28 <= limit {
        out.push_str("> [end of file]\n");
    }
}

fn normalize_diag_path(raw: &str, cwd: &Path, canon_cwd: Option<&Path>) -> String {
    let p = Path::new(raw);
    if p.is_absolute() {
        if let Some(root) = canon_cwd {
            if let Ok(rel) = fs::canonicalize(p).ok().as_deref().unwrap_or(p).strip_prefix(root) { return rel.to_string_lossy().replace('\\', "/"); }
        }
        if let Ok(rel) = p.strip_prefix(cwd) { return rel.to_string_lossy().replace('\\', "/"); }
    }
    raw.replace('\\', "/").trim_start_matches("./").to_owned()
}
fn parse_colon_diag(trimmed: &str) -> Option<(String, usize, Option<usize>, bool, String)> {
    if !trimmed.contains(':') { return None; }
    const MARKERS: &[(&str, bool)] = &[
        (": fatal error:", false), (": error:", false), (" - error ", false),
        (": fatal error ", false), (": error ", false), (": note:", true),
        (": Error:", false), (": ERROR:", false), (": fatal:", false),
        (": Fatal error:", false), (": FATAL:", false),
    ];
    let (pos, pat_len, is_note) = MARKERS.iter()
        .filter_map(|&(pat, note)| trimmed.find(pat).map(|pos| (pos, pat.len(), note)))
        .min_by_key(|x| x.0)?;
    let (path, line, col) = parse_path_line_col(&trimmed[..pos])?;
    Some((path, line, col, is_note, trimmed[pos + pat_len..].trim().to_string()))
}
fn is_valid_diag_path(path: &str) -> bool {
    !path.is_empty() && !path.contains("://") && !path.contains(['"', '{', '}'])
        && (path.contains(['/', '\\', '.']) || (!path.contains(' ') && !path.bytes().all(|b| b.is_ascii_digit() || b == b'-')))
}
fn parse_path_line_col(loc: &str) -> Option<Location> {
    let loc = loc.trim();
    let loc = loc.strip_prefix("[ERROR] ").or_else(|| loc.strip_prefix("e: ")).unwrap_or(loc);
    let source = formats::source_path(loc)?;
    let loc: &str = source.as_ref();
    if let Some((path, coords)) = loc.strip_suffix(')').and_then(|s| s.rsplit_once('(')) {
        let path = path.trim().trim_end_matches(':');
        if is_valid_diag_path(path) {
            if let Some((l_s, c_s)) = coords.split_once(',') {
                return Some((path.to_string(), parse_pos_usize(l_s)?, Some(parse_pos_usize(c_s.split(',').next()?)?)));
            }
            if let Some(ln) = parse_pos_usize(coords) { return Some((path.to_string(), ln, None)); }
        }
    }
    let (left, last) = loc.rsplit_once(':')?;
    // Meson reports zero-based columns, including the start of a line.
    let last_num = if last.trim() == "0" { 0 } else { parse_pos_usize(last)? };
    if let Some((path, mid)) = left.rsplit_once(':') {
        if let Some(ln) = parse_pos_usize(mid) {
            let path = path.trim();
            if is_valid_diag_path(path) { return Some((path.to_string(), ln, Some(last_num))); }
        }
    }
    let path = left.trim();
    (last_num > 0 && is_valid_diag_path(path)).then(|| (path.to_string(), last_num, None))
}
fn parse_pos_usize(s: &str) -> Option<usize> {
    let s = s.trim();
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<usize>().ok()).flatten().filter(|&v| v > 0)
}
fn parse_python_frame(trimmed: &str) -> Option<(String, usize, Option<String>)> {
    let rest = trimmed.strip_prefix("File \"")?;
    let quote = rest.find('"')?;
    let after = rest[quote + 1..].strip_prefix(", line ")?;
    let digits = after.bytes().take_while(u8::is_ascii_digit).count();
    let line = parse_pos_usize(&after[..digits])?;
    let func = after[digits..].strip_prefix(", in ").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    Some((rest[..quote].to_string(), line, func))
}
fn parse_cmake_error(trimmed: &str) -> Option<(String, usize, String)> {
    let rest = trimmed.strip_prefix("CMake Error at ")?.strip_suffix(':')?;
    let (loc, cmd) = rest.rsplit_once(" (").map_or((rest, ""), |(l, c)| (l, c.strip_suffix(')').unwrap_or(c)));
    let (path, ln, _) = parse_path_line_col(loc)?;
    Some((path, ln, if cmd.is_empty() { "CMake Error: ".to_string() } else { format!("CMake Error ({cmd}): ") }))
}
fn parse_linker_error(trimmed: &str) -> Option<(String, usize, String)> {
    for pfx in ["ld.lld: error: ", "lld-link: error: ", "ld: error: ", "ld: "] {
        if let Some(msg) = trimmed.strip_prefix(pfx) {
            if pfx != "ld: " || msg.contains("duplicate symbol") || msg.contains("undefined") { return Some(("ld".to_string(), 0, msg.trim().to_string())); }
        }
    }
    for kw in ["undefined reference to ", "duplicate symbol:", "multiple definition of "] {
        if let Some(pos) = trimmed.find(kw) {
            if let Some((p, ln, _)) = trimmed[..pos].trim_end().strip_suffix(':').and_then(parse_path_line_col) { return Some((p, ln, trimmed[pos..].trim().to_string())); }
            return Some(("ld".to_string(), 0, trimmed[pos..].trim().to_string()));
        }
    }
    None
}
fn parse_rust_panic(trimmed: &str) -> Option<(String, usize, Option<usize>, String, Option<String>)> {
    let pos = trimmed.find("panicked at ")?;
    let thr = trimmed[..pos].trim().strip_prefix("thread '").and_then(|s| s.strip_suffix('\'')).unwrap_or("").to_string();
    let rest = trimmed[pos + "panicked at ".len()..].trim();
    if let Some(loc) = rest.strip_suffix(':') {
        let (p, ln, col) = parse_path_line_col(loc)?; return Some((p, ln, col, thr, None));
    }
    let (msg_part, loc) = rest.rsplit_once("', ")?;
    let (p, ln, col) = parse_path_line_col(loc)?;
    Some((p, ln, col, thr, Some(msg_part.strip_prefix('\'').unwrap_or(msg_part).to_string())))
}
fn parse_pytest_failed(trimmed: &str, pending_e: Option<&str>) -> Option<(String, String)> {
    let rest = trimmed.strip_prefix("FAILED ")?;
    let (target, reason) = rest.split_once(" - ").map_or((rest.trim(), pending_e), |(t, r)| (t.trim(), Some(r.trim())));
    let (path, test_name) = target.split_once("::")?;
    let msg = reason.filter(|r| !r.is_empty()).map_or_else(|| format!("FAILED {test_name}"), |r| format!("FAILED {test_name} - {r}"));
    Some((path.to_string(), msg))
}
fn parse_pytest_loc(trimmed: &str, pending_e: Option<&str>) -> Option<(String, usize, String)> {
    let (loc, kind) = trimmed.split_once(": ")?;
    if !loc.contains(".py:") || kind.starts_with("in ") || !kind.as_bytes().first().is_some_and(u8::is_ascii_uppercase) { return None; }
    let (p, ln, _) = parse_path_line_col(loc)?;
    Some((p, ln, pending_e.map_or_else(|| kind.to_string(), str::to_string)))
}
fn parse_ctest_entry(trimmed: &str) -> Option<String> {
    let (num, rest) = trimmed.split_once(" - ")?;
    parse_pos_usize(num)?;
    (!rest.trim().is_empty()).then(|| format!("{} - {}", num.trim(), rest.trim()))
}
fn parse_go_loc(trimmed: &str) -> Option<(String, usize, Option<usize>, String)> {
    let (loc, msg) = trimmed.split_once(": ")?;
    if !loc.contains(".go:") || msg.starts_with("warning:") { return None; }
    let (p, ln, col) = parse_path_line_col(loc)?;
    Some((p, ln, col, msg.trim().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msvc_cmake_and_linker_dedup() {
        let log = "src\\app.cpp(42): error C2065: 'x': undeclared identifier\n\
                   src\\inc.cpp(10,5): fatal error C1083: Cannot open include file\n\
                   CMake Error at CMakeLists.txt:15 (find_package):\n  Could not find package Foo\n\
                   ld.lld: error: undefined symbol: Foo::bar()\n>>> referenced by a.o\n\
                   ld.lld: error: undefined symbol: Foo::bar()\n\
                   foo.o:(.text+0x8): undefined reference to `baz'\nduplicate symbol: _dup\n";
        let out = try_compress_compiler_and_tests(log, Path::new("."), 20, 0, false, 8192).unwrap();
        assert!(out.contains("src/app.cpp:42: C2065:") && out.contains("src/inc.cpp:10:5: C1083:"));
        assert!(out.contains("CMakeLists.txt:15: CMake Error (find_package): Could not find package Foo"));
        assert!(out.contains("ld: undefined symbol: Foo::bar() (+1 similar)"));
        assert!(out.contains("ld: undefined reference to `baz'") && out.contains("ld: duplicate symbol: _dup"));
    }

    #[test]
    fn test_runners_cargo_pytest_ctest_and_go() {
        let cargo = "test math::sub ... FAILED\nthread 'math::sub' panicked at src/math.rs:27:9:\nassertion failed\ntest result: FAILED. 3 passed; 1 failed; 0 ignored\n";
        let out = try_compress_compiler_and_tests(cargo, Path::new("."), 15, 0, false, 8192).unwrap();
        assert!(out.contains("src/math.rs:27:9: test math::sub panicked: assertion failed") && out.contains("test result: FAILED. 3 passed; 1 failed"));
        let pytest = "E   AssertionError: assert 1 == 2\nFAILED tests/test_calc.py::test_div - AssertionError: assert 1 == 2\n=== 1 failed, 5 passed in 0.12s ===\n";
        let out = try_compress_compiler_and_tests(pytest, Path::new("."), 15, 0, false, 8192).unwrap();
        assert!(out.contains("tests/test_calc.py: FAILED test_div - AssertionError: assert 1 == 2") && out.contains("1 failed, 5 passed"));
        let ctest = "50% tests passed, 1 tests failed out of 2\nThe following tests FAILED:\n\t  2 - OrderTableTest (Failed)\n";
        let out = try_compress_compiler_and_tests(ctest, Path::new("."), 15, 0, false, 8192).unwrap();
        assert!(out.contains("ctest: 2 - OrderTableTest (Failed)") && out.contains("50% tests passed"));
        let go = "--- FAIL: TestBook (0.01s)\n    book_test.go:18: got 3, want 4\nFAIL\tpkg/book\t0.02s\n";
        let out = try_compress_compiler_and_tests(go, Path::new("."), 15, 0, false, 8192).unwrap();
        assert!(out.contains("book_test.go:18: TestBook: got 3, want 4") && out.contains("FAIL\tpkg/book"));
    }
}
