//! Stream both pipes to EOF. Each pipe has its own multiline parser, so a
//! progress line on stdout cannot become the explanation for an error on stderr.

use super::compiler::{DiagState, Parser};
use super::{compress_unstructured, format_ok_summary, logs, MAX_LOG_BYTES};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;

const HALF_LOG: usize = MAX_LOG_BYTES as usize >> 1;
const LINE_BYTES: usize = 64 << 10;

struct Capture<'a> {
    diagnostics: DiagState<'a>,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    important: Vec<(usize, String)>,
    total: usize,
    lines: usize,
}

impl<'a> Capture<'a> {
    fn new(cwd: &'a Path) -> Self {
        Self {
            diagnostics: DiagState::new(cwd), head: Vec::new(), tail: VecDeque::new(),
            important: Vec::new(), total: 0, lines: 0,
        }
    }

    fn accept(&mut self, bytes: &[u8], parser: &mut Parser, first: bool) {
        let start = self.total;
        self.total = self.total.saturating_add(bytes.len());
        if first { self.lines += 1; }
        if first || bytes.contains(&b'\r') {
            let line = String::from_utf8_lossy(bytes.strip_suffix(b"\n").unwrap_or(bytes));
            parser.line(&mut self.diagnostics, &line);
            // Compiler diagnostics are retained independently of the byte
            // windows. Also retain representative failures from unstructured logs.
            if start >= HALF_LOG && self.important.len() < 64 && logs::score_severity(bytes) >= 3 {
                let sample = logs::clip_str(line.trim(), 512);
                if !self.important.iter().any(|(_, s)| s == sample) {
                    self.important.push((start, sample.to_owned()));
                }
            }
        }
        let n = bytes.len().min(HALF_LOG - self.head.len());
        self.head.extend_from_slice(&bytes[..n]);
        let rest = &bytes[n..];
        if rest.is_empty() { return; }
        let excess = (self.tail.len() + rest.len()).saturating_sub(HALF_LOG);
        self.tail.drain(..excess);
        self.tail.extend(rest);
    }

    fn render(mut self, ok: bool, max_errors: usize, ctx: usize, hashes: bool, limit: usize) -> String {
        if !ok {
            if let Some(out) = self.diagnostics.format(max_errors, ctx, hashes, limit) {
                // The parser retains the last cause. Appending raw tail lines
                // here could expose source excerpts from sensitive files.
                return out;
            }
        }
        if self.total > MAX_LOG_BYTES as usize {
            self.head.extend_from_slice(b"\n[ctx diag: middle of log omitted]\n");
            for (offset, message) in self.important {
                if offset < self.total - self.tail.len() {
                    self.head.extend_from_slice(message.as_bytes());
                    self.head.push(b'\n');
                }
            }
        }
        self.head.extend(self.tail);
        let raw = String::from_utf8_lossy(&self.head);
        if ok { format_ok_summary(&raw, self.lines, limit) }
        else { compress_unstructured(&raw, limit) }
    }
}

fn drain(reader: impl Read, shared: &Mutex<Capture<'_>>, mut listing: Option<(&mut Vec<u8>, usize)>) -> io::Result<()> {
    let mut reader = BufReader::new(reader);
    let mut parser = Parser::default();
    let mut line = Vec::new();
    let mut first = true;
    loop {
        line.clear();
        // A missing newline must not permit unbounded read_until allocation.
        if reader.by_ref().take(LINE_BYTES as u64).read_until(b'\n', &mut line)? == 0 { break; }
        if let Some((out, limit)) = listing.as_mut() {
            let available = limit.saturating_add(1).saturating_sub(out.len());
            out.extend_from_slice(&line[..line.len().min(available)]);
        }
        let mut capture = shared.lock().map_err(|_| io::Error::other("diagnostic capture failed"))?;
        capture.accept(&line, &mut parser, first);
        first = line.ends_with(b"\n");
    }
    let mut capture = shared.lock().map_err(|_| io::Error::other("diagnostic capture failed"))?;
    parser.finish(&mut capture.diagnostics);
    Ok(())
}

/// The same bounded input path for log files, stdin and automatic log previews.
pub fn compress_reader(
    reader: impl Read, cwd: &Path, max_errors: usize, context_lines: usize, hashes: bool, max_bytes: usize,
) -> io::Result<String> {
    let shared = Mutex::new(Capture::new(cwd));
    drain(reader, &shared, None)?;
    let capture = shared.into_inner().map_err(|_| io::Error::other("diagnostic capture failed"))?;
    Ok(capture.render(false, max_errors, context_lines, hashes, max_bytes.max(256)))
}

pub(crate) fn run_prepared(cmd: &mut Command, cwd: &Path, max_bytes: usize) -> (i32, String) {
    run(cmd, cwd, 15, 2, false, max_bytes, Mode::Build)
}

pub(crate) fn run_listing(cmd: &mut Command, cwd: &Path, max_bytes: usize) -> (i32, String) {
    run(cmd, cwd, 15, 2, false, max_bytes, Mode::Listing)
}

pub(super) fn run_diag_command(
    cmd_parts: &[String], cwd: &Path, max_errors: usize, ctx: usize, hashes: bool, max_bytes: usize,
) -> (i32, String) {
    let mut cmd = crate::base::platform::hidden_command(&cmd_parts[0]);
    cmd.args(&cmd_parts[1..]);
    run(&mut cmd, cwd, max_errors, ctx, hashes, max_bytes, Mode::Diag)
}

#[derive(PartialEq)]
enum Mode { Diag, Build, Listing }

fn exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() { return code; }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() { return 128 + signal; }
    }
    1
}

fn run(
    cmd: &mut Command, cwd: &Path, max_errors: usize, ctx: usize, hashes: bool, max_bytes: usize, mode: Mode,
) -> (i32, String) {
    // The explicit diag wrapper inherits stdin and reports control failures
    // on stderr. Build callers own all output, including JSON serialization.
    if mode != Mode::Diag { cmd.stdin(Stdio::null()); }
    let failure = |code, mut message: String| {
        if mode == Mode::Diag {
            eprintln!("ctx diag: {message}");
            message.clear();
        } else { logs::truncate_utf8_bytes(&mut message, max_bytes); }
        (code, message)
    };
    let mut child = match cmd.current_dir(cwd).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(child) => child,
        Err(e) => return failure(1, format!("failed to spawn `{}`: {e}", cmd.get_program().to_string_lossy())),
    };
    let shared = Mutex::new(Capture::new(cwd));
    let mut prefix = Vec::new();
    let limit = max_bytes.min(MAX_LOG_BYTES as usize);
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let captured = std::thread::scope(|scope| -> io::Result<()> {
        let other = std::thread::Builder::new().spawn_scoped(scope, || drain(stderr, &shared, None))?;
        let primary = drain(stdout, &shared, (mode == Mode::Listing).then_some((&mut prefix, limit)));
        let secondary = other.join().map_err(|_| io::Error::other("stderr reader panicked"))?;
        primary.and(secondary)
    });
    let code = match child.wait() {
        Ok(status) => exit_code(status),
        Err(e) => return failure(1, format!("wait failed: {e}")),
    };
    let capture = match captured.and_then(|()| shared.into_inner().map_err(|_| io::Error::other("capture failed"))) {
        Ok(capture) => capture,
        Err(e) => return failure(if code == 0 { 1 } else { code }, format!("cannot read child output: {e}")),
    };
    if code == 0 && mode == Mode::Listing {
        let mut out = String::from_utf8_lossy(&prefix).into_owned();
        if out.len() > limit {
            const MARKER: &str = "\n[listing truncated]\n";
            logs::truncate_utf8_bytes(&mut out, limit.saturating_sub(MARKER.len()));
            out.push_str(logs::clip_str(MARKER, limit));
        }
        return (0, out);
    }
    let mut out = capture.render(code == 0, max_errors, ctx, hashes, limit);
    logs::truncate_utf8_bytes(&mut out, limit);
    (code, out)
}
