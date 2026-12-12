//! Shallow, passive navigation for build scripts and declarative formats.
//! Project relationships belong to the manifest readers, not this outline.

use super::{build_cleaned_code_buffer_for_ext, compact_ws, FileKind, SymbolKind, SymbolSpan};
use crate::base::simd::line_slice_at;

fn push(out: &mut Vec<SymbolSpan>, kind: SymbolKind, name: &str, raw: &str, line: u32) {
    let name = name.trim();
    if name.is_empty() || name.len() > 1024 || out.len() >= super::MAX_OUTLINE_SYMBOLS { return; }
    out.push(SymbolSpan {
        kind, name: name.into(), signature: compact_ws(raw, 120), start_line: line, end_line: line,
    });
}

fn literal(s: &str) -> Option<&str> {
    let start = s.find(['"', '\''])?;
    let quote = s.as_bytes()[start] as char;
    let (value, _) = s[start + 1..].split_once(quote)?;
    (!value.is_empty() && !value.contains('$')).then_some(value)
}

fn build_declaration(kind: FileKind, raw: &str, code: &str) -> Option<(SymbolKind, String)> {
    use FileKind::*;
    use SymbolKind::{AddCustomTarget, Key, Mod, Table};
    let word = code.split([' ', '\t', '(', '{', '=']).next()?;
    let item = match kind {
        Gradle | Jenkins => {
            if let Some(task) = raw.strip_prefix("task ") {
                (AddCustomTarget, task.split([' ', '\t', '(', '{']).next()?)
            } else if ["tasks.register", "tasks.create", "tasks.named", "task(", "stage("]
                .iter().any(|p| code.starts_with(p))
            {
                (AddCustomTarget, literal(raw)?)
            } else if code.contains('{') && !word.is_empty() {
                (Table, word)
            } else if matches!(word, "include" | "includeBuild" | "id" | "implementation"
                | "api" | "compileOnly" | "testImplementation" | "runtimeOnly" | "classpath") {
                (Mod, literal(raw)?)
            } else if code.contains('=') {
                (Key, word)
            } else {
                return None;
            }
        }
        Hcl if code.contains('{') => {
            let mut parts = raw.split_once('{')?.0.split_whitespace();
            let key = parts.next()?;
            let mut path = key.to_owned();
            for label in parts.take(2) {
                path.push('.');
                path.push_str(label.trim_matches('"'));
            }
            return Some((Table, path));
        }
        Hcl | ZigObject if code.contains('=') => (Key, word.trim_start_matches('.')),
        Stylesheet if code.contains('{') => (Table, raw.split_once('{')?.0.trim()),
        Stylesheet if code.starts_with("--") || code.starts_with('$') => {
            (Key, raw.split_once(':')?.0)
        }
        Bazel => {
            let target = raw.split_once("name")?.1.trim_start().strip_prefix('=')?;
            (AddCustomTarget, literal(target)?)
        }
        Meson => match word {
            "project" | "subdir" | "subproject" | "dependency" | "option" => (Mod, literal(raw)?),
            "executable" | "library" | "static_library" | "shared_library"
            | "custom_target" | "test" => (AddCustomTarget, literal(raw)?),
            _ => (Key, raw.split_once('=')?.0.trim()),
        },
        _ => return None,
    };
    Some((item.0, item.1.to_owned()))
}

fn markup(text: &str, lines: &[u32]) -> Vec<SymbolSpan> {
    let mut out: Vec<SymbolSpan> = Vec::new();
    let mut stack: Vec<(&str, usize)> = Vec::new();
    let mut comment = false;
    for line in 1..=lines.len() as u32 {
        let raw = line_slice_at(text, lines, line);
        for (offset, part) in raw.split('<').enumerate() {
            if part.starts_with("!--") { comment = true; }
            if comment {
                comment = !part.contains("-->");
                continue;
            }
            if offset == 0 { continue; }
            if let Some(close) = part.strip_prefix('/') {
                let name = close.split('>').next().unwrap_or("").trim();
                if let Some(&(tag, index)) = stack.last() {
                    if name == tag {
                        out[index].end_line = line;
                        stack.pop();
                    }
                }
                continue;
            }
            let name = part.split([' ', '\t', '/', '>']).next().unwrap_or("");
            if !name.starts_with(|c: char| c.is_alphabetic()) { continue; }
            let tag = part.split('>').next().unwrap_or("");
            let key = tag.split_once(" id=").and_then(|(_, tail)| literal(tail)).unwrap_or(name);
            let idx = out.len();
            push(&mut out, SymbolKind::Key, key, raw, line);
            if out.len() > idx && !tag.ends_with('/') && !matches!(name,
                "input" | "img" | "link" | "meta" | "br" | "hr" | "source" | "base"
                | "area" | "col" | "embed" | "param" | "track" | "wbr")
            {
                stack.push((name, idx));
            }
        }
    }
    out
}

pub(super) fn parse(text: &str, lines: &[u32], kind: FileKind) -> Vec<SymbolSpan> {
    use FileKind::*;
    use SymbolKind::{AddCustomTarget, Key, Mod, Table};

    if kind == Markup { return markup(text, lines); }
    let clean = match kind {
        Gradle | Jenkins => Some("groovy"),
        Meson | Bazel => Some("py"),
        Hcl => Some("hcl"),
        ZigObject | Stylesheet => Some("cpp"),
        _ => None,
    }.map(|ext| build_cleaned_code_buffer_for_ext(text, ext));
    let mut out: Vec<SymbolSpan> = Vec::new();
    let mut braces: Vec<Option<usize>> = Vec::new();
    let mut section: Option<usize> = None;
    let mut remaining = super::MAX_OUTLINE_NAME_BYTES;
    for line in 1..=lines.len() as u32 {
        if out.len() >= super::MAX_OUTLINE_SYMBOLS { break; }
        let raw = line_slice_at(text, lines, line).trim();
        if raw.is_empty() { continue; }
        if let Some(cleaned) = &clean {
            let code = line_slice_at(cleaned, lines, line).trim();
            if code.is_empty() || (kind == Hcl && code.starts_with("//")) { continue; }
            let mut pending = None;
            if let Some((tag, key)) = build_declaration(kind, raw, code) {
                let index = out.len();
                push(&mut out, tag, &key, raw, line);
                if out.len() > index { pending = Some(index); }
            }
            for b in code.bytes() {
                match b {
                    b'{' => braces.push(pending.take()),
                    b'}' => {
                        if let Some(Some(index)) = braces.pop() {
                            out[index].end_line = line;
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }
        if raw.starts_with('#') { continue; }
        match kind {
            Ini | Properties => {
                if raw.starts_with([';', '!']) { continue; }
                let first = out.len();
                if let Some(header) = raw.strip_prefix('[').and_then(|s| s.split_once(']')) {
                    if let Some(prev) = section.take() { out[prev].end_line = line - 1; }
                    push(&mut out, Table, header.0, raw, line);
                    if out.len() > first {
                        section = Some(first);
                        out[first].end_line = lines.len() as u32;
                    }
                } else if let Some((name, _)) = raw.split_once(['=', ':']) {
                    if let Some(index) = section {
                        let key = format!("{}.{}", out[index].name, name.trim());
                        push(&mut out, Key, &key, raw, line);
                    } else {
                        push(&mut out, Key, name, raw, line);
                    }
                }
                if let Some(item) = out.get(first) {
                    if item.name.len() > remaining {
                        out.pop();
                        if let Some(index) = section.filter(|&i| i < first) {
                            out[index].end_line = line - 1;
                        }
                        break;
                    }
                    remaining -= item.name.len();
                }
            }
            Solution if raw.starts_with("Project(") => {
                if let Some(name) = raw.split_once('=').and_then(|(_, s)| literal(s)) {
                    let idx = out.len();
                    push(&mut out, Mod, name, raw, line);
                    section = (out.len() > idx).then_some(idx);
                }
            }
            Solution if raw == "EndProject" => {
                if let Some(index) = section.take() { out[index].end_line = line; }
            }
            GoSum => {
                if let Some(name) = raw.split_whitespace().next() { push(&mut out, Mod, name, raw, line); }
            }
            Requirements if !raw.starts_with('-') => {
                let name = raw.split(['<', '=', '>', '~', '[', ';', ' ', '!', '@']).next().unwrap_or("");
                push(&mut out, Mod, name, raw, line);
            }
            Ninja => {
                if let Some(rest) = raw.strip_prefix("build ").or_else(|| raw.strip_prefix("rule ")) {
                    push(&mut out, AddCustomTarget, rest.split(':').next().unwrap_or(""), raw, line);
                } else if let Some((name, _)) = raw.split_once('=') {
                    push(&mut out, Key, name, raw, line);
                }
            }
            _ => {}
        }
    }
    out
}
