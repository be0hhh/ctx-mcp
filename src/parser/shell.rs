//! Passive script navigation. Words retain their original spelling until a
//! source operand needs literal quote removal. Nothing is expanded or executed.

use super::{compact_ws, lower_ext, SymbolKind, SymbolSpan};
use crate::base::simd::line_slice_at;
use std::path::Path;

pub(super) fn extension(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "bash" => "bash",
        "sh" => "sh",
        "zsh" => "zsh",
        "ksh" => "ksh",
        "fish" => "fish",
        "ps1" | "psm1" => "pwsh",
        "bat" | "cmd" => "cmd",
        _ => return None,
    })
}

/// Only return canonical tool names. Never forward a shebang path, argument
/// or env assignment to a caller selecting an interpreter.
pub(crate) fn interpreter(path: &Path, text: &str) -> Option<&'static str> {
    let mut buf = [0; 16];
    let ext = lower_ext(path, &mut buf);
    let fallback = extension(ext);
    if path.extension().is_some() && fallback.is_none() {
        return None;
    }
    let Some(rest) = text.strip_prefix("#!") else { return fallback };
    let line = rest.lines().next()?;
    if line.len() > 256 || line.contains('\0') {
        return None;
    }
    let mut fields = line.split_ascii_whitespace();
    let tool = fields.next()?;
    let mut name = ["/bin/", "/usr/bin/", "/usr/local/bin/"]
        .iter().find_map(|dir| tool.strip_prefix(*dir))?;
    if name == "env" {
        name = fields.next()?;
        if name == "-S" || name == "--split-string" {
            name = fields.next()?;
        }
    }
    match name {
        "sh" | "bash" | "ksh" | "zsh" | "fish" => extension(name),
        "pwsh" => Some("pwsh"),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Dialect { Shell, Fish, PowerShell, Batch }

fn dialect(path: &Path, text: &str) -> Dialect {
    match interpreter(path, text).or_else(|| extension(lower_ext(path, &mut [0; 16]))) {
        Some("fish") => Dialect::Fish,
        Some("pwsh") => Dialect::PowerShell,
        Some("cmd") => Dialect::Batch,
        _ => Dialect::Shell,
    }
}

pub(crate) fn parse_shell_for(path: &Path, text: &str, line_offsets: &[u32]) -> Vec<SymbolSpan> {
    match dialect(path, text) {
        Dialect::Shell => parse_shell(text, line_offsets),
        lang => navigate(text, Some(line_offsets), lang).symbols,
    }
}

pub(crate) fn parse_shell(text: &str, line_offsets: &[u32]) -> Vec<SymbolSpan> {
    navigate(text, Some(line_offsets), Dialect::Shell).symbols
}

pub(crate) fn sources_for(path: &Path, text: &str) -> Vec<String> {
    match dialect(path, text) {
        Dialect::Shell => sources(text),
        lang => navigate(text, None, lang).links,
    }
}

pub(crate) fn sources(text: &str) -> Vec<String> {
    navigate(text, None, Dialect::Shell).links
}

struct Navigation<'a> {
    text: &'a str,
    lines: Option<&'a [u32]>,
    symbols: Vec<SymbolSpan>,
    links: Vec<String>,
}

fn navigate<'a>(text: &'a str, lines: Option<&'a [u32]>, lang: Dialect) -> Navigation<'a> {
    let mut out = Navigation { text, lines, symbols: Vec::new(), links: Vec::new() };
    match lang {
        Dialect::Batch => batch(text, &mut out),
        Dialect::PowerShell => powershell(Words::new(text, lang), &mut out),
        _ => shell(Words::new(text, lang), &mut out),
    }
    out
}

impl Navigation<'_> {
    fn add(&mut self, kind: SymbolKind, name: &str, line: u32) -> Option<usize> {
        let offsets = self.lines?;
        let index = self.symbols.len();
        self.symbols.push(SymbolSpan {
            kind, name: name.into(), start_line: line, end_line: line,
            signature: if kind == SymbolKind::Key { name.into() } else {
                compact_ws(line_slice_at(self.text, offsets, line), 100)
            },
        });
        Some(index)
    }

    fn close(&mut self, index: Option<usize>, line: u32) {
        if let Some(i) = index {
            self.symbols[i].end_line = line;
        }
    }

    fn link(&mut self, raw: &str, lang: Dialect) {
        if self.lines.is_some() { return; }
        let Some(mut path) = literal(raw, lang, false) else { return };
        if matches!(lang, Dialect::PowerShell | Dialect::Batch) {
            path = path.replace('\\', "/");
        }
        if !path.is_empty() && !path.starts_with(['-', '/', '~', '\\'])
            && !path.contains(':') && !path.chars().any(char::is_control) {
            self.links.push(path);
        }
    }
}

/// Remove quotes only for syntactically literal words. A heredoc delimiter
/// undergoes quote removal but no parameter, pathname or command expansion.
fn literal(raw: &str, lang: Dialect, delimiter: bool) -> Option<String> {
    let ps = lang == Dialect::PowerShell;
    let batch = lang == Dialect::Batch;
    let escape = if ps { '`' } else if batch { '^' } else { '\\' };
    let mut chars = raw.chars().peekable();
    let mut result = String::new();
    let mut quote = None;
    while let Some(c) = chars.next() {
        if quote == Some(c) {
            if ps && chars.next_if_eq(&c).is_some() { result.push(c); }
            else { quote = None; }
        } else if quote.is_none() && (c == '"' || (c == '\'' && !batch)) {
            quote = Some(c);
        } else if c == escape && quote != Some('\'') {
            let next = chars.next()?;
            if next == '\n' || (next == '\r' && chars.next_if_eq(&'\n').is_some()) { continue; }
            if escape == '\\' && quote == Some('"') && !matches!(next, '"' | '$' | '`' | '\\') {
                result.push('\\');
            }
            result.push(next);
        } else {
            if !delimiter && ((quote != Some('\'') && matches!(c, '$' | '`'))
                || (batch && matches!(c, '%' | '!'))
                || (quote.is_none() && matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '(' | ')' | '<' | '>'))) {
                return None;
            }
            result.push(c);
        }
    }
    quote.is_none().then_some(result)
}

// Shell operators and words are borrowed slices. Nested substitutions stay
// inside one word, so braces and keywords in them cannot end a declaration.
struct Words<'a> {
    text: &'a str,
    lang: Dialect,
    at: usize,
    line: u32,
    docs: Vec<(usize, bool, String)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Scope { Single, Double, Backtick, Parameter, Command, Arithmetic, Group, Test }

impl<'a> Words<'a> {
    fn new(text: &'a str, lang: Dialect) -> Self {
        Self { text, lang, at: 0, line: 1, docs: Vec::new() }
    }

    fn advance(&mut self, n: usize) {
        let end = (self.at + n).min(self.text.len());
        self.line += self.text.as_bytes()[self.at..end].iter().filter(|&&b| b == b'\n').count() as u32;
        self.at = end;
    }

    fn comment(&mut self) {
        let rest = &self.text[self.at..];
        self.at += rest.find('\n').unwrap_or(rest.len());
    }

    fn heredoc(&mut self, depth: usize) {
        self.at += 2;
        let tabs = self.text.as_bytes().get(self.at) == Some(&b'-');
        self.at += usize::from(tabs);
        while matches!(self.text.as_bytes().get(self.at), Some(b' ' | b'\t')) { self.at += 1; }
        let raw = self.word(true);
        if !raw.is_empty() {
            let raw = if raw.starts_with("$'") || raw.starts_with("$\"") { &raw[1..] } else { raw };
            if let Some(end) = literal(raw, self.lang, true) {
                self.docs.push((depth, tabs, end));
            }
        }
    }

    // Multiple redirects on the same command own consecutive bodies. A
    // command substitution can have its own pending redirects at a deeper level.
    fn bodies(&mut self, depth: usize) {
        let first = self.docs.partition_point(|doc| doc.0 < depth);
        for (_, tabs, end) in &self.docs[first..] {
            while self.at < self.text.len() {
                let rest = &self.text[self.at..];
                let n = rest.find('\n').unwrap_or(rest.len());
                let line = rest[..n].trim_end_matches('\r');
                self.at += (n + 1).min(rest.len());
                self.line += u32::from(n < rest.len());
                if (if *tabs { line.trim_start_matches('\t') } else { line }) == end { break; }
            }
        }
        self.docs.truncate(first);
    }

    fn word(&mut self, delimiter: bool) -> &'a str {
        use self::Scope::*;
        let start = self.at;
        let ps = self.lang == Dialect::PowerShell;
        let bash = self.lang == Dialect::Shell;
        let bytes = self.text.as_bytes();
        let mut stack = Vec::new();
        while self.at < bytes.len() {
            let tail = &bytes[self.at..];
            let c = tail[0];
            let top = stack.last().copied();
            if matches!((top, c), (Some(Single), b'\'') | (Some(Double), b'"')
                | (Some(Backtick), b'`') | (Some(Parameter), b'}') | (Some(Command | Group), b')')) {
                stack.pop();
            } else if top == Some(Single) {
                // A single-quoted word has no expansions.
            } else if c == (if ps { b'`' } else { b'\\' }) {
                self.advance(if tail[1..].starts_with(b"\r\n") { 3 } else { 2 });
                continue;
            } else if bash && c == b'`' {
                stack.push(Backtick);
            } else if bash && !delimiter && tail.starts_with(b"$((") {
                stack.push(Arithmetic);
                self.at += 2;
            } else if !ps && !delimiter && (tail.starts_with(b"${") || tail.starts_with(b"$(")) {
                stack.push(if tail[1] == b'{' { Parameter } else { Command });
                self.at += 1;
            } else if matches!(top, Some(Double | Backtick)) {
                // Quotes can span physical lines.
            } else if matches!(c, b'\'' | b'"') {
                stack.push(if c == b'\'' { Single } else { Double });
            } else if !delimiter && ((bash && (tail.starts_with(b"<(") || tail.starts_with(b">(")))
                || (self.lang == Dialect::Fish && c == b'(')) {
                stack.push(Command);
                self.at += usize::from(c != b'(');
            } else if c == b'(' && (matches!(top, Some(Arithmetic | Group))
                || (bash && self.at > start && bytes[self.at - 1] == b'=')) {
                stack.push(Group);
            } else if bash && !delimiter && tail.starts_with(b"((") {
                stack.push(Arithmetic);
                self.at += 1;
            } else if top == Some(Arithmetic) && tail.starts_with(b"))") {
                stack.pop();
                self.at += 1;
            } else if bash && !delimiter && tail.starts_with(b"[[") && self.at == start {
                stack.push(Test);
                self.at += 1;
            } else if top == Some(Test) && tail.starts_with(b"]]") {
                stack.pop();
                self.at += 1;
            } else if top.is_none() {
                if c.is_ascii_whitespace() || b";|&()<>".contains(&c) || (ps && b"{},=".contains(&c)) {
                    break;
                }
            } else if c == b'(' && top == Some(Command) {
                stack.push(Command);
            } else if top == Some(Command) && !delimiter {
                if c == b'#' && b" \t\n;(".contains(&bytes[self.at - 1]) {
                    self.comment();
                    continue;
                }
                if bash && tail.starts_with(b"<<<") {
                    self.at += 3;
                    continue;
                }
                if bash && tail.starts_with(b"<<") {
                    self.heredoc(stack.len());
                    continue;
                }
                if c == b'\n' {
                    self.advance(1);
                    self.bodies(stack.len());
                    continue;
                }
            }
            self.line += u32::from(c == b'\n');
            self.at += 1;
        }
        &self.text[start..self.at]
    }
}

impl<'a> Iterator for Words<'a> {
    type Item = (u32, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        let ps = self.lang == Dialect::PowerShell;
        let escape = if ps { b'`' } else { b'\\' };
        while self.at < self.text.len() {
            let rest = &self.text[self.at..];
            let c = rest.as_bytes()[0];
            let line = self.line;
            if c == b'\n' {
                self.advance(1);
                self.bodies(0);
                return Some((line, "\n"));
            } else if c.is_ascii_whitespace() {
                self.at += 1;
            } else if c == escape && (rest[1..].starts_with('\n') || rest[1..].starts_with("\r\n")) {
                self.advance(if rest.as_bytes()[1] == b'\r' { 3 } else { 2 });
            } else if c == b'#' {
                self.comment();
            } else if ps && rest.starts_with("<#") {
                self.advance(rest.find("#>").map_or(rest.len(), |n| n + 2));
            } else if ps && (rest.starts_with("@\"") || rest.starts_with("@'")) {
                let end = if rest.starts_with("@\"") { "\n\"@" } else { "\n'@" };
                self.advance(rest.find(end).map_or(rest.len(), |n| n + 3));
                return Some((line, ""));
            } else if self.lang == Dialect::Shell && rest.starts_with("<<<") {
                self.at += 3;
                return Some((line, "<<<"));
            } else if self.lang == Dialect::Shell && rest.starts_with("<<") {
                self.heredoc(0);
            } else {
                let word = self.word(false);
                if !word.is_empty() { return Some((line, word)); }
                self.at += 1;
                return Some((line, &rest[..1]));
            }
        }
        None
    }
}

fn identifier(name: &str) -> bool {
    !name.is_empty() && !name.as_bytes()[0].is_ascii_digit()
        && name.chars().all(|c| c == '_' || c.is_alphanumeric())
}

fn function_name(name: &str) -> bool {
    !name.is_empty() && name.chars().any(char::is_alphanumeric)
        && name.chars().all(|c| matches!(c, '_' | '-' | '.' | ':') || c.is_alphanumeric())
}

fn separator(word: &str) -> bool {
    matches!(word, "\n" | ";" | "|" | "&")
}

// Each compound command has a closing keyword and may start another
// command immediately, as in `if source config.sh` or `{ nested() ...`.
fn block(word: &str, fish: bool) -> Option<(&'static str, bool)> {
    Some(match (fish, word) {
        (true, "begin" | "switch" | "for") => ("end", false),
        (true, "if" | "while") => ("end", true),
        (false, "{") => ("}", true),
        (false, "(") => (")", true),
        (false, "if") => ("fi", true),
        (false, "case") => ("esac", false),
        (false, "for" | "select") => ("done", false),
        (false, "while" | "until") => ("done", true),
        _ => return None,
    })
}

fn shell(words: Words<'_>, out: &mut Navigation<'_>) {
    let lang = words.lang;
    let fish = lang == Dialect::Fish;
    let mut tokens = words.peekable();
    let mut blocks: Vec<(&str, Option<usize>)> = Vec::new();
    let mut head = true;
    let mut declaring = false;
    while let Some((line, word)) = tokens.next() {
        if separator(word) {
            head = true;
            declaring = false;
            continue;
        }
        if (head || word == ")") && blocks.last().is_some_and(|&(end, _)| end == word) {
            if let Some((_, symbol)) = blocks.pop() { out.close(symbol, line); }
            head = false;
            continue;
        }
        if word == ")" && !fish { // case pattern terminator
            head = true;
            continue;
        }
        if !head && !declaring { continue; }
        if !fish {
            let variable = word.split_once('=').map(|(lhs, _)| lhs.trim_end_matches('+'))
                .or_else(|| declaring.then_some(word));
            if let Some(name) = variable.filter(|s| identifier(s)) {
                out.add(SymbolKind::Key, name, line);
                continue;
            }
            if declaring { continue; }
            if matches!(word, "export" | "local" | "declare" | "readonly" | "typeset") {
                declaring = true;
                head = false;
                continue;
            }
        }
        if let Some((end, command)) = block(word, fish) {
            blocks.push((end, None));
            head = command;
            continue;
        }
        if matches!(word, "then" | "elif" | "else" | "do" | "!" | "builtin" | "command")
            || (fish && matches!(word, "and" | "or" | "not")) {
            continue;
        }
        head = false;
        if matches!(word, "source" | ".") && !matches!(tokens.peek(), Some((_, "("))) {
            tokens.next_if(|&(_, w)| w == "--");
            if let Some((_, raw)) = tokens.next_if(|&(_, w)| !separator(w)) { out.link(raw, lang); }
            continue;
        }
        if fish && word == "set" {
            while tokens.next_if(|&(_, w)| w.starts_with('-')).is_some() {}
            if let Some((_, name)) = tokens.next_if(|&(_, w)| identifier(w)) {
                out.add(SymbolKind::Key, name, line);
            }
            continue;
        }
        let keyword = word == "function";
        let name = if keyword {
            while tokens.next_if(|&(_, w)| w == "\n").is_some() {}
            let Some((_, name)) = tokens.next_if(|&(_, w)| function_name(w)) else { continue };
            name
        } else if !fish && function_name(word) {
            word
        } else { continue };
        if fish {
            blocks.push(("end", out.add(SymbolKind::Function, name, line)));
            continue;
        }
        if keyword {
            while tokens.next_if(|&(_, w)| w == "\n").is_some() {}
        }
        if tokens.next_if(|&(_, w)| w == "(").is_some() {
            while tokens.next_if(|&(_, w)| w == "\n").is_some() {}
            if tokens.next_if(|&(_, w)| w == ")").is_none() {
                if keyword {
                    blocks.push((")", out.add(SymbolKind::Function, name, line)));
                    head = true;
                }
                continue;
            }
        } else if !keyword { continue; }
        while tokens.next_if(|&(_, w)| w == "\n").is_some() {}
        let Some(&(_, body)) = tokens.peek() else { break };
        if let Some((end, command)) = block(body, false) {
            tokens.next();
            blocks.push((end, out.add(SymbolKind::Function, name, line)));
            head = command;
        } else {
            head = true;
        }
    }
}

fn powershell(words: Words<'_>, out: &mut Navigation<'_>) {
    let mut tokens = words.peekable();
    let mut blocks = Vec::new();
    let mut function = None;
    let mut head = true;
    let mut param = false;
    let mut depth = 0usize;
    let mut want_name = false;
    while let Some((line, word)) = tokens.next() {
        if param && word == "(" {
            depth += 1;
            if depth == 1 { want_name = true; }
        } else if depth > 0 {
            match word {
                ")" => { depth -= 1; param = depth > 0; }
                "," if depth == 1 => want_name = true,
                _ if depth == 1 && want_name => {
                    let name = word.rsplit_once(']').map_or(word, |(_, suffix)| suffix);
                    if let Some(name) = name.strip_prefix('$').filter(|s| identifier(s)) {
                        out.add(SymbolKind::Key, name, line);
                        want_name = false;
                    }
                }
                _ => {}
            }
        } else if word == "{" {
            blocks.push(function.take());
            param = false;
            head = true;
        } else if word == "}" {
            out.close(blocks.pop().flatten(), line);
            head = false;
        } else if separator(word) {
            head = true;
        } else if head {
            head = false;
            if word.eq_ignore_ascii_case("function") || word.eq_ignore_ascii_case("filter") {
                while tokens.next_if(|&(_, w)| w == "\n").is_some() {}
                if let Some((_, name)) = tokens.next_if(|&(_, w)| function_name(w)) {
                    function = out.add(SymbolKind::Function, name.rsplit(':').next().unwrap_or(name), line);
                    param = true;
                }
            } else if word.eq_ignore_ascii_case("param") {
                param = true;
            } else if word == "." {
                if let Some((_, raw)) = tokens.next_if(|&(_, w)| !separator(w)) {
                    out.link(raw, Dialect::PowerShell);
                }
            } else if word.eq_ignore_ascii_case("Import-Module") || (word.eq_ignore_ascii_case("using")
                && tokens.next_if(|&(_, w)| w.eq_ignore_ascii_case("module")).is_some()) {
                tokens.next_if(|&(_, w)| w.eq_ignore_ascii_case("-Name"));
                if let Some((_, raw)) = tokens.next_if(|&(_, w)| !separator(w) && !w.starts_with('-')) {
                    if let Some(name) = literal(raw, Dialect::PowerShell, false) {
                        out.add(SymbolKind::Mod, &name, line);
                        if name.contains(['/', '\\']) || name.to_ascii_lowercase().ends_with(".psm1") {
                            out.link(raw, Dialect::PowerShell);
                        }
                    }
                }
            }
        }
    }
}

fn batch(text: &str, out: &mut Navigation<'_>) {
    let mut label = None;
    let mut last = 0;
    for (i, line) in text.lines().enumerate() {
        last = i as u32 + 1;
        let body = line.trim_start().trim_start_matches('@').trim_start();
        let Some(first) = body.split_ascii_whitespace().next() else { continue };
        if let Some(name) = first.strip_prefix(':').filter(|s| !s.starts_with(':') && !s.is_empty()) {
            out.close(label, last - 1);
            label = out.add(SymbolKind::Sym, name, last);
        } else if first.eq_ignore_ascii_case("call") {
            let rest = body[first.len()..].trim_start();
            let target = if let Some(quoted) = rest.strip_prefix('"') {
                let Some(end) = quoted.find('"') else { continue };
                &rest[..end + 2]
            } else { rest.split_ascii_whitespace().next().unwrap_or("") };
            if target.is_empty() || target.contains(['%', '!']) { continue; }
            out.add(SymbolKind::Using, target, last);
            let file = target.trim_matches('"').to_ascii_lowercase();
            if file.ends_with(".bat") || file.ends_with(".cmd") {
                out.link(target, Dialect::Batch);
            }
        }
    }
    out.close(label, last);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::simd::scan_source_bytes;

    fn spans(path: &str, text: &str) -> Vec<(String, u32, u32)> {
        let data = scan_source_bytes(text.as_bytes().to_vec()).unwrap();
        parse_shell_for(Path::new(path), &data.text, &data.line_offsets).into_iter()
            .map(|span| (span.name.into_string(), span.start_line, span.end_line)).collect()
    }

    #[test]
    fn interpreter_requires_an_exact_shebang_and_canonicalizes_the_tool() {
        let p = Path::new("run");
        assert_eq!(interpreter(p, "#!/usr/bin/env -S bash -eu\r\n"), Some("bash"));
        assert_eq!(interpreter(p, "#! /bin/ksh\n"), Some("ksh"));
        assert_eq!(interpreter(Path::new("x.sh"), "#!/usr/bin/zsh"), Some("zsh"));
        assert_eq!(interpreter(Path::new("x.sh"), ""), Some("sh"));
        assert_eq!(interpreter(Path::new("x.PSM1"), ""), Some("pwsh"));
        assert_eq!(interpreter(Path::new("x.BAT"), ""), Some("cmd"));
        for line in ["# /bin/bash", "\n#!/bin/sh", "#!/tmp/bash", "#!/usr/bin/env mybash",
            "#!/bin/bash-extra", "#!/usr/bin/env python bash", "#!/bin/sh\0", "#!/bin/sh;bad"] {
            assert_eq!(interpreter(p, line), None, "{line:?}");
        }
    }

    #[test]
    fn multiple_heredocs_and_nested_substitutions_hide_fake_functions_and_sources() {
        let text = concat!(
            "#!/usr/bin/env bash\r\nfunction внешняя\r\n{\r\n",
            "cat <<-'ONE' <<\\TWO\r\n\tfake() { source fake; }\r\n\tONE\r\n",
            "}\r\nsource false\r\nTWO\r\n",
            "local x=\"$(cat <<'EOF'\r\n)\"; }\r\nfunction wrong { :; }\r\nEOF\r\n)\"\r\n",
            "inner-fn () { echo \"${x:-$(echo '}')}\"; } # }\r\n",
            "(( n = (2 << 3) )); echo $((n << 1))\r\n",
            "}\r\nafter()\r\n{ :; }\r\n",
        );
        assert_eq!(spans("run", text), vec![
            ("внешняя".into(), 2, 17), ("x".into(), 10, 10),
            ("inner-fn".into(), 15, 15), ("after".into(), 18, 19),
        ]);
        assert!(sources(text).is_empty());
    }

    #[test]
    fn only_literal_local_command_operands_are_links() {
        let text = r#"echo source ignored.sh; echo 'source wrong'
# source comment
x='line one
fake() { source bad; }
line three'
if [[ -n ${root:-} ]]; then . "dir/путь с пробелом.sh"; fi
source ../one\ two.sh && source './three'.sh
source \
    'continued.sh'
source "$root/bad"; source ${dir}/bad; source "$(echo bad)"
. <(generate); source *.sh; source /etc/config; source https://invalid/file
cat <<< "not a heredoc"; source ok.sh
items=(source skip.sh)
"#;
        assert_eq!(sources(text), ["dir/путь с пробелом.sh", "../one two.sh", "./three.sh", "continued.sh", "ok.sh"]);
        assert_eq!(spans("data.sh", text), vec![("x".into(), 3, 3), ("items".into(), 13, 13)]);
    }

    #[test]
    fn fish_end_closes_its_own_block() {
        let text = "#!/usr/bin/env fish\nfunction go\nif true\nbegin\nset -l here 1\nend\nend\nsource 'lib f.fish'\nend\n";
        assert_eq!(spans("runner", text), vec![("go".into(), 2, 9), ("here".into(), 5, 5)]);
        assert_eq!(sources_for(Path::new("runner"), text), ["lib f.fish"]);
    }

    #[test]
    fn powershell_skips_comments_and_here_strings_and_tracks_parameters() {
        let text = concat!(
            "<# function Hidden {} #>\n",
            "Import-Module '.\\lib\\One.psm1'\n",
            "FUNCTION global:Get-Thing {\n",
            "  param([Parameter(Mandatory=$true)][string]$Name, [int] $Count = 1)\n",
            "  $help = @\"\n",
            "} function Hidden { }\n",
            "\"@\n",
            "  if ($Count) { Write-Host '}' }\n",
            "  . '.\\two files.ps1'\n",
            "}\n",
        );
        assert_eq!(spans("m.psm1", text), vec![
            (".\\lib\\One.psm1".into(), 2, 2), ("Get-Thing".into(), 3, 10),
            ("Name".into(), 4, 4), ("Count".into(), 4, 4),
        ]);
        assert_eq!(sources_for(Path::new("m.ps1"), text), ["./lib/One.psm1", "./two files.ps1"]);
    }

    #[test]
    fn batch_label_ranges_and_calls_exclude_comments_and_dynamic_targets() {
        let text = ":entry\r\n:: ignored\r\n@CALL :next\r\n:next\r\ncall \"a b.cmd\" arg\r\ncall %other%\r\n";
        assert_eq!(spans("a.cmd", text), vec![
            ("entry".into(), 1, 3), (":next".into(), 3, 3),
            ("next".into(), 4, 6), ("\"a b.cmd\"".into(), 5, 5),
        ]);
        assert_eq!(sources_for(Path::new("a.bat"), text), ["a b.cmd"]);
    }
}
