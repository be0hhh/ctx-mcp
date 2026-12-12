//! Go manifest directives shared by outline and project discovery.

use super::{compact_ws, SymbolKind, SymbolSpan};
use crate::base::simd::line_slice_at;

pub(crate) struct Directive<'a> {
    pub kind: &'a str,
    pub value: &'a str,
    pub replacement: Option<&'a str>,
    line: u32,
    group: Option<(u32, u32)>,
}

fn argument<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let input = (*rest).trim_start();
    if input.starts_with("//") { return None; }
    let first = input.chars().next()?;
    let (arg, tail) = if matches!(first, '"' | '`') {
        let pair = input[1..].split_once(first)?;
        if first == '"' && pair.0.contains('\\') { return None; }
        pair
    } else {
        input.split_once(char::is_whitespace).unwrap_or((input, ""))
    };
    *rest = tail.trim_start();
    (!arg.is_empty()).then_some(arg)
}

pub(crate) fn directives(text: &str) -> Option<Vec<Directive<'_>>> {
    let mut items: Vec<Directive<'_>> = Vec::new();
    let mut block: Option<(&str, usize, u32)> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = i as u32 + 1;
        let mut rest = raw.trim();
        if rest.is_empty() || rest.starts_with("//") { continue; }
        if let Some(tail) = rest.strip_prefix(')') {
            if !tail.trim().is_empty() && !tail.trim().starts_with("//") { return None; }
            let (_, first, start) = block.take()?;
            if let Some(item) = items.get_mut(first) { item.group = Some((start, line)); }
            continue;
        }
        let kind = if let Some((kind, _, _)) = block {
            kind
        } else {
            let kind = argument(&mut rest)?;
            if let Some(tail) = rest.strip_prefix('(') {
                if !tail.trim().is_empty() && !tail.trim().starts_with("//") { return None; }
                block = Some((kind, items.len(), line));
                continue;
            }
            kind
        };
        let value = argument(&mut rest)?;
        let replacement = if kind == "replace" {
            let token = argument(&mut rest)?;
            if token != "=>" && argument(&mut rest)? != "=>" { return None; }
            Some(argument(&mut rest)?)
        } else {
            None
        };
        let group = block.is_none().then_some((line, line));
        items.push(Directive { kind, value, replacement, line, group });
    }
    block.is_none().then_some(items)
}

pub(super) fn parse(text: &str, lines: &[u32]) -> Vec<SymbolSpan> {
    let mut symbols = Vec::new();
    for item in directives(text).unwrap_or_default() {
        if let Some((start, end)) = item.group {
            symbols.push(SymbolSpan {
                kind: SymbolKind::Key, name: item.kind.into(), start_line: start, end_line: end,
                signature: compact_ws(line_slice_at(text, lines, start), 120),
            });
        }
        if matches!(item.kind, "require" | "module" | "replace" | "use" | "exclude" | "tool") {
            symbols.push(SymbolSpan {
                kind: SymbolKind::Mod, name: item.value.into(), start_line: item.line, end_line: item.line,
                signature: compact_ws(line_slice_at(text, lines, item.line), 120),
            });
        }
    }
    symbols
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_versions_and_local_replacements() {
        let text = "module app\nrequire (\n  a v1 // indirect\n  b v2\n)\nreplace a v1 => \"../lib path\"\n";
        let entries = directives(text).unwrap();
        assert_eq!(entries[1].group, Some((2, 5)));
        assert_eq!(entries[2].kind, "require");
        assert_eq!(entries[3].value, "a");
        assert_eq!(entries[3].replacement, Some("../lib path"));
        assert!(directives("use (\n ./lib").is_none());
        assert!(directives("replace a => // missing").is_none());
    }
}
