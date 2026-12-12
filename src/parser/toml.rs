//! TOML logical records shared by symbol navigation and manifest readers.
//! Values are source slices. No interpolation or type coercion is performed.

use super::{compact_ws, SymbolKind, SymbolSpan, MAX_OUTLINE_NAME_BYTES};
use crate::base::simd::line_slice_at;
use std::collections::HashMap;

pub(crate) struct Entry<'a> {
    pub key: String,
    pub value: Option<&'a str>,
    pub start_line: u32,
    pub end_line: u32,
}

// Preserve quoted dots so [a."b.c"] and [a.b.c] remain distinct selectors.
fn key_path(mut input: &str) -> Option<String> {
    let mut key = String::new();
    loop {
        input = input.trim_start();
        let (part, tail) = match *input.as_bytes().first()? {
            q @ (b'\'' | b'"') => {
                let mut escaped = false;
                let end = input.bytes().enumerate().skip(1).find_map(|(i, b)| {
                    if escaped {
                        escaped = false;
                    } else if q == b'"' && b == b'\\' {
                        escaped = true;
                    } else if b == q {
                        return Some(i);
                    }
                    None
                })?;
                let name = &input[1..end];
                let segment = if name.is_empty() || name.contains(['.', '\\', '[', ']']) {
                    &input[..=end]
                } else {
                    name
                };
                (segment, &input[end + 1..])
            }
            _ => {
                let n = input.bytes().take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')).count();
                if n == 0 { return None; }
                input.split_at(n)
            }
        };
        if !key.is_empty() { key.push('.'); }
        key.push_str(part);
        if key.len() > 1024 { return None; }
        if tail.trim().is_empty() { return Some(key); }
        input = tail.trim_start().strip_prefix('.')?;
    }
}

pub(crate) fn entries(text: &str) -> impl Iterator<Item = Entry<'_>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut table = Some(String::new());
    let mut quote: Option<(u8, bool)> = None;
    let mut depth = 0usize;
    let mut offset = 0;
    let mut start = 0;
    let mut start_line = 1;
    let mut equals = None;
    text.split_inclusive('\n').enumerate().filter_map(move |(line_idx, line)| {
        let bytes = line.as_bytes();
        let mut end = offset + line.len();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some((q, triple)) = quote {
                if q == b'"' && b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == q {
                    if !triple {
                        quote = None;
                    } else if bytes[i..].starts_with(&[q; 3]) {
                        // Up to two trailing literal quotes before the delimiter.
                        i += bytes[i..].iter().take(5).take_while(|&&c| c == q).count();
                        quote = None;
                        continue;
                    }
                }
            } else {
                match b {
                    b'#' => {
                        end = offset + i;
                        break;
                    }
                    b'\'' | b'"' => {
                        let triple = bytes[i..].starts_with(&[b; 3]);
                        quote = Some((b, triple));
                        if triple { i += 2; }
                    }
                    b'[' | b'{' => depth += 1,
                    b']' | b'}' => depth = depth.saturating_sub(1),
                    b'=' if depth == 0 && equals.is_none() => equals = Some(offset + i),
                    _ => {}
                }
            }
            i += 1;
        }
        offset += line.len();
        if depth != 0 || quote.is_some() { return None; }
        let end_line = line_idx as u32 + 1;
        let record_start = start;
        let first_line = start_line;
        start = offset;
        start_line = end_line + 1;
        if let Some(eq) = equals.take() {
            let prefix = table.as_deref()?;
            let mut key = key_path(&text[record_start..eq])?;
            if !prefix.is_empty() { key = format!("{prefix}.{key}"); }
            let value = text[eq + 1..end].trim();
            Some(Entry { key, value: Some(value), start_line: first_line, end_line })
        } else {
            let header = text[record_start..end].trim();
            if !header.starts_with('[') { return None; }
            table = header.strip_prefix("[[").and_then(|s| s.strip_suffix("]]"))
                .or_else(|| header.strip_prefix('[')?.strip_suffix(']'))
                .and_then(key_path);
            Some(Entry { key: table.clone()?, value: None, start_line: first_line, end_line })
        }
    })
}

pub(super) fn parse(text: &str, lines: &[u32]) -> Vec<SymbolSpan> {
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    let mut headers = 0..0;
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut indexed = None;
    let mut remaining = MAX_OUTLINE_NAME_BYTES;
    for entry in entries(text) {
        let raw = line_slice_at(text, lines, entry.start_line);
        let first = symbols.len();
        let (kind, end_line) = if entry.value.is_none() {
            for table in &mut symbols[headers.clone()] {
                table.end_line = entry.start_line - 1;
            }
            let count = counts.entry(entry.key.clone()).or_default();
            indexed = if raw.trim_start_matches('\u{feff}').trim_start().starts_with("[[") || *count != 0 {
                Some((entry.key.len(), *count))
            } else {
                None
            };
            *count += 1;
            (SymbolKind::Table, lines.len() as u32)
        } else {
            (SymbolKind::Key, entry.end_line)
        };
        let alias = indexed.and_then(|(prefix_len, index)| {
            let (table, tail) = entry.key.split_at_checked(prefix_len)?;
            Some(format!("{table}[{index}]{tail}"))
        });
        let cost = entry.key.len() + alias.as_ref().map_or(0, String::len);
        let count = 1 + usize::from(alias.is_some());
        if cost > remaining || count > super::MAX_OUTLINE_SYMBOLS - symbols.len() {
            for table in &mut symbols[headers.clone()] {
                table.end_line = entry.start_line - 1;
            }
            break;
        }
        remaining -= cost;
        for name in [Some(entry.key), alias].into_iter().flatten() {
            symbols.push(SymbolSpan {
                kind, name: name.into_boxed_str(), signature: compact_ws(raw, 120),
                start_line: entry.start_line, end_line,
            });
        }
        if kind == SymbolKind::Table { headers = first..symbols.len(); }
    }
    symbols
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::simd::scan_source_bytes;

    #[test]
    fn records_preserve_spans_and_repeated_tables() {
        let src = r####"[workspace] # []
members = [
  "a#=[]", # ]
  'b',
]
dependencies.serde = { path = "../lib" }
[features]
"feature.β" = ["serde"]
[target.'cfg(unix)'.dependencies]
'some=thing' = "v#1" # comment
[[bin]]
name = "one"
[[bin]]
name = "two"
"####;
        let scanned = scan_source_bytes(src.as_bytes().to_vec()).unwrap();
        let syms = parse(src, &scanned.line_offsets);
        let spans: Vec<_> = syms.iter().map(|s| (s.name.as_ref(), s.start_line, s.end_line)).collect();
        assert_eq!(spans, [
            ("workspace", 1, 6), ("workspace.members", 2, 5), ("workspace.dependencies.serde", 6, 6),
            ("features", 7, 8), ("features.\"feature.β\"", 8, 8),
            ("target.cfg(unix).dependencies", 9, 10), ("target.cfg(unix).dependencies.some=thing", 10, 10),
            ("bin", 11, 12), ("bin[0]", 11, 12), ("bin.name", 12, 12), ("bin[0].name", 12, 12),
            ("bin", 13, 14), ("bin[1]", 13, 14), ("bin.name", 14, 14), ("bin[1].name", 14, 14),
        ]);
        let records: Vec<_> = entries(src).collect();
        assert_eq!(records[6].value, Some("\"v#1\""));
    }

    #[test]
    fn triple_quoted_manifest_data_is_not_parsed_as_headers() {
        let records: Vec<_> = entries("note = \"\"\"Δ\n[hidden]\na=1\n\"\"\"\n[dependencies]\nserde.workspace = true").collect();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].end_line, 4);
        assert_eq!(records[2].key, "dependencies.serde.workspace");
        assert_eq!(records[2].value, Some("true"));
    }
}
