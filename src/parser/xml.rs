//! Source-order XML elements. Declarations, comments and CDATA are opaque.
//! Entity references remain literal source text, including external entities.

use super::{compact_ws, SymbolKind, SymbolSpan};
use crate::base::simd::line_slice_at;

pub(crate) struct Element<'a> {
    pub name: &'a str,
    pub attrs: &'a str,
    pub content: &'a str,
    pub depth: usize,
    pub start_line: u32,
    pub end_line: u32,
}

impl<'a> Element<'a> {
    pub(crate) fn attr(&self, key: &str) -> Option<&'a str> {
        let mut attrs = self.attrs;
        while !attrs.is_empty() {
            let end = attrs.find(|c: char| c.is_whitespace() || c == '=')?;
            let (name, tail) = attrs.split_at(end);
            attrs = tail.trim_start().strip_prefix('=')?.trim_start();
            let quote = attrs.chars().next()?;
            if !matches!(quote, '\'' | '"') { return None; }
            let (value, rest) = attrs[1..].split_once(quote)?;
            if key == name { return Some(value); }
            attrs = rest.trim_start();
        }
        None
    }
}

fn tag_size(tag: &str) -> Option<usize> {
    for (prefix, end) in [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")] {
        if let Some(rest) = tag.strip_prefix(prefix) {
            return Some(prefix.len() + rest.find(end)? + end.len());
        }
    }
    let mut quote = None;
    let mut subset_depth = 0usize;
    let declaration = tag.starts_with("<!");
    for (i, b) in tag.bytes().enumerate() {
        if let Some(q) = quote {
            if b == q { quote = None; }
        } else {
            match b {
                b'\'' | b'"' => quote = Some(b),
                b'[' if declaration => subset_depth += 1,
                b']' if declaration => subset_depth = subset_depth.saturating_sub(1),
                b'>' if subset_depth == 0 => return Some(i + 1),
                _ => {}
            }
        }
    }
    None
}

pub(crate) fn elements(text: &str) -> Vec<Element<'_>> {
    let mut out: Vec<Element<'_>> = Vec::new();
    let mut stack: Vec<(&str, usize, usize)> = Vec::new();
    let mut cursor = 0;
    let mut line = 1u32;
    while let Some(offset) = text[cursor..].find('<') {
        let open = cursor + offset;
        line += text[cursor..open].bytes().filter(|&b| b == b'\n').count() as u32;
        let start_line = line;
        let Some(size) = tag_size(&text[open..]) else { return Vec::new() };
        cursor = open + size;
        line += text[open..cursor].bytes().filter(|&b| b == b'\n').count() as u32;
        let tag = text[open + 1..cursor - 1].trim();
        if tag.starts_with(['!', '?']) { continue; }
        if let Some(close) = tag.strip_prefix('/') {
            let Some((name, index, start)) = stack.pop() else { return Vec::new() };
            if name != close.trim() { return Vec::new(); }
            let element = &mut out[index];
            element.content = &text[start..open];
            element.end_line = line;
            continue;
        }
        let body = tag.strip_suffix('/').unwrap_or(tag);
        let (qualified, attrs) = body.split_once(char::is_whitespace).unwrap_or((body, ""));
        let name = qualified.rsplit(':').next().unwrap_or("");
        if name.is_empty() || stack.len() >= 128 { return Vec::new(); }
        let depth = stack.len();
        if !tag.ends_with('/') { stack.push((qualified, out.len(), cursor)); }
        out.push(Element {
            name, attrs: attrs.trim(), content: "", depth, start_line, end_line: line,
        });
    }
    if stack.is_empty() { out } else { Vec::new() }
}

pub(super) fn parse(text: &str, lines: &[u32]) -> Vec<SymbolSpan> {
    let mut symbols = Vec::new();
    for item in elements(text) {
        let name = ["Name", "Include", "Update", "id", "name", "Path"]
            .into_iter().find_map(|key| item.attr(key)).filter(|s| !s.is_empty());
        let signature = compact_ws(line_slice_at(text, lines, item.start_line), 120);
        for key in [Some(item.name), name].into_iter().flatten() {
            symbols.push(SymbolSpan {
                name: key.into(),
                kind: if item.depth == 0 { SymbolKind::Mod } else { SymbolKind::Key },
                signature: signature.clone(),
                start_line: item.start_line,
                end_line: item.end_line,
            });
        }
    }
    symbols
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_elements_keep_scope_and_never_expand_external_entities() {
        let xml = r#"<?xml version="1.0"?>
<!DOCTYPE Project [<!ENTITY data SYSTEM 'file:///no-read'>]>
<Project><ItemGroup Condition="'x' > 'y'">
  <!-- <ProjectReference Include='ignored'/> -->
  <ms:ProjectReference
    Include = 'lib/Пример.csproj' />
  <TargetFramework>&data;</TargetFramework>
  <![CDATA[<NotATag/>]]>
</ItemGroup></Project>"#;
        let nodes = elements(xml);
        assert_eq!(nodes.len(), 4);
        assert_eq!((nodes[0].start_line, nodes[0].end_line), (3, 9));
        assert_eq!(nodes[1].attr("Condition"), Some("'x' > 'y'"));
        assert_eq!((nodes[2].depth, nodes[2].name), (2, "ProjectReference"));
        assert_eq!(nodes[2].attr("Include"), Some("lib/Пример.csproj"));
        assert_eq!((nodes[2].start_line, nodes[2].end_line), (5, 6));
        assert_eq!(nodes[3].content, "&data;");
        assert!(elements("<Project><ItemGroup></Project>").is_empty());
    }
}
