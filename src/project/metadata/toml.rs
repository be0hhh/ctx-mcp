//! Read manifest-specific literals from logical TOML records. Table paths, dotted
//! keys and multiline record boundaries are owned by the shared TOML parser.

use super::{requirement, Metadata};
use crate::parser::toml::entries;

pub(super) fn read(name: &str, text: &str, data: &mut Metadata) {
    for entry in entries(text) {
        let Some(value) = entry.value else { continue };
        let key = entry.key.as_str();
        match name {
            "Cargo.toml" => cargo(key, value, data),
            "pyproject.toml" => python(key, value, data),
            "libs.versions.toml" => catalog(key, value, data),
            _ => {}
        }
    }
}

fn literal(value: &str) -> &str {
    let Some(q @ ('"' | '\'')) = value.chars().next() else { return "" };
    value[1..].strip_suffix(q).unwrap_or("")
}

// Only split a top-level list or inline table. Nested feature lists, strings and
// comments cannot introduce an additional member or a fake path assignment.
fn fields<'a>(value: &'a str, mut visit: impl FnMut(&'a str)) {
    let Some(inner) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        .or_else(|| value.strip_prefix('{')?.strip_suffix('}')) else { return };
    let mut quote = None;
    let mut start = 0;
    let mut depth = 0usize;
    let mut chars = inner.char_indices();
    while let Some((i, c)) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' && q == '"' {
                chars.next();
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '{' | '[' => depth += 1,
            '}' | ']' => depth = depth.saturating_sub(1),
            ',' | '#' if depth == 0 => {
                let item = inner[start..i].trim();
                if !item.is_empty() {
                    visit(item);
                }
                start = if c == '#' {
                    chars.find(|&(_, c)| c == '\n').map_or(inner.len(), |(pos, _)| pos + 1)
                } else {
                    i + 1
                };
            }
            _ => {}
        }
    }
    if !inner[start..].trim().is_empty() {
        visit(inner[start..].trim());
    }
}

fn cargo(key: &str, value: &str, data: &mut Metadata) {
    match key {
        "workspace.members" => fields(value, |member| data.module(literal(member))),
        "workspace.exclude" => fields(value, |item| data.tagged("exclude:", literal(item))),
        "package.name" | "bin.name" | "lib.name" | "example.name" | "test.name" | "bench.name" => {
            data.target(literal(value));
        }
        "package.workspace" => data.tagged("workspace:", literal(value)),
        _ if key.starts_with("features.") => data.tagged("feature:", &key["features.".len()..]),
        _ => {
            let key = key.strip_prefix("workspace.").unwrap_or(key);
            for section in [".dependencies.", ".dev-dependencies.", ".build-dependencies."] {
                let dep = if key.starts_with("target.") {
                    key.rsplit_once(section).map(|(_, suffix)| suffix)
                } else {
                    key.strip_prefix(&section[1..])
                };
                let Some(dep) = dep else { continue };
                let (name, property) = dep.split_once('.').unwrap_or((dep, ""));
                data.dependency(name);
                let mut detail = |property: &str, val: &str| match property {
                    "path" | "package" => data.dependency(literal(val)),
                    "workspace" if val == "true" => data.tagged("workspace:", name),
                    _ => {}
                };
                if property.is_empty() {
                    fields(value, |pair| {
                        if let Some((k, v)) = pair.split_once('=') {
                            detail(k.trim().trim_matches(['"', '\'']), v.trim());
                        }
                    });
                } else {
                    detail(property, value);
                }
                break;
            }
        }
    }
}

fn python(key: &str, value: &str, data: &mut Metadata) {
    if matches!(key, "project.name" | "tool.poetry.name") {
        data.target(literal(value));
    } else if matches!(key, "project.dependencies" | "build-system.requires")
        || key.starts_with("project.optional-dependencies.") || key.starts_with("dependency-groups.")
    {
        fields(value, |item| requirement(literal(item), data));
    } else if let Some(script) = key.strip_prefix("project.scripts.")
        .or_else(|| key.strip_prefix("tool.poetry.scripts."))
    {
        data.target(script);
    } else if let Some(dependency) = key.strip_prefix("tool.poetry.dependencies.") {
        data.dependency(dependency);
        fields(value, |pair| {
            if let Some(("path", v)) = pair.split_once('=').map(|(k, v)| (k.trim(), v.trim())) {
                data.dependency(literal(v));
            }
        });
    } else if key == "tool.uv.workspace.members" {
        fields(value, |item| data.module(literal(item)));
    }
}

fn catalog(key: &str, value: &str, data: &mut Metadata) {
    let plugin = key.starts_with("plugins.");
    if !plugin && !key.starts_with("libraries.") {
        return;
    }
    let mut id = literal(value);
    let mut group = "";
    let mut name = "";
    fields(value, |pair| {
        let Some((k, v)) = pair.split_once('=') else { return };
        let item = literal(v.trim());
        match k.trim() {
            "module" | "id" => id = item,
            "group" => group = item,
            "name" => name = item,
            _ => {}
        }
    });
    if !group.is_empty() && !name.is_empty() {
        data.dependency(&format!("{group}:{name}"));
    } else {
        data.tagged(if plugin { "plugin:" } else { "" }, id);
    }
}
