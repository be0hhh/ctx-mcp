//! Bounded, passive manifest observations. None of these names are command arguments.

mod gradle;
mod toml;
mod xml;
#[cfg(test)]
mod tests;

use crate::base::json::{self, Json};
use crate::base::security::{has_git_component, is_sensitive_path_lexical};
use crate::broker::contains_known_secret;
use crate::parser::{self, SymbolKind};
use std::path::Path;

pub(super) const MAX_BYTES: usize = 256 * 1024;
const MAX_ITEMS: usize = 128;
const MAX_NAME: usize = 240;

#[derive(Default, Debug)]
pub(crate) struct Metadata {
    pub(crate) modules: Vec<String>,
    pub(crate) dependencies: Vec<String>,
    pub(crate) targets: Vec<String>,
    pub(crate) unresolved: bool,
}

impl Metadata {
    fn module(&mut self, name: &str) {
        self.unresolved |= !record(&mut self.modules, "", name);
    }

    fn dependency(&mut self, name: &str) {
        self.tagged("", name);
    }

    fn tagged(&mut self, prefix: &str, name: &str) {
        self.unresolved |= !record(&mut self.dependencies, prefix, name);
    }

    fn target(&mut self, name: &str) {
        self.unresolved |= !record(&mut self.targets, "", name);
    }
}

// Accept identifiers, relative paths, scoped package names and coordinates. Never
// forward arbitrary values, commands, URI credentials, expressions or absolute paths.
fn record(items: &mut Vec<String>, prefix: &str, name: &str) -> bool {
    if name.is_empty()
        || name.len() + prefix.len() > MAX_NAME
        || name.starts_with(['-', '/', '\\'])
        || name.trim_start_matches('@').contains('@')
        || (name.starts_with('@') && (!name.contains('/') || name.starts_with("@@")))
        || (name.contains(':') && name.contains(['/', '\\', '@']))
        || !name.chars().all(|c| c.is_alphanumeric() || "-_./\\:*+@".contains(c))
        || contains_known_secret(name)
        || has_git_component(Path::new(name))
        || is_sensitive_path_lexical(Path::new(name))
    {
        return false;
    }
    let value = format!("{prefix}{}", name.replace('\\', "/"));
    if items.contains(&value) {
        return true;
    }
    if items.len() >= MAX_ITEMS {
        return false;
    }
    items.push(value);
    true
}

pub(crate) fn extract(path: &Path, text: &str) -> Metadata {
    let mut data = Metadata::default();
    if text.len() > MAX_BYTES || text.contains('\0') {
        data.unresolved = true;
        return data;
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    match name {
        "Cargo.toml" | "pyproject.toml" | "libs.versions.toml" => toml::read(name, text, &mut data),
        "go.mod" | "go.work" => go(text, &mut data),
        "settings.gradle" | "settings.gradle.kts" | "build.gradle" | "build.gradle.kts" => {
            gradle::read(text, &mut data)
        }
        "pom.xml" => xml::maven(text, &mut data),
        _ if ext.eq_ignore_ascii_case("sln") => xml::solution(text, &mut data),
        _ if ["slnx", "csproj", "fsproj", "vbproj", "vcxproj", "props", "targets"]
            .iter().any(|suffix| ext.eq_ignore_ascii_case(suffix)) => xml::dotnet(text, &mut data),
        "package.json" | "composer.json" | "deno.json" | "deno.jsonc" | "tsconfig.json" => {
            json_manifest(name, text, &mut data)
        }
        "CMakeLists.txt" | "Makefile" | "GNUmakefile" | "makefile" | "build.ninja"
        | "meson.build" | "BUILD" | "BUILD.bazel" | "WORKSPACE" | "WORKSPACE.bazel"
        | "MODULE.bazel" | "pnpm-workspace.yaml" | "Taskfile.yaml" | "Taskfile.yml"
        | "pubspec.yaml" | "requirements.txt" => outline(path, name, text, &mut data),
        "Gemfile" | "Rakefile" | "Package.swift" | "build.zig.zon" => {
            declarations(name, text, &mut data);
        }
        _ => {}
    }
    data
}

fn go(text: &str, data: &mut Metadata) {
    let Some(items) = parser::go::directives(text) else {
        data.unresolved = true;
        return;
    };
    for item in items {
        match item.kind {
            "module" => data.target(item.value),
            "require" => data.dependency(item.value),
            "use" => data.module(item.value),
            "exclude" => data.tagged("exclude:", item.value),
            "replace" => data.dependency(item.replacement.unwrap_or("")),
            _ => {}
        }
    }
}

fn json_manifest(name: &str, text: &str, data: &mut Metadata) {
    let config = matches!(name, "tsconfig.json" | "deno.jsonc");
    let doc = json::parse(text).or_else(|err| {
        if config { json::parse(&clean_jsonc(text)) } else { Err(err) }
    });
    let Ok(doc @ Json::Obj(_)) = doc else {
        data.unresolved = true;
        return;
    };
    if let Some(name) = doc.get_str("name") {
        data.target(name);
    }
    for key in ["scripts", "tasks"] {
        for (name, _) in doc.get(key).and_then(Json::as_obj).unwrap_or_default() {
            data.target(name);
        }
    }
    for key in [
        "dependencies", "devDependencies", "peerDependencies", "optionalDependencies",
        "require", "require-dev", "imports",
    ] {
        for (name, spec) in doc.get(key).and_then(Json::as_obj).unwrap_or_default() {
            data.dependency(name);
            if let Some(path) = spec.as_str().and_then(|s| s.strip_prefix("file:").or_else(|| s.strip_prefix("link:"))) {
                data.dependency(path);
            }
        }
    }
    if let Some(workspaces) = doc.get("workspaces").or_else(|| doc.get("workspace")) {
        let paths = workspaces.get("packages").or_else(|| workspaces.get("members")).unwrap_or(workspaces);
        for item in paths.as_arr().unwrap_or_default() {
            data.module(item.as_str().unwrap_or(""));
        }
    }
    for reference in doc.get("references").and_then(Json::as_arr).unwrap_or_default() {
        data.dependency(reference.get_str("path").unwrap_or(""));
    }
}

// Reuse the source cleaner for JSONC comments and literal boundaries. Restore the
// original strings unchanged before passing the document to the existing JSON DOM.
fn clean_jsonc(text: &str) -> String {
    let masked = parser::build_cleaned_code_buffer_for_ext(text, "js");
    let mut quote = None;
    let mut comma = None;
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for (i, b) in masked.bytes().enumerate() {
        if b == b'"' {
            if let Some(start) = quote.take() {
                out.push_str(&text[start..=i]);
                from = i + 1;
            } else {
                out.push_str(&masked[from..i]);
                quote = Some(i);
            }
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        if let Some(last) = comma.take() {
            if matches!(b, b'}' | b']') {
                out.push_str(&masked[from..last]);
                from = last + 1;
            }
        }
        if b == b',' {
            comma = Some(i);
        }
    }
    out.push_str(&masked[from..]);
    out
}

fn requirement(value: &str, data: &mut Metadata) {
    let name = value.split([' ', '[', '=', '<', '>', '!', '~', ';', '@']).next().unwrap_or("");
    if name.contains([':', '/', '\\']) {
        data.unresolved = true;
    } else {
        data.dependency(name);
    }
}

fn outline(path: &Path, name: &str, text: &str, data: &mut Metadata) {
    use crate::base::simd::line_slice_at;

    let Ok(source) = crate::base::simd::scan_source_bytes(text.as_bytes().to_vec()) else {
        data.unresolved = true;
        return;
    };
    for sym in parser::extract_symbols(path, text, &source.line_offsets).iter() {
        match sym.kind {
            SymbolKind::AddExecutable | SymbolKind::AddLibrary | SymbolKind::AddCustomTarget => {
                data.target(sym.name.trim_matches('"'));
            }
            SymbolKind::Sym => {
                for name in sym.name.split_ascii_whitespace().filter(|s| !s.starts_with('.')) {
                    data.target(name);
                }
            }
            SymbolKind::Mod if name == "requirements.txt" => requirement(&sym.name, data),
            SymbolKind::Mod if name == "meson.build" => {
                let call = sym.signature.split('(').next().unwrap_or("").trim();
                match call {
                    "subdir" | "subproject" => data.module(&sym.name),
                    "dependency" => data.dependency(&sym.name),
                    "project" => data.target(&sym.name),
                    _ => {}
                }
            }
            SymbolKind::Key => {
                let line = line_slice_at(text, &source.line_offsets, sym.start_line);
                let key = sym.name.as_ref();
                let value = line.split_once(':').map_or("", |(_, s)| s.trim());
                if matches!((name, key), ("pnpm-workspace.yaml", "packages") | ("pubspec.yaml", "workspace")) {
                    if let Some(list) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                        for item in list.split(',') {
                            workspace_item(item, data);
                        }
                    } else {
                        for n in sym.start_line + 1..=sym.end_line {
                            let row = line_slice_at(text, &source.line_offsets, n);
                            if let Some(item) = row.trim().strip_prefix("- ") {
                                workspace_item(item, data);
                            }
                        }
                    }
                } else if name == "pubspec.yaml" {
                    if key == "name" {
                        data.target(value.trim_matches(['"', '\'']));
                    } else if let Some(dep) = key.strip_prefix("dependencies.")
                        .or_else(|| key.strip_prefix("dev_dependencies."))
                    {
                        if !dep.contains('.') {
                            data.dependency(dep);
                        } else if dep.ends_with(".path") {
                            data.dependency(value.trim_matches(['"', '\'']));
                        }
                    }
                } else if let Some(task) = key.strip_prefix("tasks.").filter(|s| !s.contains('.')) {
                    data.target(task);
                }
            }
            _ => {}
        }
    }
    if name == "CMakeLists.txt" {
        for line in text.lines() {
            let Some((call, args)) = line.split_once('(') else { continue };
            let arg = args.trim_start().split([' ', '\t', ')']).next().unwrap_or("").trim_matches('"');
            match call.trim().to_ascii_lowercase().as_str() {
                "add_subdirectory" => data.module(arg),
                "find_package" => data.dependency(arg),
                _ => {}
            }
        }
    }
}

fn workspace_item(item: &str, data: &mut Metadata) {
    let item = item.split_once(" #").map_or(item, |(item, _)| item).trim().trim_matches(['"', '\'']);
    if let Some(excluded) = item.strip_prefix('!') {
        data.tagged("exclude:", excluded);
    } else {
        data.module(item);
    }
}

fn declarations(name: &str, text: &str, data: &mut Metadata) {
    let ruby = matches!(name, "Gemfile" | "Rakefile");
    let clean = parser::build_cleaned_code_buffer_for_ext(text, if ruby { "rb" } else { "js" });
    for (code, line) in clean.lines().zip(text.lines()) {
        let stmt = code.trim_start();
        let Some(raw) = line.get(code.len() - stmt.len()..) else {
            data.unresolved = true;
            continue;
        };
        let literal = |prefix: &str| {
            let Some(arg) = raw.strip_prefix(prefix).map(str::trim_start) else { return "" };
            let Some(q @ ('"' | '\'')) = arg.chars().next() else { return "" };
            let Some((item, tail)) = arg[1..].split_once(q) else { return "" };
            if tail.trim().is_empty() || tail.trim_start().starts_with([',', ')', '#']) {
                item
            } else {
                ""
            }
        };
        match name {
            "Gemfile" if stmt.starts_with("gem ") => data.dependency(literal("gem ")),
            "Rakefile" if stmt.starts_with("task ") => {
                let head = stmt[5..].trim_start();
                let id = head.trim_start_matches(':').split([':', ' ']).next().unwrap_or("");
                data.target(if head.starts_with(['"', '\'']) { literal("task ") } else { id });
            }
            "Package.swift" if stmt.starts_with(".package(path:") => data.dependency(literal(".package(path:")),
            "Package.swift" => {
                for key in [".target(name:", ".executableTarget(name:", ".testTarget(name:", ".library(name:", ".executable(name:"] {
                    if stmt.starts_with(key) {
                        data.target(literal(key));
                    }
                }
            }
            "build.zig.zon" if stmt.starts_with(".path =") => data.dependency(literal(".path =")),
            _ => {}
        }
    }
}
