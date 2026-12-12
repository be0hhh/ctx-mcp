//! Zero-dependency source and manifest outlines. Parsing and body deduplication
//! select the same grammar from the filename and optional interpreter line.

pub(crate) mod asm;
pub mod clean;
mod config;
mod cpp;
pub(crate) mod go;
mod infra;
mod langs;
mod polyglot;
pub(crate) mod shell;
mod structured;
pub(crate) mod toml;
pub(crate) mod xml;

pub use clean::build_cleaned_code_buffer_for_ext;

use std::path::Path;

// A full heading can fill the selector budget. Keep oversized outline previews
// distinguishable from every addressable heading, including literal ellipses.
pub(crate) const MAX_MARKDOWN_HEADING_BYTES: usize = 256;
// Keep dense data files within the metadata snapshot's per-file count.
pub(crate) const MAX_OUTLINE_SYMBOLS: usize = 100_000;
// A long table or section name can repeat on every key in a small manifest.
pub(crate) const MAX_OUTLINE_NAME_BYTES: usize = 1 << 20;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    Namespace = 1,
    Struct = 2,
    Class = 3,
    Enum = 4,
    Concept = 5,
    Using = 6,
    Fn = 7,
    Def = 8,
    AsyncDef = 9,
    Trait = 10,
    Impl = 11,
    Func = 12,
    Type = 13,
    Interface = 14,
    Function = 15,
    Macro = 16,
    AddLibrary = 17,
    AddExecutable = 18,
    AddCustomTarget = 19,
    H1 = 20,
    H2 = 21,
    H3 = 22,
    Table = 23,
    Sym = 24,
    Key = 25,
    Record = 26,
    Mod = 27,
    H4 = 28,
}

impl SymbolKind {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::Struct => "struct",
            Self::Class => "class",
            Self::Enum => "enum",
            Self::Concept => "concept",
            Self::Using => "using",
            Self::Fn => "fn",
            Self::Def => "def",
            Self::AsyncDef => "async def",
            Self::Trait => "trait",
            Self::Impl => "impl",
            Self::Func => "func",
            Self::Type => "type",
            Self::Interface => "interface",
            Self::Function => "function",
            Self::Macro => "macro",
            Self::AddLibrary => "add_library",
            Self::AddExecutable => "add_executable",
            Self::AddCustomTarget => "add_custom_target",
            Self::H1 => "h1",
            Self::H2 => "h2",
            Self::H3 => "h3",
            Self::Table => "table",
            Self::Sym => "sym",
            Self::Key => "key",
            Self::Record => "record",
            Self::Mod => "mod",
            Self::H4 => "h4",
        }
    }

    #[inline]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Namespace),
            2 => Some(Self::Struct),
            3 => Some(Self::Class),
            4 => Some(Self::Enum),
            5 => Some(Self::Concept),
            6 => Some(Self::Using),
            7 => Some(Self::Fn),
            8 => Some(Self::Def),
            9 => Some(Self::AsyncDef),
            10 => Some(Self::Trait),
            11 => Some(Self::Impl),
            12 => Some(Self::Func),
            13 => Some(Self::Type),
            14 => Some(Self::Interface),
            15 => Some(Self::Function),
            16 => Some(Self::Macro),
            17 => Some(Self::AddLibrary),
            18 => Some(Self::AddExecutable),
            19 => Some(Self::AddCustomTarget),
            20 => Some(Self::H1),
            21 => Some(Self::H2),
            22 => Some(Self::H3),
            23 => Some(Self::Table),
            24 => Some(Self::Sym),
            25 => Some(Self::Key),
            26 => Some(Self::Record),
            27 => Some(Self::Mod),
            28 => Some(Self::H4),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolSpan {
    pub name: Box<str>,
    pub signature: Box<str>,
    pub start_line: u32,
    pub end_line: u32,
    pub kind: SymbolKind,
}

#[cfg(target_pointer_width = "64")]
const _: [(); 48] = [(); std::mem::size_of::<SymbolSpan>()];

/// Paths sharing a kind must produce identical symbols for identical bytes.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum FileKind {
    CMake, Makefile, Dockerfile, Cpp, Python, Java, CSharp, Brace(&'static str),
    Shell(&'static str), Assembly, Sql, Markdown, Toml, Json, Yaml, Xml,
    GoModule, GoSum, Ini, Properties, Solution, Requirements, Gradle, Jenkins,
    Ninja, Meson, Bazel, Hcl, ZigObject, Markup, Stylesheet,
    Source(polyglot::Language), Unknown,
}

pub(crate) fn file_parser_kind(path: &Path, bytes: &[u8]) -> FileKind {
    use FileKind::*;
    use polyglot::Language as Lang;

    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    match name {
        "CMakeLists.txt" => return CMake,
        "Makefile" | "GNUmakefile" | "makefile" => return Makefile,
        "Dockerfile" | "Containerfile" => return Dockerfile,
        "Cargo.lock" | "rust-toolchain" => return Toml,
        "go.mod" | "go.work" => return GoModule,
        "go.sum" | "go.work.sum" => return GoSum,
        "Gemfile" | "Rakefile" => return Source(Lang::Ruby),
        "Jenkinsfile" => return Jenkins,
        "meson.build" | "meson_options.txt" | "meson.options" => return Meson,
        "BUILD" | "WORKSPACE" => return Bazel,
        _ if name.starts_with("Dockerfile.") || name.starts_with("Containerfile.") => return Dockerfile,
        _ if name.ends_with(".gradle.kts") => return Gradle,
        _ if name.starts_with("requirements") && name.ends_with(".txt") => return Requirements,
        _ => {}
    }
    let mut ext_buf = [0u8; 16];
    let ext = lower_ext(path, &mut ext_buf);
    match ext {
        "cmake" => CMake,
        "mk" | "mak" => Makefile,
        "dockerfile" => Dockerfile,
        "h" | "hpp" | "ipp" | "hh" | "hxx" | "c" | "cc" | "cpp" | "cxx" | "inl" | "tpp"
        | "cu" | "cuh" | "ixx" | "cppm" | "cxxm" | "ccm" => Cpp,
        "py" | "pyi" | "pyw" => Python,
        "java" => Java,
        "cs" | "csx" => CSharp,
        "rs" => Brace("rs"),
        "ts" | "tsx" | "mts" | "cts" => Brace("ts"),
        "js" | "jsx" | "mjs" | "cjs" => Brace("js"),
        "go" => Brace("go"),
        "kt" | "kts" => Brace("kt"),
        "swift" => Brace("swift"),
        "zig" => Brace("zig"),
        "proto" => Brace("proto"),
        "graphql" | "graphqls" | "gql" => Brace("graphql"),
        "s" | "asm" | "nasm" => Assembly,
        "sql" => Sql,
        "md" | "mdx" | "markdown" => Markdown,
        "toml" => Toml,
        "json" | "jsonc" => Json,
        "yml" | "yaml" => Yaml,
        "xml" | "csproj" | "fsproj" | "vbproj" | "slnx" | "props" | "targets"
        | "vcxproj" | "proj" | "pom" | "xaml" => Xml,
        "sln" => Solution,
        "ini" | "cfg" | "conf" => Ini,
        "properties" => Properties,
        "gradle" => Gradle,
        "ninja" => Ninja,
        "bzl" | "bazel" => Bazel,
        "hcl" | "tf" | "tfvars" => Hcl,
        "zon" => ZigObject,
        "htm" | "html" | "vue" | "svelte" => Markup,
        "css" | "scss" | "sass" => Stylesheet,
        "groovy" | "gvy" => Source(Lang::Groovy),
        "fs" | "fsi" | "fsx" => Source(Lang::FSharp),
        "dart" => Source(Lang::Dart),
        "rb" | "rake" | "gemspec" => Source(Lang::Ruby),
        "php" | "phtml" => Source(Lang::Php),
        "lua" => Source(Lang::Lua),
        "scala" | "sc" | "sbt" => Source(Lang::Scala),
        "ex" | "exs" => Source(Lang::Elixir),
        "erl" | "hrl" => Source(Lang::Erlang),
        "hs" | "lhs" => Source(Lang::Haskell),
        "ml" | "mli" => Source(Lang::OCaml),
        "r" => Source(Lang::R),
        "jl" => Source(Lang::Julia),
        "f" | "for" | "f77" | "f90" | "f95" | "f03" | "f08" => Source(Lang::Fortran),
        "m" | "mm" => Source(Lang::ObjectiveC),
        "sol" => Source(Lang::Solidity),
        "pl" | "pm" | "t" => Source(Lang::Perl),
        "clj" | "cljs" | "cljc" => Source(Lang::Clojure),
        "" if path.extension().is_none() && bytes.starts_with(b"#!") => {
            let line = bytes.split(|&b| b == b'\n').next().unwrap_or_default();
            std::str::from_utf8(line).ok()
                .and_then(|s| shell::interpreter(path, s))
                .map_or(Unknown, Shell)
        }
        _ => shell::extension(ext).map_or(Unknown, Shell),
    }
}

/// Source extensions only. Build files, documentation and data are excluded.
pub fn is_code_source_ext(path: &Path) -> bool {
    use FileKind::*;
    matches!(file_parser_kind(path, &[]),
        Cpp | Python | Java | CSharp | Brace(_) | Source(_) | Shell(_) | Assembly | Sql)
}

pub(crate) fn clean_lang_tag(path: &Path) -> u8 {
    clean::language_tag(lower_ext(path, &mut [0; 16]))
}

pub fn extract_symbols(path: &Path, text: &str, line_offsets: &[u32]) -> Box<[SymbolSpan]> {
    use FileKind::*;
    if text.is_empty() || line_offsets.is_empty() { return Box::new([]); }
    let mut vec = match file_parser_kind(path, text.as_bytes()) {
        CMake => structured::parse_cmake(text, line_offsets),
        Makefile => infra::parse_makefile(text, line_offsets),
        Dockerfile => infra::parse_dockerfile(text, line_offsets),
        Cpp => cpp::parse_cpp(text, line_offsets),
        Python => langs::parse_python(text, line_offsets),
        Java => langs::parse_java_cs(text, line_offsets, false),
        CSharp => langs::parse_java_cs(text, line_offsets, true),
        Brace(ext) => langs::parse_brace_lang(text, line_offsets, ext),
        Shell(_) => shell::parse_shell_for(path, text, line_offsets),
        Assembly => asm::parse_asm(text, line_offsets, lower_ext(path, &mut [0; 16])),
        Sql => structured::parse_sql(text, line_offsets),
        Markdown => structured::parse_markdown(text, line_offsets),
        Toml => toml::parse(text, line_offsets),
        Json => structured::parse_json(text, line_offsets),
        Yaml => structured::parse_yaml(text, line_offsets),
        Xml => xml::parse(text, line_offsets),
        GoModule => go::parse(text, line_offsets),
        Source(lang) => polyglot::parse(text, line_offsets, lang),
        Unknown => Vec::new(),
        kind => config::parse(text, line_offsets, kind),
    };
    vec.truncate(MAX_OUTLINE_SYMBOLS);
    vec.into_boxed_slice()
}

fn lower_ext<'a>(path: &Path, buf: &'a mut [u8; 16]) -> &'a str {
    let Some(raw) = path.extension().and_then(|s| s.to_str()) else {
        return "";
    };
    if raw.len() > buf.len() || !raw.is_ascii() {
        return "";
    }
    for (i, b) in raw.bytes().enumerate() {
        buf[i] = b.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..raw.len()]).unwrap_or("")
}

fn compact_ws(s: &str, max_len: usize) -> Box<str> {
    let trimmed = s.trim();
    let mut out = String::with_capacity(trimmed.len().min(max_len + 3));
    let mut prev_ws = false;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
        if out.len() >= max_len {
            out.push_str("...");
            break;
        }
    }
    out.into_boxed_str()
}

#[inline]
pub fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::simd::scan_source_bytes;

    fn symbols(file: &str, text: &str) -> Box<[SymbolSpan]> {
        let source = scan_source_bytes(text.as_bytes().to_vec()).unwrap();
        extract_symbols(Path::new(file), text, &source.line_offsets)
    }

    #[test]
    fn repeated_prefix_budget_includes_indexed_aliases_and_ini_sections() {
        let section = "x".repeat(900);
        let keys: String = (0..2_000).map(|i| format!("k{i:04}=1\n")).collect();
        for (file, header) in [
            ("build.toml", format!("[[{section}]]")),
            ("settings.ini", format!("[{section}]")),
            ("settings.properties", format!("[{section}]")),
        ] {
            let got = symbols(file, &format!("{header}\n{keys}"));
            let total: usize = got.iter().map(|s| s.name.len()).sum();
            assert!((MAX_OUTLINE_NAME_BYTES - 2_048..=MAX_OUTLINE_NAME_BYTES).contains(&total));
            assert_eq!(got[0].end_line, got.last().unwrap().end_line);
            if file.ends_with(".toml") {
                assert!(got.last().unwrap().name.contains("[0]."));
            }
        }
    }

    #[test]
    fn manifest_keys_and_task_names_have_source_ranges() {
        for (path, source, selector, first, last) in [
            ("Cargo.toml", "[dependencies]\nserde = { workspace = true }\n", "dependencies.serde", 2, 2),
            ("libs.versions.toml", "[libraries]\n'kotlin-test' = 'demo'\n", "libraries.kotlin-test", 2, 2),
            ("pyproject.toml", "[tool.black]\nline-length = 100", "tool.black.line-length", 2, 2),
            ("go.work", "go 1.22\nuse (\n ./api\n ./app\n)\n", "use", 2, 5),
            ("go.mod", "module api\nreplace lib => ../lib", "lib", 2, 2),
            ("pom.xml", "<project>\n<modules>\n<module>api</module>\n</modules>\n</project>", "modules", 2, 4),
            ("Demo.csproj", "<Project>\n  <ProjectReference Include=\"Ü.csproj\"/>\n</Project>", "Ü.csproj", 2, 2),
            ("Demo.sln", "Project(\"x\") = \"Library\", \"Lib.csproj\"\nEndProject", "Library", 1, 2),
            ("setup.cfg", "[metadata]\nname = demo", "metadata.name", 2, 2),
            ("gradle.properties", "org.gradle.parallel=true", "org.gradle.parallel", 1, 1),
            ("requirements.txt", "requests>=2", "requests", 1, 1),
            ("build.gradle", "plugins {\n id 'java'\n}\n", "plugins", 1, 3),
            ("build.gradle.kts", "tasks.register(\"verify\") {\n println(\"}\")\n}", "verify", 1, 3),
            ("settings.gradle.kts", "include(\":service\")", ":service", 1, 1),
            ("Jenkinsfile", "pipeline {\n stage('Verify') {\n }\n}", "Verify", 2, 3),
            ("main.tf", "resource \"test\" \"demo\" {\n value = 1\n}", "resource.test.demo", 1, 3),
            ("build.zig.zon", ".{\n .name = .app,\n}", "name", 2, 2),
            ("build.ninja", "build hello: compile hello.c", "hello", 1, 1),
            ("meson.build", "executable('app', 'main.c')", "app", 1, 1),
            ("BUILD.bazel", "cc_library(\n name = 'codec',\n)", "codec", 2, 2),
            ("index.html", "<div id=\"main\">\n</div>", "main", 1, 2),
            ("App.vue", "<template>\n</template>", "template", 1, 2),
            ("App.svelte", "<script>\n</script>", "script", 1, 2),
            ("style.scss", ".container {\n color: blue;\n}", ".container", 1, 3),
        ] {
            let got = symbols(path, source);
            assert!(got.iter().any(|s| s.name.as_ref() == selector
                && (s.start_line, s.end_line) == (first, last)), "{path} {selector}: {got:?}");
        }
    }

    #[test]
    fn declarations_and_go_receivers_are_searchable_by_name() {
        let go = symbols("app.go", "//go:build linux\npackage api\ntype Alias int\ntype Readable interface {\n Read()\n}\nfunc (q *Queue[T]) Read() {\n}\n");
        for (kind, name, start, end) in [
            (SymbolKind::Key, "go:build", 1, 1), (SymbolKind::Namespace, "api", 2, 2),
            (SymbolKind::Interface, "Readable", 4, 6), (SymbolKind::Func, "Read", 5, 5),
            (SymbolKind::Func, "Queue.Read", 7, 8),
        ] {
            assert!(go.iter().any(|s| s.kind == kind && s.name.as_ref() == name
                && (s.start_line, s.end_line) == (start, end)), "{name}: {go:?}");
        }
        for (path, line, selector) in [
            ("codec.cppm", "export module app.codec:reader;", "app.codec:reader"),
            ("types.ixx", "export template<class T> struct Box {\n T value;\n};", "Box"),
            ("math.rs", "pub fn r#type() {}", "type"),
            ("worker.pyi", "def 计算(x: int) -> int: ...", "计算"),
            ("Request.java", "public @interface Request {}", "Request"),
            ("Token.java", "@Deprecated public record Token(String text) {}", "Token"),
            ("schema.graphql", "type Query { user: User }", "Query"),
            ("tool.groovy", "def greet() {}", "greet"),
            ("script.fsx", "let rec run x = x", "run"),
            ("app.dart", "void main() {}", "main"),
            ("Gemfile", "gem 'rake'", "rake"),
            ("Rakefile", "task :clean do", "clean"),
            ("app.php", "public function submit() {}", "submit"),
            ("script.lua", "local function call()", "call"),
            ("service.scala", "case class User(id: Int)", "User"),
            ("app.ex", "defmodule Api do", "Api"),
            ("worker.erl", "-module(worker).", "worker"),
            ("app.hs", "start :: IO ()", "start"),
            ("core.ml", "let rec fib x =", "fib"),
            ("plot.R", "chart <- function(x) {}", "chart"),
            ("calc.jl", "function solve(x)", "solve"),
            ("main.f90", "SUBROUTINE Compute()", "Compute"),
            ("view.mm", "@implementation View", "View"),
            ("token.sol", "contract Token {}", "Token"),
            ("app.pl", "sub launch { }", "launch"),
            ("core.clj", "(defn sum [a b] (+ a b))", "sum"),
        ] {
            let got = symbols(path, line);
            assert!(got.iter().any(|s| s.name.as_ref() == selector), "{path}: {got:?}");
        }
    }

    #[test]
    fn extracts_symbols_across_multi_language_and_config_formats() {
        let java = "package demo;\npublic class OrderBook {\n  public final int bestBid(int px) {\n    return px;\n  }\n}\n";
        let js = scan_source_bytes(java.as_bytes().to_vec()).unwrap();
        let jsyms = extract_symbols(Path::new("OrderBook.java"), &js.text, &js.line_offsets);
        assert!(jsyms.iter().any(|s| s.kind == SymbolKind::Class && &*s.name == "OrderBook"));
        assert!(jsyms.iter().any(|s| s.kind == SymbolKind::Fn && &*s.name == "bestBid"));

        let cs = "namespace Demo.Core {\n  public sealed record Tick(long Px);\n  public class Engine {\n    public async Task RunAsync() {\n      return;\n    }\n  }\n}\n";
        let css = scan_source_bytes(cs.as_bytes().to_vec()).unwrap();
        let cssyms = extract_symbols(Path::new("Engine.cs"), &css.text, &css.line_offsets);
        assert!(cssyms.iter().any(|s| s.kind == SymbolKind::Namespace && &*s.name == "Demo.Core"));
        assert!(cssyms.iter().any(|s| s.kind == SymbolKind::Record && &*s.name == "Tick"));
        assert!(cssyms.iter().any(|s| s.kind == SymbolKind::Class && &*s.name == "Engine"));
        assert!(cssyms.iter().any(|s| s.kind == SymbolKind::Fn && &*s.name == "RunAsync"));

        let rs = "pub async fn serve() {}\nimpl<T> Cache<T> {\n  pub(crate) fn get(&self) {}\n}\n";
        let rss = scan_source_bytes(rs.as_bytes().to_vec()).unwrap();
        let rssyms = extract_symbols(Path::new("cache.rs"), &rss.text, &rss.line_offsets);
        assert!(rssyms.iter().any(|s| s.kind == SymbolKind::Fn && &*s.name == "serve"));
        assert!(rssyms.iter().any(|s| s.kind == SymbolKind::Impl && &*s.name == "Cache"));
        assert!(rssyms.iter().any(|s| s.kind == SymbolKind::Fn && &*s.name == "get"));

        let json_doc = "{\n  \"mcpServers\": {\n    \"agent_ctx\": {}\n  },\n  \"version\": 2\n}\n";
        let jns = scan_source_bytes(json_doc.as_bytes().to_vec()).unwrap();
        let jnsyms = extract_symbols(Path::new("mcp.json"), &jns.text, &jns.line_offsets);
        assert!(jnsyms.iter().any(|s| s.kind == SymbolKind::Key && &*s.name == "mcpServers" && s.start_line == 2 && s.end_line == 4));
        assert!(jnsyms.iter().any(|s| s.kind == SymbolKind::Key && &*s.name == "version" && s.start_line == 5));

        let yaml_doc = "name: CI\non:\n  push:\njobs:\n  test:\n    runs-on: ubuntu-latest\n";
        let yms = scan_source_bytes(yaml_doc.as_bytes().to_vec()).unwrap();
        let ymsyms = extract_symbols(Path::new("ci.yml"), &yms.text, &yms.line_offsets);
        assert!(ymsyms.iter().any(|s| s.kind == SymbolKind::Key && &*s.name == "jobs" && s.start_line == 4 && s.end_line == 6));

        assert_eq!(SymbolKind::from_tag(28), Some(SymbolKind::H4));
        assert_eq!(SymbolKind::H4.as_str(), "h4");

        let mk = scan_source_bytes(b"build:\n\t@echo ok\n".to_vec()).unwrap();
        assert!(extract_symbols(Path::new("Makefile"), &mk.text, &mk.line_offsets)
            .iter()
            .any(|s| s.kind == SymbolKind::Sym && &*s.name == "build"));
        let df = scan_source_bytes(b"FROM rust:1.80 AS builder\nRUN true\n".to_vec()).unwrap();
        assert!(extract_symbols(Path::new("Dockerfile.prod"), &df.text, &df.line_offsets)
            .iter()
            .any(|s| s.kind == SymbolKind::Mod && &*s.name == "builder"));

        // Unified file_parser_kind & is_code_source_ext checks
        assert_ne!(
            file_parser_kind(Path::new("CMakeLists.txt"), &[]),
            file_parser_kind(Path::new("notes.txt"), &[])
        );
        assert_ne!(
            file_parser_kind(Path::new("Makefile"), &[]),
            file_parser_kind(Path::new("Dockerfile"), &[])
        );
        assert_eq!(file_parser_kind(Path::new("notes.txt"), &[]), FileKind::Unknown);
        assert!(is_code_source_ext(Path::new("src/main.rs")));
        assert!(is_code_source_ext(Path::new("OrderBook.hpp")));
        assert!(is_code_source_ext(Path::new("query.sql")));
        assert!(!is_code_source_ext(Path::new("README.md")));
        assert!(!is_code_source_ext(Path::new("config.json")));
        assert!(!is_code_source_ext(Path::new("CMakeLists.txt")));
        assert!(!is_code_source_ext(Path::new("Makefile")));
        assert!(!is_code_source_ext(Path::new("Dockerfile")));
        assert!(!is_code_source_ext(Path::new("notes.txt")));
    }
}
