//! Linux CI comparison. Compile this harness against each library, then give
//! both builds the same files. GNU time measures each process independently.

use ctx::base::json::{self, Json};
use ctx::base::simd::scan_source_bytes;
use ctx::engine::op_outline;
use ctx::install::update::CURRENT_VERSION;
use ctx::parser::extract_symbols;
use ctx::rpc::BrokerService;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::Instant;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Templates = &'static [(&'static str, &'static str)];

const SOURCES: Templates = &[
    ("build.rs", "fn main() { println!(\"cargo:rustc-env=ID=@\"); }\n"),
    ("main.rs", "fn main() { println!(\"unit@\"); }\n"),
    ("unit.go", "package unit\nfunc Value@() int { return @ }\n"),
    ("Unit.java", "class Unit@ { int value() { return @; } }\n"),
    ("unit.cs", "class Unit@ { public int Value() => @; }\n"),
    ("unit.cpp", "int value@() { return @; }\n"),
    ("unit.ts", "export function value@(): number { return @; }\n"),
    ("test.js", "export function check@() { return @; }\n"),
    ("unit.py", "def value@():\n    return @\n"),
    ("run", "#!/usr/bin/env bash\nvalue@() { echo @; }\n"),
    ("unit.S", ".text\n.globl value@\nvalue@:\n  ret\n"),
];
const MANIFESTS: Templates = &[
    ("Cargo.toml", "[package]\nname = \"unit@\"\nversion = \"0.1.0\"\n[[bin]]\nname = \"app@\"\npath = \"main.rs\"\n"),
    ("go.mod", "module example.org/unit@\n\ngo 1.22\n"),
    ("build.gradle.kts", "plugins { java }\ngroup = \"org.example.unit@\"\n"),
    ("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId><artifactId>unit@</artifactId><version>1</version></project>\n"),
    ("unit.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><AssemblyName>Unit@</AssemblyName></PropertyGroup></Project>\n"),
    ("package.json", "{\"name\":\"unit@\",\"type\":\"module\",\"scripts\":{\"test\":\"node test.js\"}}\n"),
    ("pyproject.toml", "[project]\nname = \"unit@\"\nversion = \"0.1.0\"\n"),
    ("CMakeLists.txt", "project(unit@)\nadd_library(unit@ unit.cpp)\n"),
    ("Makefile", "unit@:\n\techo done\n"),
];
const MODULES: usize = 64;
const TAIL: &str = "missing_tail_symbol";

fn populate(root: &Path) -> Result<()> {
    for i in 0..MODULES {
        let dir = root.join(format!("module{i}"));
        fs::create_dir(&dir)?;
        for (name, template) in SOURCES.iter().chain(MANIFESTS) {
            fs::write(dir.join(name), template.replace('@', &i.to_string()))?;
        }
    }
    let mut log = "Compiling dependencies for workspace module\n".repeat(1 << 18);
    log.push_str(&format!("module0/unit.cpp:1:5: error: {TAIL}\n"));
    fs::write(root.join("compile.log"), log)?;
    Ok(())
}

fn sample(templates: Templates) -> Result<Json> {
    let root = env::current_dir()?;
    let svc = BrokerService::new_ephemeral_inproc(root.join("snapshot.bin"));
    svc.allowlist.register_hint(&root, true).ok_or("workspace refused")?;
    let start = Instant::now();
    let index = svc.store.workspace_index(&root);
    let cold_index = start.elapsed().as_nanos();
    let start = Instant::now();
    let cached = svc.store.workspace_index(&root);
    let warm_index = start.elapsed().as_nanos();
    if index.entries.is_empty() || !std::sync::Arc::ptr_eq(&index, &cached) {
        return Err("workspace index was empty or not reused".into());
    }
    let files: Vec<_> = (0..MODULES)
        .flat_map(|i| templates.iter().map(move |(name, _)| format!("module{i}/{name}")))
        .collect();
    let outline = || -> Result<_> {
        let start = Instant::now();
        let mut bytes = 0;
        for batch in files.chunks(16) {
            let out = op_outline(&svc, batch, batch.len(), 65_536, Some(&root))?;
            if out.matches("## ").count() != batch.len() || out.contains("[skip:") {
                return Err("incomplete outline".into());
            }
            bytes += out.len();
        }
        Ok((start.elapsed().as_nanos() as i64, bytes))
    };
    let (cold, output) = outline()?;
    let hits = svc.store.cache_hits.load(Ordering::Relaxed);
    let (warm, replay) = outline()?;
    if replay != output
        || svc.store.cached_file_count() != files.len()
        || svc.store.cache_hits.load(Ordering::Relaxed) - hits != files.len() as u64
    {
        return Err("warm pass did not reuse the full index".into());
    }

    // Time extraction alone, excluding disk reads and line-offset scans.
    let mut sources = Vec::with_capacity(files.len());
    let mut input = 0;
    for path in &files {
        let bytes = fs::read(path)?;
        input += bytes.len();
        sources.push(scan_source_bytes(bytes).map_err(|e| format!("{path}: {e:?}"))?);
    }
    let start = Instant::now();
    let symbols: usize = files
        .iter()
        .zip(&sources)
        .map(|(path, src)| extract_symbols(Path::new(path), &src.text, &src.line_offsets).len())
        .sum();
    let parse = start.elapsed().as_nanos();
    Ok(Json::obj(vec![
        ("version", Json::Str(CURRENT_VERSION.into())),
        ("workspace_files", Json::Int(index.entries.len() as i64)),
        ("index_cold_ns", Json::Int(cold_index as i64)),
        ("index_warm_ns", Json::Int(warm_index as i64)),
        ("files", Json::Int(files.len() as i64)),
        ("input_bytes", Json::Int(input as i64)),
        ("outline_cold_ns", Json::Int(cold)),
        ("outline_warm_ns", Json::Int(warm)),
        ("parse_ns", Json::Int(parse as i64)),
        ("symbols", Json::Int(symbols as i64)),
        ("output_bytes", Json::Int(output as i64)),
        ("cache_bytes", Json::Int(svc.store.used_ram_bytes() as i64)),
    ]))
}

fn measure(root: &Path, cli: &Path, version: &str, scenario: &str) -> Result<Json> {
    let mut cmd = Command::new("/usr/bin/time");
    cmd.current_dir(root).args(["-f", "%M"]);
    let diag = scenario == "long_log";
    if diag {
        cmd.arg(cli).args(["diag", "--file", "compile.log"]);
    } else {
        cmd.arg(cli.with_file_name("ctx-bench")).args(["mixed", "--sample", scenario]);
    }
    let start = Instant::now();
    let out = cmd.output()?;
    let elapsed = start.elapsed().as_nanos();
    let stderr = String::from_utf8(out.stderr)?;
    if !out.status.success() {
        return Err(format!("{version} {scenario}: {} {stderr}", out.status).into());
    }
    let rss = stderr.lines().last().ok_or("missing GNU time RSS")?.parse()?;
    let text = String::from_utf8(out.stdout)?;
    let mut result = if diag {
        let retained = text.contains(TAIL);
        if version != "2.6.0" && !retained {
            return Err("diagnostic lost the final error".into());
        }
        Json::obj(vec![
            ("input_bytes", Json::Int(root.join("compile.log").metadata()?.len() as i64)),
            ("elapsed_ns", Json::Int(elapsed as i64)),
            ("output_bytes", Json::Int(text.len() as i64)),
            ("tail_preserved", Json::Bool(retained)),
        ])
    } else {
        let row = json::parse(text.trim())?;
        if row.get_str("version") != Some(version) {
            return Err("wrong ctx-bench version".into());
        }
        row
    };
    if let Json::Obj(fields) = &mut result {
        fields.push(("peak_rss_kib".into(), Json::Int(rss)));
    }
    Ok(result)
}

fn compare(root: &Path, current: &str, baseline: &str) -> Result<Json> {
    populate(root)?;
    let new = fs::canonicalize(current)?;
    let old = fs::canonicalize(baseline)?;
    for (bin, version) in [(&old, "2.6.0"), (&new, CURRENT_VERSION)] {
        let out = Command::new(bin).arg("--version").output()?;
        if !out.status.success()
            || String::from_utf8(out.stdout)?.split_whitespace().nth(1) != Some(version)
        {
            return Err(format!("expected ctx {version} at {}", bin.display()).into());
        }
    }
    let mut rows = Vec::new();
    for name in ["sources", "manifests", "long_log"] {
        let before = measure(root, &old, "2.6.0", name)?;
        let after = measure(root, &new, CURRENT_VERSION, name)?;
        if before.get("input_bytes") != after.get("input_bytes") || before.get("files") != after.get("files") {
            return Err(format!("unequal {name} inputs").into());
        }
        let mut delta = Vec::new();
        if let Json::Obj(fields) = &after {
            for (key, value) in fields {
                if let (Some(a), Some(b)) = (value.as_i64(), before.get_i64(key)) {
                    delta.push((key.clone(), Json::Int(a - b)));
                }
            }
        }
        rows.push((name, Json::obj(vec![
            ("baseline", before), ("candidate", after), ("delta", Json::Obj(delta)),
        ])));
    }
    Ok(Json::obj(rows))
}

fn run(args: &[String]) -> Result<Json> {
    if let [flag, name] = args {
        if flag == "--sample" {
            return match name.as_str() {
                "sources" => sample(SOURCES),
                "manifests" => sample(MANIFESTS),
                _ => Err("unknown scenario".into()),
            };
        }
    }
    let (mut current, mut baseline) = (None, None);
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--ctx-bin" => current = args.next(),
            "--baseline-bin" => baseline = args.next(),
            "--json" => (),
            _ => return Err(format!("unknown argument {flag}").into()),
        }
    }
    let current = current.ok_or("missing --ctx-bin")?;
    let baseline = baseline.ok_or("missing --baseline-bin")?;
    let root = env::temp_dir().join(format!("ctx-mixed-{}", std::process::id()));
    fs::create_dir(&root)?;
    let result = compare(&root, current, baseline);
    fs::remove_dir_all(&root)?;
    result
}

pub fn run_mixed_cli(args: &[String]) -> i32 {
    match run(args) {
        Ok(report) => {
            if args.iter().any(|arg| arg == "--json" || arg == "--sample") {
                println!("{}", report.to_json_string());
            } else {
                println!("{}", json::format_pretty_json(&report, 2));
            }
            0
        }
        Err(err) => {
            eprintln!("ctx-bench mixed: {err}");
            1
        }
    }
}
