//! Public-API integration tests for the `ctx` library crate.

use ctx::base::json::{self, Json};
use ctx::base::simd::{
    decimal_digits, fast_hash64, line_hash3, line_slice_at, push_i64, scan_source_bytes,
    search_lines_literals, trigram_bloom64_ascii_lower, ScanError,
};
use ctx::engine::{op_elf_audit, op_read_for_host, op_symbols};
use ctx::parser::{extract_symbols, SymbolKind};
use ctx::rpc::{execute_request, BrokerService};
use ctx::store::{now_ms, RamStore};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ctx-it-{prefix}-{}-{}-{id}",
        std::process::id(),
        now_ms()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn rendered_line_numbers(text: &str) -> Vec<usize> {
    text.lines()
        .filter_map(|line| line.split_once(':')?.0.parse().ok())
        .collect()
}

#[cfg(all(any(target_os = "macos", target_os = "linux"), any(target_arch = "aarch64", target_arch = "x86_64")))]
#[test]
fn daemon_installs_a_just_discovered_patch_before_the_release_cache_expires() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::time::{Duration, Instant};

    let dir = unique_temp_dir("auto-update");
    let bin_dir = dir.join(".local/bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let bin = bin_dir.join("ctx");
    let original = env!("CARGO_BIN_EXE_ctx");
    fs::copy(original, &bin).unwrap();
    let (series, patch) = env!("CARGO_PKG_VERSION").rsplit_once('.').unwrap();
    let version = format!("{series}.{}", patch.parse::<u32>().unwrap() + 1);
    let tag = format!("v{version}");
    let arch = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "arm64",
        (_, arch) => arch,
    };
    let asset = format!("ctx-{}-{arch}", std::env::consts::OS);
    let candidate = format!("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'ctx {version} (upstream)'; else exec \"$CTX_TEST_ORIGINAL\" \"$@\"; fi\n");
    fs::write(dir.join("candidate"), &candidate).unwrap();
    let hash = ctx::install::update::sha256_hex(candidate.as_bytes());
    fs::write(dir.join("sums"), format!("{hash}  {asset}\n")).unwrap();
    fs::write(dir.join("release"), format!(r#"{{"tag_name":"{tag}","assets":[{{"name":"{asset}","browser_download_url":"https://fixture.invalid/candidate"}},{{"name":"SHA256SUMS","browser_download_url":"https://fixture.invalid/sums"}}]}}"#)).unwrap();
    // Serve only these three fixture URLs. curl's conditional request also prints the HTTP code.
    let curl = dir.join("curl");
    fs::write(&curl, r#"#!/bin/sh
set -eu
status=0
while [ "$1" != -- ]; do
    case "$1" in -o) shift; output=$1 ;; -w) shift; status=1 ;; esac
    shift
done
case "$2" in
    https://api.github.com/repos/be0hhh/ctx-mcp/releases/latest) cat "$AGENT_CTX_HOME/release"; if [ "$status" = 1 ]; then printf '\n200'; fi ;;
    https://fixture.invalid/sums) cat "$AGENT_CTX_HOME/sums" ;;
    https://fixture.invalid/candidate) cp "$AGENT_CTX_HOME/candidate" "$output" ;;
    *) exit 1 ;;
esac
"#).unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();
    let inherited = std::env::var_os("PATH").unwrap();
    let path = std::env::join_paths(std::iter::once(dir.clone()).chain(std::env::split_paths(&inherited))).unwrap();
    let ctx = || {
        let mut cmd = Command::new(&bin);
        cmd.current_dir(&dir).env("PATH", &path).env("AGENT_CTX_HOME", &dir)
            .env("AGENT_CTX_RUNTIME_DIR", dir.join("rt")).env("AGENT_CTX_SNAPSHOT_PATH", dir.join("snapshot"))
            .env("CTX_TEST_ORIGINAL", original).env("AGENT_CTX_UPDATE_TTL_SECS", "1800")
            .env_remove("CI").env_remove("AGENT_CTX_INPROC").env_remove("AGENT_CTX_NO_UPDATE_CHECK").env_remove("AGENT_CTX_AUTO_UPDATE");
        cmd
    };
    let check = ctx().args(["update", "--check"]).output().unwrap();
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));
    assert!(String::from_utf8_lossy(&check.stdout).contains("update_available=true"));
    let state = fs::read_to_string(dir.join("rt/update_state.json")).unwrap();
    let cached = json::parse(&state).unwrap();
    assert_eq!(cached.get_str("latest_tag"), Some(tag.as_str()));
    let checked_at = cached.get_i64("checked_at_ms").unwrap();
    assert!(checked_at > 0 && now_ms().saturating_sub(checked_at as u64) < 1_800_000);
    let mut daemon = ctx().arg("daemon").spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(55);
    loop {
        if let Some(status) = daemon.try_wait().unwrap() { assert!(status.success()); break; }
        if Instant::now() >= deadline {
            let _ = daemon.kill();
            let _ = daemon.wait();
            panic!("daemon did not install the cached patch on its first 30-second tick");
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert_eq!(fs::read_to_string(&bin).unwrap(), candidate);
    assert_eq!(fs::read_to_string(bin_dir.join(".ctx.version")).unwrap().trim(), version);
    assert!(fs::read(bin_dir.join("ctx.bak")).unwrap() == fs::read(original).unwrap(), "backup must hold the previous executable");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ctx_regression_ranged_hashes_return_all_anchors_after_plain_reads_and_edits() {
    let dir = unique_temp_dir("ranged-hashes");
    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    let mut failures = Vec::new();

    for (session, prior_spec, edit) in [
        ("whole-unchanged", "Sample.rs", false),
        ("span-unchanged", "Sample.rs:6-34", false),
        ("whole-edited", "Sample.rs", true),
        ("span-edited", "Sample.rs:6-34", true),
    ] {
        let mut lines: Vec<_> = (1..=40)
            .map(|n| format!("const ROW_{n:02}: usize = {n}; // fixture row {n:02}"))
            .collect();
        let path = dir.join("Sample.rs");
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let prior = op_read_for_host(
            &svc, &[prior_spec.into()], 4096, false, Some(session), Some(&dir), None, false,
        )
        .unwrap();
        assert!(prior.contains(&format!("17: {}", lines[16])), "{prior}");
        if edit {
            lines[16] = "const ROW_17: usize = 17001; // changed fixture row".into();
            fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        }

        let expected: Vec<_> = (8..=29)
            .map(|n| {
                let line = &lines[n - 1];
                let hash = line_hash3(line);
                format!("{n}:{}| {line}", std::str::from_utf8(&hash).unwrap())
            })
            .collect();
        let has_all_anchors = |body: &str| {
            body.lines()
                .filter(|line| line.as_bytes().first().is_some_and(u8::is_ascii_digit))
                .eq(expected.iter().map(String::as_str))
        };
        let read = |force| {
            op_read_for_host(
                &svc, &["Sample.rs:8-29".into()], 4096, force, Some(session), Some(&dir), None, true,
            )
            .unwrap()
        };
        let first = read(false);
        // Replay the forced retry only when needed so an unchanged engine can also report its cost.
        let retry = (!has_all_anchors(&first)).then(|| read(true));
        if let Some(retry_body) = &retry {
            assert!(has_all_anchors(retry_body), "{session}: {retry_body}");
        }
        let (calls, retry_bytes) = retry.as_ref().map_or((1, 0), |body| (2, body.len()));
        println!(
            "anchors {session}: calls={calls} first_bytes={} retry_bytes={retry_bytes} total_bytes={}",
            first.len(), first.len() + retry_bytes,
        );
        if retry.is_some() {
            failures.push((session, first));
        }
    }

    fs::remove_dir_all(&dir).unwrap();
    assert!(failures.is_empty(), "first ranged read lacked anchors: {failures:#?}");
}

#[test]
fn ctx_regression_compacted_symbols_leave_hidden_source_rows_readable() {
    let dir = unique_temp_dir("compacted-symbols");
    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    let mut failures = Vec::new();

    for (file, heading, hidden, visible) in [
        ("Guide.md", "# Section", "  <!-- concealed markdown -->", "Visible prose."),
        ("Settings.toml", "[Section]", "  # concealed TOML", "enabled = true"),
    ] {
        fs::write(dir.join(file), format!("{heading}\n{hidden}\n{visible}\n")).unwrap();
        let compact = op_symbols(
            &svc, &[format!("{file}#Section")], 4096, false, Some(file), Some(&dir), false,
        )
        .unwrap();
        assert!(compact.contains(&format!("3: {visible}")), "{compact}");
        assert!(!compact.contains(hidden.trim()), "{compact}");

        let raw = op_read_for_host(
            &svc, &[format!("{file}:2-2")], 4096, false, Some(file), Some(&dir), None, false,
        )
        .unwrap();
        let expected = format!("2: {hidden}");
        println!("compacted {file}: symbol_bytes={} raw_read_bytes={}", compact.len(), raw.len());
        if !raw.lines().any(|line| line == expected) {
            failures.push((file, raw));
        }
    }

    fs::remove_dir_all(&dir).unwrap();
    assert!(failures.is_empty(), "raw source lines were not returned: {failures:#?}");
}

#[test]
fn ctx_regression_symbol_misses_share_outlines_without_crowding_out_exact_hits() {
    let dir = unique_temp_dir("batch-symbol-misses");
    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    for (file, prefix) in [("Primary.rs", "primary"), ("Other.rs", "other")] {
        let mut source: String = (1..=8)
            .map(|n| format!("fn {prefix}_outline_marker_{n:02}() {{}}\n"))
            .collect();
        if file == "Primary.rs" {
            source.push_str("fn selected_symbol() -> u8 {\n    73\n}\n");
        }
        fs::write(dir.join(file), source).unwrap();
    }
    #[cfg(unix)]
    let primary_alias = {
        std::os::unix::fs::symlink("Primary.rs", dir.join("Alias.rs")).unwrap();
        "Alias.rs"
    };
    #[cfg(not(unix))]
    let primary_alias = "./Primary.rs";

    let misses = [
        ("Primary.rs", "Primary.rs", "missing_open"),
        (primary_alias, "Primary.rs", "missing_close"),
        ("./Primary.rs", "Primary.rs", "missing_send"),
        ("Other.rs", "Other.rs", "missing_get"),
        ("./Other.rs", "Other.rs", "missing_set"),
    ];
    let mut requests: Vec<_> = misses.iter().map(|(path, _, query)| format!("{path}#{query}")).collect();
    requests.push("Primary.rs#selected_symbol".into());
    let responses = [4096, 1400].map(|budget| {
        let body = op_symbols(&svc, &requests, budget, false, None, Some(&dir), false).unwrap();
        let exact_body = body.contains("10:     73");
        println!(
            "symbol misses: budget={budget} bytes={} outlines={} exact_body={exact_body}",
            body.len(), body.matches("Available:").count(),
        );
        (budget, body, exact_body)
    });
    fs::remove_dir_all(&dir).unwrap();

    for (budget, body, exact_body) in responses {
        assert!(body.len() <= budget && exact_body, "{body}");
        for (_, file, query) in misses {
            assert!(body.contains(&format!("{file}#{query} [NOT FOUND]")), "{body}");
        }
        let available: Vec<_> = body.lines().filter(|line| line.starts_with("Available:")).collect();
        assert_eq!(available.len(), 2, "{body}");
        for (file, marker) in [("Primary.rs", "primary_outline_marker_01"), ("Other.rs", "other_outline_marker_01")] {
            let prefix = format!("Available: {file} (");
            assert!(available.iter().any(|line| line.starts_with(&prefix) && line.contains(marker)), "{body}");
        }
    }
}

#[test]
fn bounded_read_continues_from_the_last_complete_row() {
    let dir = unique_temp_dir("read-continuation");
    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    let rows: String = (1..=8)
        .map(|n| format!("int row_{n}; // {}\n", "я".repeat(100)))
        .collect();
    fs::write(dir.join("Cached.cpp"), &rows).unwrap();
    fs::write(
        dir.join("Streamed.cpp"),
        format!("{rows}// {}\n", "x".repeat(1_048_576)),
    )
    .unwrap();
    let later: Vec<_> = (1..=5).map(|n| format!("Later{n}.cpp:1-1")).collect();
    for n in 1..=5 {
        fs::write(dir.join(format!("Later{n}.cpp")), format!("int later_{n};\n")).unwrap();
    }

    for file in ["Cached.cpp", "Streamed.cpp"] {
        for hashes in [false, true] {
            let session = format!("read-continuation-{file}-{hashes}");
            let mut paths = vec![format!("{file}:1-8")];
            paths.extend(later.iter().cloned());
            let first = op_read_for_host(
                &svc, &paths, 1024, false, Some(&session), Some(&dir), None, hashes,
            )
            .unwrap();
            let emitted = rendered_line_numbers(&first);
            let last = *emitted.last().expect(&first);
            assert!(last < 8 && first.len() <= 1024, "{first}");
            assert_eq!(emitted, (1..=last).collect::<Vec<_>>(), "{first}");
            let continuation = format!("{file}:{}-8", last + 1);
            assert!(first.contains(&format!("last line: {last}")), "{first}");
            assert!(first.contains(&format!("next: {continuation}")), "{first}");
            assert!(first.contains("Later1.cpp:1-1, Later2.cpp:1-1, Later3.cpp:1-1"), "{first}");
            assert!(first.contains("(+2 more)"), "{first}");
            assert!(!first.contains("Later4.cpp"), "{first}");
            for number in emitted {
                assert!(first.contains(rows.lines().nth(number - 1).unwrap()), "{first}");
            }

            let next = op_read_for_host(
                &svc, &[continuation], 4096, false, Some(&session), Some(&dir), None, hashes,
            )
            .unwrap();
            assert_eq!(rendered_line_numbers(&next), (last + 1..=8).collect::<Vec<_>>(), "{next}");
        }
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn bounded_read_reports_an_oversized_first_row_without_partial_output() {
    let dir = unique_temp_dir("oversized-row");
    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    let rows = format!("// {}\nint after_oversized;\n", "я".repeat(1024));
    fs::write(dir.join("Cached.cpp"), &rows).unwrap();
    fs::write(
        dir.join("Streamed.cpp"),
        format!("{rows}// {}\n", "x".repeat(1_048_576)),
    )
    .unwrap();
    for file in ["Cached.cpp", "Streamed.cpp"] {
        let reply = op_read_for_host(
            &svc, &[format!("{file}:1-2")], 1024, false, None, Some(&dir), None, true,
        );
        let text = match reply { Ok(text) | Err(text) => text };
        assert!(text.contains("line 1") && text.contains("exceeds"), "{text}");
        assert!(text.len() <= 1024, "{text}");
        assert!(rendered_line_numbers(&text).is_empty(), "{text}");
        assert!(!text.contains(&format!("next: {file}:1-2")), "{text}");

        let resumed = op_read_for_host(
            &svc, &[format!("{file}:1-2")], 4096, false, None, Some(&dir), None, true,
        )
        .unwrap();
        assert_eq!(rendered_line_numbers(&resumed), [1, 2], "{resumed}");
        assert!(resumed.contains(rows.lines().next().unwrap()), "{resumed}");
        assert!(resumed.contains("int after_oversized;"), "{resumed}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn bounded_read_does_not_reserve_a_continuation_for_a_batch_that_fits() {
    let dir = unique_temp_dir("read-full-budget");
    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    let first = format!("// {}", "x".repeat(837));
    let second = "int tail;";
    fs::write(dir.join("First.cpp"), format!("{first}\n")).unwrap();
    fs::write(dir.join("Tail.cpp"), format!("{second}\n")).unwrap();

    let text = op_read_for_host(
        &svc,
        &["First.cpp".into(), "Tail.cpp".into()],
        1024,
        false,
        None,
        Some(&dir),
        None,
        false,
    )
    .unwrap();
    let body: Vec<_> = text.lines().filter_map(|line| line.strip_prefix("1: ")).collect();
    assert_eq!(body, [first.as_str(), second], "{text}");
    assert!(text.len() <= 1024 && !text.contains("exceeds") && !text.contains("next:"), "{text}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn bounded_read_keeps_unread_hint_when_long_selectors_fill_the_budget() {
    let dir = unique_temp_dir("read-selector-budget");
    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    let first = format!("// {}", "x".repeat(467));
    fs::write(dir.join("A.cpp"), format!("{first}\n")).unwrap();
    let long_missing = format!("{}/{}.rs", "x".repeat(200), "y".repeat(214));
    let short_missing = format!("{}.rs", "z".repeat(17));
    let request = Json::obj(vec![
        ("op", Json::Str("read".into())),
        ("cwd", Json::Str(dir.to_str().unwrap().into())),
        ("max_bytes", Json::Int(1024)),
        ("paths", Json::Arr(vec![
            Json::Str("A.cpp:1-1".into()),
            Json::Str("missing.rs".into()),
            Json::Str(long_missing),
            Json::Str(short_missing),
        ])),
    ]);
    let reply = execute_request(&svc, &request);
    assert_eq!(reply.get_bool("ok"), Some(true), "{reply:?}");
    let text = reply.get_str("text").unwrap();
    assert!(text.len() <= 1024 && text.contains(&first), "{text}");
    assert!(text.contains("left unread") && text.contains("later:"), "{text}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn search_batch_distinguishes_empty_incomplete_and_capped_and_reports_cache_use() {
    let dir = unique_temp_dir("search-status");
    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    fs::write(dir.join("Anchor.cpp"), "int known_anchor;\n").unwrap();
    let dense: String = (1..=300)
        .map(|n| format!("int dense_needle_{n}; // {}\n", "x".repeat(100)))
        .collect();
    fs::write(dir.join("Dense.cpp"), dense).unwrap();

    let request = |max_bytes| {
        Json::obj(vec![
            ("op", Json::Str("search".into())),
            ("cwd", Json::Str(dir.to_str().unwrap().into())),
            (
                "q",
                Json::Arr(
                    ["Anchor.cpp:known_anchor", "Anchor.cpp:missing_needle", "Dense.cpp:dense_needle"]
                        .into_iter()
                        .map(|query| Json::Str(query.into()))
                        .collect(),
                ),
            ),
            ("max_results", Json::Int(4)),
            ("max_bytes", Json::Int(max_bytes)),
        ])
    };
    let full = execute_request(&svc, &request(4096));
    assert_eq!(full.get_bool("ok"), Some(true), "{full:?}");
    let full = full.get_str("text").unwrap();
    let (anchored, after_anchor) = full.split_once("\n[2]\n").expect(full);
    let (empty, incomplete) = after_anchor.split_once("\n[3]\n").expect(full);
    assert!(anchored.contains("Matches (1):") && anchored.contains("Anchor.cpp:1:"), "{full}");
    assert_eq!(empty.trim(), "0 matches", "{full}");
    assert!(incomplete.contains("INCOMPLETE") && incomplete.contains("Dense.cpp"), "{full}");
    assert!(!full.contains("response capped"), "{full}");

    let capped = execute_request(&svc, &request(420));
    assert_eq!(capped.get_bool("ok"), Some(true), "{capped:?}");
    let capped = capped.get_str("text").unwrap();
    assert!(capped.len() <= 420, "{capped}");
    assert!(capped.contains("Anchor.cpp:1:") && capped.contains("[2]\n0 matches"), "{capped}");
    assert!(capped.lines().any(|line| line.contains("queries 3") && line.contains("response capped")), "{capped}");

    let status = execute_request(&svc, &Json::obj(vec![("op", Json::Str("status".into()))]));
    let metrics = status.get("status").unwrap().get("search").unwrap();
    assert_eq!(metrics.get_i64("cache_misses"), Some(3), "{status:?}");
    assert_eq!(metrics.get_i64("cache_hits"), Some(3), "{status:?}");
    assert_eq!(metrics.get_i64("cache_coalesced"), Some(0), "{status:?}");
    assert_eq!(metrics.get_i64("output_calls"), Some(2), "{status:?}");
    assert_eq!(metrics.get_i64("output_bytes"), Some((full.len() + capped.len()) as i64), "{status:?}");
    assert_eq!(metrics.get_i64("output_capped"), Some(1), "{status:?}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn search_batch_marks_only_queries_that_lose_results() {
    let dir = unique_temp_dir("search-cap-layout");
    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    fs::write(dir.join("a.cpp"), "// short_layout\n// short_layout\n").unwrap();
    fs::write(dir.join("b.cpp"), format!("// long_layout_{}\n", "z".repeat(200))).unwrap();
    let request = Json::obj(vec![
        ("op", Json::Str("search".into())),
        ("cwd", Json::Str(dir.to_str().unwrap().into())),
        ("max_bytes", Json::Int(180)),
        ("q", Json::Arr(vec![
            Json::Str("a.cpp:short_layout".into()),
            Json::Str("b.cpp:long_layout".into()),
        ])),
    ]);
    let reply = execute_request(&svc, &request);
    assert_eq!(reply.get_bool("ok"), Some(true), "{reply:?}");
    let text = reply.get_str("text").unwrap();
    assert!(text.len() <= 180, "{text}");
    assert!(text.contains("a.cpp:1:") && text.contains("a.cpp:2:"), "{text}");
    assert!(text.ends_with("queries 2 ... [response capped]\n"), "{text}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn simd_search_scan_hash_bloom_and_integer_formatting() {
    for n in [0i64, 1, -1, 42, -999_999, i64::MAX, i64::MIN] {
        let mut s = String::new();
        push_i64(&mut s, n);
        assert_eq!(s, n.to_string());
    }
    assert_eq!(decimal_digits(0), 1);
    assert_eq!(decimal_digits(9), 1);
    assert_eq!(decimal_digits(10), 2);
    assert_eq!(decimal_digits(999), 3);
    assert_eq!(decimal_digits(1_000), 4);
    assert_eq!(decimal_digits(usize::MAX), usize::MAX.to_string().len());

    assert_eq!(fast_hash64(b"OrderTable.hpp"), fast_hash64(b"OrderTable.hpp"));
    assert_ne!(fast_hash64(b"OrderTable.hpp"), fast_hash64(b"OrderTable.cpp"));

    let path_bloom = trigram_bloom64_ascii_lower(b"src/src/Runtime/Hot/Position/PositionTable.hpp");
    let query_bloom = trigram_bloom64_ascii_lower(b"positiontable.hpp");
    assert_eq!(path_bloom & query_bloom, query_bloom);

    let sample = "// header padding........................................\r\n\
                  void alpha() { applyFillHot(1); applyFillHot(2); }\r\n\
                  void beta() { APPLYFILLHOT(3); }\r\n\
                  void gamma() { other_call(); }\r\n";
    let scanned = scan_source_bytes(sample.as_bytes().to_vec()).unwrap();
    assert_eq!(scanned.line_count, 4);
    assert_eq!(
        line_slice_at(&scanned.text, &scanned.line_offsets, 2),
        "void alpha() { applyFillHot(1); applyFillHot(2); }"
    );
    assert_eq!(
        search_lines_literals(&scanned.text, &scanned.line_offsets, &["applyFillHot"], true, 10),
        vec![2]
    );
    assert_eq!(
        search_lines_literals(&scanned.text, &scanned.line_offsets, &["applyfillhot"], false, 10),
        vec![2, 3]
    );
    assert_eq!(
        search_lines_literals(
            &scanned.text,
            &scanned.line_offsets,
            &["applyFillHot", "other_call"],
            true,
            10
        ),
        vec![2, 4]
    );

    let mut binary = vec![b'a'; 4096];
    binary[1024] = 0;
    assert_eq!(scan_source_bytes(binary).err(), Some(ScanError::Binary));
}

#[test]
fn json_round_trip_control_rejection_and_exact_number_tokens() {
    let raw = r#"{"text":"line1\n\"quoted\"\\path\t\u0001","i":-42,"dec":0.1234567890123456789,"big":99999999999999999999999,"ok":true,"nil":null}"#;
    let doc = json::parse(raw).unwrap();
    assert_eq!(doc.get_i64("i"), Some(-42));
    assert_eq!(
        doc.get("dec"),
        Some(&Json::NumberToken("0.1234567890123456789".into()))
    );
    assert_eq!(
        doc.get("big"),
        Some(&Json::NumberToken("99999999999999999999999".into()))
    );

    let encoded = doc.to_json_string();
    assert!(encoded.contains("0.1234567890123456789"));
    assert!(encoded.contains("99999999999999999999999"));
    assert_eq!(json::parse(&encoded).unwrap(), doc);

    let pretty = json::format_pretty_json(&doc, 0);
    assert_eq!(json::parse(&pretty).unwrap(), doc);

    assert!(json::parse("\"unescaped\nnewline\"").is_err());
    assert!(json::parse("\"unescaped\x00nul\"").is_err());
    assert!(json::parse("\"unescaped\x1fctrl\"").is_err());
}

#[test]
fn parser_extracts_symbols_across_supported_languages_and_configs() {
    let check = |file: &str, src: &str, expected: &[(SymbolKind, &str)]| {
        let scanned = scan_source_bytes(src.as_bytes().to_vec()).unwrap();
        let syms = extract_symbols(Path::new(file), &scanned.text, &scanned.line_offsets);
        for &(kind, name) in expected {
            assert!(
                syms.iter().any(|s| s.kind == kind && &*s.name == name),
                "missing ({kind:?}, {name}) in {file}; got: {syms:?}"
            );
        }
    };

    check(
        "engine.cpp",
        "namespace demo {\nstruct Engine {\n  int run(int x) {\n    return x;\n  }\n};\n}\n",
        &[
            (SymbolKind::Namespace, "demo"),
            (SymbolKind::Struct, "Engine"),
            (SymbolKind::Fn, "run"),
        ],
    );
    check(
        "quote.hpp",
        "#pragma once\nnamespace engine {\nusing Px = long;\nstruct Quote {\n  int bid() const { return 1; }\n};\n}\n",
        &[
            (SymbolKind::Namespace, "engine"),
            (SymbolKind::Using, "Px"),
            (SymbolKind::Struct, "Quote"),
            (SymbolKind::Fn, "bid"),
        ],
    );
    check(
        "math.ipp",
        "template <typename T>\ninline T add_val(T a, T b) {\n  return a + b;\n}\n",
        &[(SymbolKind::Fn, "add_val")],
    );
    check(
        "native.h",
        "struct CHdr {\n  int v;\n};\nstatic inline int hdr_get(int x) {\n  return x;\n}\n",
        &[(SymbolKind::Struct, "CHdr"), (SymbolKind::Fn, "hdr_get")],
    );
    check(
        "kernel.c",
        "struct CRec {\n  int a;\n};\nint c_compute(int x) {\n  return x + 1;\n}\n",
        &[(SymbolKind::Struct, "CRec"), (SymbolKind::Fn, "c_compute")],
    );
    check(
        "cache.rs",
        "pub struct Cache {}\nimpl Cache {\n  pub fn get(&self) -> usize { 0 }\n}\n",
        &[
            (SymbolKind::Struct, "Cache"),
            (SymbolKind::Impl, "Cache"),
            (SymbolKind::Fn, "get"),
        ],
    );
    check(
        "worker.py",
        "class Worker:\n    def run(self):\n        return 1\n    async def poll(self):\n        return 2\n",
        &[
            (SymbolKind::Class, "Worker"),
            (SymbolKind::Def, "run"),
            (SymbolKind::AsyncDef, "poll"),
        ],
    );
    check(
        "OrderBook.java",
        "package demo;\npublic class OrderBook {\n  public final int bestBid(int px) {\n    return px;\n  }\n}\n",
        &[
            (SymbolKind::Class, "OrderBook"),
            (SymbolKind::Fn, "bestBid"),
        ],
    );
    check(
        "Engine.cs",
        "namespace Demo.Core {\n  public sealed record Tick(long Px);\n  public class Engine {\n    public async Task RunAsync() {\n      return;\n    }\n  }\n}\n",
        &[
            (SymbolKind::Namespace, "Demo.Core"),
            (SymbolKind::Record, "Tick"),
            (SymbolKind::Class, "Engine"),
            (SymbolKind::Fn, "RunAsync"),
        ],
    );
    check(
        "README.md",
        "# Title\nbody\n## Section\nbody\n### Detail\nbody\n",
        &[
            (SymbolKind::H1, "Title"),
            (SymbolKind::H2, "Section"),
            (SymbolKind::H3, "Detail"),
        ],
    );
    check(
        "mcp.json",
        "{\n  \"mcpServers\": {\n    \"agent_ctx\": {}\n  },\n  \"version\": 2\n}\n",
        &[(SymbolKind::Key, "mcpServers"), (SymbolKind::Key, "version")],
    );
    check(
        "ci.yml",
        "name: CI\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
        &[(SymbolKind::Key, "name"), (SymbolKind::Key, "jobs")],
    );
    check(
        "Cargo.toml",
        "[package]\nname = \"ctx\"\n[profile.release]\nlto = true\n",
        &[
            (SymbolKind::Table, "package"),
            (SymbolKind::Table, "profile.release"),
        ],
    );
}

#[test]
fn ram_store_find_workspace_dirs_resolves_nested_directory_suffixes() {
    let dir = unique_temp_dir("ws-dirs");
    let binance_dir = dir.join("src").join("src").join("Exchanges").join("Binance");
    let math_dir = dir.join("src").join("src").join("Core").join("Math");
    fs::create_dir_all(&binance_dir).unwrap();
    fs::create_dir_all(&math_dir).unwrap();
    fs::write(binance_dir.join("Bbo.hpp"), "struct Bbo {};\n").unwrap();
    fs::write(math_dir.join("Divisor.hpp"), "struct Divisor {};\n").unwrap();

    let canon_dir = fs::canonicalize(&dir).unwrap();
    let store = RamStore::new(dir.join("snapshot.bin"));

    let found_binance = store.find_workspace_dirs("Exchanges/Binance", &dir, 8);
    assert_eq!(
        found_binance,
        vec![canon_dir
            .join("src")
            .join("src")
            .join("Exchanges")
            .join("Binance")]
    );

    let found_math = store.find_workspace_dirs("Core/Math/**", &dir, 8);
    assert_eq!(
        found_math,
        vec![canon_dir.join("src").join("src").join("Core").join("Math")]
    );
    assert!(store
        .find_workspace_dirs("Exchanges/Unknown", &dir, 8)
        .is_empty());

    fs::remove_dir_all(&dir).unwrap();
}

fn push_shdr64(
    out: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_entsize: u64,
) {
    out.extend_from_slice(&sh_name.to_le_bytes());
    out.extend_from_slice(&sh_type.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // sh_flags
    out.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
    out.extend_from_slice(&sh_offset.to_le_bytes());
    out.extend_from_slice(&sh_size.to_le_bytes());
    out.extend_from_slice(&sh_link.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // sh_info
    out.extend_from_slice(&8u64.to_le_bytes()); // sh_addralign
    out.extend_from_slice(&sh_entsize.to_le_bytes());
}

fn push_sym64(out: &mut Vec<u8>, st_name: u32, st_info: u8, st_shndx: u16) {
    out.extend_from_slice(&st_name.to_le_bytes());
    out.push(st_info);
    out.push(0); // st_other
    out.extend_from_slice(&st_shndx.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // st_value
    out.extend_from_slice(&16u64.to_le_bytes()); // st_size
}

fn build_synthetic_elf64() -> Vec<u8> {
    const EHDR64_SIZE: usize = 64;
    const SHDR64_SIZE: usize = 64;
    const SYM64_SIZE: usize = 24;
    const DYN64_SIZE: usize = 16;
    const SHT_STRTAB: u32 = 3;
    const SHT_DYNAMIC: u32 = 6;
    const SHT_NOBITS: u32 = 8;
    const SHT_DYNSYM: u32 = 11;
    const SHT_INIT_ARRAY: u32 = 14;
    const STB_WEAK: u8 = 2;
    const STT_FUNC: u8 = 2;
    const DT_NULL: i64 = 0;
    const DT_FLAGS_1: i64 = 0x6FFF_FFFB;
    const DF_1_NOW: u64 = 0x1;

    let mut shstrtab = vec![0u8];
    let name_shstrtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    let name_text = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let name_rodata = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".rodata\0");
    let name_relro = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".data.rel.ro\0");
    let name_bss = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".bss\0");
    let name_init_array = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".init_array\0");
    let name_dynamic = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".dynamic\0");
    let name_dynstr = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".dynstr\0");
    let name_dynsym = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".dynsym\0");

    let mut dynstr = vec![0u8];
    let sym_tls = dynstr.len() as u32;
    dynstr.extend_from_slice(b"__tls_get_addr@GLIBC_2.3\0");
    let sym_weak = dynstr.len() as u32;
    dynstr.extend_from_slice(b"weak_hot_fn\0");

    let mut dynsym = Vec::new();
    push_sym64(&mut dynsym, 0, 0, 0);
    push_sym64(&mut dynsym, sym_tls, (1 << 4) | STT_FUNC, 0);
    push_sym64(&mut dynsym, sym_weak, (STB_WEAK << 4) | STT_FUNC, 2);

    let mut dynamic = Vec::new();
    dynamic.extend_from_slice(&DT_FLAGS_1.to_le_bytes());
    dynamic.extend_from_slice(&DF_1_NOW.to_le_bytes());
    dynamic.extend_from_slice(&DT_NULL.to_le_bytes());
    dynamic.extend_from_slice(&0u64.to_le_bytes());

    let text_bytes = vec![0x90u8; 64];
    let rodata_bytes = vec![0x01u8; 32];
    let relro_bytes = vec![0x02u8; 16];
    let init_array_bytes = vec![0u8; 16]; // 2 entries

    let mut elf = vec![0u8; EHDR64_SIZE];
    let off_shstrtab = elf.len() as u64;
    elf.extend_from_slice(&shstrtab);
    let off_text = elf.len() as u64;
    elf.extend_from_slice(&text_bytes);
    let off_rodata = elf.len() as u64;
    elf.extend_from_slice(&rodata_bytes);
    let off_relro = elf.len() as u64;
    elf.extend_from_slice(&relro_bytes);
    let off_init_array = elf.len() as u64;
    elf.extend_from_slice(&init_array_bytes);
    let off_dynamic = elf.len() as u64;
    elf.extend_from_slice(&dynamic);
    let off_dynstr = elf.len() as u64;
    elf.extend_from_slice(&dynstr);
    let off_dynsym = elf.len() as u64;
    elf.extend_from_slice(&dynsym);

    let shoff = elf.len() as u64;
    push_shdr64(&mut elf, 0, 0, 0, 0, 0, 0);
    push_shdr64(
        &mut elf,
        name_shstrtab,
        SHT_STRTAB,
        off_shstrtab,
        shstrtab.len() as u64,
        0,
        0,
    );
    push_shdr64(&mut elf, name_text, 1, off_text, text_bytes.len() as u64, 0, 0);
    push_shdr64(
        &mut elf,
        name_rodata,
        1,
        off_rodata,
        rodata_bytes.len() as u64,
        0,
        0,
    );
    push_shdr64(
        &mut elf,
        name_relro,
        1,
        off_relro,
        relro_bytes.len() as u64,
        0,
        0,
    );
    push_shdr64(&mut elf, name_bss, SHT_NOBITS, 0xFFFF_0000, 4096, 0, 0);
    push_shdr64(
        &mut elf,
        name_init_array,
        SHT_INIT_ARRAY,
        off_init_array,
        init_array_bytes.len() as u64,
        0,
        8,
    );
    push_shdr64(
        &mut elf,
        name_dynamic,
        SHT_DYNAMIC,
        off_dynamic,
        dynamic.len() as u64,
        8,
        DYN64_SIZE as u64,
    );
    push_shdr64(
        &mut elf,
        name_dynstr,
        SHT_STRTAB,
        off_dynstr,
        dynstr.len() as u64,
        0,
        0,
    );
    push_shdr64(
        &mut elf,
        name_dynsym,
        SHT_DYNSYM,
        off_dynsym,
        dynsym.len() as u64,
        8,
        SYM64_SIZE as u64,
    );

    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[40..48].copy_from_slice(&shoff.to_le_bytes());
    elf[58..60].copy_from_slice(&(SHDR64_SIZE as u16).to_le_bytes());
    elf[60..62].copy_from_slice(&10u16.to_le_bytes());
    elf[62..64].copy_from_slice(&1u16.to_le_bytes());
    elf
}

#[test]
fn engine_op_elf_audit_inspects_synthetic_elf64_and_asm() {
    let dir = unique_temp_dir("elf-audit");
    fs::write(dir.join("sample.elf"), build_synthetic_elf64()).unwrap();
    fs::write(
        dir.join("sample.s"),
        "\tvmovdqa64 %zmm0, %zmm31\n\
         \tdivq %rcx\n\
         \tcallq __tls_get_addr@PLT\n\
         \trep stosq\n\
         \tcallq *%rax\n",
    )
    .unwrap();

    let svc = BrokerService::new_ephemeral_inproc(dir.join("snapshot.bin"));
    svc.allowlist.register_hint(&dir, true).unwrap();
    let report = op_elf_audit(&svc, "sample.elf", Some("sample.s"), Some(&dir)).unwrap();
    fs::remove_dir_all(&dir).unwrap();

    assert!(report.contains("static-only ELF64 audit\n"));
    assert!(report.contains("status: available\n"));
    assert!(report.contains("(e_machine=62)\n"));
    assert!(report.contains("bind_now: true\n"));
    assert!(report.contains("init_array_entries: 2\n"));
    assert!(report.contains("sections: .text=64, .rodata=32, .data.rel.ro=16, .bss=4096\n"));
    assert!(report.contains("- __tls_get_addr (.dynsym)\n"));
    assert!(report.contains("defined STB_WEAK functions: 1\n"));
    assert!(report.contains(
        "asm counts: zmm=2, divq_idivq=1, tls_get_addr=1, rep_stos=1, indirect_callq=1\n"
    ));
}
