// Core concurrent context operations over `BrokerService`:
//   - `op_inspect_for_session` (batch directory/slice triage: lines, size flags, namespaces, includes, symbols)
//   - `op_read_for_host` (up to 1 MiB without 800-line truncation)
//   - `op_outline` (fast structural outline, served from `ACTXSNP2` metadata when unchanged)
//   - `op_symbols` (`path#Symbol` extraction)
//   - `op_search` / `op_search_batch` (in-RAM SIMD search, bounded `rg`, and pure-Rust fallback)
//   - `op_memo` (`put | get | list | clear` with automatic `[STALE]` verification)
//   - `op_elf_audit` (native Rust ELF64 + ASM static inspector) and `op_status`.

pub mod compact;
pub mod elf_audit;
pub mod outline;
pub mod read;
pub mod search;
pub mod symbols;

#[allow(unused_imports)]
pub use elf_audit::op_elf_audit;
pub use elf_audit::op_elf_audit_with_baseline;
#[allow(unused_imports)]
pub use outline::op_outline;
pub use outline::{op_inspect_for_session, op_outline_with_options};
pub use read::op_read_for_host;
#[allow(unused_imports)]
pub use search::{
    cap_text, op_search, op_search_batch, parse_shorthand_search_spec, SearchError, SearchOptions,
    CLI_BATCH_SEARCH_BYTES, MAX_CLI_SEARCH_RESPONSE_BYTES, SEARCH_RESPONSE_BYTES,
};
#[allow(unused_imports)]
pub use symbols::{op_symbols, op_symbols_with_options};

use crate::base::json::Json;
use crate::base::security::{admit_file_in_workspace, is_sensitive_path};
use crate::broker::{contains_known_secret, MemoFileLink};
use crate::rpc::BrokerService;
use crate::store::{
    is_multimodal_or_binary_ext, resolve_input_path, shared_repo_key, should_skip_dir,
    MAX_SINGLE_FILE_CACHE_BYTES,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

pub const DEFAULT_READ_MAX_BYTES: usize = 1_048_576; // 1 MiB
pub use crate::broker::capsule::AGY_MCP_DEFAULT_MAX_BYTES;
pub const AGY_MCP_INLINE_CAP: usize = 9_200;
pub const AGY_CLI_DEFAULT_MAX_BYTES: usize = 9_200; // Fits under Antigravity's ~10,240 B run_command inline cap (incl. wrapper + PTY CRLF)
pub const AGY_CLI_INLINE_CAP: usize = 9_600;
const _: () = assert!(AGY_CLI_INLINE_CAP > AGY_MCP_INLINE_CAP);

pub fn is_safe_shorthand_candidate(raw: &str) -> bool {
    let t = raw.trim().trim_matches('"').trim_matches('\'');
    !t.is_empty()
        && !t.starts_with('/')
        && !t.starts_with('\\')
        && !t.starts_with("~/")
        && !t.contains("..")
        && !(t.len() >= 2 && t.as_bytes()[1] == b':')
}

pub fn is_searchable_source_file(path: &Path, meta: &fs::Metadata) -> bool {
    meta.is_file()
        && meta.len() <= MAX_SINGLE_FILE_CACHE_BYTES as u64
        && !is_sensitive_path(path)
        && !is_multimodal_or_binary_ext(path)
}

pub fn walk_source_dir(dir: &Path, out: &mut Vec<PathBuf>, max_files: usize) {
    if out.len() >= max_files {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
    entries.sort();

    for path in entries {
        if out.len() >= max_files {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !should_skip_dir(name) {
                walk_source_dir(&path, out, max_files);
            }
        } else if is_searchable_source_file(&path, &meta) {
            out.push(path);
        }
    }
}

pub fn collect_target_files(
    svc: &BrokerService,
    targets: &[String],
    cwd: Option<&Path>,
    max_files: usize,
) -> Result<Vec<(PathBuf, PathBuf)>, String> {
    let mut out = Vec::new();
    let mut first_refusal: Option<String> = None;

    for raw in targets {
        if out.len() >= max_files {
            break;
        }
        let cleaned = raw
            .trim()
            .trim_end_matches("/**")
            .trim_end_matches("/*");
        if cleaned.is_empty() {
            continue;
        }
        let mut p = resolve_input_path(cleaned, cwd);
        if !p.exists() && is_safe_shorthand_candidate(cleaned) && !is_sensitive_path(&p) {
            if let Some(ws_root) = cwd.and_then(|c| svc.allowlist.register_hint(c, false)) {
                let dirs = svc.store.find_workspace_dirs(cleaned, &ws_root, 8);
                if !dirs.is_empty() {
                    let mut any_admitted_dir = false;
                    for dir in dirs {
                        if out.len() >= max_files {
                            break;
                        }
                        match svc.allowlist.admit_dir(&dir, cwd) {
                            Ok((canon_dir, wr)) => {
                                any_admitted_dir = true;
                                let mut sub = Vec::new();
                                walk_source_dir(
                                    &canon_dir,
                                    &mut sub,
                                    max_files.saturating_sub(out.len()),
                                );
                                for f in sub {
                                    if !out.iter().any(|(existing, _)| existing == &f) {
                                        out.push((f, wr.clone()));
                                    }
                                }
                            }
                            Err(e) => {
                                if first_refusal.is_none() {
                                    first_refusal = Some(e);
                                }
                            }
                        }
                    }
                    if any_admitted_dir {
                        continue;
                    }
                } else {
                    let found = svc.store.find_workspace_paths(cleaned, &ws_root, 8);
                    if found.len() == 1 {
                        if let Some(first) = found.into_iter().next() {
                            p = first;
                        }
                    } else if found.len() > 1 {
                        for cand in found {
                            if out.len() >= max_files {
                                break;
                            }
                            if let Ok((canon_f, wr)) = svc.allowlist.admit_file(&cand, cwd) {
                                if canon_f.is_file()
                                    && !is_multimodal_or_binary_ext(&canon_f)
                                    && !out.iter().any(|(existing, _)| existing == &canon_f)
                                {
                                    out.push((canon_f, wr));
                                }
                            }
                        }
                        continue;
                    }
                }
            }
        }
        if p.is_dir() {
            match svc.allowlist.admit_dir(&p, cwd) {
                Ok((canon_dir, ws_root)) => {
                    let mut sub = Vec::new();
                    walk_source_dir(&canon_dir, &mut sub, max_files.saturating_sub(out.len()));
                    for f in sub {
                        out.push((f, ws_root.clone()));
                    }
                }
                Err(e) => {
                    if first_refusal.is_none() {
                        first_refusal = Some(e);
                    }
                }
            }
        } else {
            match svc.allowlist.admit_file(&p, cwd) {
                Ok((canon_f, ws_root)) => {
                    if canon_f.is_file() && !is_multimodal_or_binary_ext(&canon_f) {
                        out.push((canon_f, ws_root));
                    }
                }
                Err(e) => {
                    if first_refusal.is_none() {
                        first_refusal = Some(e);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        if let Some(err) = first_refusal {
            return Err(err);
        }
    }
    Ok(out)
}

#[allow(dead_code)]
pub fn op_memo(
    svc: &BrokerService,
    action: &str,
    topic: &str,
    summary: &str,
    kind: Option<&str>,
    trusted_author: Option<&str>,
    paths: &[String],
    cwd: Option<&Path>,
) -> Result<Json, String> {
    op_memo_full(
        svc,
        action,
        topic,
        summary,
        kind,
        trusted_author,
        None,
        paths,
        false,
        false,
        AGY_MCP_DEFAULT_MAX_BYTES,
        None,
        cwd,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn op_memo_full(
    svc: &BrokerService,
    action: &str,
    topic: &str,
    summary: &str,
    kind: Option<&str>,
    trusted_author: Option<&str>,
    session_key: Option<&str>,
    paths: &[String],
    force: bool,
    raw: bool,
    max_bytes: usize,
    limit: Option<usize>,
    cwd: Option<&Path>,
) -> Result<Json, String> {
    let base = cwd
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let ws_root = svc
        .allowlist
        .register_hint(&base, false)
        .ok_or_else(|| "cannot resolve workspace root for memo".to_string())?;
    let ws_norm = shared_repo_key(&ws_root);

    match action {
        "put" => {
            let mut links = Vec::new();
            for raw_p in paths {
                if contains_known_secret(raw_p) {
                    return Err("REFUSED: memo link contains known secret material".to_string());
                }
                let resolved = resolve_input_path(raw_p, Some(&base));
                let canon = admit_file_in_workspace(&resolved, &ws_root)?;
                let rel = canon
                    .strip_prefix(&ws_root)
                    .map_err(|_| "memo linked file escaped workspace root".to_string())?
                    .to_str()
                    .ok_or_else(|| "memo linked path must be UTF-8".to_string())?;
                if contains_known_secret(rel) {
                    return Err("REFUSED: memo link contains known secret material".to_string());
                }
                if links.iter().any(|link: &MemoFileLink| link.abs_path == canon) {
                    return Err("memo link paths must be unique".to_string());
                }
                let hash = svc
                    .store
                    .current_file_hash64(&canon, Some(&ws_root))
                    .ok_or_else(|| "cannot hash memo linked file".to_string())?;
                links.push(MemoFileLink {
                    rel_path: rel.replace('\\', "/"),
                    abs_path: canon,
                    hash64_at_put: Some(hash),
                });
            }
            let text = svc
                .broker
                .put_memo(&ws_norm, topic, summary, kind, trusted_author, links)?;
            Ok(Json::obj(vec![("text", Json::Str(text))]))
        }
        "list" => {
            let memos = svc.broker.list_memos(&ws_norm, &ws_root, topic, &svc.store)?;
            Ok(Json::obj(vec![("memos", Json::Arr(memos))]))
        }
        "get" => {
            let memo = svc.broker.get_memo(&ws_norm, &ws_root, topic, &svc.store)?;
            Ok(Json::obj(vec![("memo", memo)]))
        }
        "clear" => {
            let topic = topic.trim();
            let text = svc
                .broker
                .clear_memos(&ws_norm, (!topic.is_empty()).then_some(topic))?;
            let removed_packs = svc
                .broker
                .packs
                .remove_pack(&ws_norm, (!topic.is_empty()).then_some(topic));
            let msg = if removed_packs > 0 {
                format!("{text} Cleared {removed_packs} pack(s).")
            } else {
                text
            };
            Ok(Json::obj(vec![("text", Json::Str(msg))]))
        }
        "changes" => {
            let since_seq = topic.trim().parse::<u64>().unwrap_or(0);
            let eff_limit = limit.unwrap_or(30).clamp(1, 200);
            let (head, all_events) = svc.broker.changes.changes_since(&ws_norm, since_seq, 1024);
            let tail_start = all_events.len().saturating_sub(eff_limit);
            let mut omitted_older = tail_start;
            let cap = max_bytes.max(256);
            let mut rows = match crate::broker::change_feed::ChangeFeed::to_json(
                head,
                &all_events[tail_start..],
            ) {
                Json::Obj(fields) => fields
                    .into_iter()
                    .find_map(|(k, v)| match (k.as_ref(), v) {
                        ("events", Json::Arr(arr)) => Some(arr),
                        _ => None,
                    })
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
            let row_lens: Vec<usize> = rows.iter().map(|r| r.to_json_string().len()).collect();
            let mut body_bytes: usize = row_lens
                .iter()
                .sum::<usize>()
                .saturating_add(row_lens.len().saturating_sub(1));
            let head_digits =
                crate::base::simd::decimal_digits(usize::try_from(head).unwrap_or(usize::MAX));
            let exact_len = |body: usize, omitted: usize| -> usize {
                let base = 25usize.saturating_add(head_digits).saturating_add(body);
                if omitted > 0 {
                    base.saturating_add(17)
                        .saturating_add(crate::base::simd::decimal_digits(omitted))
                } else {
                    base
                }
            };
            let mut drop_n = 0usize;
            while drop_n < row_lens.len() && exact_len(body_bytes, omitted_older) > cap {
                body_bytes = body_bytes.saturating_sub(row_lens[drop_n]);
                if drop_n + 1 < row_lens.len() {
                    body_bytes = body_bytes.saturating_sub(1);
                }
                drop_n += 1;
                omitted_older += 1;
            }
            if drop_n > 0 {
                rows.drain(..drop_n);
            }
            let build_doc = |ev_rows: Vec<Json>, omitted: usize| -> Json {
                let mut fields = vec![
                    (std::borrow::Cow::Borrowed("head_seq"), Json::Int(head as i64)),
                    (std::borrow::Cow::Borrowed("events"), Json::Arr(ev_rows)),
                ];
                if omitted > 0 {
                    fields.push((
                        std::borrow::Cow::Borrowed("omitted_older"),
                        Json::Int(omitted as i64),
                    ));
                }
                Json::Obj(fields)
            };
            let mut payload = build_doc(rows, omitted_older);
            while payload.to_json_string().len() > cap {
                let Json::Obj(mut fields) = payload else {
                    break;
                };
                let Some(mut ev_rows) = fields.iter_mut().find_map(|(k, v)| {
                    if k.as_ref() == "events" {
                        match std::mem::replace(v, Json::Null) {
                            Json::Arr(arr) => Some(arr),
                            other => {
                                *v = other;
                                None
                            }
                        }
                    } else {
                        None
                    }
                }) else {
                    payload = Json::Obj(fields);
                    break;
                };
                if ev_rows.is_empty() {
                    payload = build_doc(ev_rows, omitted_older);
                    break;
                }
                ev_rows.remove(0);
                omitted_older += 1;
                payload = build_doc(ev_rows, omitted_older);
            }
            Ok(Json::obj(vec![("changes", payload)]))
        }
        "pack" => {
            let name = topic.trim();
            let pol = crate::base::ext::policy();
            if pol.list_virtual_packs(&ws_root).iter().any(|&v| v == name)
                || pol.resolve_virtual_pack(&ws_root, name).is_some()
            {
                return Err(format!(
                    "REFUSED: pack name `{name}` is reserved by a built-in virtual pack"
                ));
            }
            let opt_summary = (!summary.trim().is_empty()).then_some(summary);
            let author = trusted_author.unwrap_or("unknown");
            let text = svc
                .broker
                .packs
                .put_pack(&ws_norm, name, paths.to_vec(), opt_summary, author)?;
            Ok(Json::obj(vec![("text", Json::Str(text))]))
        }
        "pack_get" => {
            let text = materialize_pack_for_workspace(
                svc,
                &ws_root,
                topic.trim(),
                session_key,
                force,
                raw,
                max_bytes,
            )?;
            Ok(Json::obj(vec![("text", Json::Str(text))]))
        }
        "packs" => {
            let mut out = String::from("Shared Context Packs:\n");
            let pol = crate::base::ext::policy();
            let mut count = 0usize;
            for &vname in pol.list_virtual_packs(&ws_root) {
                if let Some((_label, sels)) = pol.resolve_virtual_pack(&ws_root, vname) {
                    out.push_str(&format!("- {vname} [virtual, {} selector(s)]: {}\n", sels.len(), sels.join(", ")));
                    count += 1;
                }
            }
            for p in svc.broker.packs.list_packs(&ws_norm) {
                out.push_str(&format!("- {} [shared, {} selector(s), by {}]: {}\n", p.name, p.selectors.len(), p.author, p.selectors.join(", ")));
                count += 1;
            }
            if count == 0 {
                out.push_str("(none)\n");
            }
            Ok(Json::obj(vec![("text", Json::Str(out))]))
        }
        other => Err(format!(
            "unknown memo action `{}` (expected put | get | list | clear | changes | pack | pack_get | packs)",
            other
        )),
    }
}

/// Previews share the host response budget. Reserve all the references before
/// expanding any of them, and never mutate the recipient's delivery history.
pub(crate) fn append_pack_previews(
    svc: &BrokerService,
    ws_root: &Path,
    names: &[String],
    text: &mut String,
    budget: usize,
    per_pack: usize,
) {
    let refs = crate::broker::capsule::pack_reference_note(names);
    if text.len() + refs.len() > budget {
        return;
    }
    text.push_str(&refs);
    for name in names {
        let room = (budget - text.len()).min(per_pack);
        if room < 96 {
            break;
        }
        if let Ok(preview) = materialize_pack_for_workspace(svc, ws_root, name, None, false, false, room) {
            text.push_str(&preview);
        }
    }
}

pub fn materialize_pack_for_workspace(
    svc: &BrokerService,
    ws_root: &Path,
    pack_name: &str,
    session_key: Option<&str>,
    force: bool,
    raw: bool,
    max_bytes: usize,
) -> Result<String, String> {
    let budget = max_bytes.min(DEFAULT_READ_MAX_BYTES);
    if pack_name.is_empty() {
        return Err(cap_text("pack_get requires a non-empty `topic` pack name", budget));
    }
    if contains_known_secret(pack_name) {
        return Err(cap_text("REFUSED: pack name contains known secret material", budget));
    }
    let ws_norm = shared_repo_key(ws_root);
    let pol = crate::base::ext::policy();
    let (is_virtual, summary, selectors): (bool, Option<String>, Vec<String>) =
        if let Some((label, sels)) = pol.resolve_virtual_pack(ws_root, pack_name) {
            (true, (!label.trim().is_empty()).then_some(label), sels)
        } else if let Some(spec) = svc.broker.packs.get_pack(&ws_norm, pack_name) {
            (false, spec.summary, spec.selectors)
        } else {
            return Err(cap_text(&format!("shared pack `{pack_name}` not found"), budget));
        };

    if summary.as_deref().is_some_and(contains_known_secret) {
        return Err(cap_text("REFUSED: pack summary contains known secret material", budget));
    }
    let total = selectors.len();
    let mode = if raw { "raw" } else { "compact" };
    let header = |complete: usize, digest: u64| {
        format!("[pack:{pack_name} @{digest:016x}, {complete}/{total} section(s), {mode}]\n")
    };
    let capacity = budget.saturating_sub(header(total, 0).len());
    let mut body = String::with_capacity(capacity.min(8192));
    let mut summary_complete = true;
    if let Some(note) = summary {
        let label = if is_virtual { "[Pack Summary]: " } else { "[Memo Note (untrusted)]: " };
        if label.len() + note.trim().len() + 1 <= capacity {
            body.push_str(label);
            body.push_str(note.trim());
            body.push('\n');
        } else {
            summary_complete = false;
            let omitted = "[partial: summary omitted]\n";
            if omitted.len() <= capacity {
                body.push_str(omitted);
            }
        }
    }

    // A complete response pays no footer overhead. Keep the last whole-line
    // cut that would still fit a continuation if a later selector overflows.
    let mut complete = 0;
    let mut checkpoint = None;
    let mut first_next = String::new();
    for (idx, sel) in selectors.iter().enumerate() {
        let room = capacity - body.len();
        let later = total - idx - 1;
        let more = if later == 0 { String::new() } else { format!("; +{later} selector(s)") };
        let section = resolve_pack_section(svc, ws_root, sel);
        let next = match &section {
            Ok(s) if s.end != 0 => format!("{}:{}-{}", s.entry.rel_path, s.first, s.source_end()),
            Ok(_) => sel.clone(),
            Err(_) => format!("pack:{pack_name} selector {} (increase max_bytes)", idx + 1),
        };
        let footer = format!("... [partial: truncated at max_bytes; next: {next}{more}]\n");
        if idx == 0 {
            first_next = next;
        }
        if footer.len() <= room {
            checkpoint = Some((body.len(), complete, footer));
        } else if idx == 0 && footer.len() <= capacity {
            checkpoint = Some((0, 0, footer));
        }
        match section {
            Ok(s) => {
                let rendered = s.render(raw, room, &more);
                if let Some(tail) = rendered.cut {
                    checkpoint = Some((body.len(), complete, tail));
                }
                if let Some(text) = rendered.text {
                    body.push_str(&text);
                    if s.last == s.end {
                        complete += 1;
                    }
                    continue;
                }
            }
            Err(reason) => {
                let diagnostic = format!("=== {sel} {reason} ===\n");
                if diagnostic.len() <= room {
                    body.push_str(&diagnostic);
                    continue;
                }
            }
        }
        if let Some((keep, count, tail)) = checkpoint {
            body.truncate(keep);
            body.push_str(&tail);
            complete = count;
        } else {
            // Even the first continuation did not fit alongside the summary
            // and header. Prefer the actionable range to a clipped selector.
            let hint = format!("[partial] next: {first_next}\n");
            return Ok(if hint.len() <= budget {
                hint
            } else {
                cap_text("[partial: increase max_bytes]\n", budget)
            });
        }
        break;
    }

    // Hash the selector identities, resolved bounds, presentation and actual
    // bytes. Neither unselected file contents nor the caller's cap is a dependency.
    let mut scope = format!("{pack_name}\n{mode}\n{}\n", selectors.join("\n")).into_bytes();
    scope.extend_from_slice(&crate::base::simd::fast_hash64(body.as_bytes()).to_le_bytes());
    let digest = crate::base::simd::fast_hash64(&scope);
    let mut out = header(complete, digest);
    out.push_str(&body);
    if out.len() > budget {
        return Ok(cap_text("[partial: increase max_bytes]\n", budget));
    }
    if summary_complete && complete == total {
        if let Some(sk) = session_key.filter(|s| !s.is_empty()) {
            if svc.broker.packs.check_and_mark_delivered(sk, &ws_norm, pack_name, digest, force) {
                let hit = format!("[UNCHANGED pack:{pack_name} @{digest:016x} ({}B)]\n", body.len());
                if hit.len() <= budget {
                    return Ok(hit);
                }
            }
        }
    }
    Ok(out)
}

struct PackSection {
    entry: std::sync::Arc<crate::store::CachedFile>,
    label: String,
    first: usize,
    last: usize,
    end: usize,
}

fn resolve_pack_section(
    svc: &BrokerService,
    ws_root: &Path,
    sel: &str,
) -> Result<PackSection, String> {
    let (path, anchor) = parse_pack_selector(sel).ok_or("[ERROR: invalid selector]")?;
    let canon = admit_file_in_workspace(&resolve_input_path(path, Some(ws_root)), ws_root)
        .map_err(|e| format!("[{e}]"))?;
    if crate::base::security::is_sensitive_path_with_ws(&canon, Some(ws_root), false) {
        return Err("[REFUSED: sensitive path]".into());
    }
    let entry = svc.store.get_full_entry(&canon, Some(ws_root)).map_err(|_| "[ERROR: unreadable]")?;
    if contains_known_secret(entry.content().ok_or("[ERROR: unreadable]")?) {
        return Err("[REFUSED: secret material]".into());
    }
    let total = entry.line_count as usize;
    let (label, first, last, end) = match anchor {
        PackAnchor::Symbol(query) => {
            if let Some(message) = symbols::heading_ambiguity(&entry.symbols, query) {
                return Err(message);
            }
            let sym = entry.symbols.iter()
                .find(|s| symbols::exact_config_path(s, query))
                .or_else(|| entry.symbols.iter().find(|s| symbols::symbol_matches_selector(s, query)))
                .ok_or("[NOT FOUND]")?;
            let end = (sym.end_line as usize).min(total);
            let first = (sym.start_line as usize).max(1);
            if first > end {
                return Err("[NOT FOUND] invalid symbol range".into());
            }
            (format!("{}#{}", entry.rel_path, sym.name), first, end, end)
        }
        PackAnchor::Lines(first, end) => {
            if total == 0 {
                return Err("[NOT FOUND] empty file".into());
            }
            if first > total {
                return Err(format!("[NOT FOUND] range starts after EOF at L{total}"));
            }
            (format!("{}:{first}-{end}", entry.rel_path), first, end.min(total), end)
        }
        PackAnchor::Whole => (entry.rel_path.to_string(), 1, total.min(200), total),
    };
    Ok(PackSection { entry, label, first, last, end })
}

struct RenderedSection {
    text: Option<String>,
    cut: Option<String>,
}

impl PackSection {
    fn source_end(&self) -> usize {
        self.end.min(self.entry.line_count as usize)
    }

    fn render(&self, raw: bool, room: usize, more: &str) -> RenderedSection {
        use crate::base::simd::{decimal_digits, push_usize};

        if self.end == 0 {
            let note = format!("=== {} [empty file] ===\n", self.label);
            return RenderedSection { text: (note.len() <= room).then_some(note), cut: None };
        }
        let path = &self.entry.rel_path;
        let ext = Path::new(path.as_ref()).extension().and_then(|s| s.to_str()).unwrap_or("");
        let compact_doc = !raw && compact::is_doc_or_config_ext(ext);
        let header = |last| format!("=== {} [L{}-L{last}] ===\n", self.label, self.first);
        let footer = |next| format!(
            "... [partial: truncated at max_bytes; next: {path}:{next}-{}{more}]\n", self.source_end()
        );
        let mut heading = header(self.last);
        if heading.len() > room {
            return RenderedSection { text: None, cut: None };
        }
        let suffix = if self.last == self.end {
            String::new()
        } else if self.last < self.entry.line_count as usize {
            format!("... [partial: 200-line preview; next: {path}:{}-{}]\n", self.last + 1, self.end)
        } else {
            format!("... [partial: EOF at L{}, requested L{}]\n", self.last, self.end)
        };
        // The two line numbers change as rows are emitted. Everything else
        // in the candidate header and footer has a fixed byte length.
        let fixed = header(0).len() + footer(0).len() - 2;
        let mut rows = String::new();
        let mut previous = None;
        let mut cut = None;
        let mut emit = |ln: usize, line: &str| {
            let can_cut = match previous {
                Some(last) => fixed + decimal_digits(last) + decimal_digits(ln) + rows.len() <= room,
                None => ln != self.first && footer(ln).len() <= room,
            };
            if can_cut {
                cut = Some((rows.len(), previous, ln));
            }
            let prefix = if compact_doc { decimal_digits(ln) + 2 } else { 0 };
            if heading.len() + rows.len() + prefix + line.len() + 1 > room {
                return false;
            }
            if compact_doc {
                push_usize(&mut rows, ln);
                rows.push_str(": ");
            }
            rows.push_str(line);
            rows.push('\n');
            previous = Some(ln);
            true
        };
        let fits = if compact_doc {
            let lines: Vec<_> = (self.first..=self.last)
                .map(|ln| (ln, self.entry.line_slice(ln as u32)))
                .collect();
            compact::compact_lines_for_ext(ext, &lines, false).iter().all(|(ln, line)| emit(*ln, line))
        } else {
            (self.first..=self.last).all(|ln| emit(ln, self.entry.line_slice(ln as u32)))
        };
        let cut = cut.map(|(keep, last, next)| {
            let mut tail = last.map_or_else(String::new, header);
            tail.push_str(&rows[..keep]);
            tail.push_str(&footer(next));
            tail
        });
        let text = (fits && heading.len() + rows.len() + suffix.len() <= room).then(|| {
            heading.push_str(&rows);
            heading.push_str(&suffix);
            heading
        });
        RenderedSection { text, cut }
    }
}

enum PackAnchor<'a> {
    Symbol(&'a str),
    Lines(usize, usize),
    Whole,
}

fn parse_pack_selector(sel: &str) -> Option<(&str, PackAnchor<'_>)> {
    let t = sel.trim();
    if t.is_empty() {
        return None;
    }
    if let Some((p, sym)) = t.split_once('#') {
        let sym = sym.trim();
        if !p.trim().is_empty() && !sym.is_empty() {
            return Some((p.trim(), PackAnchor::Symbol(sym)));
        }
    }
    if let Some((p, range)) = t.rsplit_once(':') {
        if let Some((s, e)) = range.split_once('-') {
            if let (Ok(sn), Ok(en)) = (s.trim().parse::<usize>(), e.trim().parse::<usize>()) {
                if sn >= 1 && en >= sn && !p.trim().is_empty() {
                    return Some((p.trim(), PackAnchor::Lines(sn, en)));
                }
            }
        }
    }
    Some((t, PackAnchor::Whole))
}

pub fn op_status(svc: &BrokerService) -> Json {
    let capsules = svc.broker.capsules.status();
    let used = svc.store.used_ram_bytes();
    let wmode = crate::base::mode::current_write_mode(None);
    let mode = if svc.is_daemon { "daemon" } else { "inproc_degraded" };
    Json::obj(vec![
        ("version", Json::Str(crate::install::update::CURRENT_VERSION.to_string())),
        ("mode", Json::Str(mode.to_string())),
        (
            "build_flavor",
            Json::Str(crate::base::ext::policy().build_flavor().to_string()),
        ),
        ("write_enabled", Json::Bool(wmode.enabled)),
        (
            "write_mode_source",
            Json::Str(wmode.source.as_str().to_string()),
        ),
        ("cached_files", Json::Int(svc.store.cached_file_count() as i64)),
        ("used_ram_bytes", Json::Int(used as i64)),
        ("used_ram_mb", Json::Int((used >> 20) as i64)),
        ("max_ram_mb", Json::Int((svc.store.max_ram_bytes >> 20) as i64)),
        (
            "active_sessions",
            Json::Int(svc.store.active_session_count() as i64),
        ),
        (
            "staged_capsules",
            capsules.get("pending").cloned().unwrap_or(Json::Int(0)),
        ),
        ("capsules", capsules),
        ("memo_entries", Json::Int(svc.broker.memo_count() as i64)),
        (
            "allowed_roots",
            Json::Int(svc.allowlist.root_count() as i64),
        ),
        (
            "active_subprocs",
            Json::Int(svc.subproc_sem.active_count() as i64),
        ),
        ("peak_subprocs", Json::Int(svc.subproc_sem.peak_count() as i64)),
        ("search", svc.search_cache.metrics.status()),
        (
            "cache_hits",
            Json::Int(svc.store.cache_hits.load(Ordering::Relaxed) as i64),
        ),
        (
            "cache_misses",
            Json::Int(svc.store.cache_misses.load(Ordering::Relaxed) as i64),
        ),
        (
            "snapshot_path",
            Json::Str(svc.store.snapshot_path.to_string_lossy().into_owned()),
        ),
        ("snapshot_exists", Json::Bool(svc.store.snapshot_path.is_file())),
    ])
}

#[cfg(test)]
mod pack_cap_tests {
    use super::*;
    use crate::rpc::execute_request;
    use std::fs;

    fn pack_workspace(label: &str) -> (BrokerService, PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "ctx-pack-{label}-{}-{}", std::process::id(), crate::store::now_ms_u64()
        ));
        fs::create_dir_all(&dir).unwrap();
        let svc = BrokerService::new_ephemeral_inproc(dir.join("snap.bin"));
        let root = svc.allowlist.register_hint(&dir, true).unwrap();
        assert_eq!(root, fs::canonicalize(&dir).unwrap());
        let key = shared_repo_key(&root);
        (svc, root, key)
    }

    #[test]
    fn markdown_pack_tracks_source_lines_selected_content_and_render_mode() {
        let (svc, root, key) = pack_workspace("markdown");
        let path = root.join("план.md");
        let source = format!(
            "## Решения\nготово\n<!-- hidden -->\n{}\n## Дальше\nextra", "д".repeat(300)
        );
        fs::write(&path, &source).unwrap();
        svc.broker.packs.put_pack(
            &key, "scope", vec!["план.md#Решения".into()], None, "test",
        ).unwrap();
        let get = |cap, force, raw| materialize_pack_for_workspace(
            &svc, &root, "scope", Some("worker"), force, raw, cap,
        ).unwrap();
        let first = get(256, false, false);
        assert!(first.len() <= 256 && first.contains("0/1 section(s)"), "{first}");
        assert!(first.contains("[L1-L2]") && first.contains("2: готово"), "{first}");
        assert!(first.contains("next: план.md:4-4"), "{first}");
        assert_eq!(get(256, false, false), first);
        let full = get(4096, false, false);
        assert!(full.contains("1/1 section(s)") && full.contains("4: дд"), "{full}");
        assert!(!full.contains("hidden") && !full.contains("extra"));
        assert!(get(full.len(), false, false).starts_with("[UNCHANGED pack:"));
        assert_eq!(get(full.len(), true, false), full);
        assert_eq!(get(256, true, false), first);
        fs::write(&path, format!("{source} outside the selected section")).unwrap();
        assert!(get(8192, false, false).starts_with("[UNCHANGED pack:"));
        fs::write(&path, source.replace("готово", "изменено")).unwrap();
        assert!(get(4096, false, false).contains("изменено"));
        let raw = get(4096, false, true);
        assert!(raw.contains("<!-- hidden -->") && raw.contains(", raw]"), "{raw}");
        assert!(get(4096, false, true).starts_with("[UNCHANGED pack:"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_file_has_no_valid_line_range_but_is_a_complete_whole_file() {
        let (svc, root, key) = pack_workspace("empty");
        fs::write(root.join("empty.rs"), "").unwrap();
        for (name, selector) in [("range", "empty.rs:1-1"), ("whole", "empty.rs")] {
            svc.broker.packs.put_pack(&key, name, vec![selector.into()], None, "test").unwrap();
        }
        let get = |name, budget| materialize_pack_for_workspace(
            &svc, &root, name, Some("worker"), false, false, budget,
        ).unwrap();
        let missing = get("range", 512);
        assert!(missing.contains("[NOT FOUND] empty file") && missing.contains("0/1 section(s)"));
        assert!(!missing.contains("[L1-") && !missing.contains("next:"));
        assert_eq!(get("range", 512), missing);
        let small = get("whole", 64);
        assert!(small.len() <= 64 && !small.contains("empty.rs:1-0"), "{small}");
        let whole = get("whole", 512);
        assert!(whole.contains("1/1 section(s)") && whole.ends_with("=== empty.rs [empty file] ===\n"));
        assert!(!whole.contains("[L1-"));
        assert!(get("whole", 512).starts_with("[UNCHANGED pack:"));
        fs::write(root.join("empty.rs"), "first line").unwrap();
        assert!(get("range", 512).contains("first line"));
        assert!(get("whole", 512).contains("first line"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compact_pack_continuation_skips_hidden_prefix_and_stops_at_eof() {
        let (svc, root, key) = pack_workspace("continuation");
        fs::write(root.join("doc.md"), format!("<!-- hidden -->\n{}\nlast", "x".repeat(400))).unwrap();
        svc.broker.packs.put_pack(
            &key, "overshoot", vec!["doc.md:1-99".into()], None, "test",
        ).unwrap();
        let get = |budget| materialize_pack_for_workspace(
            &svc, &root, "overshoot", Some("worker"), false, false, budget,
        ).unwrap();
        let preview = get(200);
        assert!(preview.contains("next: doc.md:2-3") && !preview.contains("[L1-"), "{preview}");
        assert_eq!(get(200), preview);
        let full = get(1024);
        assert!(full.contains("partial: EOF at L3") && full.contains("0/1 section(s)"), "{full}");
        assert_eq!(get(1024), full);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pack_repeats_partial_ranges_whole_file_previews_and_selector_errors() {
        let (svc, root, key) = pack_workspace("partial");
        let numbered = (1..=205).map(|n| format!("line {n}")).collect::<Vec<_>>().join("\n");
        fs::write(root.join("long.rs"), numbered).unwrap();
        fs::write(root.join("short.rs"), "one\ntwo").unwrap();
        fs::write(root.join("notes.md"), "## Раздел\nfirst\n## Раздел\nsecond").unwrap();
        fs::write(root.join("private.rs"), "-----BEGIN PRIVATE KEY-----\nnever expose").unwrap();
        svc.broker.packs.put_pack(&key, "mixed", vec![
            "long.rs".into(), "long.rs:201-205".into(), "short.rs:2-10".into(),
            "short.rs:3-10".into(), "notes.md#Раздел".into(), "notes.md#missing".into(),
            "private.rs".into(),
        ], None, "test").unwrap();
        let get = |budget| materialize_pack_for_workspace(
            &svc, &root, "mixed", Some("worker"), false, false, budget,
        ).unwrap();
        let output = get(4096);
        assert_eq!(get(4096), output);
        for expected in [
            "1/7 section(s)", "next: long.rs:201-205", "line 205", "partial: EOF at L2",
            "range starts after EOF", "[AMBIGUOUS]", "notes.md#missing [NOT FOUND]",
            "[REFUSED: secret material]",
        ] {
            assert!(output.contains(expected), "{expected} missing from {output}");
        }
        assert!(!output.contains("first") && !output.contains("never expose"));
        let short = get(300);
        let last = short.lines().filter_map(|line| line.strip_prefix("line ")).last().unwrap();
        assert!(short.contains(&format!("next: long.rs:{}-205", last.parse::<usize>().unwrap() + 1)));
        for budget in [1, 48, 128, 256, 1000, output.len() - 1] {
            let text = get(budget);
            assert!(text.len() <= budget && !text.starts_with("[UNCHANGED"), "{text}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pack_summary_and_every_footer_fit_the_requested_budget() {
        let (svc, root, key) = pack_workspace("summary");
        fs::write(root.join("short.rs"), "one\ntwo\nthree").unwrap();
        let summary = "я".repeat(2048);
        svc.broker.packs.put_pack(
            &key, "long-note", vec!["short.rs:1-3".into()], Some(&summary), "test",
        ).unwrap();
        let get = |budget| materialize_pack_for_workspace(
            &svc, &root, "long-note", Some("worker"), false, false, budget,
        ).unwrap();
        let preview = get(256);
        assert!(preview.contains("summary omitted") && preview.contains("three"), "{preview}");
        assert_eq!(preview, get(256));
        let full = materialize_pack_for_workspace(
            &svc, &root, "long-note", None, false, false, 8192,
        ).unwrap();
        assert!(full.contains(&summary));
        for budget in [0, 1, 48, 96, 153, 700, 4096, full.len() - 1] {
            let text = get(budget);
            assert!(text.len() <= budget, "{} > {budget}", text.len());
            assert_eq!(text, get(budget));
        }
        assert_eq!(get(full.len()), full);
        assert!(get(8192).starts_with("[UNCHANGED pack:"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pack_get_and_agy_cli_outline_strictly_stay_within_budget() {
        let dir = std::env::temp_dir().join(format!(
            "ctx-pack-outline-cap-{}-{}",
            std::process::id(),
            crate::store::now_ms_u64()
        ));
        let deep = dir.join("src/module_alpha/subsystem_beta/component_gamma");
        fs::create_dir_all(&deep).unwrap();
        let mut selectors = Vec::new();
        for i in 0..16 {
            let fname = format!("long_component_handler_{i:02}.rs");
            let mut body = String::new();
            for j in 0..60 {
                body.push_str(&format!(
                    "pub fn handle_event_{i:02}_{j:02}(val: u64) -> u64 {{ val.wrapping_add({j}) }}\n"
                ));
            }
            fs::write(deep.join(&fname), &body).unwrap();
            selectors.push(format!(
                "src/module_alpha/subsystem_beta/component_gamma/{fname}:1-60"
            ));
        }

        let svc = BrokerService::new_ephemeral_inproc(dir.join("snap.bin"));
        let ws = svc.allowlist.register_hint(&dir, true).unwrap();
        let ws_key = crate::store::paths::shared_repo_key(&ws);
        svc.broker
            .packs
            .put_pack(&ws_key, "big-pack", selectors, Some("Big pack".into()), "test")
            .unwrap();

        let rendered = materialize_pack_for_workspace(
            &svc,
            &ws,
            "big-pack",
            Some("agy:test-pack"),
            false,
            false,
            AGY_CLI_DEFAULT_MAX_BYTES,
        )
        .unwrap();
        assert!(
            rendered.len() <= AGY_CLI_DEFAULT_MAX_BYTES,
            "pack_get exceeded budget: {} > {}",
            rendered.len(),
            AGY_CLI_DEFAULT_MAX_BYTES
        );
        assert_eq!(
            rendered.matches("truncated at max_bytes").count(),
            1,
            "duplicate truncation note in:\n{rendered}"
        );

        let tok = svc
            .broker
            .capsules
            .issue_cli_lease("agy:outline-worker".into(), ws.clone())
            .unwrap();
        let outline_req = Json::obj(vec![
            ("op", Json::Str("outline".into())),
            ("cwd", Json::Str(ws.to_string_lossy().into_owned())),
            ("paths", Json::Arr(vec![Json::Str("src".into())])),
            ("cli_token", Json::Str(tok)),
        ]);
        let outline_res = execute_request(&svc, &outline_req);
        assert_eq!(outline_res.get_bool("ok"), Some(true), "{outline_res:?}");
        let outline_txt = outline_res.get_str("text").unwrap();
        assert!(
            outline_txt.len() <= AGY_CLI_DEFAULT_MAX_BYTES + 128,
            "agy cli outline exceeded budget: {}",
            outline_txt.len()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn memo_changes_enforces_limit_tail_selection_since_seq_and_strict_max_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "ctx-memo-changes-cap-{}-{}",
            std::process::id(),
            crate::store::now_ms_u64()
        ));
        fs::create_dir_all(&dir).unwrap();
        let svc = BrokerService::new_ephemeral_inproc(dir.join("snap.bin"));
        let ws = svc.allowlist.register_hint(&dir, true).unwrap();
        let ws_key = crate::store::paths::shared_repo_key(&ws);

        for i in 1..=50u64 {
            svc.broker.changes.record_change(
                &ws_key,
                &format!("src/subsystem_alpha/component_beta/handler_module_{i:03}.rs"),
                vec![
                    format!("@handle_request_entry_{i:03}"),
                    format!("@validate_payload_frame_{i:03}"),
                    format!("@commit_state_transition_{i:03}"),
                ],
                "agy:worker-changes-test-0123456789abcdef",
                1_700_000_000_000 + i,
            );
        }

        // 1. Default limit (30) returns newest tail (21..=50) with omitted_older=20.
        let def_res = op_memo_full(
            &svc,
            "changes",
            "0",
            "",
            None,
            None,
            None,
            &[],
            false,
            false,
            65_536,
            None,
            Some(&ws),
        )
        .unwrap();
        let def_doc = def_res.get("changes").unwrap();
        let def_evs = def_doc.get("events").and_then(Json::as_arr).unwrap();
        assert_eq!(def_doc.get_i64("head_seq"), Some(50));
        assert_eq!(def_evs.len(), 30);
        assert_eq!(def_evs.first().and_then(|e| e.get_i64("seq")), Some(21));
        assert_eq!(def_evs.last().and_then(|e| e.get_i64("seq")), Some(50));
        assert_eq!(def_doc.get_i64("omitted_older"), Some(20));

        // 2. When all events after since_seq fit within limit & max_bytes, omitted_older is absent.
        let since_res = op_memo_full(
            &svc,
            "changes",
            "40",
            "",
            None,
            None,
            None,
            &[],
            false,
            false,
            65_536,
            None,
            Some(&ws),
        )
        .unwrap();
        let since_doc = since_res.get("changes").unwrap();
        let since_evs = since_doc.get("events").and_then(Json::as_arr).unwrap();
        assert_eq!(since_evs.len(), 10);
        assert_eq!(since_evs.first().and_then(|e| e.get_i64("seq")), Some(41));
        assert!(since_doc.get("omitted_older").is_none());

        // 3. Explicit limit=5 with since_seq=30 takes tail (46..=50), omitted_older=15.
        let lim_res = op_memo_full(
            &svc,
            "changes",
            "30",
            "",
            None,
            None,
            None,
            &[],
            false,
            false,
            65_536,
            Some(5),
            Some(&ws),
        )
        .unwrap();
        let lim_doc = lim_res.get("changes").unwrap();
        let lim_evs = lim_doc.get("events").and_then(Json::as_arr).unwrap();
        assert_eq!(lim_evs.len(), 5);
        assert_eq!(lim_evs.first().and_then(|e| e.get_i64("seq")), Some(46));
        assert_eq!(lim_doc.get_i64("omitted_older"), Some(15));

        // 4. limit=0 clamps to 1 (newest event seq=50, omitted_older=49).
        let zero_res = op_memo_full(
            &svc,
            "changes",
            "0",
            "",
            None,
            None,
            None,
            &[],
            false,
            false,
            65_536,
            Some(0),
            Some(&ws),
        )
        .unwrap();
        let zero_doc = zero_res.get("changes").unwrap();
        let zero_evs = zero_doc.get("events").and_then(Json::as_arr).unwrap();
        assert_eq!(zero_evs.len(), 1);
        assert_eq!(zero_evs[0].get_i64("seq"), Some(50));
        assert_eq!(zero_doc.get_i64("omitted_older"), Some(49));

        // 5. Strict max_bytes cap (AGY CLI 9200B & tight 2000B & ultra-tight 256B) produces valid JSON <= cap.
        for cap in [AGY_CLI_DEFAULT_MAX_BYTES, AGY_MCP_DEFAULT_MAX_BYTES, 2_000, 256] {
            let capped = op_memo_full(
                &svc,
                "changes",
                "0",
                "",
                None,
                None,
                None,
                &[],
                false,
                false,
                cap,
                Some(200),
                Some(&ws),
            )
            .unwrap();
            let doc = capped.get("changes").unwrap();
            let raw = doc.to_json_string();
            assert!(
                raw.len() <= cap,
                "changes JSON exceeded cap={cap}: len={}",
                raw.len()
            );
            let parsed = crate::base::json::parse(&raw).expect("valid JSON");
            let evs = parsed.get("events").and_then(Json::as_arr).unwrap();
            let omitted = parsed.get_i64("omitted_older").unwrap_or(0) as usize;
            assert_eq!(evs.len() + omitted, 50, "cap={cap}");
            if let Some(last) = evs.last() {
                assert_eq!(last.get_i64("seq"), Some(50), "must retain newest tail");
            }
            if cap == 256 {
                assert!(evs.is_empty() && omitted == 50, "cap=256: {raw}");
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
