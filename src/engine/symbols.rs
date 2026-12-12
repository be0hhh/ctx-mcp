use super::compact::{compact_lines_for_ext, is_doc_or_config_ext};
use super::{is_safe_shorthand_candidate, DEFAULT_READ_MAX_BYTES};
use crate::base::security::is_sensitive_path;
use crate::base::simd::{decimal_digits, line_hash3, push_usize};
use crate::parser::{SymbolKind, SymbolSpan, MAX_MARKDOWN_HEADING_BYTES};
use crate::rpc::BrokerService;
use crate::store::{is_multimodal_or_binary_ext, resolve_input_path, RamStore};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const COMPACT_SYMBOL_MAX_LINES: usize = 48;

#[derive(Clone, Copy)]
enum KindFilter {
    Exact(SymbolKind),
    Callable,
}

impl KindFilter {
    fn matches(self, kind: SymbolKind) -> bool {
        match self {
            Self::Exact(k) => kind == k,
            Self::Callable => matches!(
                kind,
                SymbolKind::Fn
                    | SymbolKind::Func
                    | SymbolKind::Function
                    | SymbolKind::Def
                    | SymbolKind::AsyncDef
            ),
        }
    }
}

fn parse_kind_filter<'a>(raw: &'a str, symbols: &[SymbolSpan]) -> (Option<KindFilter>, &'a str) {
    let t = raw.trim();
    if symbols.first().is_some_and(|s| is_markdown_heading(s.kind)) {
        return (None, t);
    }
    if let Some((prefix, rest)) = t.split_once(':') {
        if !rest.starts_with(':') && !rest.trim().is_empty() {
            let filter = match prefix.trim().to_ascii_lowercase().as_str() {
                "struct" => Some(KindFilter::Exact(SymbolKind::Struct)),
                "class" => Some(KindFilter::Exact(SymbolKind::Class)),
                "enum" => Some(KindFilter::Exact(SymbolKind::Enum)),
                "trait" => Some(KindFilter::Exact(SymbolKind::Trait)),
                "interface" => Some(KindFilter::Exact(SymbolKind::Interface)),
                "record" => Some(KindFilter::Exact(SymbolKind::Record)),
                "type" => Some(KindFilter::Exact(SymbolKind::Type)),
                "impl" => Some(KindFilter::Exact(SymbolKind::Impl)),
                "mod" => Some(KindFilter::Exact(SymbolKind::Mod)),
                "macro" => Some(KindFilter::Exact(SymbolKind::Macro)),
                "fn" | "func" | "function" | "def" => Some(KindFilter::Callable),
                _ => None,
            };
            if filter.is_some() {
                return (filter, rest.trim());
            }
        }
    }
    (None, t)
}

fn is_primary_type_kind(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Struct
            | SymbolKind::Enum
            | SymbolKind::Trait
            | SymbolKind::Type
            | SymbolKind::Class
            | SymbolKind::Interface
            | SymbolKind::Record
    )
}

pub(crate) fn split_last_qual(query: &str) -> (Option<&str>, &str) {
    let (owner, member) = match (query.rsplit_once("::"), query.rsplit_once('.')) {
        (Some(colon), Some(dot)) if dot.0.len() > colon.0.len() => dot,
        (Some(colon), _) => colon,
        (None, Some(dot)) => dot,
        (None, None) => return (None, query),
    };
    (Some(owner), member)
}

fn split_owner_member(query: &str) -> Option<(&str, &str)> {
    let (owner, member) = split_last_qual(query);
    let owner = owner?.rsplit("::").next()?.trim();
    let member = member.trim();
    (!owner.is_empty() && !member.is_empty()).then_some((owner, member))
}

// Structured paths already include their table and array indices. Treating a
// leaf as a method loses the index and rescans the entire outline per sibling.
pub(crate) fn is_config_path(kind: SymbolKind) -> bool {
    matches!(kind, SymbolKind::Table | SymbolKind::Key)
}

pub(crate) fn exact_config_path(sym: &SymbolSpan, query: &str) -> bool {
    is_config_path(sym.kind) && sym.name.as_ref() == query
}

pub(crate) fn enclosing_owner<'a>(symbols: &'a [SymbolSpan], sym: &SymbolSpan) -> Option<&'a SymbolSpan> {
    #[cfg(any(test, debug_assertions))]
    assert!(!is_config_path(sym.kind));
    symbols
        .iter()
        .filter(|c| {
            matches!(
                c.kind,
                SymbolKind::Impl
                    | SymbolKind::Struct
                    | SymbolKind::Class
                    | SymbolKind::Trait
                    | SymbolKind::Interface
            ) && c.start_line < sym.start_line
                && c.end_line >= sym.end_line
        })
        .min_by_key(|c| c.end_line.saturating_sub(c.start_line))
}

fn symbol_matches_in_file(
    symbols: &[SymbolSpan],
    sym: &SymbolSpan,
    query: &str,
    kind_filter: Option<KindFilter>,
) -> bool {
    if let Some(kf) = kind_filter {
        if !kf.matches(sym.kind) {
            return false;
        }
    }
    let direct = symbol_matches_selector(sym, query);
    if direct || is_markdown_heading(sym.kind) || is_config_path(sym.kind) {
        return direct;
    }
    if let Some((owner, member)) = split_owner_member(query) {
        if symbol_matches_query(&sym.name, member)
            && enclosing_owner(symbols, sym).is_some_and(|enc| symbol_matches_query(&enc.name, owner))
        {
            return true;
        }
    }
    false
}

fn ext_lower_buf<'a>(path: &Path, buf: &'a mut [u8; 16]) -> &'a str {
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

fn strip_query_suffix<'a>(name: &'a str, query: &str, ci: bool) -> Option<&'a str> {
    if !ci {
        return name.strip_suffix(query);
    }
    let (prefix, suffix) = name.split_at_checked(name.len().checked_sub(query.len())?)?;
    suffix.eq_ignore_ascii_case(query).then_some(prefix)
}

pub(crate) fn has_qual_suffix(name: &str, query: &str, ci: bool) -> bool {
    strip_query_suffix(name, query, ci)
        .is_some_and(|prefix| prefix.ends_with("::") || prefix.ends_with('.'))
}

pub(super) fn symbol_matches_query(sym_name: &str, query: &str) -> bool {
    sym_name.eq_ignore_ascii_case(query)
        || has_qual_suffix(sym_name, query, true)
        || sym_name
            .strip_suffix(']')
            .and_then(|name| strip_query_suffix(name, query, true))
            .is_some_and(|prefix| prefix.ends_with('['))
}

pub(crate) fn is_markdown_heading(kind: SymbolKind) -> bool {
    matches!(kind, SymbolKind::H1 | SymbolKind::H2 | SymbolKind::H3 | SymbolKind::H4)
}

pub(crate) fn symbol_matches_selector(sym: &SymbolSpan, query: &str) -> bool {
    if is_markdown_heading(sym.kind) {
        query.len() <= MAX_MARKDOWN_HEADING_BYTES && sym.name.as_ref() == query
    } else {
        symbol_matches_query(&sym.name, query)
    }
}

pub(crate) fn heading_ambiguity(symbols: &[SymbolSpan], query: &str) -> Option<String> {
    // The Markdown parser emits only H1–H4. Keep code overloads and impls intact.
    if !is_markdown_heading(symbols.first()?.kind) {
        return None;
    }
    let mut hits = symbols.iter().filter(|s| symbol_matches_selector(s, query));
    let (first, second) = (hits.next()?, hits.next()?);
    let more = if hits.next().is_some() { ", …" } else { "" };
    Some(format!(
        "[AMBIGUOUS] Markdown headings at L{}-L{}, L{}-L{}{}. Select a line range with ctx_read.",
        first.start_line, first.end_line, second.start_line, second.end_line, more
    ))
}

enum AutoOutlineOutcome {
    NotFound,
    Appended,
    Truncated,
}

fn try_auto_outline_file(
    svc: &BrokerService,
    raw_path: &str,
    cwd: Option<&Path>,
    out: &mut String,
    limit: usize,
    cap_note: &str,
) -> AutoOutlineOutcome {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return AutoOutlineOutcome::NotFound;
    }
    let mut resolved = resolve_input_path(trimmed, cwd);
    if !resolved.exists()
        && is_safe_shorthand_candidate(trimmed)
        && !is_sensitive_path(&resolved)
    {
        if let Some(ws_hint) = cwd.and_then(|c| svc.allowlist.register_hint(c, false)) {
            let found = svc.store.find_workspace_paths(trimmed, &ws_hint, 2);
            if found.len() == 1 {
                if let Some(first) = found.into_iter().next() {
                    resolved = first;
                }
            }
        }
    }
    if resolved.is_file() && !is_sensitive_path(&resolved) {
        if let Ok((canon, ws_root)) = svc.allowlist.admit_file(&resolved, cwd) {
            if !is_multimodal_or_binary_ext(&canon) {
                if let Ok(entry) = svc.store.get_outline_entry(&canon, Some(&ws_root)) {
                    let outline = RamStore::format_outline_compact(&entry, 24);
                    let section = format!(
                        "=== {} (outline; no #Symbol) ===\n{}\nHint: pass \"{}#Sym1\" \"{}#Sym2\" in one call to read exact symbol bodies.\n\n",
                        entry.rel_path, outline, entry.rel_path, entry.rel_path
                    );
                    if out.len() + section.len() <= limit {
                        out.push_str(&section);
                        return AutoOutlineOutcome::Appended;
                    }
                    let remain = limit.saturating_sub(out.len());
                    let mut end = remain.min(section.len());
                    while end > 0 && !section.is_char_boundary(end) {
                        end -= 1;
                    }
                    out.push_str(&section[..end]);
                    out.push_str(cap_note);
                    return AutoOutlineOutcome::Truncated;
                }
            }
        }
    }
    AutoOutlineOutcome::NotFound
}

#[allow(dead_code)]
pub fn op_symbols(
    svc: &BrokerService,
    requests: &[String],
    max_bytes: usize,
    compact: bool,
    session_key: Option<&str>,
    cwd: Option<&Path>,
    hashes: bool,
) -> Result<String, String> {
    op_symbols_with_options(svc, requests, max_bytes, compact, session_key, cwd, hashes, false)
}

pub fn op_symbols_with_options(
    svc: &BrokerService,
    requests: &[String],
    max_bytes: usize,
    compact: bool,
    session_key: Option<&str>,
    cwd: Option<&Path>,
    hashes: bool,
    raw: bool,
) -> Result<String, String> {
    if requests.is_empty() {
        return Err("provide at least one `path#SymbolName` request".to_string());
    }
    let budget = max_bytes.clamp(1024, DEFAULT_READ_MAX_BYTES);
    let cap_note = "... [truncated at max_bytes]\n";
    let limit = budget - cap_note.len();
    let mut out = String::new();
    let mut any_ok = false;
    let mut outlined_misses = HashSet::new();
    let mut miss_outlines = String::new();

    for req in requests {
        if out.len() >= limit {
            if out.len() == limit {
                out.push_str(cap_note);
            }
            break;
        }
        let auto_outline_target = match req.split_once('#') {
            None => Some(req.as_str()),
            Some((raw_path, sym_query))
                if sym_query.trim().is_empty() || sym_query.trim() == "*" =>
            {
                Some(raw_path)
            }
            Some(_) => None,
        };
        if let Some(target_path) = auto_outline_target {
            match try_auto_outline_file(svc, target_path, cwd, &mut out, limit, cap_note) {
                AutoOutlineOutcome::Appended => {
                    any_ok = true;
                }
                AutoOutlineOutcome::Truncated => {
                    return Ok(out);
                }
                AutoOutlineOutcome::NotFound => {
                    out.push_str(&format!(
                        "=== {} [ERROR: expected format path#SymbolName] ===\n",
                        req
                    ));
                }
            }
            continue;
        }
        let Some((raw_path, sym_query)) = req.split_once('#') else {
            continue;
        };
        let mut resolved = resolve_input_path(raw_path, cwd);
        if !resolved.exists()
            && is_safe_shorthand_candidate(raw_path)
            && !is_sensitive_path(&resolved)
        {
            if let Some(ws_hint) = cwd.and_then(|c| svc.allowlist.register_hint(c, false)) {
                let found = svc.store.find_workspace_paths(raw_path, &ws_hint, 6);
                if found.len() == 1 {
                    if let Some(first) = found.into_iter().next() {
                        resolved = first;
                    }
                } else if found.len() > 1 {
                    let mut matched_cand: Option<PathBuf> = None;
                    for cand in &found {
                        if let Ok((cf, wr)) = svc.allowlist.admit_file(cand, cwd) {
                            if let Ok(entry) = svc.store.get_outline_entry(&cf, Some(&wr)) {
                                let (kind_filter, query) = parse_kind_filter(sym_query, &entry.symbols);
                                let has_sym = entry.symbols.iter().any(|s| {
                                    symbol_matches_in_file(&entry.symbols, s, query, kind_filter)
                                });
                                if has_sym {
                                    let is_impl = cf
                                        .extension()
                                        .and_then(|e| e.to_str())
                                        .is_some_and(|e| matches!(e, "cpp" | "cc" | "cxx" | "c"));
                                    if matched_cand.is_none() || is_impl {
                                        matched_cand = Some(cand.clone());
                                        if is_impl {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(chosen) = matched_cand.or_else(|| found.into_iter().next()) {
                        resolved = chosen;
                    }
                }
            }
        }
        let (canon, ws_root) = match svc.allowlist.admit_file(&resolved, cwd) {
            Ok(pair) => pair,
            Err(msg) => {
                out.push_str(&format!("=== {} [{}] ===\n", raw_path, msg));
                continue;
            }
        };

        match svc.store.get_full_entry(&canon, Some(&ws_root)) {
            Ok(entry) => {
                any_ok = true;
                let mut ext_buf = [0u8; 16];
                let ext = ext_lower_buf(&canon, &mut ext_buf);
                let compact_doc = !hashes && !raw && is_doc_or_config_ext(ext);
                let (kind_filter, query) = parse_kind_filter(sym_query, &entry.symbols);
                if let Some(reason) = heading_ambiguity(&entry.symbols, query) {
                    out.push_str(&format!("=== {}#{query} {reason} ===\n", entry.rel_path));
                    continue;
                }
                // A fully named config path takes precedence over suffix and
                // case-insensitive shortcuts. Keep repeated exact tables.
                let mut raw_matches = Vec::new();
                let mut exact_config = false;
                for sym in entry.symbols.iter() {
                    if !symbol_matches_in_file(&entry.symbols, sym, query, kind_filter) { continue; }
                    if exact_config_path(sym, query) {
                        if !exact_config {
                            raw_matches.clear();
                            exact_config = true;
                        }
                    } else if exact_config {
                        continue;
                    }
                    raw_matches.push(sym);
                }

                if raw_matches.is_empty() {
                    out.push_str(&format!(
                        "=== {}#{} [NOT FOUND] ===\n", entry.rel_path, sym_query.trim()
                    ));
                    // Keep the response budget available for requested bodies and miss identities.
                    if miss_outlines.len() <= limit && outlined_misses.insert(canon) {
                        miss_outlines.push_str("Available: ");
                        miss_outlines.push_str(&RamStore::format_outline_compact(&entry, 15));
                        miss_outlines.push_str("\n\n");
                    }
                    continue;
                }

                // When an unqualified query matches BOTH a type definition (`struct`/`enum`/`trait`)
                // and Rust `impl` block(s) of the same name, emit the type definition only and list
                // the `impl` blocks in a compact 1-line summary (fetch via `#impl:Type` / `#Type::method`).
                let split_impls = kind_filter.is_none()
                    && raw_matches.iter().any(|s| is_primary_type_kind(s.kind))
                    && raw_matches.iter().any(|s| s.kind == SymbolKind::Impl);
                let (matches, omitted_impls): (Vec<&SymbolSpan>, Vec<&SymbolSpan>) = if split_impls {
                    raw_matches
                        .into_iter()
                        .partition(|s| s.kind != SymbolKind::Impl)
                } else {
                    (raw_matches, Vec::new())
                };

                let total_lines = entry.line_count as usize;
                let mut spans_to_record = Vec::new();
                let mut clipped = false;

                for sym in matches {
                    let s = (sym.start_line as usize).max(1);
                    let end = (sym.end_line as usize).min(total_lines);
                    let requested_end = if compact {
                        end.min(s.saturating_add(COMPACT_SYMBOL_MAX_LINES - 1))
                    } else {
                        end
                    };
                    let header = |last: usize| {
                        let continuation = if last < end {
                            format!("; continue with {}:{}-{}", entry.rel_path, last + 1, end)
                        } else {
                            String::new()
                        };
                        format!(
                            "=== {}#{} ({} [L{}-L{}]{}) ===\n",
                            entry.rel_path,
                            sym.name,
                            sym.kind.as_str(),
                            s,
                            last,
                            continuation
                        )
                    };
                    let header_reserve = if end > s {
                        header(end - 1).len()
                    } else {
                        header(end).len()
                    };
                    let mut body =
                        String::with_capacity((requested_end.saturating_sub(s) + 1) * 48);
                    let mut actual_end = None;
                    let prefix_extra = if hashes { 6 } else { 2 };
                    if compact_doc {
                        let raw_rows: Vec<(usize, &str)> = (s..=requested_end)
                            .map(|ln| (ln, entry.line_slice(ln as u32)))
                            .collect();
                        let compacted = compact_lines_for_ext(ext, &raw_rows, false);
                        let mut overflowed = false;
                        for (ln, line) in &compacted {
                            let row_len = decimal_digits(*ln) + 2 + line.len() + 1;
                            if out.len() + header_reserve + body.len() + row_len + 1 > limit {
                                overflowed = true;
                                break;
                            }
                            push_usize(&mut body, *ln);
                            body.push_str(": ");
                            body.push_str(line);
                            body.push('\n');
                            actual_end = Some(*ln);
                        }
                        if !overflowed {
                            actual_end = Some(requested_end);
                        }
                    } else {
                        for ln in s..=requested_end {
                            let line = entry.line_slice(ln as u32);
                            let row_len = decimal_digits(ln) + prefix_extra + line.len() + 1;
                            if out.len() + header_reserve + body.len() + row_len + 1 > limit {
                                break;
                            }
                            push_usize(&mut body, ln);
                            if hashes {
                                let h3 = line_hash3(line);
                                body.push(':');
                                body.push(h3[0] as char);
                                body.push(h3[1] as char);
                                body.push(h3[2] as char);
                                body.push_str("| ");
                            } else {
                                body.push_str(": ");
                            }
                            body.push_str(line);
                            body.push('\n');
                            actual_end = Some(ln);
                        }
                    }
                    if let Some(last) = actual_end {
                        out.push_str(&header(last));
                        out.push_str(&body);
                        out.push('\n');
                        if !compact_doc {
                            spans_to_record.push((s, last));
                        }
                    }
                    if actual_end != Some(requested_end) {
                        out.push_str(cap_note);
                        clipped = true;
                        break;
                    }
                }

                if !clipped && !omitted_impls.is_empty() {
                    let mut parts: Vec<String> = Vec::with_capacity(omitted_impls.len());
                    for imp in &omitted_impls {
                        let fn_cnt = entry
                            .symbols
                            .iter()
                            .filter(|m| {
                                m.start_line > imp.start_line
                                    && m.end_line <= imp.end_line
                                    && KindFilter::Callable.matches(m.kind)
                            })
                            .count();
                        if fn_cnt > 0 {
                            parts.push(format!("L{}-L{} ({} fns)", imp.start_line, imp.end_line, fn_cnt));
                        } else {
                            parts.push(format!("L{}-L{}", imp.start_line, imp.end_line));
                        }
                    }
                    let summary = format!(
                        "[impl blocks for {}: {}; fetch via {}#impl:{} or {}#{}::<method>]\n\n",
                        query,
                        parts.join(", "),
                        entry.rel_path,
                        query,
                        entry.rel_path,
                        query
                    );
                    if out.len() + summary.len() <= limit {
                        out.push_str(&summary);
                    }
                }

                if let Some(sk) = session_key {
                    for (s, e) in spans_to_record {
                        svc.store.record_read(sk, &canon, Some(&ws_root), s, e);
                    }
                }
                if clipped {
                    return Ok(out);
                }
            }
            Err(err) => {
                out.push_str(&format!("=== {} [ERROR: {}] ===\n", raw_path, err));
            }
        }
        if out.len() >= budget {
            break;
        }
    }
    if out.len() <= limit {
        out.push_str(&miss_outlines);
    }
    if out.len() > limit {
        let mut end = limit;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push_str(cap_note);
    }
    if !any_ok {
        return Err(out.trim().to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn exact_configuration_paths_take_priority_over_shortcuts() {
        let ws = std::env::temp_dir().join(format!(
            "ctx-config-path-{}-{}", std::process::id(), crate::store::now_ms_u64()
        ));
        fs::create_dir(&ws).unwrap();
        fs::write(ws.join("Cargo.toml"), concat!(
            "[workspace.dependencies]\nserde = '1'\n",
            "[Dependencies]\nserde = '3'\n",
            "[dependencies]\nserde = '2'\n",
            "[workspace.alias]\nshort = 'fallback'\n",
        )).unwrap();
        let svc = BrokerService::new_ephemeral_inproc(ws.join("snapshot"));
        svc.allowlist.register_hint(&ws, true).unwrap();
        for (query, expected) in [
            ("dependencies", "serde = '2'"),
            ("dependencies.serde", "serde = '2'"),
            ("alias.short", "short = 'fallback'"),
        ] {
            let targets = [format!("Cargo.toml#{query}")];
            for body in [
                op_symbols(&svc, &targets, 4096, false, None, Some(&ws), false).unwrap(),
                crate::edit::op_impact_with_git(&svc, &targets, 1, false, 4096, Some(&ws), false).unwrap(),
            ] {
                assert!(body.contains(expected), "{query}: {body}");
                assert!(!body.contains("serde = '1'") && !body.contains("serde = '3'"), "{query}: {body}");
            }
        }
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn dense_lockfile_selects_one_indexed_key_without_owner_scans() {
        use crate::edit::op_impact_with_git;
        use std::fmt::Write;

        let ws = std::env::temp_dir().join(format!(
            "ctx-lockfile-{}-{}", std::process::id(), crate::store::now_ms_u64()
        ));
        fs::create_dir(&ws).unwrap();
        let mut lock = String::new();
        for i in 0..20_000 {
            writeln!(lock, "[[package]]\nname = 'p{i}'").unwrap();
        }
        fs::write(ws.join("Cargo.lock"), lock).unwrap();
        let svc = BrokerService::new_ephemeral_inproc(ws.join("snapshot"));
        svc.allowlist.register_hint(&ws, true).unwrap();
        let symbols = |selector: &str| {
            op_symbols(&svc, &[selector.into()], 4096, false, None, Some(&ws), false).unwrap()
        };
        let impact = |selector: &str| {
            op_impact_with_git(&svc, &[selector.into()], 1, false, 4096, Some(&ws), false)
        };

        // Both paths must skip enclosing_owner for all 80,000 data spans.
        let selected = "Cargo.lock#package[19999].name";
        for body in [symbols(selected), impact(selected).unwrap()] {
            assert!(body.contains(selected) && body.contains("name = 'p19999'"), "{body}");
            assert_eq!(body.matches("name = 'p").count(), 1, "{body}");
            assert!(!body.contains("[[package]]"), "{body}");
        }
        // An absent index must not fall back to the first package.name.
        let missing = "Cargo.lock#package[20000].name";
        assert!(symbols(missing).contains("[NOT FOUND]"));
        assert!(impact(missing).unwrap_err().contains("[NOT FOUND]"));
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn query_suffix_checks_utf8_boundaries_and_keeps_qualified_and_array_names() {
        assert!(!symbol_matches_query("Приёмка", "x"));
        assert!(!symbol_matches_query("поля[ключ]", "x"));
        assert!(!symbol_matches_query("контекст", "текст"));
        assert!(symbol_matches_query("Модуль::Тип::Read", "Тип::read"));
        assert!(symbol_matches_query("данные.Цена", "Цена"));
        assert!(symbol_matches_query("данные[ПолеABC]", "Полеabc"));
        assert!(!symbol_matches_query("данные[ПолеABC]", "abc"));
        assert_eq!(split_last_qual("Модуль::Тип.Read"), (Some("Модуль::Тип"), "Read"));
        assert_eq!(split_last_qual("Модуль.Тип::Read"), (Some("Модуль.Тип"), "Read"));
    }

    #[test]
    fn long_markdown_plan_selects_headings_and_reports_duplicate_ranges() {
        let ws = std::env::temp_dir().join(format!(
            "ctx-plan-{}-{}", std::process::id(), crate::store::now_ms_u64()
        ));
        fs::create_dir_all(ws.join("планы")).unwrap();
        let mut plan = String::from(concat!(
            "# Большой план\n## Решения\nвыбор\n### Контракты\nусловия\n",
            "#### W3 — CTX\nкод\n````markdown\n## Приёмка\n```\n````\n",
            "## Повтор\nпервая версия\n## Повтор\nвторая версия\n## Шаги\n",
        ));
        plan.push_str(&"операция\n".repeat(300));
        plan.push_str("## Приёмка\nготово\n");
        fs::write(ws.join("планы/plan.md"), plan).unwrap();
        let svc = BrokerService::new_ephemeral_inproc(ws.join("snapshot"));
        svc.allowlist.register_hint(&ws, true).unwrap();
        let section = |heading: &str| {
            op_symbols(&svc, &[format!("планы/plan.md#{heading}")], 4096, true, None, Some(&ws), false)
                .unwrap()
        };
        for (heading, expected) in [
            ("Большой план", "1: # Большой план"),
            ("Решения", "3: выбор"),
            ("Контракты", "5: условия"),
            ("W3 — CTX", "9: ## Приёмка"),
        ] {
            let body = section(heading);
            assert!(body.contains(expected), "{body}");
        }
        let last = section("Приёмка");
        assert!(last.contains("317: ## Приёмка") && last.contains("318: готово"), "{last}");
        assert!(!last.contains("операция"));
        let duplicate = section("Повтор");
        assert!(duplicate.contains("[AMBIGUOUS]") && duplicate.contains("L12-L13, L14-L15"), "{duplicate}");
        assert!(!duplicate.contains("версия"));
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn markdown_selects_full_headings_without_code_or_array_suffix_matching() {
        let ws = std::env::temp_dir().join(format!(
            "ctx-heading-{}-{}", std::process::id(), crate::store::now_ms_u64()
        ));
        fs::create_dir(&ws).unwrap();
        let prefix = "Проектирование и проверка точного сопоставления заголовков";
        assert!(prefix.len() > 80);
        let plan = format!(
            "## {prefix} А\nпервая\n## {prefix} Б\nвторая\n\
             ## A.Done\nточка\n## B::Done\nобласть\n## list[Done]\nмассив\n\
             ## Done\nитог\n## impl:  Решения\nбуквально\n"
        );
        fs::write(ws.join("plan.md"), plan).unwrap();
        let svc = BrokerService::new_ephemeral_inproc(ws.join("snapshot"));
        svc.allowlist.register_hint(&ws, true).unwrap();
        let section = |heading: &str| {
            op_symbols(&svc, &[format!("plan.md#{heading}")], 4096, false, None, Some(&ws), false)
                .unwrap()
        };
        let long = section(&format!("{prefix} Б"));
        assert!(long.contains("4: вторая") && !long.contains("первая"), "{long}");
        let done = section("Done");
        assert!(done.contains("12: итог") && !done.contains("точка"), "{done}");
        assert!(section("done").contains("[NOT FOUND]"));
        assert!(section("A.Done").contains("6: точка"));
        assert!(section("impl:  Решения").contains("14: буквально"));
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn same_named_code_overloads_still_return_both_bodies() {
        let ws = std::env::temp_dir().join(format!(
            "ctx-overloads-{}-{}", std::process::id(), crate::store::now_ms_u64()
        ));
        fs::create_dir(&ws).unwrap();
        fs::write(ws.join("load.cpp"), "int load(int a) { return 1; }\nint load(long b) { return 2; }\n").unwrap();
        let svc = BrokerService::new_ephemeral_inproc(ws.join("snapshot"));
        svc.allowlist.register_hint(&ws, true).unwrap();
        let body = op_symbols(&svc, &["load.cpp#load".into()], 4096, false, None, Some(&ws), false).unwrap();
        assert!(body.contains("return 1;") && body.contains("return 2;"), "{body}");
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn op_symbols_hashes_formats_line_anchors_and_preserves_plain_output() {
        let workspace = std::env::temp_dir().join(format!(
            "ctx-sym-hashes-{}-{}",
            std::process::id(),
            crate::store::now_ms_u64()
        ));
        fs::create_dir(&workspace).unwrap();
        fs::write(
            workspace.join("math.rs"),
            "fn compute(x: i32) -> i32 {\n    x + 1\n}\n",
        )
        .unwrap();
        let svc = BrokerService::new_ephemeral_inproc(workspace.join("snapshot"));
        svc.allowlist.register_hint(&workspace, true).unwrap();

        let plain = op_symbols(
            &svc,
            &["math.rs#compute".into()],
            4096,
            false,
            None,
            Some(&workspace),
            false,
        )
        .unwrap();
        assert!(plain.contains("1: fn compute(x: i32) -> i32 {\n2:     x + 1\n3: }\n"));

        let hashed = op_symbols(
            &svc,
            &["math.rs#compute".into()],
            4096,
            false,
            None,
            Some(&workspace),
            true,
        )
        .unwrap();
        let h1 = line_hash3("fn compute(x: i32) -> i32 {");
        let h2 = line_hash3("    x + 1");
        let h3 = line_hash3("}");
        let expected = format!(
            "1:{}| fn compute(x: i32) -> i32 {{\n2:{}|     x + 1\n3:{}| }}\n",
            std::str::from_utf8(&h1).unwrap(),
            std::str::from_utf8(&h2).unwrap(),
            std::str::from_utf8(&h3).unwrap(),
        );
        assert!(hashed.contains(&expected));
        fs::remove_dir_all(&workspace).unwrap();
    }

    #[test]
    fn rust_type_separates_impl_blocks_supports_qualified_methods_and_48l_compact() {
        let workspace = std::env::temp_dir().join(format!(
            "ctx-sym-rust-impl-{}-{}",
            std::process::id(),
            crate::store::now_ms_u64()
        ));
        fs::create_dir(&workspace).unwrap();
        let mut src = String::from(
            "pub struct AccountReconciler {\n    pub equity: i64,\n    pub lots: i64,\n}\n\n\
             impl AccountReconciler {\n    pub fn reconcile(&mut self) -> i64 {\n        self.equity + self.lots\n    }\n    pub fn reset(&mut self) {\n        self.lots = 0;\n    }\n}\n\n\
             impl Default for AccountReconciler {\n    fn default() -> Self {\n        Self { equity: 0, lots: 0 }\n    }\n}\n\n\
             pub fn quantize_budget_lots_down(budget: i64) -> i64 {\n",
        );
        for i in 1..=35 {
            src.push_str(&format!("    let _s{i} = budget + {i};\n"));
        }
        src.push_str("    budget\n}\n\npub fn very_long_fn(x: i64) -> i64 {\n");
        for i in 1..=58 {
            src.push_str(&format!("    let _v{i} = x + {i};\n"));
        }
        src.push_str("    x\n}\n");
        fs::write(workspace.join("reconciler.rs"), &src).unwrap();

        let svc = BrokerService::new_ephemeral_inproc(workspace.join("snapshot"));
        svc.allowlist.register_hint(&workspace, true).unwrap();

        // 1. `#AccountReconciler` returns ONLY the struct body + compact impl summary (not the impl bodies).
        let ty = op_symbols(&svc, &["reconciler.rs#AccountReconciler".into()], 16_384, false, None, Some(&workspace), false).unwrap();
        assert!(ty.contains("pub struct AccountReconciler"), "{ty}");
        assert!(ty.contains("pub lots: i64,"), "{ty}");
        assert!(!ty.contains("self.equity + self.lots"), "impl body should be omitted: {ty}");
        assert!(ty.contains("[impl blocks for AccountReconciler:"), "{ty}");
        assert!(ty.contains("#impl:AccountReconciler"), "{ty}");

        // 2. `#impl:AccountReconciler` returns the impl blocks explicitly.
        let im = op_symbols(&svc, &["reconciler.rs#impl:AccountReconciler".into()], 16_384, false, None, Some(&workspace), false).unwrap();
        assert!(im.contains("impl AccountReconciler {") && im.contains("impl Default for AccountReconciler"), "{im}");
        assert!(!im.contains("pub struct AccountReconciler"), "{im}");

        // 3. `#AccountReconciler::reconcile` resolves method via enclosing `impl` owner.
        let m = op_symbols(&svc, &["reconciler.rs#AccountReconciler::reconcile".into()], 16_384, false, None, Some(&workspace), false).unwrap();
        assert!(m.contains("pub fn reconcile") && m.contains("self.equity + self.lots"), "{m}");
        assert!(!m.contains("pub fn reset"), "{m}");

        // 4. `compact=true` allows up to 48 lines (37-line fn completes in 1 call; 60-line fn cuts at 48L).
        let q37 = op_symbols(&svc, &["reconciler.rs#quantize_budget_lots_down".into()], 16_384, true, None, Some(&workspace), false).unwrap();
        assert!(q37.contains("let _s35 = budget + 35;") && !q37.contains("continue with"), "{q37}");
        let q60 = op_symbols(&svc, &["reconciler.rs#very_long_fn".into()], 16_384, true, None, Some(&workspace), false).unwrap();
        assert!(q60.contains("continue with reconciler.rs:"), "{q60}");

        let _ = fs::remove_dir_all(&workspace);
    }

    #[test]
    fn bare_file_auto_outline_respects_security_budget_and_preserves_error_for_invalid() {
        let workspace = std::env::temp_dir().join(format!(
            "ctx-sym-bare-outline-{}-{}",
            std::process::id(),
            crate::store::now_ms_u64()
        ));
        let sub = workspace.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let mut src = String::new();
        for i in 0..8 {
            src.push_str(&format!("pub fn func_{i}(v: i32) -> i32 {{ v + {i} }}\n"));
        }
        fs::write(sub.join("mod_a.rs"), &src).unwrap();
        fs::write(workspace.join(".env"), "SECRET_TOKEN=top_secret_value\n").unwrap();

        let outside = std::env::temp_dir().join(format!(
            "ctx-sym-outside-{}-{}.rs",
            std::process::id(),
            crate::store::now_ms_u64()
        ));
        fs::write(&outside, "pub fn external_fn() {}\n").unwrap();

        let svc = BrokerService::new_ephemeral_inproc(workspace.join("snapshot"));
        svc.allowlist.register_hint(&workspace, true).unwrap();

        // 1. Exact workspace path without `#Symbol` emits compact outline + batching hint.
        let bare = op_symbols(
            &svc,
            &["sub/mod_a.rs".into()],
            4096,
            false,
            None,
            Some(&workspace),
            false,
        )
        .unwrap();
        assert!(bare.contains("sub/mod_a.rs") && bare.contains("func_0") && bare.contains("func_7"), "{bare}");
        assert!(
            bare.contains("Hint: pass \"sub/mod_a.rs#Sym1\" \"sub/mod_a.rs#Sym2\" in one call to read exact symbol bodies."),
            "{bare}"
        );

        // 2. Unique workspace shorthand without `#Symbol` also resolves to compact outline.
        let short = op_symbols(
            &svc,
            &["mod_a.rs".into()],
            4096,
            false,
            None,
            Some(&workspace),
            false,
        )
        .unwrap();
        assert!(short.contains("sub/mod_a.rs") && short.contains("func_0"), "{short}");

        // 3. Batching bare file + `file#Symbol` returns both outline and symbol body.
        let mixed = op_symbols(
            &svc,
            &["sub/mod_a.rs".into(), "sub/mod_a.rs#func_2".into()],
            4096,
            false,
            None,
            Some(&workspace),
            false,
        )
        .unwrap();
        assert!(mixed.contains("Hint: pass \"sub/mod_a.rs#Sym1\"") && mixed.contains("v + 2"), "{mixed}");

        // 4. Budget enforcement on bare file outlines strictly respects `max_bytes`.
        let many: Vec<String> = (0..10).map(|_| "sub/mod_a.rs".to_string()).collect();
        let capped = op_symbols(&svc, &many, 1024, false, None, Some(&workspace), false).unwrap();
        assert!(capped.len() <= 1024, "len={}", capped.len());

        // 5. Wildcard `#*` and empty `#` suffix also trigger auto-outline + batched hint.
        for req in ["sub/mod_a.rs#*", "mod_a.rs#*", "sub/mod_a.rs#", "sub/mod_a.rs# * "] {
            let wild = op_symbols(
                &svc,
                &[req.into()],
                4096,
                false,
                None,
                Some(&workspace),
                false,
            )
            .unwrap();
            assert!(
                wild.contains("sub/mod_a.rs")
                    && wild.contains("func_0")
                    && wild.contains("func_7")
                    && wild.contains("Hint: pass \"sub/mod_a.rs#Sym1\" \"sub/mod_a.rs#Sym2\""),
                "req={req} out={wild}"
            );
        }

        // 6. Budget enforcement on `#*` wildcard outlines strictly respects `max_bytes`.
        let many_wild: Vec<String> = (0..10).map(|_| "sub/mod_a.rs#*".to_string()).collect();
        let capped_wild =
            op_symbols(&svc, &many_wild, 1024, false, None, Some(&workspace), false).unwrap();
        assert!(capped_wild.len() <= 1024, "len={}", capped_wild.len());

        // 7. Missing file, directory, sensitive `.env`, and outside-workspace path preserve exact error (bare, `#*`, `#`).
        for bad in [
            "missing.rs".to_string(),
            "missing.rs#*".to_string(),
            "missing.rs#".to_string(),
            "sub".to_string(),
            "sub#*".to_string(),
            ".env".to_string(),
            ".env#*".to_string(),
            "#*".to_string(),
            outside.to_string_lossy().into_owned(),
            format!("{}#*", outside.to_string_lossy()),
        ] {
            let err = op_symbols(&svc, &[bad.clone()], 4096, false, None, Some(&workspace), false)
                .unwrap_err();
            assert_eq!(
                err,
                format!("=== {bad} [ERROR: expected format path#SymbolName] ==="),
                "bad={bad}"
            );
        }

        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&workspace);
    }
}
