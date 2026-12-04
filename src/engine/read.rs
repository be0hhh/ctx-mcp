use super::{AGY_MCP_INLINE_CAP, DEFAULT_READ_MAX_BYTES};
use crate::base::security::is_sensitive_path;
use crate::base::simd::{decimal_digits, line_hash3, push_usize};
use crate::rpc::BrokerService;
use crate::store::{
    display_workspace_path, resolve_input_path, CachedFile, DeltaHit, MissingResolution, RamStore,
    SessionReadStatus, MAX_SINGLE_FILE_CACHE_BYTES,
};
use std::fs;
use std::path::{Path, PathBuf};

pub fn parse_path_slice_spec(spec: &str) -> (&str, Option<(usize, usize)>) {
    let trimmed = spec.trim();
    if let Some(colon_idx) = trimmed.rfind(':') {
        if colon_idx > 1 {
            let tail = &trimmed[colon_idx + 1..];
            if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit() || c == '-') {
                let path_part = &trimmed[..colon_idx];
                if let Some((a, b)) = tail.split_once('-') {
                    if let (Ok(s), Ok(e)) = (a.parse::<usize>(), b.parse::<usize>()) {
                        return (path_part, Some((s.max(1), e.max(s.max(1)))));
                    }
                } else if let Ok(line) = tail.parse::<usize>() {
                    let s = line.saturating_sub(20).max(1);
                    let e = line.saturating_add(40);
                    return (path_part, Some((s, e)));
                }
            }
        }
    }
    (trimmed, None)
}

fn expand_single_multi_range(spec: &str) -> Option<Vec<String>> {
    let trimmed = spec.trim();
    let (path_part, suffix) = trimmed.rsplit_once(':')?;
    if path_part.len() <= 1 || !suffix.contains(',') {
        return None;
    }
    let mut expanded = Vec::new();
    for seg in suffix.split(',') {
        if seg.is_empty() {
            return None;
        }
        if let Some((a, b)) = seg.split_once('-') {
            if a.is_empty()
                || b.is_empty()
                || !a.bytes().all(|c| c.is_ascii_digit())
                || !b.bytes().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            let (Ok(s), Ok(e)) = (a.parse::<usize>(), b.parse::<usize>()) else {
                return None;
            };
            if s < 1 || e < s {
                return None;
            }
            expanded.push(format!("{path_part}:{s}-{e}"));
        } else {
            if !seg.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let Ok(n) = seg.parse::<usize>() else {
                return None;
            };
            if n < 1 {
                return None;
            }
            expanded.push(format!("{path_part}:{n}-{n}"));
        }
    }
    (expanded.len() >= 2).then_some(expanded)
}

pub fn expand_multi_range_specs(specs: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        if let Some(parts) = expand_single_multi_range(spec) {
            out.extend(parts);
        } else {
            out.push(spec.clone());
        }
    }
    out
}

pub fn op_read_for_host(
    svc: &BrokerService,
    specs: &[String],
    max_bytes: usize,
    force: bool,
    session_key: Option<&str>,
    cwd: Option<&Path>,
    inline_dedup_cap: Option<usize>,
    hashes: bool,
) -> Result<String, String> {
    if specs.is_empty() {
        return Err("provide at least one file path".to_string());
    }
    let expanded_specs = expand_multi_range_specs(specs);
    let budget = max_bytes.clamp(1024, DEFAULT_READ_MAX_BYTES << 1);
    let cap = ReadCap { budget, inline_dedup_cap };
    let mut out = String::new();
    let mut any_ok = false;
    let mut pending_reads: Vec<(PathBuf, PathBuf, usize, usize)> = Vec::new();
    let mut checkpoint: Option<ReadCheckpoint> = None;
    let mut capped = false;

    for (index, spec) in expanded_specs.iter().enumerate() {
        let later = &expanded_specs[index + 1..];
        let soft_limit = if later.is_empty() { budget } else { budget - 512 };
        let room = budget - out.len();
        // Preserve the same response bound for refusals, errors and dedup summaries.
        macro_rules! status {
            ($message:expr) => {{
                let message = $message;
                if out.len() + message.len() > soft_limit {
                    let footer = cap.footer(room, index, None, None, later, false);
                    if footer.len() <= room {
                        let available = room - footer.len();
                        let mut tail = String::new();
                        if message.len() <= available {
                            tail.push_str(&message);
                        } else if available >= 4 {
                            let mut end = available - 4;
                            while !message.is_char_boundary(end) { end -= 1; }
                            tail.push_str(&message[..end]);
                            tail.push_str("...\n");
                        }
                        tail.push_str(&footer);
                        checkpoint = Some(ReadCheckpoint { keep: out.len(), tail, reads: pending_reads.len(), partial: None });
                    }
                }
                if message.len() <= room {
                    out.push_str(&message);
                    continue;
                }
                capped = true;
                break;
            }};
        }
        let (raw_p, slice) = parse_path_slice_spec(spec);
        let resolved = resolve_input_path(raw_p, cwd);
        if is_sensitive_path(&resolved) {
            status!(format!("=== {} [REFUSED: sensitive path] ===\n", raw_p));
        }
        if !resolved.exists() {
            let hint_note = cwd
                .and_then(|c| svc.allowlist.register_hint(c, false))
                .map_or_else(String::new, |ws_root| match svc.store.resolve_missing_path(&resolved, &ws_root) {
                    MissingResolution::Unique(real) => format!(" (moved to `{}`)", display_workspace_path(&real, Some(&ws_root))),
                    MissingResolution::Ambiguous(cands) => {
                        let rels: Vec<String> = cands.iter().take(5).map(|p| display_workspace_path(p, Some(&ws_root))).collect();
                        format!(" (candidates: {})", rels.join(", "))
                    }
                    MissingResolution::NotFound => String::new(),
                });
            status!(format!("=== {raw_p} [ERROR: file does not exist{hint_note}] ===\n"));
        }
        let (canon, ws_root) = match svc.allowlist.admit_file(&resolved, cwd) {
            Ok(pair) => pair,
            Err(msg) => status!(format!("=== {raw_p} [{msg}] ===\n")),
        };
        let meta = match fs::metadata(&canon) {
            Ok(m) if m.is_file() => m,
            Ok(_) => status!(format!("=== {raw_p} [ERROR: is a directory; use `ctx outline`] ===\n")),
            Err(e) => status!(format!("=== {raw_p} [ERROR: {e}] ===\n")),
        };

        // Large build/compile logs: return the diagnostic slice instead of raw lines.
        if slice.is_none()
            && !force
            && meta.len() > 16 * 1024
            && canon.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("log"))
        {
            let mut buf = Vec::new();
            let read_ok = {
                use std::io::Read;
                fs::File::open(&canon).and_then(|f| f.take(crate::cli::diag::MAX_LOG_BYTES).read_to_end(&mut buf)).is_ok()
            };
            if read_ok {
                let rel = display_workspace_path(&canon, Some(&ws_root));
                let text = crate::cli::diag::compress_diagnostics_capped(&String::from_utf8_lossy(&buf), &ws_root, 15, 2, hashes, 6144);
                any_ok = true;
                status!(format!(
                    "=== {rel} [BUILD LOG {}B compacted to diagnostics; pass {rel}:1-400 for raw lines or --force] ===\n{text}\n\n",
                    meta.len()
                ));
            }
        }

        let mut delta_hit: Option<DeltaHit> = None;
        let need_edit_anchors = hashes && slice.is_some();
        if !force && !need_edit_anchors {
            if let Some(sk) = session_key {
                let (rs, re) = match slice {
                    Some((s, e)) => (Some(s), Some(e)),
                    None => (None, None),
                };
                match svc.store.check_session_read(sk, &canon, Some(&ws_root), rs, re) {
                    SessionReadStatus::Unchanged(dup) => {
                        any_ok = true;
                        status!(format!(
                            "=== {} [ALREADY IN CONTEXT: lines {}-{} of {} unchanged; pass --force to reload] ===\nOutline: {}\n\n",
                            dup.rel_path, dup.covered_start, dup.covered_end, dup.total_lines, dup.outline_summary
                        ));
                    }
                    SessionReadStatus::Changed(delta) => delta_hit = Some(delta),
                    SessionReadStatus::Miss => {}
                }
            }
        }

        let large = meta.len() > MAX_SINGLE_FILE_CACHE_BYTES as u64;
        let entry = if large {
            if slice.is_none() {
                let rel = display_workspace_path(&canon, Some(&ws_root));
                status!(format!("=== {rel} [FILE > 1 MiB ({} bytes): pass explicit slice {rel}:1-400] ===\n", meta.len()));
            }
            None
        } else {
            match svc.store.get_full_entry(&canon, Some(&ws_root)) {
                Ok(entry) => Some(entry),
                Err(err) => status!(format!("=== {raw_p} [ERROR: {err}] ===\n")),
            }
        };
        let (s, e, mut header) = if let Some(entry) = entry.as_ref() {
            let total = (entry.line_count as usize).max(1);
            let (s, e) = slice.map_or((1, total), |(a, b)| (a.min(total), b.min(total)));
            let other_note = format_other_actor_note(svc, session_key, &ws_root, &entry.rel_path);
            if let Some(delta) = delta_hit.as_ref() {
                if let Some((text, rec_s, rec_e)) = try_format_delta_section(
                    entry, delta, slice, s, e, hashes, other_note.as_deref(),
                ) {
                    if text.len() <= room {
                        if out.len() + text.len() > soft_limit {
                            let tail = cap.footer(room, index, None, Some((raw_p, s, e)), later, false);
                            if tail.len() <= room {
                                checkpoint = Some(ReadCheckpoint { keep: out.len(), tail, reads: pending_reads.len(), partial: None });
                            }
                        }
                        any_ok = true;
                        out.push_str(&text);
                        pending_reads.push((canon, ws_root, rec_s, rec_e));
                        continue;
                    }
                }
            }
            let mut header = format!("=== {} (lines {s}-{e} of {total}, {}B) ===\n", entry.rel_path, entry.size_bytes);
            if let Some(note) = other_note { header.push_str(&note); }
            (s, e, header)
        } else {
            let (s, e) = slice.expect("large file reads require a slice");
            let rel = display_workspace_path(&canon, Some(&ws_root));
            (s, e, format!("=== {rel} (lines {s}-{e}, large file {}B) ===\n", meta.len()))
        };

        // The streamed header displays the last emitted line, which may be
        // shorter than the requested end when the range extends past EOF.
        let header_base = out.len() + header.len() + 1 - if large { decimal_digits(e) } else { 0 };
        let mut body = String::new();
        let mut actual_end = None;
        let mut clipped = false;
        let mut emit = |ln: usize, line: &str| {
            let line_digits = decimal_digits(ln);
            let row_len = line_digits + if hashes { 6 } else { 2 } + line.len() + 1;
            let used = header_base + if large { line_digits } else { 0 };
            if used + body.len() + row_len > budget {
                clipped = true;
                return false;
            }
            push_usize(&mut body, ln);
            if hashes {
                let [a, b, c] = line_hash3(line);
                body.extend([':', a as char, b as char, c as char]);
                body.push_str("| ");
            } else {
                body.push_str(": ");
            }
            body.push_str(line);
            body.push('\n');
            actual_end = Some(ln);
            true
        };
        if let Some(entry) = entry.as_ref() {
            for ln in s..=e.min(entry.line_count as usize) {
                if !emit(ln, entry.line_slice(ln as u32)) { break; }
            }
        } else if let Err(err) = RamStore::stream_large_slice(&canon, s, e, emit) {
            status!(format!("=== {raw_p} [ERROR: {err}] ===\n"));
        }
        any_ok = true;
        let large_header = |last: Option<usize>| {
            let rel = display_workspace_path(&canon, Some(&ws_root));
            match last {
                Some(end) => format!("=== {rel} (lines {s}-{end}, large file {}B) ===\n", meta.len()),
                None => format!("=== {rel} (no lines, large file {}B) ===\n", meta.len()),
            }
        };
        if large { header = large_header(actual_end); }
        let filled = out.len() + header.len() + body.len() + 1;
        clipped |= filled > budget;
        if clipped || filled > soft_limit {
            // Keep one whole-row fallback near the boundary. A batch that fits in
            // full never pays the footer in its output or loses session coverage.
            let mut size = body.len();
            let mut last = actual_end;
            loop {
                if clipped || last != actual_end || last.is_none() {
                    let next = last.map_or(s, |ln| ln + 1);
                    let oversized = last.is_none() && out.is_empty() && (clipped || actual_end.is_some());
                    let footer = cap.footer(room, index, last, Some((raw_p, next, e)), later, oversized);
                    let cut_header = if large { large_header(last) } else { header.clone() };
                    if footer.len() <= room && (size == 0 || cut_header.len() + size + footer.len() <= room) {
                        let mut tail = if cut_header.len() + size + footer.len() <= room { cut_header } else { String::new() };
                        tail.push_str(&body[..size]);
                        tail.push_str(&footer);
                        let partial = last.filter(|_| entry.is_some()).map(|end| (canon.clone(), ws_root.clone(), s, end));
                        checkpoint = Some(ReadCheckpoint { keep: out.len(), tail, reads: pending_reads.len(), partial });
                        break;
                    }
                }
                if size == 0 { break; }
                size = body[..size - 1].rfind('\n').map_or(0, |p| p + 1);
                last = last.and_then(|ln| (ln > s).then(|| ln - 1));
            }
        }
        if clipped { capped = true; break; }
        out.push_str(&header);
        out.push_str(&body);
        if let Some(end) = actual_end {
            if entry.is_some() { pending_reads.push((canon, ws_root, s, end)); }
        }
        out.push('\n');
    }
    if capped {
        let cut = checkpoint.expect("the first request has the full budget for a cap note");
        out.truncate(cut.keep);
        out.push_str(&cut.tail);
        pending_reads.truncate(cut.reads);
        if let Some(span) = cut.partial { pending_reads.push(span); }
    }
    if !any_ok {
        return Err(out.trim().to_string());
    }
    // Never mark files as ALREADY IN CONTEXT when the host client will middle-truncate the payload.
    let safe_to_record = inline_dedup_cap.map_or(true, |cap| out.len() <= cap);
    if safe_to_record {
        if let Some(sk) = session_key {
            for (canon, ws_root, s, actual_end) in pending_reads {
                svc.store
                    .record_read(sk, &canon, Some(&ws_root), s, actual_end);
            }
        }
    }
    Ok(out)
}

fn format_cap_note(
    budget: usize,
    unread: usize,
    inline_dedup_cap: Option<usize>,
    later: bool,
) -> String {
    let qual = if later { "later paths" } else { "paths" };
    match inline_dedup_cap {
        Some(cap) if cap <= AGY_MCP_INLINE_CAP => format!(
            "... [AGY inline cap {budget}B reached; {unread} {qual} unread — prefer ctx_symbols / ctx_read path:start-end slices, or parallel native read_file (<=800L/46KB inline) for full files]\n"
        ),
        Some(_) => format!(
            "... [AGY CLI inline cap {budget}B reached; {unread} {qual} unread — prefer batched `ctx sym \"File#A\" \"File#B\"`, multi-range `path:s1-e1,s2-e2` slices, or native `read_file` (<=46KB when full file is needed)]\n"
        ),
        None => format!("... [output capped at {budget} bytes; {unread} {qual} left unread]\n"),
    }
}

fn format_other_actor_note(
    svc: &BrokerService, session_key: Option<&str>, ws_root: &Path, rel_path: &str,
) -> Option<String> {
    let sk = session_key?;
    let ws_norm = crate::store::shared_repo_key(ws_root);
    let ev = svc.broker.changes.latest_other_actor_change(&ws_norm, rel_path, sk)?;
    let mut note = String::from("[changed by another session: seq #");
    push_usize(&mut note, ev.seq as usize);
    if !ev.changed_symbols.is_empty() {
        note.push_str(", symbols: ");
        note.push_str(&ev.changed_symbols.join(", "));
    }
    note.push_str("]\n");
    Some(note)
}

#[derive(Clone, Copy)]
struct DiffHunk { old_s: usize, old_e: usize, new_s: usize, new_e: usize }

fn myers_diff_hunks(a: &[&str], b: &[&str], prefix: usize, max_d: usize) -> Option<Vec<DiffHunk>> {
    let (n, m) = (a.len(), b.len());
    if n == 0 && m == 0 { return Some(Vec::new()); }
    if n == 0 { return Some(vec![DiffHunk { old_s: prefix, old_e: prefix, new_s: prefix, new_e: prefix + m }]); }
    if m == 0 { return Some(vec![DiffHunk { old_s: prefix, old_e: prefix + n, new_s: prefix, new_e: prefix }]); }
    if n.abs_diff(m) > max_d { return None; }

    let off = max_d as isize;
    let mut v = vec![0u32; (max_d << 1) + 3];
    let mut trace: Vec<Vec<u32>> = Vec::new();
    let mut found_d = None;
    for d in 0..=max_d {
        let di = d as isize;
        let mut k = -di;
        while k <= di {
            let ki = (k + off + 1) as usize;
            let mut x = if k == -di || (k != di && v[ki - 1] < v[ki + 1]) { v[ki + 1] as usize } else { v[ki - 1] as usize + 1 };
            let mut y = (x as isize - k) as usize;
            while x < n && y < m && a[x] == b[y] { x += 1; y += 1; }
            v[ki] = x as u32;
            if x == n && y == m { found_d = Some(d); break; }
            k += 2;
        }
        if found_d.is_some() { break; }
        trace.push(v[(off + 1 - di) as usize..=(off + 1 + di) as usize].to_vec());
    }
    let d_final = found_d?;
    let mut edits = Vec::with_capacity(d_final);
    let (mut x, mut y) = (n, m);
    for d in (1..=d_final).rev() {
        let prev_v = &trace[d - 1];
        let (prev_off, di, k) = ((d - 1) as isize, d as isize, x as isize - y as isize);
        let prev_k = if k == -di || (k != di && prev_v[(k - 1 + prev_off) as usize] < prev_v[(k + 1 + prev_off) as usize]) {
            k + 1
        } else { k - 1 };
        let prev_x = prev_v[(prev_k + prev_off) as usize] as usize;
        let prev_y = (prev_x as isize - prev_k) as usize;
        edits.push((prev_x, prev_y, prev_k == k + 1));
        x = prev_x; y = prev_y;
    }
    edits.reverse();
    let mut hunks: Vec<DiffHunk> = Vec::new();
    for (ex, ey, is_ins) in edits {
        let (os, oe, ns, ne) = if is_ins { (prefix + ex, prefix + ex, prefix + ey, prefix + ey + 1) }
            else { (prefix + ex, prefix + ex + 1, prefix + ey, prefix + ey) };
        if let Some(last) = hunks.last_mut() {
            if last.old_e == os && last.new_e == ns { last.old_e = oe; last.new_e = ne; continue; }
        }
        hunks.push(DiffHunk { old_s: os, old_e: oe, new_s: ns, new_e: ne });
    }
    Some(hunks)
}

#[inline]
fn push_delta_line(out: &mut String, prefix: char, ln: usize, raw: &str, hashes: bool) {
    out.push(prefix);
    push_usize(out, ln);
    if hashes {
        let text = if ln == 1 { raw.strip_prefix('\u{FEFF}').unwrap_or(raw) } else { raw };
        let h3 = line_hash3(text);
        out.extend([':', h3[0] as char, h3[1] as char, h3[2] as char]);
        out.push_str("| ");
        out.push_str(text);
    } else {
        out.push_str(": ");
        out.push_str(raw);
    }
    out.push('\n');
}

fn try_format_delta_section(
    entry: &CachedFile, delta: &DeltaHit, slice: Option<(usize, usize)>,
    s: usize, e: usize, hashes: bool, other_actor: Option<&str>,
) -> Option<(String, usize, usize)> {
    let old_lines: Vec<&str> = delta.prev_content.lines().collect();
    let new_count = entry.line_count as usize;
    let new_lines: Vec<&str> = (1..=new_count).map(|ln| entry.line_slice(ln as u32)).collect();
    let total = new_count.max(1);

    let (mut p, mut q) = (0usize, 0usize);
    while p < old_lines.len() && p < new_count && old_lines[p] == new_lines[p] { p += 1; }
    while p + q < old_lines.len() && p + q < new_count
        && old_lines[old_lines.len() - 1 - q] == new_lines[new_count - 1 - q] { q += 1; }
    let max_d = ((total >> 1) + 2).min(512);
    let hunks = myers_diff_hunks(&old_lines[p..old_lines.len() - q], &new_lines[p..new_count - q], p, max_d)?;
    if hunks.is_empty() { return None; }

    let covered_whole_prev = delta.covered_start <= 1 && delta.covered_end >= old_lines.len().max(1);
    if slice.is_some() && !covered_whole_prev
        && hunks.iter().any(|h| h.old_s + 1 < s || h.new_s + 1 < s || h.old_e > delta.covered_end || h.new_e > e)
    {
        return None;
    }

    let (mut added, mut removed, mut changed_lines) = (0usize, 0usize, 0usize);
    for h in &hunks {
        let (a_n, r_n) = (h.new_e - h.new_s, h.old_e - h.old_s);
        added += a_n; removed += r_n; changed_lines += a_n.max(r_n);
    }
    if changed_lines == 0 || changed_lines.saturating_mul(4) > total { return None; }

    let mut sec = String::with_capacity(256);
    sec.push_str("=== "); sec.push_str(&entry.rel_path);
    sec.push_str(" [DELTA since last read: +"); push_usize(&mut sec, added);
    sec.push_str("/-"); push_usize(&mut sec, removed);
    sec.push_str(" lines, total "); push_usize(&mut sec, new_count);
    sec.push_str(" lines; pass force=true for full] ===\n");
    if let Some(note) = other_actor { sec.push_str(note); }

    let mut hi = 0usize;
    while hi < hunks.len() {
        if hi > 0 { sec.push_str("...\n"); }
        let mut grp_end = hi;
        while grp_end + 1 < hunks.len() && hunks[grp_end + 1].new_s <= hunks[grp_end].new_e.saturating_add(4) {
            grp_end += 1;
        }
        let mut cur_new = hunks[hi].new_s.saturating_sub(2);
        for h in &hunks[hi..=grp_end] {
            while cur_new < h.new_s { push_delta_line(&mut sec, ' ', cur_new + 1, new_lines[cur_new], hashes); cur_new += 1; }
            for oi in h.old_s..h.old_e {
                sec.push('-'); push_usize(&mut sec, oi + 1); sec.push_str(": "); sec.push_str(old_lines[oi]); sec.push('\n');
            }
            for ni in h.new_s..h.new_e { push_delta_line(&mut sec, '+', ni + 1, new_lines[ni], hashes); }
            cur_new = h.new_e;
        }
        let ctx_end = hunks[grp_end].new_e.saturating_add(2).min(new_count);
        while cur_new < ctx_end { push_delta_line(&mut sec, ' ', cur_new + 1, new_lines[cur_new], hashes); cur_new += 1; }
        hi = grp_end + 1;
    }
    sec.push('\n');

    let approx_full_len = if slice.is_none() {
        64usize.saturating_add(entry.size_bytes as usize).saturating_add(new_count.saturating_mul(if hashes { 8 } else { 4 }))
    } else {
        let px = if hashes { 6 } else { 2 };
        (s..=e.min(new_count)).fold(64usize, |acc, ln| acc.saturating_add(decimal_digits(ln) + px + new_lines[ln - 1].len() + 1))
    };
    if sec.len().saturating_mul(2) >= approx_full_len { return None; }
    let (rec_s, rec_e) = if covered_whole_prev { (1, total) } else { (s, e) };
    Some((sec, rec_s, rec_e))
}

struct ReadCap {
    budget: usize,
    inline_dedup_cap: Option<usize>,
}

struct ReadCheckpoint {
    keep: usize,
    tail: String,
    reads: usize,
    partial: Option<(PathBuf, PathBuf, usize, usize)>,
}

impl ReadCap {

    fn footer(&self, room: usize, index: usize, last: Option<usize>,
              range: Option<(&str, usize, usize)>, later: &[String], oversized: bool) -> String {
        let mut text = format_cap_note(self.budget, later.len(), self.inline_dedup_cap, true);
        match last {
            Some(line) => text.push_str(&format!("last line: {line}\n")),
            None => text.push_str("last line: none\n"),
        }
        if let Some((raw, start, end)) = range {
            if oversized {
                text.push_str(&format!("line {start} exceeds available space at {}B; request the line alone or increase the budget\n", self.budget));
            }
            let label = if oversized { "unread" } else { "next" };
            // The slice parser reserves one-letter prefixes for drive letters.
            let prefix = if raw.len() == 1 { "./" } else { "" };
            let suffix = format!(":{start}-{end}\n");
            let ordinal = format!("request #{}", index + 1);
            let path_len = prefix.len() + raw.len();
            if path_len <= ordinal.len() || text.len() + label.len() + 2 + path_len + suffix.len() <= room {
                text.push_str(&format!("{label}: {prefix}{raw}{suffix}"));
            } else {
                text.push_str(&format!("{label}: {ordinal}{suffix}"));
            }
        }
        if !later.is_empty() {
            for shown in (0..=later.len().min(3)).rev() {
                let remaining = later.len() - shown;
                let count = if remaining > 0 { format!(" (+{remaining} more)") } else { String::new() };
                let names = &later[..shown];
                let names_len = names.iter().map(String::len).sum::<usize>() + shown.saturating_sub(1) * 2;
                if text.len() + "later: \n".len() + names_len + count.len() <= room {
                    text.push_str("later: ");
                    text.push_str(&names.join(", "));
                    text.push_str(&count);
                    text.push('\n');
                    break;
                }
            }
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{AGY_MCP_DEFAULT_MAX_BYTES, AGY_MCP_INLINE_CAP};

    fn new_ws(tag: &str) -> (PathBuf, BrokerService) {
        let tok = crate::base::security::generate_csprng_token().unwrap();
        let ws = std::env::temp_dir().join(format!("ctx-{tag}-{tok}"));
        fs::create_dir(&ws).unwrap();
        let svc = BrokerService::new_ephemeral_inproc(ws.join("snapshot"));
        svc.allowlist.register_hint(&ws, true).unwrap();
        (ws, svc)
    }

    fn make_lines(n: usize) -> Vec<String> {
        (1..=n).map(|i| format!("let value_{i:03} = {i}; // deterministic_line_padding")).collect()
    }

    #[test]
    fn agy_inline_cap_skips_session_dedup_when_truncated_and_records_when_inline() {
        let (workspace, svc) = new_ws("agy-dedup");
        fs::write(workspace.join("small.cpp"), "int small_ok = 1;\n").unwrap();
        let big_body = (1..=320)
            .map(|i| format!("int big_line_{i:03} = {i}; // padding_0123456789_abcdef\n"))
            .collect::<String>();
        fs::write(workspace.join("large.cpp"), &big_body).unwrap();

        // 1. Oversized AGY read (> AGY_MCP_INLINE_CAP) must NOT poison SessionState with ALREADY IN CONTEXT
        let oversized = op_read_for_host(
            &svc, &["small.cpp".into(), "large.cpp".into()], 16_384, false,
            Some("agy-sess-1"), Some(&workspace), Some(AGY_MCP_INLINE_CAP), false,
        ).unwrap();
        assert!(oversized.len() > AGY_MCP_INLINE_CAP);

        let re_read = op_read_for_host(
            &svc, &["small.cpp".into()], AGY_MCP_DEFAULT_MAX_BYTES, false,
            Some("agy-sess-1"), Some(&workspace), Some(AGY_MCP_INLINE_CAP), false,
        ).unwrap();
        assert!(re_read.contains("small_ok = 1;") && !re_read.contains("ALREADY IN CONTEXT"));

        // 2. Now that `small.cpp` fit inline (<= AGY_MCP_INLINE_CAP), the next identical read deduplicates cleanly
        let dedup = op_read_for_host(
            &svc, &["small.cpp".into()], AGY_MCP_DEFAULT_MAX_BYTES, false,
            Some("agy-sess-1"), Some(&workspace), Some(AGY_MCP_INLINE_CAP), false,
        ).unwrap();
        assert!(dedup.contains("ALREADY IN CONTEXT"));

        // 3. Default AGY MCP cap note recommends parallel native read_file;
        //    AGY CLI cap note omits `--max-bytes` and recommends batched `ctx sym`, multi-range slices, or native `read_file`.
        let capped = op_read_for_host(
            &svc, &["large.cpp".into()], AGY_MCP_DEFAULT_MAX_BYTES, true,
            Some("agy-sess-2"), Some(&workspace), Some(AGY_MCP_INLINE_CAP), false,
        ).unwrap();
        assert!(capped.len() <= AGY_MCP_INLINE_CAP && capped.contains("read_file"));

        let cli_capped = op_read_for_host(
            &svc, &["large.cpp".into()], crate::engine::AGY_CLI_DEFAULT_MAX_BYTES, true,
            Some("agy-cli-2"), Some(&workspace), Some(crate::engine::AGY_CLI_INLINE_CAP), false,
        ).unwrap();
        assert!(
            cli_capped.len() <= crate::engine::AGY_CLI_DEFAULT_MAX_BYTES
                && cli_capped.len() <= crate::engine::AGY_CLI_INLINE_CAP
                && cli_capped.contains("AGY CLI inline cap 9200B")
                && cli_capped.contains("ctx sym")
                && cli_capped.contains("path:s1-e1,s2-e2")
                && cli_capped.contains("read_file")
                && !cli_capped.contains("--max-bytes"),
            "cli_capped={cli_capped}"
        );

        // 4. Oversized AGY CLI read (> AGY_CLI_INLINE_CAP = 9,600 B) must NOT poison SessionState
        let cli_oversized = op_read_for_host(
            &svc, &["small.cpp".into(), "large.cpp".into()], 16_384, false,
            Some("agy-cli-dedup"), Some(&workspace), Some(crate::engine::AGY_CLI_INLINE_CAP), false,
        ).unwrap();
        assert!(cli_oversized.len() > crate::engine::AGY_CLI_INLINE_CAP);
        let cli_retry = op_read_for_host(
            &svc, &["small.cpp".into()], crate::engine::AGY_CLI_DEFAULT_MAX_BYTES, false,
            Some("agy-cli-dedup"), Some(&workspace), Some(crate::engine::AGY_CLI_INLINE_CAP), false,
        ).unwrap();
        assert!(cli_retry.contains("small_ok = 1;") && !cli_retry.contains("ALREADY IN CONTEXT"));
        let cli_dedup = op_read_for_host(
            &svc, &["small.cpp".into()], crate::engine::AGY_CLI_DEFAULT_MAX_BYTES, false,
            Some("agy-cli-dedup"), Some(&workspace), Some(crate::engine::AGY_CLI_INLINE_CAP), false,
        ).unwrap();
        assert!(cli_dedup.contains("ALREADY IN CONTEXT"));
        fs::remove_dir_all(&workspace).unwrap();
    }

    #[test]
    fn op_read_hashes_formats_line_anchors_and_preserves_plain_output() {
        let (workspace, svc) = new_ws("read-hashes");
        fs::write(workspace.join("sample.rs"), "let alpha = 1;\nlet beta = 2;\n").unwrap();
        let plain = op_read_for_host(&svc, &["sample.rs".into()], 4096, true, None, Some(&workspace), None, false).unwrap();
        assert!(plain.contains("1: let alpha = 1;\n2: let beta = 2;\n"));
        let hashed = op_read_for_host(&svc, &["sample.rs".into()], 4096, true, None, Some(&workspace), None, true).unwrap();
        let (h1, h2) = (line_hash3("let alpha = 1;"), line_hash3("let beta = 2;"));
        assert!(hashed.contains(&format!(
            "1:{}| let alpha = 1;\n2:{}| let beta = 2;\n",
            std::str::from_utf8(&h1).unwrap(), std::str::from_utf8(&h2).unwrap()
        )));
        fs::remove_dir_all(&workspace).unwrap();
    }

    #[test]
    fn delta_read_small_edit_hashes_dedup_and_force_full() {
        let (ws, svc) = new_ws("delta-small");
        let path = ws.join("mod.rs");
        let mut lines = make_lines(40);
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        let first = op_read_for_host(&svc, &["mod.rs".into()], 16_384, false, Some("s1"), Some(&ws), None, true).unwrap();
        assert!(first.contains("(lines 1-40 of 40"));

        // Unchanged -> ALREADY IN CONTEXT
        let dup = op_read_for_host(&svc, &["mod.rs".into()], 16_384, false, Some("s1"), Some(&ws), None, true).unwrap();
        assert!(dup.contains("ALREADY IN CONTEXT"));

        // Small multi-hunk edit (+2/-1 lines, file grows 40 -> 41) -> compact DELTA with fresh hashes
        lines[9] = "let value_010 = 9999; // edited_line_ten".into();
        lines.insert(30, "let inserted_31 = 3131; // brand_new_line".into());
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        let delta = op_read_for_host(&svc, &["mod.rs".into()], 16_384, false, Some("s1"), Some(&ws), None, true).unwrap();
        assert!(delta.contains("[DELTA since last read: +2/-1 lines, total 41 lines; pass force=true for full]"));
        assert!(delta.contains("-10: let value_010 = 10;"));
        let h10 = line_hash3(&lines[9]);
        let h31 = line_hash3(&lines[30]);
        let h9 = line_hash3(&lines[8]);
        assert!(delta.contains(&format!("+10:{}| {}", std::str::from_utf8(&h10).unwrap(), lines[9])));
        assert!(delta.contains(&format!("+31:{}| {}", std::str::from_utf8(&h31).unwrap(), lines[30])));
        assert!(delta.contains(&format!(" 9:{}| {}", std::str::from_utf8(&h9).unwrap(), lines[8])));
        assert!(delta.contains("...\n"));

        // Re-reading right after delta -> ALREADY IN CONTEXT (session updated to new hash)
        let after = op_read_for_host(&svc, &["mod.rs".into()], 16_384, false, Some("s1"), Some(&ws), None, true).unwrap();
        assert!(after.contains("ALREADY IN CONTEXT"));

        // force=true always yields full read
        let forced = op_read_for_host(&svc, &["mod.rs".into()], 16_384, true, Some("s1"), Some(&ws), None, false).unwrap();
        assert!(forced.contains("(lines 1-41 of 41") && !forced.contains("[DELTA"));
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn delta_read_large_rewrite_falls_back_and_respects_agy_inline_cap() {
        let (ws, svc) = new_ws("delta-gates");
        let path = ws.join("wide.rs");
        let mut lines = make_lines(40);
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let big = (1..=300).map(|i| format!("let pad_{i:03} = {i}; // padding_0123456789_abcdef\n")).collect::<String>();
        fs::write(ws.join("pad.rs"), &big).unwrap();

        let _ = op_read_for_host(&svc, &["wide.rs".into()], 16_384, false, Some("s2"), Some(&ws), Some(AGY_MCP_INLINE_CAP), false).unwrap();

        // Small edit combined in oversized AGY batch (> AGY_MCP_INLINE_CAP): emits DELTA but must NOT advance SessionState
        lines[19] = "let value_020 = 2020; // agy_cap_edit".into();
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let oversized = op_read_for_host(
            &svc, &["wide.rs".into(), "pad.rs".into()], 16_384, false,
            Some("s2"), Some(&ws), Some(AGY_MCP_INLINE_CAP), false,
        ).unwrap();
        assert!(oversized.len() > AGY_MCP_INLINE_CAP && oversized.contains("[DELTA since last read: +1/-1"));

        // Subsequent inline read must STILL get DELTA (not ALREADY IN CONTEXT!) and now record it
        let inline_delta = op_read_for_host(
            &svc, &["wide.rs".into()], AGY_MCP_DEFAULT_MAX_BYTES, false,
            Some("s2"), Some(&ws), Some(AGY_MCP_INLINE_CAP), false,
        ).unwrap();
        assert!(
            inline_delta.contains("[DELTA since last read: +1/-1")
                && inline_delta.contains("+20: let value_020 = 2020; // agy_cap_edit\n")
                && inline_delta.contains(" 19: let value_019 = 19;")
                && !inline_delta.contains("ALREADY IN CONTEXT")
        );

        // >25% rewrite (12/40 = 30%) falls back to normal full read
        for row in lines.iter_mut().take(12) { *row = format!("{row}_rewritten"); }
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let full = op_read_for_host(&svc, &["wide.rs".into()], 16_384, false, Some("s2"), Some(&ws), None, false).unwrap();
        assert!(full.contains("(lines 1-40 of 40") && !full.contains("[DELTA"));
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn expand_multi_range_specs_handles_valid_windows_single_line_and_preserves_invalid() {
        assert_eq!(
            expand_multi_range_specs(&["src/a.rs:405-415,565-576".into()]),
            vec!["src/a.rs:405-415", "src/a.rs:565-576"]
        );
        assert_eq!(
            expand_multi_range_specs(&["src/a.rs:10,20-30,45".into()]),
            vec!["src/a.rs:10-10", "src/a.rs:20-30", "src/a.rs:45-45"]
        );
        assert_eq!(
            expand_multi_range_specs(&[r"C:\dir\file.rs:10-20,30-40".into()]),
            vec![r"C:\dir\file.rs:10-20", r"C:\dir\file.rs:30-40"]
        );

        // Paths with commas, Windows drive paths without valid range suffix, and malformed suffixes pass through unchanged.
        let unchanged = [
            r"C:\a,b\file.rs",
            "dir/a,b.rs",
            "dir/a,b.rs:10-20",
            "a.rs:10-20,bad",
            "a.rs:20-10,30-40",
            "a.rs:0-5,10-15",
            "a.rs:10-20,",
            "a.rs:,10-20",
            "a.rs:10-20,,30-40",
            "a.rs:10-20-30,40-50",
            "a.rs:+1-5,6-7",
        ];
        for raw in unchanged {
            assert_eq!(
                expand_multi_range_specs(&[raw.into()]),
                vec![raw],
                "must not mangle `{raw}`"
            );
        }

        // End-to-end op_read_for_host with multi-range spec returns exact selected slices only.
        let (ws, svc) = new_ws("multi-range-read");
        let lines = make_lines(25);
        fs::write(ws.join("multi.rs"), format!("{}\n", lines.join("\n"))).unwrap();
        let out = op_read_for_host(
            &svc,
            &["multi.rs:3-4,12-13,18".into()],
            16_384,
            false,
            Some("mr-sess"),
            Some(&ws),
            None,
            false,
        )
        .unwrap();
        assert!(out.contains("(lines 3-4 of 25"), "{out}");
        assert!(out.contains("3: let value_003 = 3;") && out.contains("4: let value_004 = 4;"), "{out}");
        assert!(out.contains("(lines 12-13 of 25"), "{out}");
        assert!(out.contains("12: let value_012 = 12;") && out.contains("13: let value_013 = 13;"), "{out}");
        assert!(out.contains("(lines 18-18 of 25") && out.contains("18: let value_018 = 18;"), "{out}");
        assert!(!out.contains("value_005") && !out.contains("value_015"), "{out}");
        fs::remove_dir_all(&ws).unwrap();
    }

    #[test]
    fn large_build_log_is_compacted_unless_sliced_or_forced() {
        let (workspace, svc) = new_ws("read-build-log");
        let mut log = String::new();
        for i in 0..400 {
            log.push_str(&format!("[{i}/400] Building CXX object padding/file_{i}.o\n"));
        }
        log.push_str("src/a.cpp:10:5: error: use of undeclared identifier 'x'\n   10 |     x = 1;\n      |     ^\n");
        fs::write(workspace.join("build.log"), &log).unwrap();
        assert!(log.len() > 16 * 1024);
        let compact = op_read_for_host(&svc, &["build.log".into()], 8192, false, None, Some(&workspace), None, false).unwrap();
        assert!(compact.contains("BUILD LOG"), "{compact}");
        assert!(compact.contains("undeclared identifier"), "{compact}");
        assert!(compact.len() < log.len() / 2);
        let sliced = op_read_for_host(&svc, &["build.log:1-3".into()], 8192, false, None, Some(&workspace), None, false).unwrap();
        assert!(!sliced.contains("BUILD LOG"), "{sliced}");
        let forced = op_read_for_host(&svc, &["build.log".into()], 8192, true, None, Some(&workspace), None, false).unwrap();
        assert!(!forced.contains("BUILD LOG"), "{forced}");
        fs::remove_dir_all(&workspace).unwrap();
    }
}
