//! Metadata-only `0600` reboot snapshot (`ACTXSNP2`, format_tag=6, zero raw source).

use super::{
    now_ms, shard_idx_for, symbol_bytes, CachedFile, RamStore, MAX_SINGLE_FILE_CACHE_BYTES,
    SNAPSHOT_DISK_CAP_BYTES,
};
use crate::base::security::{ensure_private_dir, write_private_0600};
use crate::base::simd::fast_hash64;
use crate::parser::{SymbolKind, SymbolSpan};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub const SNAPSHOT_MAGIC: &[u8; 8] = b"ACTXSNP2";
pub const SNAPSHOT_FORMAT_TAG: u32 = 6; // Invalidate pre-polyglot outlines.
const HEADER_BYTES: usize = 24;

fn encoded_entry_bytes(entry: &CachedFile) -> usize {
    // Two length-prefixed paths, four u64 fields, three u32 fields.
    let fixed = 2 * 4 + 4 * 8 + 3 * 4 + entry.norm_path.len() + entry.rel_path.len();
    // Kind, length-prefixed name and two line numbers. Signatures stay in RAM.
    entry.symbols.iter().fold(fixed, |size, sym| {
        size.saturating_add(1 + 4 + sym.name.len() + 2 * 4)
    })
}

impl RamStore {
    pub fn save_snapshot_if_dirty(&self, force: bool) -> Result<(), String> {
        if !self.dirty_since_save.load(Ordering::Relaxed) && !force {
            return Ok(());
        }
        let now = now_ms();
        let last = self.last_save_ms.load(Ordering::Relaxed);
        if !force && now.saturating_sub(last) < 45_000 {
            return Ok(());
        }
        self.save_snapshot()
    }

    pub fn save_snapshot(&self) -> Result<(), String> {
        self.save_snapshot_bounded(SNAPSHOT_DISK_CAP_BYTES)
    }

    fn save_snapshot_bounded(&self, limit: usize) -> Result<(), String> {
        if let Some(parent) = self.snapshot_path.parent() {
            ensure_private_dir(parent)?;
        }

        let mut entries: Vec<Arc<CachedFile>> = Vec::new();
        for sh in self.shards.iter() {
            if let Ok(guard) = sh.read() {
                entries.extend(guard.values().cloned());
            }
        }
        entries.sort_unstable_by(|a, b| {
            b.last_access
                .load(Ordering::Relaxed)
                .cmp(&a.last_access.load(Ordering::Relaxed))
        });

        let mut payload = Vec::with_capacity(64 * 1024);
        payload.resize(HEADER_BYTES, 0);
        let mut count: u32 = 0;
        for entry in entries {
            if encoded_entry_bytes(&entry) > limit.saturating_sub(payload.len()) {
                break;
            }
            write_str(&mut payload, &entry.norm_path);
            write_str(&mut payload, &entry.rel_path);
            payload.extend_from_slice(&entry.mtime_ns.to_le_bytes());
            payload.extend_from_slice(&entry.ctime_ns.to_le_bytes());
            payload.extend_from_slice(&entry.ino.to_le_bytes());
            payload.extend_from_slice(&entry.content_hash64.to_le_bytes());
            payload.extend_from_slice(&entry.size_bytes.to_le_bytes());
            payload.extend_from_slice(&entry.line_count.to_le_bytes());
            payload.extend_from_slice(&(entry.symbols.len() as u32).to_le_bytes());
            for sym in entry.symbols.iter() {
                payload.push(sym.kind as u8);
                write_str(&mut payload, &sym.name);
                payload.extend_from_slice(&sym.start_line.to_le_bytes());
                payload.extend_from_slice(&sym.end_line.to_le_bytes());
            }
            count += 1;
        }

        let checksum = fast_hash64(&payload[HEADER_BYTES..]);
        payload[..8].copy_from_slice(SNAPSHOT_MAGIC);
        payload[8..12].copy_from_slice(&SNAPSHOT_FORMAT_TAG.to_le_bytes());
        payload[12..16].copy_from_slice(&count.to_le_bytes());
        payload[16..HEADER_BYTES].copy_from_slice(&checksum.to_le_bytes());
        write_private_0600(&self.snapshot_path, &payload)?;
        self.dirty_since_save.store(false, Ordering::Relaxed);
        self.last_save_ms.store(now_ms(), Ordering::Relaxed);
        Ok(())
    }

    pub fn load_snapshot(&self) -> Result<usize, String> {
        if !self.snapshot_path.is_file() {
            return Ok(0);
        }
        let f = File::open(&self.snapshot_path).map_err(|e| e.to_string())?;
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if !(HEADER_BYTES as u64..=SNAPSHOT_DISK_CAP_BYTES as u64).contains(&len) {
            return Err("snapshot size out of bounds".to_string());
        }
        let mut raw = Vec::with_capacity(len as usize);
        f.take(len).read_to_end(&mut raw).map_err(|e| e.to_string())?;
        if raw.len() != len as usize { return Err("snapshot truncated during read".to_string()); }

        if &raw[0..8] != SNAPSHOT_MAGIC {
            return Err("snapshot magic mismatch (expected ACTXSNP2)".to_string());
        }
        let tag = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if tag != SNAPSHOT_FORMAT_TAG {
            return Err("snapshot format mismatch".to_string());
        }
        let count = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
        let expected_sum = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let body = &raw[HEADER_BYTES..];
        if fast_hash64(body) != expected_sum {
            return Err("snapshot checksum mismatch".to_string());
        }

        let mut cur = 0usize;
        let mut loaded = 0usize;
        for _ in 0..count {
            let norm = read_str_slice(body, &mut cur)?;
            let rel = read_str_slice(body, &mut cur)?;
            let mtime_ns = read_u64(body, &mut cur)?;
            let ctime_ns = read_u64(body, &mut cur)?;
            let ino = read_u64(body, &mut cur)?;
            let content_hash64 = read_u64(body, &mut cur)?;
            let size_bytes = read_u32(body, &mut cur)?;
            let line_count = read_u32(body, &mut cur)?;
            let sym_count = read_u32(body, &mut cur)? as usize;
            if sym_count > crate::parser::MAX_OUTLINE_SYMBOLS {
                return Err("corrupt symbol count".to_string());
            }
            let mut symbols = Vec::with_capacity(sym_count.min(1024));
            for _ in 0..sym_count {
                let kind_tag = read_u8(body, &mut cur)?;
                let kind = SymbolKind::from_tag(kind_tag)
                    .ok_or_else(|| "invalid symbol kind tag in snapshot".to_string())?;
                let name = read_str_slice(body, &mut cur)?;
                let start_line = read_u32(body, &mut cur)?;
                let end_line = read_u32(body, &mut cur)?;
                symbols.push(SymbolSpan {
                    kind,
                    name: name.into(),
                    signature: "".into(),
                    start_line,
                    end_line,
                });
            }
            let charge = symbol_bytes(&symbols);
            if charge > self.max_ram_bytes.saturating_sub(self.used_ram_bytes()) {
                break;
            }
            let (path_id, key_arc) = self.intern_path(norm);
            let s_idx = shard_idx_for(norm);
            let tick = self.next_tick();
            if let Ok(mut guard) = self.shards[s_idx].write() {
                let old = guard.insert(
                    Arc::clone(&key_arc),
                    Arc::new(CachedFile {
                        norm_path: key_arc,
                        rel_path: rel.into(),
                        mtime_ns,
                        ctime_ns,
                        ino,
                        content_hash64,
                        path_id,
                        size_bytes,
                        line_count,
                        symbols: Arc::from(symbols),
                        body: None,
                        last_access: AtomicU64::new(tick),
                    }),
                );
                self.snapshot_symbol_bytes.fetch_add(charge, Ordering::Relaxed);
                if let Some(old) = old { self.release_entry(&old); }
                loaded += 1;
            }
        }
        Ok(loaded)
    }
}

pub fn verify_snapshot_metadata_only(path: &Path) -> Result<(u32, u64), String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!("snapshot permissions {:o} are wider than 0600", mode));
        }
    }
    if meta.len() > SNAPSHOT_DISK_CAP_BYTES as u64 {
        return Err("snapshot size out of bounds".to_string());
    }
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    if raw.len() < HEADER_BYTES {
        return Err("snapshot header truncated".to_string());
    }
    if &raw[0..8] != SNAPSHOT_MAGIC {
        return Err("snapshot magic is not ACTXSNP2".to_string());
    }
    let tag = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if tag != SNAPSHOT_FORMAT_TAG {
        return Err(format!("unexpected snapshot format tag {}", tag));
    }
    let count = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let expected_sum = u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    if fast_hash64(&raw[HEADER_BYTES..]) != expected_sum {
        return Err("snapshot checksum mismatch".to_string());
    }
    Ok((count, meta.len()))
}

#[inline]
fn write_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

#[inline]
fn read_u8(buf: &[u8], cur: &mut usize) -> Result<u8, String> {
    if *cur + 1 > buf.len() {
        return Err("truncated u8".to_string());
    }
    let v = buf[*cur];
    *cur += 1;
    Ok(v)
}

#[inline]
fn read_u32(buf: &[u8], cur: &mut usize) -> Result<u32, String> {
    let i = *cur;
    if i + 4 > buf.len() {
        return Err("truncated u32".to_string());
    }
    let v = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
    *cur = i + 4;
    Ok(v)
}

#[inline]
fn read_u64(buf: &[u8], cur: &mut usize) -> Result<u64, String> {
    let i = *cur;
    if i + 8 > buf.len() {
        return Err("truncated u64".to_string());
    }
    let v = u64::from_le_bytes([
        buf[i],
        buf[i + 1],
        buf[i + 2],
        buf[i + 3],
        buf[i + 4],
        buf[i + 5],
        buf[i + 6],
        buf[i + 7],
    ]);
    *cur = i + 8;
    Ok(v)
}

#[inline]
fn read_str_slice<'a>(buf: &'a [u8], cur: &mut usize) -> Result<&'a str, String> {
    let len = read_u32(buf, cur)? as usize;
    if len > (MAX_SINGLE_FILE_CACHE_BYTES << 1) || *cur + len > buf.len() {
        return Err("truncated string".to_string());
    }
    let s = std::str::from_utf8(&buf[*cur..*cur + len])
        .map_err(|_| "invalid UTF-8 in snapshot".to_string())?;
    *cur += len;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::MAX_OUTLINE_NAME_BYTES;
    use std::fmt::Write;

    #[test]
    fn large_toml_prefix_is_bounded_in_ram_and_snapshot_round_trip() {
        let dir = std::env::temp_dir().join(format!("ctx-prefix-{}-{}", std::process::id(), now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        let path = dir.join("snapshot.bin");
        let first = dir.join("a.toml");
        let second = dir.join("b.toml");
        let mut text = format!("[{}]\n", "p".repeat(900));
        for i in 0..80_000 {
            writeln!(text, "k{i:05}=1").unwrap();
        }
        assert!(text.len() <= MAX_SINGLE_FILE_CACHE_BYTES);
        fs::write(&first, &text).unwrap();
        fs::write(&second, &text).unwrap();
        let store = RamStore::new(path.clone());
        let a = store.get_full_entry(&first, Some(&dir)).unwrap();
        let b = store.get_full_entry(&second, Some(&dir)).unwrap();
        assert!(Arc::ptr_eq(&a.symbols, &b.symbols));
        let count = a.symbols.len();
        let names: usize = a.symbols.iter().map(|s| s.name.len()).sum();
        let signatures: usize = a.symbols.iter().map(|s| s.signature.len()).sum();
        // Each additional key would need 900 bytes, a dot and six name bytes.
        assert!(names <= MAX_OUTLINE_NAME_BYTES && names + 907 > MAX_OUTLINE_NAME_BYTES);
        let outline = count * std::mem::size_of::<SymbolSpan>() + names;
        let charged = text.len() + 80_001 * 4 + outline + signatures;
        assert_eq!(store.used_ram_bytes(), charged);
        // Two equal-sized entries would exceed this budget by exactly one byte.
        let entry_size = 52 + b.norm_path.len() + b.rel_path.len() + 13 * count + names;
        let budget = 24 + 2 * entry_size - 1;
        store.save_snapshot_bounded(budget).unwrap();
        let (files, bytes) = verify_snapshot_metadata_only(&path).unwrap();
        assert_eq!(files, 1);
        assert_eq!(bytes as usize, 24 + entry_size);
        assert!(bytes <= SNAPSHOT_DISK_CAP_BYTES as u64);

        let mut restored = RamStore::new(path);
        assert_eq!(restored.cached_file_count(), 1);
        assert_eq!(restored.used_ram_bytes(), outline);
        let meta = restored.get_outline_entry(&second, Some(&dir)).unwrap();
        assert!(!meta.has_body());
        assert_eq!(meta.symbols.len(), count);
        assert_eq!(meta.symbols.last().unwrap().name, b.symbols.last().unwrap().name);
        let _full = restored.get_full_entry(&second, Some(&dir)).unwrap();
        assert_eq!(restored.used_ram_bytes(), charged);
        restored.max_ram_bytes = 1;
        restored.evict_if_needed(1);
        assert_eq!(restored.used_ram_bytes(), 0);
        assert_eq!(restored.cached_file_count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }
}
