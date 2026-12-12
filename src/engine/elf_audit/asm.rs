//! Streaming GNU/LLVM disassembly and source scanner with per-function counts.

use super::elf::MAX_AUDIT_FILE_BYTES;
use super::isa::{classify, Arch};
use crate::parser::asm::{gas_source, is_local, source_line, split_op, SourceState, Statement};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

const MAX_LINE_BYTES: u64 = 1024 * 1024;
const EDGE_LIMIT: usize = 32;

#[derive(Default)]
pub(super) struct AsmCounts {
    pub arch: Arch,
    pub total_insns: usize,
    pub vzeroupper: usize,
    pub zmm: usize,
    pub divq_idivq: usize,
    pub tls_get_addr: usize,
    pub rep_stos: usize,
    pub indirect_callq: usize,
    pub direct_calls: usize,
    pub indirect_calls: usize,
    pub conditional_branches: usize,
    pub unconditional_branches: usize,
    pub integer_divisions: usize,
    pub sse: usize,
    pub avx: usize,
    pub avx512: usize,
    pub neon: usize,
    pub stack_ops: usize,
    pub per_fn_insns: BTreeMap<String, usize>,
    pub edges: BTreeSet<(String, &'static str, String)>,
    pub edges_truncated: bool,
}

impl AsmCounts {
    pub(super) fn metrics(&self) -> [(&'static str, usize); 10] {
        [
            ("direct_calls", self.direct_calls),
            ("indirect_calls", self.indirect_calls),
            ("conditional_branches", self.conditional_branches),
            ("unconditional_branches", self.unconditional_branches),
            ("integer_divisions", self.integer_divisions),
            ("sse", self.sse),
            ("avx", self.avx),
            ("avx512", self.avx512),
            ("neon", self.neon),
            ("stack_ops", self.stack_ops),
        ]
    }

    fn record_edge(&mut self, caller: &str, action: &'static str, insn: &str) {
        let dest = if let Some((_, symbol)) = insn.split_once('<') {
            symbol.rsplit_once('>').map_or("", |(name, _)| name)
        } else {
            let last = insn.rsplit(',').next().unwrap_or("");
            let arg = last.split_ascii_whitespace().next_back().unwrap_or("");
            arg.split('@').next().unwrap_or("")
        };
        let dest = dest.split("+0x").next().unwrap_or("");
        if dest.is_empty() || is_local(dest) || caller == dest {
            return;
        }
        if self.edges.len() < EDGE_LIMIT {
            self.edges.insert((caller.to_owned(), action, dest.to_owned()));
        } else {
            self.edges_truncated = true;
        }
    }
}

fn function_header(line: &str) -> Option<&str> {
    let (address, name) = line.strip_suffix(">:")?.split_once('<')?;
    if !address.is_empty() && (!address.ends_with(char::is_whitespace)
        || !address.trim_end().bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    (!name.is_empty()).then_some(name)
}

/// GNU x86 and LLVM list bytes, GNU AArch64 usually prints a single word.
/// Avoid interpreting a bare hex-like source label (e.g. "add:") as an address.
fn addressed_instruction(line: &str, listing: bool) -> Option<&str> {
    let (address, rest) = line.split_once(':')?;
    if address.is_empty() || !address.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut text = rest.trim_start();
    let mut raw = false;
    loop {
        let (token, tail) = split_op(text);
        if !matches!(token.len(), 2 | 8) || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            break;
        }
        raw = true;
        text = tail;
    }
    if !listing && !raw {
        return None;
    }
    Some(text)
}

#[derive(Default)]
struct Scanner {
    source: SourceState,
    gas: bool,
    in_comment: bool,
    listing: bool,
    current: Option<String>,
    lower: String,
}

impl Scanner {
    fn scan(&mut self, raw: &str, counts: &mut AsmCounts) {
        let source = source_line(raw, &mut self.in_comment, self.gas && !self.listing);
        for line in source.lines().map(str::trim).filter(|s| !s.is_empty()) {
            self.scan_statement(line, counts);
        }
    }

    fn scan_statement(&mut self, line: &str, counts: &mut AsmCounts) {
        let format = line.rsplit_once(':')
            .and_then(|(_, text)| text.trim_start().strip_prefix("file format "));
        if format.is_some() || line.starts_with("Disassembly of section ") {
            self.listing = true;
            self.current = None;
            if let Some(format) = format {
                counts.arch.observe_header(split_op(format.trim()).0);
            }
            return;
        }
        if let Some(name) = function_header(line) {
            self.listing = true;
            if !is_local(name) && !name.contains("+0x") {
                self.current = Some(name.to_owned());
            }
            return;
        }
        let insn = if let Some(text) = addressed_instruction(line, self.listing) {
            text
        } else if self.listing {
            // Ignore interleaved source, relocations and section metadata.
            return;
        } else {
            let (event, insn) = self.source.parse(line);
            match event {
                Statement::Label { name, local: false, function } => {
                    self.current = function.then(|| name.to_owned());
                }
                Statement::Section(_) | Statement::End | Statement::Declaration => self.current = None,
                Statement::Directive if matches!(split_op(line).0, ".intel_syntax" | ".att_syntax" | ".arch") => {
                    counts.arch.observe_header(line);
                }
                _ => {}
            }
            insn
        };
        if !insn.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) || insn.starts_with("R_") {
            return;
        }
        counts.total_insns += 1;
        self.lower.clear();
        self.lower.push_str(insn);
        self.lower.make_ascii_lowercase();
        let action = classify(&self.lower, counts);
        if let Some(name) = self.current.as_deref() {
            if let Some(slot) = counts.per_fn_insns.get_mut(name) {
                *slot += 1;
            } else {
                counts.per_fn_insns.insert(name.to_owned(), 1);
            }
            if let Some(action) = action {
                counts.record_edge(name, action, insn);
            }
        }
    }
}

pub(super) fn scan_asm_file(path: &Path, arch: Arch) -> Result<AsmCounts, String> {
    // Check before open so an admitted FIFO cannot block a passive audit.
    let meta = path.metadata()
        .map_err(|e| format!("cannot stat ASM file {}: {}", path.display(), e))?;
    if !meta.is_file() {
        return Err(format!("ASM path is not a regular file: {}", path.display()));
    }
    if meta.len() > MAX_AUDIT_FILE_BYTES {
        return Err(format!("ASM file exceeds {MAX_AUDIT_FILE_BYTES} bytes: {}", path.display()));
    }
    let file = File::open(path)
        .map_err(|e| format!("cannot open ASM file {}: {}", path.display(), e))?;
    let mut reader = BufReader::new(file.take(MAX_AUDIT_FILE_BYTES + 1));
    let mut counts = AsmCounts { arch, ..AsmCounts::default() };
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
    let mut scanner = Scanner { gas: gas_source(ext), ..Scanner::default() };
    let mut buf = String::with_capacity(512);
    let mut total = 0;
    loop {
        buf.clear();
        let read = (&mut reader).take(MAX_LINE_BYTES + 1).read_line(&mut buf)
            .map_err(|e| format!("cannot read ASM text {}: {}", path.display(), e))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > MAX_AUDIT_FILE_BYTES || read as u64 > MAX_LINE_BYTES || buf.contains('\0') {
            return Err(format!("ASM input exceeds text limits or contains binary data: {}", path.display()));
        }
        scanner.scan(&buf, &mut counts);
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(source: &str, arch: Arch) -> AsmCounts {
        let mut counts = AsmCounts { arch, ..AsmCounts::default() };
        let mut scanner = Scanner::default();
        for line in source.lines() {
            scanner.scan(line, &mut counts);
        }
        counts
    }

    #[test]
    fn listing_arch_comes_from_format_not_filename_or_section() {
        let listing = "C:\\logs\\arm64-host.o: file format elf64-x86-64\n\
            Disassembly of section .text.arm64:\n00000000 <run>:\n\
            0: 48 f7 f1 divq %rcx\n3: c3 ret\n";
        let x = count(listing, Arch::Auto);
        assert_eq!((x.arch, x.total_insns, x.integer_divisions), (Arch::X86, 2, 1));
        let a = count("x86-64.o: file format elf64-littleaarch64\n0: udiv x0, x0, x1\n", Arch::Auto);
        assert_eq!((a.arch, a.integer_divisions), (Arch::AArch64, 1));
    }

    #[test]
    fn intel_and_att_sources_count_instructions_not_directives_or_comments() {
        let source = ".intel_syntax noprefix\n.text\n.global run\nrun: PUSH rbp\n\
            MOVDQU xmm0, xmm1 ; vzeroupper\nvmovaps ymm0, ymm1\n\
            vaddps zmm1{k1}, zmm2, zmm3\ncall Helper\ncall qword ptr [rax]\n\
            CALL r11\nidiv rcx // __tls_get_addr\n.loop: jnz .loop\njmp Done\n\
            .att_syntax prefix\nHelper: callq *%rax\ndivl %ecx # zmm17\n\
            movq 8(%rsp),%rax\nretq\n.data\nline: .ascii \"call __tls_get_addr\"\n";
        let c = count(source, Arch::Auto);
        assert_eq!(c.arch, Arch::X86);
        assert_eq!((c.total_insns, c.per_fn_insns["run"], c.per_fn_insns["Helper"]), (14, 10, 4));
        assert_eq!((c.direct_calls, c.indirect_calls, c.integer_divisions), (1, 3, 2));
        assert_eq!((c.conditional_branches, c.unconditional_branches, c.stack_ops), (1, 1, 2));
        assert_eq!((c.sse, c.avx, c.avx512, c.neon, c.zmm), (1, 1, 1, 0, 3));
        assert_eq!((c.tls_get_addr, c.vzeroupper), (0, 0));
        assert!(c.edges.contains(&("run".to_owned(), "call", "Helper".to_owned())));
        assert!(c.edges.contains(&("run".to_owned(), "jump", "Done".to_owned())));
        assert_eq!(c.edges.len(), 2);
    }

    #[test]
    fn arm_sources_and_gnu_and_llvm_listings_use_arm_rules() {
        let listing = "test.o: file format elf64-littleaarch64\n0000000000000000 <mix>:\n\
            0: a9bf7bfd stp x29, x30, [sp, #-16]!\n4: 94000002 bl c <Helper>\n\
            8: 00 00 3f d6 blr x0\nc: 4ea28420 add v0.4s, v1.4s, v2.4s\n\
            10: udiv x0,x1,x2\n14: sdiv w0,w1,w2\n18: cbnz x0, 0 <mix>\n\
            1c: b.eq 8 <mix+0x8>\n20: b 30 <Done>\n24: br x1\n\
            28: ldp x29, x30, [sp], #16\n2c: ret\n30: .word 0xdeadbeef\n";
        let c = count(listing, Arch::Auto);
        assert_eq!(c.arch, Arch::AArch64);
        assert_eq!((c.total_insns, c.per_fn_insns["mix"]), (12, 12));
        assert_eq!((c.direct_calls, c.indirect_calls, c.integer_divisions), (1, 1, 2));
        assert_eq!((c.conditional_branches, c.unconditional_branches, c.stack_ops), (2, 2, 2));
        assert_eq!((c.sse, c.avx, c.avx512, c.neon, c.zmm), (0, 0, 0, 1, 0));
        assert_eq!(c.edges.len(), 2);

        let asm = ".macro twice rd\nbl hidden\n.endm\n.text\nrun:\nsub sp, sp, #16\n\
            1: tbz w1, #3, 1b\nbl helper\nstr q2, [sp]\nret";
        let c = count(asm, Arch::Auto);
        assert_eq!((c.arch, c.total_insns, c.direct_calls), (Arch::AArch64, 5, 1));
        assert_eq!((c.conditional_branches, c.stack_ops, c.neon), (1, 2, 1));
    }

    #[test]
    fn forced_architectures_never_mix_division_call_or_simd_rules() {
        let mixed = "divq %rsi\nudiv x0, x0, x2\nbl fn1\ncall *%rax\n\
            vaddps %ymm0, %ymm1, %ymm2\nadd v0.4s, v1.4s, v2.4s";
        let x = count(mixed, Arch::X86);
        let a = count(mixed, Arch::AArch64);
        assert_eq!((x.integer_divisions, x.direct_calls, x.indirect_calls, x.avx, x.neon), (1, 0, 1, 1, 0));
        assert_eq!((a.integer_divisions, a.direct_calls, a.indirect_calls, a.avx, a.neon), (1, 1, 0, 0, 1));
    }

    #[test]
    fn objdump_headers_continuations_and_vzeroupper_are_tracked_per_function() {
        let dump = "\
sample.elf:     file format elf64-x86-64\n\
\n\
Disassembly of section .text:\n\
\n\
0000000000401000 <demo::Book<32>::apply(int const&)>:\n\
  401000:\tc5 f8 77             \tvzeroupper\n\
  401003:\t66 66 2e 0f 1f 84 00 \tnopw   %cs:0x0(%rax,%rax,1)\n\
  40100a:\t00 00 00 00\n\
  40100e:\tc3                   \tret\n\
<bare_fn>:\n\
  401010:\t48 f7 f1             \tdivq   %rcx\n\
  401013:\t...\n\
  401014:\tc3                   \tret\n";

        let counts = count(dump, Arch::Auto);
        assert_eq!(counts.total_insns, 5);
        assert_eq!(counts.vzeroupper, 1);
        assert_eq!(counts.divq_idivq, 1);
        assert_eq!(
            counts.per_fn_insns.get("demo::Book<32>::apply(int const&)"),
            Some(&3)
        );
        assert_eq!(counts.per_fn_insns.get("bare_fn"), Some(&2));
    }
}
