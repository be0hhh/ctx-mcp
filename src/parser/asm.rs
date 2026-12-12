//! Shared source grammar for the assembly outline and static instruction audit.

use super::{compact_ws, SymbolKind, SymbolSpan};
use crate::base::simd::line_slice_at;
use std::borrow::Cow;
use std::collections::HashSet;

/// GAS uses ';' between statements even in Intel syntax. NASM and most
/// disassembly listings use it for comments.
pub(crate) fn gas_source(ext: &str) -> bool {
    ext.eq_ignore_ascii_case("s")
}

/// Split the returned text with lines() while keeping one physical line number.
pub(crate) fn source_line<'a>(line: &'a str, in_block_comment: &mut bool, gas: bool) -> Cow<'a, str> {
    clean_line(line, in_block_comment, gas, false)
}

pub(super) fn code_line<'a>(line: &'a str, in_block_comment: &mut bool, ext: &str) -> Cow<'a, str> {
    clean_line(line, in_block_comment, gas_source(ext), true)
}

fn clean_line<'a>(line: &'a str, in_block_comment: &mut bool, gas: bool, mask_strings: bool) -> Cow<'a, str> {
    let bytes = line.as_bytes();
    let mut quote = None;
    let mut masked = None;
    let mut i = 0;
    while i < bytes.len() {
        if *in_block_comment || (quote.is_none() && bytes[i..].starts_with(b"/*")) {
            let start = i;
            if !*in_block_comment {
                i += 2;
            }
            let Some(end) = bytes[i..].windows(2).position(|w| w == b"*/") else {
                *in_block_comment = true;
                i = start;
                break;
            };
            *in_block_comment = false;
            i += end + 2;
            masked.get_or_insert_with(|| bytes.to_vec())[start..i].fill(b' ');
            continue;
        }
        let b = bytes[i];
        if let Some(delimiter) = quote {
            if b == delimiter {
                quote = None;
            } else {
                let start = i;
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                if mask_strings {
                    masked.get_or_insert_with(|| bytes.to_vec())[start..=i].fill(b' ');
                }
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b';' {
            if !gas {
                break;
            }
            // The search buffer preserves all physical line breaks and offsets.
            if !mask_strings {
                masked.get_or_insert_with(|| bytes.to_vec())[i] = b'\n';
            }
        } else if bytes[i..].starts_with(b"//")
            || (b == b'#' && !matches!(bytes.get(i + 1), Some(b'0'..=b'9' | b'-' | b'+' | b':'))
                && !line[i..].starts_with("#define"))
        {
            break;
        }
        i += 1;
    }
    if let Some(mut buffer) = masked {
        buffer.truncate(i);
        Cow::Owned(String::from_utf8(buffer).expect("comment delimiters are ASCII"))
    } else {
        Cow::Borrowed(&line[..i])
    }
}

pub(crate) fn is_local(name: &str) -> bool {
    name.starts_with('.') || name.starts_with("LBB") || name.starts_with("Ltmp")
        || name.starts_with("Lfunc_") || name.starts_with("%%")
        || name.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

pub(crate) fn split_op(line: &str) -> (&str, &str) {
    let end = line.find(char::is_whitespace).unwrap_or(line.len());
    (&line[..end], line[end..].trim_start())
}

fn name_arg(s: &str) -> &str {
    s.split([',', ' ', '\t', ':', '(', ']']).next().unwrap_or("").trim_matches('"')
}

fn data_op(op: &str) -> bool {
    matches!(op, "db" | "dw" | "dd" | "dq" | "dt" | "do" | "dy" | "dz"
        | "resb" | "resw" | "resd" | "resq" | "rest" | "reso" | "resy" | "resz"
        | ".byte" | ".word" | ".long" | ".quad" | ".short" | ".asciz" | ".ascii" | ".string")
}

#[derive(Default)]
pub(crate) struct SourceState {
    data: bool,
    macro_depth: usize,
    continuation: bool,
    declared: HashSet<String>,
    typed_function: bool,
    object: Option<String>,
}

pub(crate) enum Statement<'a> {
    Section(&'a str),
    Macro(&'a str),
    InlineMacro(&'a str),
    EndMacro,
    Declaration,
    Label { name: &'a str, local: bool, function: bool },
    End,
    Constant(&'a str),
    Directive,
    Other,
}

impl SourceState {
    /// Return the structural event and the instruction on the same line, if
    /// any. Macro bodies and data never reach the instruction counters.
    pub(crate) fn parse<'a>(&mut self, line: &'a str) -> (Statement<'a>, &'a str) {
        use Statement::*;
        let (token, args) = split_op(line);
        let op = token.trim_start_matches('[').to_ascii_lowercase();
        let arg = name_arg(args);
        if self.continuation {
            self.continuation = line.ends_with('\\');
            return (if self.continuation { Other } else { EndMacro }, "");
        }
        if matches!(op.as_str(), ".macro" | "%macro" | "%imacro") {
            self.macro_depth += 1;
            return (if self.macro_depth == 1 { Macro(arg) } else { Other }, "");
        }
        if self.macro_depth != 0 {
            if matches!(op.as_str(), ".endm" | ".endmacro" | "%endmacro") {
                self.macro_depth -= 1;
            }
            return (if self.macro_depth == 0 { EndMacro } else { Other }, "");
        }
        if let Some((left, right)) = line.split_once(':') {
            let name = left.trim_end().trim_matches('"');
            if !name.is_empty() && !name.contains(char::is_whitespace)
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.$@?%".contains(&b))
            {
                let inline = right.trim_start_matches(':').trim_start();
                let inline_op = split_op(inline).0.to_ascii_lowercase();
                let object = self.object.as_deref() == Some(name) || data_op(&inline_op);
                let declared = self.declared.remove(name);
                let local = !declared && !object && (is_local(name) || self.typed_function);
                let function = !self.data && !object && !local;
                if object {
                    self.object = None;
                }
                let insn = if self.data || object || inline_op.starts_with('.') { "" } else { inline };
                return (Label { name, local, function }, insn);
            }
        }
        match op.as_str() {
            "#define" | "%define" | "%idefine" => {
                self.continuation = line.ends_with('\\');
                (if self.continuation { Macro(arg) } else { InlineMacro(arg) }, "")
            }
            ".section" | ".pushsection" | "section" | "segment" | ".text" | ".data"
            | ".bss" | ".rodata" | ".code" | ".popsection" | ".previous" => {
                let section = if matches!(op.as_str(), ".section" | ".pushsection" | "section" | "segment") {
                    arg
                } else {
                    token
                };
                let lower = section.to_ascii_lowercase();
                self.data = !(lower.contains("text") || lower.contains("code")
                    || matches!(lower.as_str(), ".init" | ".fini" | ".popsection" | ".previous")
                    || args.contains("\"ax"));
                self.typed_function = false;
                (Section(section), "")
            }
            ".global" | ".globl" | "global" | ".weak" | ".type" | "public" => {
                self.typed_function = op == ".type" && args.contains("function");
                if op == ".type" && args.contains("object") {
                    self.object = Some(arg.to_owned());
                }
                for name in args.split(',').map(|s| name_arg(s.trim())).filter(|n| !n.is_empty()) {
                    self.declared.insert(name.to_owned());
                    if op == ".type" {
                        break;
                    }
                }
                (Declaration, "")
            }
            ".cfi_startproc" | ".seh_proc" => {
                self.typed_function = true;
                (Directive, "")
            }
            ".size" | ".endfunc" | ".cfi_endproc" | ".seh_endproc" | ".end" => {
                self.typed_function = false;
                (End, "")
            }
            ".equ" | ".equiv" | ".set" | ".comm" | ".lcomm" => (Constant(arg), ""),
            ".loc" | ".file" | ".p2align" | ".align" | "align" | "" => (Other, ""),
            "bits" | "default" | "extern" | "common" | "absolute" | "org" | "cpu" => (Directive, ""),
            _ if op.starts_with(".cfi_") || data_op(&op) => (Other, ""),
            _ if op.starts_with(['.', '%', '[']) => (Directive, ""),
            _ if args.starts_with('=') || arg.eq_ignore_ascii_case("equ")
                || data_op(&arg.to_ascii_lowercase()) => (Constant(token), ""),
            _ if self.data => (Other, ""),
            _ => (Other, line),
        }
    }
}

pub(crate) fn parse_asm(text: &str, line_offsets: &[u32], ext: &str) -> Vec<SymbolSpan> {
    use Statement::*;
    let mut symbols: Vec<SymbolSpan> = Vec::new();
    let mut state = SourceState::default();
    let (mut section, mut owner, mut local, mut mac) = (None, None, None, None);
    let mut closed = None;
    let mut add_statement = |line: &str, number: u32| {
        let (event, _) = state.parse(line);
        let next = Some(symbols.len());
        let symbol = match event {
            Section(name) => {
                section = next;
                owner = None;
                local = None;
                Some((SymbolKind::Namespace, name.to_owned()))
            }
            Macro(name) => {
                mac = next;
                Some((SymbolKind::Macro, name.to_owned()))
            }
            InlineMacro(name) => Some((SymbolKind::Macro, name.to_owned())),
            EndMacro => None,
            Label { name, local: true, .. } if owner.is_some() => {
                local = next;
                let parent: &SymbolSpan = &symbols[owner.unwrap()];
                Some((SymbolKind::Sym, format!("{}::{name}", parent.name)))
            }
            Label { name, function, .. } => {
                owner = next;
                local = None;
                Some((if function { SymbolKind::Function } else { SymbolKind::Sym }, name.to_owned()))
            }
            Declaration => {
                owner = None;
                local = None;
                Some((SymbolKind::Key, line.to_owned()))
            }
            Constant(name) => Some((SymbolKind::Sym, name.to_owned())),
            Directive => Some((SymbolKind::Key, split_op(line).0.to_owned())),
            End => {
                local = None;
                // Compilers often emit .size immediately after .cfi_endproc.
                if let (None, Some(index)) = (owner, closed) {
                    let last: &SymbolSpan = &symbols[index];
                    let (op, args) = split_op(line);
                    if op == ".size" && name_arg(args) == last.name.as_ref() {
                        owner = Some(index);
                    }
                }
                None
            }
            Other => None,
        };
        if let Some((kind, name)) = symbol {
            symbols.push(SymbolSpan {
                kind,
                name: compact_ws(&name, 512),
                signature: compact_ws(line, 140),
                start_line: number,
                end_line: number,
            });
        }
        for i in [section, owner, local, mac].into_iter().flatten() {
            symbols[i].end_line = number;
        }
        closed = None;
        match event {
            EndMacro => mac = None,
            End => closed = owner.take(),
            _ => {}
        }
    };
    let gas = gas_source(ext);
    let mut block = false;
    for number in 1..=line_offsets.len() as u32 {
        let source = source_line(line_slice_at(text, line_offsets, number), &mut block, gas);
        for line in source.lines().map(str::trim).filter(|s| !s.is_empty()) {
            add_statement(line, number);
        }
    }
    symbols
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::simd::scan_source_bytes;

    fn spans(ext: &str, source: &str) -> Vec<SymbolSpan> {
        let src = scan_source_bytes(source.as_bytes().to_vec()).unwrap();
        parse_asm(&src.text, &src.line_offsets, ext)
    }

    #[test]
    fn gas_function_and_local_ranges_include_inline_instructions() {
        let syms = spans("s", ".text\n.globl mix\n.type mix,%function\nmix:\n.cfi_startproc\n\
            .Ltop: add v1.4s, v2.4s, v3.4s\ncbnz x0, .Ltop\n1: bl finish\n\
            .cfi_endproc\n.size mix, .-mix\n.section .rodata\ncount: .word 0\n");
        for (name, kind, start, end) in [
            (".text", SymbolKind::Namespace, 1, 10),
            (".globl mix", SymbolKind::Key, 2, 2),
            ("mix", SymbolKind::Function, 4, 10),
            ("mix::.Ltop", SymbolKind::Sym, 6, 7),
            ("mix::1", SymbolKind::Sym, 8, 8),
            (".rodata", SymbolKind::Namespace, 11, 12),
            ("count", SymbolKind::Sym, 12, 12),
        ] {
            let sym = syms.iter().find(|s| s.name.as_ref() == name).unwrap();
            assert_eq!((sym.kind, sym.start_line, sym.end_line), (kind, start, end), "{name}");
        }
    }

    #[test]
    fn nasm_scopes_reused_labels_and_hides_macro_bodies_and_comments() {
        let syms = spans("nasm", "section .text\nglobal run, slow\n%macro WRAP 1\ninside: ret\n%endmacro\n\
            run: push rbp ; fake: ret\n.loop: jnz .loop\nret\n/* another:\nignored: */ slow:\n\
            .loop: ret\nsection .data\nvalue dq 1\n");
        for (name, start, end) in [("WRAP", 3, 5), ("run", 6, 8), ("run::.loop", 7, 8),
            ("slow", 10, 11), ("slow::.loop", 11, 11), ("value", 13, 13)]
        {
            assert!(syms.iter().any(|s| s.name.as_ref() == name && s.start_line == start && s.end_line == end), "{name}");
        }
        assert!(!syms.iter().any(|s| matches!(s.name.as_ref(), "inside" | "ignored" | "fake" | "another")));
        assert!(syms.iter().any(|s| s.kind == SymbolKind::Macro && s.name.as_ref() == "WRAP"));
    }

    #[test]
    fn gas_separators_preserve_physical_lines_and_nasm_comments_stay_hidden() {
        use crate::parser::{build_cleaned_code_buffer_for_ext, clean_lang_tag, extract_symbols};
        use std::path::Path;

        let source = "run: nop; .loop: nop; /* ; fake: ret */ ret # ; bad: ret\n\
            .ascii \"; quoted: ret\"; next: ret\n";
        let src = scan_source_bytes(source.as_bytes().to_vec()).unwrap();
        let gas = Path::new("kernel.S");
        let nasm = Path::new("kernel.nasm");
        let symbols = |path: &Path| extract_symbols(path, &src.text, &src.line_offsets);
        let outline = symbols(gas);
        for (name, number) in [("run", 1), ("run::.loop", 1), ("next", 2)] {
            assert!(outline.iter().any(|s| s.name.as_ref() == name && s.start_line == number), "{name}");
        }
        assert_eq!(outline.len(), 3);
        assert_eq!(symbols(nasm).len(), 1);
        assert_ne!(clean_lang_tag(gas), clean_lang_tag(nasm));
        for ext in ["s", "S", "asm", "nasm"] {
            let clean = build_cleaned_code_buffer_for_ext(source, ext);
            assert_eq!(clean.len(), source.len());
            assert_eq!(clean.find('\n'), source.find('\n'));
            assert_eq!(clean.contains(".loop"), matches!(ext, "s" | "S"));
            assert!(!clean.contains("quoted") && !clean.contains("fake") && !clean.contains("bad"));
        }
    }

    #[test]
    fn source_comments_preserve_immediates_strings_and_offsets() {
        let mut block = false;
        assert_eq!(source_line("tbz x0,#3,done // ignored", &mut block, true), "tbz x0,#3,done ");
        assert_eq!(source_line(".ascii \"#;//\" # ignored", &mut block, true), ".ascii \"#;//\" ");
        assert_eq!(source_line("/*xx*/add # ignored", &mut block, true), "      add ");
        assert_eq!(code_line(".ascii \"#;//\" # ignored", &mut block, "S"), ".ascii \"    \" ");
    }
}
