//! Architecture-specific classification of one decoded text instruction.

use super::asm::AsmCounts;
use crate::parser::asm::split_op;

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) enum Arch {
    #[default]
    Auto,
    X86,
    AArch64,
}

impl Arch {
    pub(super) fn parse(value: Option<&str>) -> Result<Self, String> {
        match value.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "x86-64" | "x86_64" | "amd64" => Ok(Self::X86),
            "aarch64" | "arm64" => Ok(Self::AArch64),
            _ => Err("expected architecture auto, x86-64 or aarch64".to_owned()),
        }
    }

    pub(super) fn from_machine(machine: u16) -> Self {
        match machine {
            62 => Self::X86,
            183 => Self::AArch64,
            _ => Self::Auto,
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86-64",
            Self::AArch64 => "aarch64",
            Self::Auto => "undetermined",
        }
    }

    /// Expects only the object format token or an architecture directive.
    /// Paths and section names can themselves mention other architectures.
    pub(super) fn observe_header(&mut self, header: &str) {
        if *self != Self::Auto {
            return;
        }
        let lower = header.to_ascii_lowercase();
        if lower.contains("aarch64") || lower.contains("arm64") || lower.starts_with(".arch armv8")
            || lower.starts_with(".arch armv9")
        {
            *self = Self::AArch64;
        } else if lower.contains("x86-64") || lower.contains("x86_64") || lower.contains("amd64")
            || lower.starts_with(".intel_syntax") || lower.starts_with(".att_syntax")
        {
            *self = Self::X86;
        }
    }
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|s| !s.is_empty())
}

fn reg_index(word: &str, prefix: &str) -> Option<u8> {
    let n = word.strip_prefix(prefix)?;
    if n.len() > 2 || n.starts_with('0') && n.len() > 1 {
        return None;
    }
    n.parse::<u8>().ok().filter(|&n| n <= 31)
}

fn x86_indirect(args: &str) -> bool {
    let operand = split_op(args).0.trim_start_matches('%');
    args.starts_with('*') || args.contains('[')
        || matches!(operand, "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp"
            | "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp")
        || matches!(reg_index(operand, "r"), Some(8..=15))
}

fn address_words(args: &str) -> impl Iterator<Item = &str> {
    args.split_once(['[', '(']).into_iter()
        .flat_map(|(_, rest)| words(rest.split([']', ')']).next().unwrap_or("")))
}

fn x86(op: &str, args: &str, rep: bool, counts: &mut AsmCounts) -> Option<&'static str> {
    let mut sse = false;
    let mut avx = matches!(op, "vzeroupper" | "vzeroall");
    let mut avx512 = false;
    let mut stack = op.starts_with("push") || op.starts_with("pop") && !op.starts_with("popcnt")
        || matches!(op, "leave" | "leaveq" | "enter" | "enterq")
        || address_words(args).any(|w| matches!(w, "rbp" | "ebp"));
    for word in words(args) {
        match word {
            "rsp" | "esp" | "sp" => stack = true,
            _ if reg_index(word, "zmm").is_some() => {
                counts.zmm += 1;
                avx512 = true;
            }
            _ if matches!(reg_index(word, "k"), Some(0..=7)) => avx512 = true,
            _ => {
                if let Some(n) = reg_index(word, "xmm").or_else(|| reg_index(word, "ymm")) {
                    avx512 |= n >= 16;
                    avx |= op.starts_with('v') || word.starts_with('y');
                    sse = true;
                }
            }
        }
    }
    if avx512 {
        counts.avx512 += 1;
    } else if avx {
        counts.avx += 1;
    } else if sse {
        counts.sse += 1;
    }
    counts.stack_ops += usize::from(stack);
    counts.vzeroupper += usize::from(op == "vzeroupper");
    counts.rep_stos += usize::from(rep && matches!(op, "stos" | "stosb" | "stosw" | "stosd" | "stosl" | "stosq"));
    match op {
        "call" | "callq" | "calll" if x86_indirect(args) => {
            counts.indirect_calls += 1;
            counts.indirect_callq += 1;
        }
        "call" | "callq" | "calll" => {
            counts.direct_calls += 1;
            return Some("call");
        }
        "jmp" | "jmpq" | "jmpl" => {
            counts.unconditional_branches += 1;
            return (!x86_indirect(args)).then_some("jump");
        }
        "div" | "divb" | "divw" | "divl" | "divq" | "idiv" | "idivb" | "idivw" | "idivl" | "idivq" => {
            counts.integer_divisions += 1;
            counts.divq_idivq += usize::from(op.ends_with('q'));
        }
        _ if op.starts_with('j') || op.starts_with("loop") => {
            counts.conditional_branches += 1;
            return Some("branch");
        }
        _ => {}
    }
    None
}

fn arm_condition(op: &str) -> bool {
    let Some(suffix) = op.strip_prefix('b') else { return false };
    matches!(suffix.trim_start_matches('.'), "eq" | "ne" | "cs" | "hs" | "cc" | "lo" | "mi"
        | "pl" | "vs" | "vc" | "hi" | "ls" | "ge" | "lt" | "gt" | "le")
}

fn aarch64(op: &str, args: &str, counts: &mut AsmCounts) -> Option<&'static str> {
    if words(args).any(|w| matches!(w, "sp" | "wsp")) || address_words(args).any(|w| w == "x29") {
        counts.stack_ops += 1;
    }
    if words(args).any(|w| reg_index(w, "v").is_some() || reg_index(w, "q").is_some()) {
        counts.neon += 1;
    }
    match op {
        "bl" => {
            counts.direct_calls += 1;
            return Some("call");
        }
        "blr" | "blraa" | "blrab" | "blraaz" | "blrabz" => counts.indirect_calls += 1,
        "b" | "b.al" => {
            counts.unconditional_branches += 1;
            return Some("jump");
        }
        "br" | "braa" | "brab" | "braaz" | "brabz" => counts.unconditional_branches += 1,
        "sdiv" | "udiv" => counts.integer_divisions += 1,
        _ if arm_condition(op) || matches!(op, "cbz" | "cbnz" | "tbz" | "tbnz") => {
            counts.conditional_branches += 1;
            return Some("branch");
        }
        _ => {}
    }
    None
}

/// Consume prefixes before inspecting the mnemonic. Keep operand case in the
/// caller for symbol resolution. Only direct transfers have a named edge.
pub(super) fn classify(line: &str, counts: &mut AsmCounts) -> Option<&'static str> {
    let (mut op, mut args) = split_op(line);
    let mut rep = false;
    while matches!(op, "rep" | "repe" | "repz" | "repne" | "repnz" | "lock" | "bnd"
        | "notrack" | "data16" | "addr32" | "cs" | "ds" | "rex.w")
    {
        rep |= op == "rep";
        (op, args) = split_op(args);
    }
    counts.tls_get_addr += usize::from(words(args).any(|w| w == "__tls_get_addr"));
    // Ignore symbol annotations when looking for register operands.
    let args = args.split('<').next().unwrap_or("").trim_end();
    if counts.arch == Arch::Auto {
        if arm_condition(op) || matches!(op, "bl" | "blr" | "br" | "b" | "cbz" | "cbnz" | "tbz"
            | "tbnz" | "stp" | "ldp" | "ldr" | "str" | "adrp" | "sdiv" | "udiv")
            || words(args).any(|w| w == "sp" || reg_index(w, "x").is_some()
                || reg_index(w, "w").is_some() || reg_index(w, "v").is_some() || reg_index(w, "q").is_some())
        {
            counts.arch = Arch::AArch64;
        } else if op.starts_with(['j', 'v']) || op.starts_with("call") || op.starts_with("push")
            || op.starts_with("pop") || op.starts_with("div") || op.starts_with("idiv")
            || args.contains('%') || words(args).any(|w| matches!(w, "rax" | "rbp" | "rsp")
                || reg_index(w, "xmm").is_some() || reg_index(w, "ymm").is_some() || reg_index(w, "zmm").is_some())
        {
            counts.arch = Arch::X86;
        }
    }
    match counts.arch {
        Arch::AArch64 => aarch64(op, args, counts),
        Arch::X86 | Arch::Auto => x86(op, args, rep, counts),
    }
}
