//! Lightweight declaration navigation. Brace languages also get block spans.
//! Keyword-only outlines intentionally make no claims about scope or resolution.

use super::{build_cleaned_code_buffer_for_ext, compact_ws, SymbolKind, SymbolSpan};
use crate::base::simd::line_slice_at;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum Language {
    FSharp, Groovy, Dart, Ruby, Php, Lua, Scala, Elixir, Erlang, Haskell, OCaml,
    R, Julia, Fortran, ObjectiveC, Solidity, Perl, Clojure,
}

fn identifier(text: &str) -> &str {
    let text = text.trim_start();
    let end = text.find(|c: char| !c.is_alphanumeric() && !"_$.-!?".contains(c))
        .unwrap_or(text.len());
    &text[..end]
}

fn declaration(mut line: &str, lang: Language) -> Option<(SymbolKind, &str)> {
    use Language::*;
    use SymbolKind::{Class, Def, Enum, Fn, Function, Impl, Interface, Mod, Namespace, Struct, Trait, Type};
    if line.is_empty() { return None; }
    if matches!(lang, Groovy | Php | Scala | Dart | Solidity) {
        while let Some((modifier, rest)) = line.split_once(char::is_whitespace) {
            if !matches!(modifier, "abstract" | "public" | "private" | "protected" | "static"
                | "override" | "final" | "sealed" | "case" | "async" | "external") { break; }
            line = rest.trim_start();
        }
    }
    let keywords: &[(&str, SymbolKind)] = match lang {
        FSharp => &[("namespace ", Namespace), ("module ", Mod), ("type ", Type), ("let rec ", Fn),
            ("let inline ", Fn), ("let private ", Fn), ("let ", Fn), ("member ", Fn)],
        Groovy => &[("class ", Class), ("interface ", Interface), ("trait ", Trait), ("def ", Def)],
        Dart => &[("class ", Class), ("enum ", Enum), ("extension ", Impl), ("mixin ", Trait)],
        Ruby => &[("class ", Class), ("module ", Mod), ("def ", Def)],
        Php => &[("class ", Class), ("interface ", Interface), ("trait ", Trait), ("function ", Function),
            ("namespace ", Namespace), ("enum ", Enum)],
        Lua => &[("local function ", Function), ("function ", Function)],
        Scala => &[("package ", Namespace), ("class ", Class), ("object ", Mod), ("trait ", Trait), ("def ", Def)],
        Elixir => &[("defmodule ", Mod), ("defprotocol ", Interface), ("defmacro ", Def),
            ("defp ", Def), ("def ", Def)],
        Erlang => &[("-module(", Mod), ("-record(", Struct), ("-type ", Type)],
        Haskell => &[("module ", Mod), ("data ", Type), ("newtype ", Type), ("type ", Type), ("class ", Class)],
        OCaml => &[("module ", Mod), ("let rec ", Fn), ("let ", Fn), ("type ", Type)],
        Julia => &[("module ", Mod), ("function ", Function), ("mutable struct ", Struct), ("struct ", Struct)],
        ObjectiveC => &[("@interface ", Interface), ("@implementation ", Impl), ("@protocol ", Interface)],
        Solidity => &[("contract ", Class), ("interface ", Interface), ("library ", Mod),
            ("function ", Function), ("struct ", Struct), ("enum ", Enum)],
        Perl => &[("package ", Namespace), ("sub ", Function)],
        Clojure => &[("(ns ", Namespace), ("(defn ", Fn), ("(defn- ", Fn), ("(def ", Def), ("(defmacro ", Def)],
        R | Fortran => &[],
    };
    for &(prefix, kind) in keywords {
        if let Some(rest) = line.strip_prefix(prefix) {
            let name = identifier(rest);
            return Some((kind, name));
        }
    }
    match lang {
        Groovy | Dart => {
            let head = line.split_once('(')?.0.trim_end();
            let (ty, name) = head.rsplit_once(char::is_whitespace)?;
            if ty.contains('=') || matches!(ty, "return" | "new" | "throw" | "if" | "for" | "while") {
                return None;
            }
            Some((Fn, identifier(name)))
        }
        Erlang if line.contains("->") => Some((Fn, identifier(line.split_once('(')?.0))),
        Haskell if line.contains("::") => Some((Fn, identifier(line))),
        ObjectiveC if line.starts_with(['-', '+']) => Some((Fn, identifier(line.split_once(')')?.1))),
        R => {
            let (name, rhs) = line.split_once("<-").or_else(|| line.split_once('='))?;
            rhs.trim_start().starts_with("function").then_some((Function, identifier(name)))
        }
        Fortran => {
            let mut words = line.split_whitespace();
            let first = words.next()?;
            if first.eq_ignore_ascii_case("end") || first.starts_with('!') { return None; }
            let kind = if first.eq_ignore_ascii_case("module") || first.eq_ignore_ascii_case("program") {
                Mod
            } else if first.eq_ignore_ascii_case("subroutine") || first.eq_ignore_ascii_case("function") {
                Function
            } else {
                return None;
            };
            Some((kind, identifier(words.next()?)))
        }
        Ruby if line.starts_with("gem ") || line.starts_with("task ") => {
            let name = line.split_once(' ')?.1.trim_start_matches([':', '\'', '"']);
            Some((Mod, identifier(name)))
        }
        _ => None,
    }
}

pub(super) fn parse(text: &str, lines: &[u32], lang: Language) -> Vec<SymbolSpan> {
    use Language::*;
    let ext = match lang {
        Php => "php", Scala => "scala", Groovy => "groovy", Dart => "dart",
        Solidity => "sol", R => "r", ObjectiveC => "m", FSharp => "fs",
        _ => "",
    };
    let spans = matches!(lang, Php | Scala | Groovy | Dart | Solidity | R | ObjectiveC);
    let clean = (!ext.is_empty()).then(|| build_cleaned_code_buffer_for_ext(text, ext));
    let mut out: Vec<SymbolSpan> = Vec::new();
    let mut stack: Vec<Option<usize>> = Vec::new();
    let mut pending = None;
    for line in 1..=lines.len() as u32 {
        let raw = line_slice_at(text, lines, line);
        let code = line_slice_at(clean.as_deref().unwrap_or(text), lines, line).trim();
        if let Some((kind, name)) = declaration(code, lang) {
            if !name.is_empty() {
                pending = Some(out.len());
                out.push(SymbolSpan {
                    kind, name: name.into(), signature: compact_ws(raw, 120),
                    start_line: line, end_line: line,
                });
            }
        }
        if !spans { continue; }
        for b in code.bytes() {
            match b {
                b'{' => stack.push(pending.take()),
                b'}' => {
                    if let Some(Some(index)) = stack.pop() { out[index].end_line = line; }
                    pending = None;
                }
                b';' => pending = None,
                _ => {}
            }
        }
    }
    out
}
