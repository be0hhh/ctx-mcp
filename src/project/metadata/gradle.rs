//! Observe literal Gradle declarations without interpreting Groovy or Kotlin.

use super::Metadata;
use crate::parser::build_cleaned_code_buffer_for_ext;

pub(super) fn read(text: &str, data: &mut Metadata) {
    // The comment cleaner preserves both quote styles and all byte positions in
    // backtick mode. Multiline strings have different rules in these DSLs.
    if text.contains("\"\"\"") || text.contains("'''") {
        data.unresolved = true;
        return;
    }
    let mask = build_cleaned_code_buffer_for_ext(text, "gradle");
    let mut scopes = Vec::new();
    let mut depth = 0usize;
    let mut from = 0;
    for (end, b) in mask.bytes().chain([b'\n']).enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'\n' | b';' | b'{' | b'}' if depth == 0 => {
                let segment = &mask[from..end];
                let code = segment.trim();
                let start = from + segment.len() - segment.trim_start().len();
                let raw = &text[start..start + code.len()];
                let head = code.split([' ', '\t', '(', '<', '=']).next().unwrap_or("");
                if (head == "include" && !scopes.is_empty()) || code.contains("projectDir")
                    || matches!(head, "if" | "when" | "for" | "while" | "includeFlat")
                {
                    // A conditional or remapped project is not a reliable directory match.
                    data.unresolved = true;
                } else if !code.is_empty() {
                    statement(scopes.last().copied().unwrap_or(""), head, code, raw, data);
                }
                if b == b'{' {
                    scopes.push(head);
                } else if b == b'}' {
                    scopes.pop();
                }
                from = end + 1;
            }
            _ => {}
        }
    }
    data.unresolved |= depth != 0 || !scopes.is_empty();
}

fn statement(scope: &str, head: &str, code: &str, raw: &str, data: &mut Metadata) {
    let tail = code[head.len()..].trim_start();
    let arg = || literal(tail, &raw[raw.len() - tail.len()..]);
    match head {
        "include" => {
            let mut offset = code.len() - tail.len();
            let args = if let Some(inner) = tail.strip_prefix('(') {
                let Some(inner) = inner.strip_suffix(')') else {
                    data.unresolved = true;
                    return;
                };
                offset += 1;
                inner
            } else {
                tail
            };
            for part in args.split(',') {
                if !part.trim().is_empty() {
                    let name = literal(part, &raw[offset..offset + part.len()]);
                    let id = name.strip_prefix(':').unwrap_or(name);
                    if id.split(':').any(|part| part.is_empty() || part.starts_with('-')
                        || part == "." || part.contains("..")
                        || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-+".contains(&b)))
                    {
                        data.unresolved = true;
                    } else {
                        data.module(&format!(":{id}"));
                    }
                }
                offset += part.len() + 1;
            }
        }
        "includeBuild" => data.tagged("included-build:", arg()),
        "rootProject.name" => data.target(arg()),
        "task" => {
            let name = tail.split(['(', ' ', '\t']).next().unwrap_or("");
            data.target(if name.is_empty() { arg() } else { name });
        }
        "tasks.create" | "tasks.register" => data.target(arg()),
        "configurations.create" | "configurations.register" => data.tagged("config:", arg()),
        "register" | "create" if scope == "tasks" => data.target(arg()),
        "register" | "create" if scope == "configurations" => data.tagged("config:", arg()),
        "id" | "kotlin" if scope == "plugins" => data.tagged("plugin:", arg()),
        "alias" if scope == "plugins" => {
            data.tagged("plugin:", tail.trim_matches(['(', ')']));
        }
        "google" | "mavenCentral" | "gradlePluginPortal" | "mavenLocal" | "jcenter" => {
            data.tagged("repository:", head);
        }
        "maven" | "ivy" if scope == "repositories" => data.tagged("repository:", head),
        "project" => data.dependency(arg()),
        _ if scope == "configurations" && tail.is_empty() => data.tagged("config:", head),
        "implementation" | "api" | "compileOnly" | "runtimeOnly" | "testImplementation"
        | "testCompileOnly" | "testRuntimeOnly" | "androidTestImplementation" | "classpath"
        | "annotationProcessor" | "testAnnotationProcessor" | "kapt" | "ksp" | "compile" | "runtime" => {
            let expr = tail.trim_start_matches('(').trim_start();
            if let Some(rest) = expr.strip_prefix("project") {
                data.dependency(literal(rest, &raw[raw.len() - rest.len()..]));
            } else if expr.starts_with("libs.") {
                data.tagged("alias:", expr.trim_end_matches(')'));
            } else {
                data.dependency(arg());
            }
        }
        _ if scope == "dependencies" => data.unresolved = true,
        _ => {}
    }
}

// Look up the exact source slice only after recognizing a literal argument in
// the mask. Concatenation, variable references and arbitrary calls stay unknown.
fn literal<'a>(mask: &str, raw: &'a str) -> &'a str {
    let Some(start) = mask.find(['"', '\'']) else { return "" };
    let prefix = mask[..start].trim();
    if !matches!(prefix, "" | "=" | "(" | "(path:" | "(path =" | "(path=")
        && !(prefix.starts_with('<') && prefix.ends_with(">("))
    {
        return "";
    }
    let Some(end) = mask[start + 1..].find(['"', '\'']).map(|i| start + 1 + i) else { return "" };
    let suffix = mask[end + 1..].trim_start_matches(|c: char| c == ')' || c.is_whitespace());
    if !suffix.is_empty() && !suffix.starts_with("version ") && !suffix.starts_with("apply ") {
        return "";
    }
    &raw[start + 1..end]
}
