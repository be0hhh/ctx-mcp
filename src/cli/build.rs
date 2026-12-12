//! Shell-free build entry point. Planning is also used by passive MCP inspection.
use crate::base::json::Json;
use crate::project::{plan, Request};
use std::path::Path;

const HELP: &str = "Usage: ctx build [PATH] [--system NAME] [--action build|test|check|assemble|disassemble|script]
  [--module ID] [--profile NAME] [--target NAME] [--wrapper] [--deps offline|normal]
  [--json] [--run] [-- SCRIPT_ARGS...]
Preview only by default. --run executes trusted project code, not a sandbox.
Only exact script paths accept --action script. Wrapper downloads require --deps normal.";

fn build(args: &[String], json: bool) -> Result<i32, String> {
    let mut req = Request::default();
    let mut run = false;
    let mut path = None;
    let mut iter = args.iter();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(arg) = iter.next() {
        if arg.starts_with('-') && !seen.insert(arg) { return Err("duplicate build option".into()) }
        match arg.as_str() {
            "--json" => (),
            "--run" => run = true,
            "--wrapper" => req.wrapper = true,
            "--" => {
                if req.action.as_deref() != Some("script") { return Err("expected --action script".into()) }
                req.args.extend(iter.cloned());
                break;
            }
            key if key.starts_with("--") => req.set(&key[2..], iter.next().ok_or("missing option value")?)?,
            p if !p.starts_with('-') && !p.is_empty() && path.is_none() => path = Some(Path::new(p)),
            _ => return Err("expected one path and valid build options".into()),
        }
    }
    if path.is_none() && req.action.as_deref() == Some("script") { return Err("select a script file".into()) }
    let plan = plan(path.unwrap_or(Path::new(".")), &req, None)?;
    let result = if run {
        let spec = plan.recipe.as_ref().ok_or_else(|| plan.restriction().to_owned())?;
        Some(super::execute::execute(spec))
    } else { None };
    if json {
        println!("{}", plan.report(result.as_ref()).to_json_string());
    } else if let Some((_, output)) = &result {
        println!("{output}");
    } else {
        plan.show();
    }
    Ok(result.map_or(0, |r| r.0))
}

pub(super) fn cli(args: &[String]) -> i32 {
    if super::has_help_before_dd(args) { println!("{HELP}"); return 0 }
    let json = args.iter().take_while(|s| s.as_str() != "--").any(|s| s == "--json");
    build(args, json).unwrap_or_else(|error| {
        if json {
            let status = if error.starts_with("ambiguous") { "ambiguous" } else { "error" };
            println!("{}", Json::obj(vec![("status", Json::Str(status.into())),
                ("error", Json::Str(error))]).to_json_string());
        } else { eprintln!("ctx build: {error}") }
        2
    })
}

pub(super) fn asm(args: &[String]) -> i32 {
    const USAGE: &str = "Usage: ctx asm FILE [--baseline FILE] [--arch auto|x86_64|aarch64]";
    if super::has_help_before_dd(args) { println!("{USAGE}"); return 0 }
    let (mut path, mut base, mut arch) = (None, None, None);
    let mut it = args.iter().map(String::as_str).peekable();
    while let Some(arg) = it.next() {
        match arg {
            "--baseline" if base.is_none() && it.peek().is_some() => base = it.next(),
            "--arch" if arch.is_none() && it.peek().is_some() => arch = it.next(),
            _ if !arg.starts_with('-') && path.is_none() => path = Some(arg),
            _ => { eprintln!("{USAGE}"); return 2 }
        }
    }
    let Some(file) = path else { eprintln!("{USAGE}"); return 2 };
    let service = crate::rpc::BrokerService::new_ephemeral_inproc(crate::store::default_snapshot_path());
    match crate::engine::elf_audit::op_asm_audit(&service, file, base, arch, None) {
        Ok(out) => { print!("{out}"); 0 }
        Err(error) => { eprintln!("ctx asm: {error}"); 1 }
    }
}
