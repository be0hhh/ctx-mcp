//! Static project discovery. Neither a manifest nor a discovered command is evaluated here.
mod catalog;
mod discovery;
mod metadata;
mod recipes;
mod report;

use crate::base::security::{has_git_component, is_forbidden_broad_root, is_sensitive_path_with_ws};
use crate::parser::shell;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub(crate) use discovery::related_paths;
pub(crate) use report::inspect;

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub system: Option<String>,
    pub action: Option<String>,
    pub module: Option<String>,
    pub target: Option<String>,
    pub profile: Option<String>,
    pub wrapper: bool,
    pub normal_deps: bool,
    pub args: Vec<String>,
}

#[derive(Debug)]
pub struct Step {
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Debug)]
pub struct Recipe {
    pub system: String,
    pub action: String,
    pub root: PathBuf,
    pub cwd: PathBuf,
    pub steps: Vec<Step>,
    pub normal_deps: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Plan {
    pub(crate) recipe: Option<Recipe>,
    system: String,
    cwd: PathBuf,
    files: Vec<PathBuf>,
    actions: Vec<&'static str>,
    module: Option<String>,
    data: metadata::Metadata,
    tests: Vec<String>,
    wrappers: Vec<String>,
    limitations: Vec<String>,
}

impl Request {
    fn validate(&self) -> Result<(), String> {
        for value in [&self.system, &self.action, &self.module, &self.profile, &self.target]
            .into_iter().flatten()
        {
            // Selectors can be passed to option parsers and build DSLs. They are identifiers.
            if value.is_empty() || value.len() > 200 || value.starts_with(['-', '/', '@'])
                || value.contains("..") || value.contains("::") || value.contains("//")
                || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-+:/".contains(&b))
                || value.split([':', '/']).any(|s| s.starts_with('-'))
            {
                return Err("invalid build selector".into());
            }
        }
        if !self.args.is_empty() && self.action.as_deref() != Some("script") {
            return Err("trailing arguments require --action script".into());
        }
        Ok(())
    }
}

pub(crate) fn is_manifest(name: &str) -> bool {
    catalog::manifest(name).is_some()
}

fn allowed(path: &Path, root: &Path) -> bool {
    path.starts_with(root) && !has_git_component(path)
        && !is_sensitive_path_with_ws(path, Some(root), false)
        && path.canonicalize().is_ok_and(|p| p == path)
}

// Never treat links, devices, sockets or unbounded inputs as manifest text.
fn text(path: &Path, root: &Path) -> Option<String> {
    const CAP: u64 = metadata::MAX_BYTES as u64;
    let m = path.symlink_metadata().ok()?;
    if !m.is_file() || m.len() > CAP || !allowed(path, root) {
        return None;
    }
    let mut s = String::new();
    fs::File::open(path).ok()?.take(CAP + 1).read_to_string(&mut s).ok()?;
    (s.len() <= CAP as usize && !s.contains('\0')).then_some(s)
}

pub(crate) fn plan(path: &Path, req: &Request, boundary: Option<&Path>) -> Result<Plan, String> {
    req.validate()?;
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let base = boundary.unwrap_or(&cwd).canonicalize().map_err(|_| "invalid project root")?;
    let raw = base.join(path);
    // Check every component before deriving the CLI trust boundary from the selected directory.
    if raw.ancestors().any(|p| p.is_symlink()) {
        return Err("linked project path refused".into());
    }
    let selected = raw.canonicalize().map_err(|_| "project path unavailable")?;
    let dir = if selected.is_file() {
        selected.parent().ok_or("missing project directory")?
    } else if selected.is_dir() {
        &selected
    } else {
        return Err("expected a regular file or project directory".into());
    };
    let root = if boundary.is_some() {
        base
    } else {
        // A CLI path explicitly selects its own repository. MCP always supplies a boundary.
        dir.ancestors().find(|p| p.join(".git").exists())
            .or_else(|| dir.starts_with(&base).then_some(base.as_path()))
            .unwrap_or(dir).to_owned()
    };
    if is_forbidden_broad_root(&root) || !root.is_dir() || !allowed(&selected, &root)
        || has_git_component(&raw) || is_sensitive_path_with_ws(&raw, Some(&root), false)
        || (boundary.is_some() && raw != selected)
    {
        return Err("project path refused by workspace policy".into());
    }

    if let Some(result) = crate::base::ext::policy().build_route(&selected, req) {
        let mut recipe = result?;
        if !allowed(&recipe.cwd, &root) {
            return Err("project policy requires its workspace root".into());
        }
        recipe.root = root;
        return Ok(Plan {
            system: recipe.system.clone(), cwd: recipe.cwd.clone(), recipe: Some(recipe),
            actions: vec!["build", "test"], ..Plan::default()
        });
    }

    let mut plan = discovery::select(&selected, &root, req)?;
    plan.recipe = recipes::prepare(&mut plan, req, &root)?;
    Ok(plan)
}
