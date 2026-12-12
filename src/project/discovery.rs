use super::*;
use std::collections::{BTreeMap, BTreeSet};

fn name(p: &Path) -> &str {
    p.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

fn manifests(dir: &Path, root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for (i, entry) in fs::read_dir(dir).map_err(|_| "cannot list project")?.enumerate() {
        if i >= 4096 || files.len() >= 128 {
            return Err("large project directory, select an exact manifest".into());
        }
        let file = entry.map_err(|_| "cannot inspect project directory")?.path();
        if is_manifest(name(&file)) && file.is_file() && allowed(&file, root) {
            files.push(file);
        }
    }
    files.sort();
    Ok(files)
}

fn gradle_inputs(dir: &Path, root: &Path) -> Result<(), String> {
    for stem in ["settings.gradle", "build.gradle"] {
        let mut found = false;
        for file in [dir.join(stem), dir.join(format!("{stem}.kts"))] {
            if file.symlink_metadata().is_err() { continue }
            if !file.is_file() || !allowed(&file, root) {
                return Err("unsafe Gradle input".into());
            }
            if found { return Err(format!("ambiguous Gradle project, conflicting {stem} files")) }
            found = true;
        }
    }
    Ok(())
}

fn gradle_parent(dir: &Path, root: &Path) -> Result<Option<(PathBuf, String)>, String> {
    for p in dir.ancestors().take_while(|d| d.starts_with(root)).take(16) {
        for settings in ["settings.gradle", "settings.gradle.kts"] {
            let path = p.join(settings);
            if path.symlink_metadata().is_err() { continue }
            gradle_inputs(p, root)?;
            if p == dir { return Ok(None) }
            let rel = dir.strip_prefix(p).unwrap().to_str().ok_or("invalid Gradle path")?;
            let id = format!(":{}", rel.replace(['/', '\\'], ":"));
            let source = text(&path, root).ok_or("cannot inspect Gradle settings")?;
            let meta = metadata::extract(&path, &source);
            if meta.unresolved {
                return Err("ambiguous Gradle module, select the root and explicit --module".into());
            }
            if meta.modules.contains(&id) {
                // Inferred selectors must obey the same restrictions as CLI identifiers.
                Request { module: Some(id.clone()), ..Request::default() }.validate()?;
                return Ok(Some((p.to_owned(), id)));
            }
            return Ok(None);
        }
    }
    Ok(None)
}

fn merge(into: &mut Vec<String>, more: Vec<String>) {
    for item in more {
        if !into.contains(&item) { into.push(item) }
    }
}

fn observe(plan: &mut Plan, root: &Path) {
    for path in plan.files.iter().take(12) {
        if !is_manifest(name(path)) { continue }
        let Some(content) = text(path, root) else {
            plan.data.unresolved = true;
            continue;
        };
        let data = metadata::extract(path, &content);
        merge(&mut plan.data.modules, data.modules);
        merge(&mut plan.data.dependencies, data.dependencies);
        merge(&mut plan.data.targets, data.targets);
        plan.data.unresolved |= data.unresolved;
    }
    for dir in ["test", "tests", "spec", "src/test", "Tests", "__tests__"] {
        let path = plan.cwd.join(dir);
        if path.is_dir() && allowed(&path, root) { plan.tests.push(dir.into()) }
    }
    if let Ok(entries) = fs::read_dir(&plan.cwd) {
        for entry in entries.take(1024).flatten() {
            let path = entry.path();
            let file = name(&path);
            if crate::store::paths::test_subject(file).is_some()
                && path.is_file() && allowed(&path, root) && plan.tests.len() < 24
            {
                plan.tests.push(file.into());
            }
        }
    }
    plan.tests.sort();
    for wrapper in ["gradlew", "mvnw"] {
        let file = plan.cwd.join(wrapper);
        if file.is_file() && allowed(&file, root) { plan.wrappers.push(wrapper.into()) }
    }
    if plan.data.unresolved {
        plan.limitations.push("partial metadata (dynamic, inherited or bounded input)".into());
    }
}

fn default_js(dir: &Path, root: &Path) -> Vec<&'static str> {
    let mut tools = BTreeSet::new();
    for (lock, tool) in [("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"), ("bun.lock", "bun"),
        ("bun.lockb", "bun"), ("package-lock.json", "npm")] {
        let file = dir.join(lock);
        if file.symlink_metadata().is_ok_and(|m| m.is_file()) && allowed(&file, root) { tools.insert(tool); }
    }
    if tools.is_empty() { tools.insert("npm"); }
    tools.into_iter().collect()
}

pub(super) fn select(path: &Path, root: &Path, req: &Request) -> Result<Plan, String> {
    let exact = path.is_file();
    let dir = if exact { path.parent().unwrap() } else { path };
    let files = if exact { vec![path.to_owned()] } else { manifests(dir, root)? };
    let mut choices = BTreeMap::<&str, Vec<PathBuf>>::new();
    for p in &files {
        let kind = catalog::manifest(name(p)).unwrap_or("");
        let mut systems = catalog::profiles(kind, name(p));
        if kind == "npm" && req.system.is_none() { systems = default_js(dir, root) }
        if systems.is_empty() && exact && !is_manifest(name(p)) {
            if let Some(interpreter) = text(p, root).and_then(|s| shell::interpreter(p, &s)) {
                systems.push(interpreter);
                if matches!(interpreter, "bash" | "sh" | "ksh") { systems.push("shellcheck") }
            }
        }
        if let Some(wanted) = &req.system {
            systems.retain(|&s| s == wanted);
        } else if kind != "npm" {
            systems.truncate(1);
        }
        for system in systems {
            choices.entry(system).or_default().push(p.clone());
        }
    }
    let parent = if choices.contains_key("gradle") || (!exact && choices.is_empty()
        && req.system.as_deref().is_none_or(|s| s == "gradle"))
    {
        gradle_inputs(dir, root)?;
        gradle_parent(dir, root)?
    } else { None };
    if parent.is_some() { choices.entry("gradle").or_default(); }
    if choices.is_empty() {
        if exact && is_manifest(name(path)) && req.system.is_none() {
            let mut plan = Plan { system: "manifest".into(), cwd: dir.to_owned(), files, ..Plan::default() };
            observe(&mut plan, root);
            return Ok(plan);
        }
        return Err("no matching project here, select a project directory or an exact source or manifest".into());
    }
    if choices.len() > 1 {
        return Err(format!("ambiguous project, select --system or a manifest ({})",
            choices.keys().copied().collect::<Vec<_>>().join(", ")));
    }
    let (system, mut chosen) = choices.into_iter().next().unwrap();
    if matches!(system, "make" | "just" | "task") && chosen.len() > 1 {
        return Err(format!("ambiguous {system} inputs, select an exact path ({})",
            chosen.iter().map(|p| name(p)).collect::<Vec<_>>().join(", ")));
    }
    if matches!(system, "dotnet" | "msbuild") && chosen.len() > 1 {
        if let Some(module) = &req.module {
            chosen.retain(|p| name(p) == module || p.file_stem().is_some_and(|s| s == module.as_str()));
        }
        if chosen.len() != 1 {
            return Err(format!("ambiguous .NET project, choose an exact path ({})",
                chosen.iter().take(12).map(|p| name(p)).collect::<Vec<_>>().join(", ")));
        }
    }
    let mut plan = Plan { system: system.into(), cwd: dir.to_owned(), files: chosen,
        module: req.module.clone(), ..Plan::default() };
    if system == "gradle" {
        if let Some((parent, id)) = parent {
            if req.module.as_ref().is_some_and(|m| m.trim_start_matches(':') != &id[1..]) {
                return Err("module conflicts with selected Gradle project".into());
            }
            plan.module = Some(id);
            plan.cwd = parent;
        }
        for file in ["settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts",
            "gradle/libs.versions.toml"] {
            let p = plan.cwd.join(file);
            if p.is_file() && allowed(&p, root) && !plan.files.contains(&p) { plan.files.push(p) }
        }
    }
    for sidecar in match system {
        "python" | "pytest" | "uv" | "poetry" => &["requirements.txt"][..],
        "npm" | "pnpm" | "yarn" | "bun" => &["pnpm-workspace.yaml"][..],
        _ => &[],
    } {
        let path = plan.cwd.join(sidecar);
        if path.is_file() && allowed(&path, root) { plan.files.push(path) }
    }
    if matches!(system, "dotnet" | "msbuild") {
        for file in ["Directory.Build.props", "Directory.Packages.props", "Directory.Build.targets"] {
            if let Some(path) = dir.ancestors().take_while(|p| p.starts_with(root)).take(16)
                .map(|p| p.join(file)).find(|p| p.is_file() && allowed(p, root)) {
                plan.files.push(path);
            }
        }
    }
    observe(&mut plan, root);
    Ok(plan)
}

// Link only literal local edges. No repository walk or evaluation of path expressions.
fn linked(dir: &Path, reference: &str, root: &Path) -> Option<PathBuf> {
    let reference = if let Some(id) = reference.strip_prefix(':') {
        id.replace(':', "/")
    } else if reference.contains(':') || reference.contains('*') || Path::new(reference).is_absolute() {
        return None;
    } else { reference.to_owned() };
    let candidate = dir.join(reference);
    let dest = candidate.canonicalize().ok()?;
    if !allowed(&dest, root) || is_sensitive_path_with_ws(&candidate, Some(root), false) {
        return None;
    }
    if dest.is_dir() {
        ["Cargo.toml", "build.gradle.kts", "build.gradle", "go.mod", "pom.xml", "package.json"]
            .iter().map(|m| dest.join(m)).find(|p| p.is_file() && allowed(p, root))
    } else {
        dest.is_file().then_some(dest)
    }
}

pub(crate) fn related_paths(file: &Path, root: &Path) -> Vec<PathBuf> {
    let mut related = BTreeSet::new();
    let Some(dir) = file.parent() else { return Vec::new() };
    if !allowed(file, root) { return Vec::new() }
    if let Some(s) = text(file, root) {
        if shell::interpreter(file, &s).is_some() {
            for src in shell::sources_for(file, &s).iter().take(16) {
                related.extend(linked(dir, src, root));
            }
        }
    }
    let mut budget = 16;
    for ancestor in dir.ancestors().take_while(|d| d.starts_with(root)).take(12) {
        let Ok(files) = manifests(ancestor, root) else { continue };
        for path in files.into_iter().take(16) {
            if budget == 0 { break }
            budget -= 1;
            related.insert(path.clone());
            let Some(content) = text(&path, root) else { continue };
            let meta = metadata::extract(&path, &content);
            for dep in meta.dependencies.iter().take(24) {
                related.extend(linked(ancestor, dep, root).filter(|p| is_manifest(name(p))));
            }
            for child in meta.modules.iter().take(24) {
                let Some(module) = linked(ancestor, child, root) else { continue };
                if file.starts_with(module.parent().unwrap_or(&module)) || file == path {
                    related.insert(module);
                } else if budget > 0 {
                    budget -= 1;
                    if let Some(s) = text(&module, root) {
                        let refs = metadata::extract(&module, &s);
                        if refs.dependencies.iter().take(24).any(|d| {
                            let base = if d.starts_with(':') { ancestor } else { module.parent().unwrap_or(ancestor) };
                            linked(base, d, root).and_then(|p| p.parent().map(|q| file.starts_with(q))) == Some(true)
                        }) { related.insert(module); }
                    }
                }
            }
        }
    }
    related.remove(file);
    let mut files: Vec<_> = related.into_iter().collect();
    files.sort_by_key(|p| (!p.parent().is_some_and(|dir| file.starts_with(dir)), p.parent() != Some(dir)));
    files.truncate(32);
    files
}
