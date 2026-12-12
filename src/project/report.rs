use super::*;
use crate::base::json::Json;

impl Request {
    pub(crate) fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "system" => self.system = Some(value.into()),
            "module" => self.module = Some(value.into()),
            "action" => self.action = Some(value.into()),
            "profile" => self.profile = Some(value.into()),
            "target" => self.target = Some(value.into()),
            "deps" => self.normal_deps = match value {
                "normal" => true, "offline" => false, _ => return Err("deps must be offline or normal".into()),
            },
            _ => return Err("unknown build option".into()),
        }
        Ok(())
    }
}

fn list(items: &[String]) -> Json {
    Json::Arr(items.iter().take(24).cloned().map(Json::Str).collect())
}

impl Plan {
    pub(crate) fn restriction(&self) -> &str {
        self.limitations.last().map(String::as_str).unwrap_or("no executable profile")
    }

    pub(crate) fn report(&self, result: Option<&(i32, String)>) -> Json {
        let spec = self.recipe.as_ref();
        let status = match result {
            Some((0, _)) => "success",
            Some((127, msg)) if msg.starts_with("tool_missing:") => "tool_missing",
            Some(_) => "failed",
            None if spec.is_none() => "unavailable",
            None => "preview",
        };
        let steps = spec.into_iter().flat_map(|r| &r.steps).map(|s| Json::obj(vec![
            ("program", Json::Str(s.program.clone())),
            ("args", Json::Arr(s.args.iter().cloned().map(Json::Str).collect())),
        ])).collect();
        let language = if spec.is_some_and(|s| s.action == "assemble") {
            "Assembly"
        } else { catalog::language(&self.system) };
        let mut fields = vec![
            ("status", Json::Str(status.into())),
            ("system", Json::Str(self.system.clone())),
            ("language", Json::Str(language.into())),
            ("cwd", Json::Str(self.cwd.to_string_lossy().into_owned())),
            ("module", self.module.clone().map(Json::Str).unwrap_or(Json::Null)),
            ("action", spec.map_or(Json::Null, |s| Json::Str(s.action.clone()))),
            ("actions", Json::Arr(self.actions.iter().map(|s| Json::Str((*s).into())).collect())),
            ("modules", list(&self.data.modules)),
            ("dependencies", list(&self.data.dependencies)),
            ("targets", list(&self.data.targets)),
            ("partial", Json::Bool(self.data.unresolved || [&self.data.modules, &self.data.targets,
                &self.data.dependencies].iter().any(|v| v.len() > 24))),
            ("wrappers", list(&self.wrappers)),
            ("tests", list(&self.tests)),
            ("limitations", list(&self.limitations)),
            ("steps", Json::Arr(steps)),
        ];
        if let Some((code, output)) = result {
            fields.push(("exit_code", Json::Int(*code as i64)));
            fields.push(("output", Json::Str(output.clone())));
        }
        Json::obj(fields)
    }

    pub(crate) fn show(&self) {
        println!("System: {}\nRoot: {}", self.system, self.cwd.display());
        if let Some(id) = &self.module { println!("Module: {id}"); }
        if let Some(spec) = &self.recipe {
            println!("Action: {}", spec.action);
            for s in &spec.steps {
                let words: Vec<_> = std::iter::once(&s.program).chain(&s.args).map(|word| {
                    if !word.is_empty() && word.bytes().all(|b| b"+_-.:/".contains(&b) || b.is_ascii_alphanumeric()) {
                        word.clone()
                    } else { format!("{word:?}") }
                }).collect();
                println!("Command: {}", words.join(" "));
            }
        }
        for (label, values) in [("Modules", &self.data.modules), ("Dependencies", &self.data.dependencies),
            ("Targets", &self.data.targets), ("Tests", &self.tests), ("Wrappers", &self.wrappers)]
        {
            if !values.is_empty() { println!("{label}: {}", values[..values.len().min(12)].join(", ")); }
        }
        for note in &self.limitations { println!("Note: {note}"); }
        println!("Status: {}", if self.recipe.is_some() { "preview" } else { "unavailable" });
    }
}

// Direct call from the MCP process. The daemon, its flavor and its allowlist are irrelevant.
pub(crate) fn inspect(args: &Json, root: Option<&Path>) -> Result<(Json, String), String> {
    let mut request = Request::default();
    let fields = args.as_obj().ok_or("expected arguments object")?;
    if fields.len() > 10 { return Err("too many build parameters".into()) }
    let mut limit = 16 * 1024;
    for (index, (key, value)) in fields.iter().enumerate() {
        if fields[..index].iter().any(|(k, _)| k == key) { return Err("duplicate build parameter".into()) }
        match key.as_ref() {
            "paths" => (),
            "view" if value.as_str() == Some("build") => (),
            "wrapper" => match value {
                Json::Bool(b) => request.wrapper = *b,
                _ => return Err("wrapper must be boolean".into()),
            },
            "max_bytes" => limit = value.as_usize().ok_or("invalid max_bytes")?.clamp(1024, 16384),
            _ => request.set(key, value.as_str().ok_or("invalid build parameter")?)?,
        }
    }
    let [path] = args.get("paths").and_then(Json::as_arr).ok_or("paths must be an array")? else {
        return Err("select exactly one project path".into());
    };
    let path = path.as_str().filter(|p| !p.is_empty()).ok_or("invalid project path")?;
    let mut p = plan(Path::new(path), &request, Some(root.unwrap_or(Path::new("."))))?;
    let mut encoded = String::with_capacity(1024);
    loop {
        let report = p.report(None);
        encoded.clear();
        report.write_to(&mut encoded);
        if encoded.len() <= limit { return Ok((report, encoded)) }
        p.data.unresolved = true;
        let largest = [&mut p.data.dependencies, &mut p.data.modules, &mut p.data.targets, &mut p.tests]
            .into_iter().max_by_key(|v| v.len()).unwrap();
        if largest.is_empty() { return Err("build preview exceeds max_bytes".into()) }
        largest.truncate(largest.len().min(24) >> 1);
    }
}
