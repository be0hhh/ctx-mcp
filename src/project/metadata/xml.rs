//! XML scopes come from the outline parser. Entity text is never decoded.

use super::{record, Metadata};
use crate::parser::xml::elements;

pub(super) fn maven(text: &str, data: &mut Metadata) {
    let nodes = elements(text);
    let mut parents = Vec::new();
    data.unresolved |= nodes.is_empty();
    for (i, node) in nodes.iter().enumerate() {
        parents.truncate(node.depth);
        let parent = parents.last().copied().unwrap_or("");
        match node.name {
            "artifactId" if parent == "project" => data.target(node.content.trim()),
            "module" if parent == "modules" => data.module(node.content.trim()),
            "relativePath" if parent == "parent" && !node.content.trim().is_empty() => {
                data.dependency(node.content.trim());
            }
            "parent" | "dependency" | "plugin" | "repository" | "pluginRepository" => {
                let mut group = "";
                let mut artifact = "";
                let mut id = "";
                for child in nodes[i + 1..].iter().take_while(|e| e.depth > node.depth) {
                    if child.depth != node.depth + 1 {
                        continue;
                    }
                    match child.name {
                        "groupId" => group = child.content.trim(),
                        "artifactId" => artifact = child.content.trim(),
                        "id" => id = child.content.trim(),
                        "version" if child.content.contains('$') => data.unresolved = true,
                        _ => {}
                    }
                }
                if matches!(node.name, "repository" | "pluginRepository") {
                    data.tagged("repository:", id);
                } else {
                    let tag = match node.name {
                        "parent" => "parent:",
                        "plugin" => "plugin:",
                        _ if parents.contains(&"dependencyManagement") => "managed:",
                        _ => "",
                    };
                    if group.is_empty() || artifact.is_empty() {
                        data.tagged(tag, artifact);
                    } else {
                        data.tagged(tag, &format!("{group}:{artifact}"));
                    }
                }
            }
            _ => {}
        }
        parents.push(node.name);
    }
}

pub(super) fn solution(text: &str, data: &mut Metadata) {
    for line in text.lines().map(str::trim).filter(|s| s.starts_with("Project(")) {
        // The second field is the project path. Solution folders have no project file.
        if let Some(path) = line.split_once('=').and_then(|(_, rhs)| rhs.split(',').nth(1)) {
            let path = path.trim().trim_matches('"');
            if path.to_ascii_lowercase().ends_with("proj") {
                data.module(path);
            }
        }
    }
}

pub(super) fn dotnet(text: &str, data: &mut Metadata) {
    let nodes = elements(text);
    let mut conditional = Vec::new();
    data.unresolved |= nodes.is_empty();
    for node in nodes {
        conditional.truncate(node.depth);
        let guarded = conditional.last().copied().unwrap_or(false)
            || node.attr("Condition").is_some()
            || matches!(node.name, "When" | "Otherwise");
        conditional.push(guarded);
        let tag = if guarded { "conditional:" } else { "" };
        match node.name {
            "Project" if node.depth > 0 => data.module(node.attr("Path").unwrap_or("")),
            "ProjectReference" | "PackageReference" | "PackageVersion" => {
                let id = node.attr("Include").or_else(|| node.attr("Update")).unwrap_or("");
                for value in id.split(';') {
                    data.tagged(tag, value.trim());
                }
            }
            "Import" => data.tagged(tag, node.attr("Project").unwrap_or("")),
            "TargetFramework" | "TargetFrameworks" => {
                for framework in node.content.split(';') {
                    data.unresolved |= !record(&mut data.targets, tag, framework.trim());
                }
            }
            "Target" => {
                data.unresolved |= !record(&mut data.targets, tag, node.attr("Name").unwrap_or(""));
            }
            _ => continue,
        }
        data.unresolved |= guarded;
    }
}
