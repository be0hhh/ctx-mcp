use super::*;

#[test]
fn cargo_members_and_local_edges_follow_their_own_table() {
    let data = extract(Path::new("Cargo.toml"), r#"
        [workspace]
        members = [
          "app", # "not-a-member"
          "crates/*",
        ]
        [workspace.dependencies]
        core = { features = ["a", "b"], path = "crates/core" }
        [package]
        name = "app"
        [dependencies]
        core.workspace = true
        [target.'cfg(unix)'.dev-dependencies]
        tool = { path = "../tool" }
        [build-dependencies."helper"]
        path = "../helper"
        [[bin]]
        name = "client"
        [[bin]]
        name = "server"
    "#);
    assert_eq!(data.modules, ["app", "crates/*"]);
    assert_eq!(data.targets, ["app", "client", "server"]);
    assert_eq!(data.dependencies, [
        "core", "crates/core", "workspace:core", "tool", "../tool", "helper", "../helper",
    ]);
    assert!(!data.unresolved);
}

#[test]
fn go_groups_and_replacements_are_distinct_from_exclusions() {
    let data = extract(Path::new("go.mod"), "
        module example.org/app
        require (
            example.org/core v1.2.3 // indirect
        )
        replace example.org/core v1.2.3 => ../core
        exclude example.org/core v1.0.0
    ");
    assert_eq!(data.targets, ["example.org/app"]);
    assert_eq!(data.dependencies, ["example.org/core", "../core", "exclude:example.org/core"]);
    let work = extract(Path::new("go.work"), "use (\n ./core\n ./app\n)\n");
    assert_eq!(work.modules, ["./core", "./app"]);
    assert!(extract(Path::new("go.work"), "use (\n ./app").unresolved);
}

#[test]
fn gradle_ignores_quoted_examples_comments_and_dynamic_selectors() {
    let data = extract(Path::new("settings.gradle.kts"), r#"
        rootProject.name = "sample"
        // include(":comment")
        include(
            ":apps:server", /* include(":ignored") */
            "core",
        )
        println("include(':not-a-module')")
        include(":dynamic" + suffix)
        include(":another") + extra
        include(name)
        if (enabled) { include(":conditional") }
        include(":unsafe:--help")
    "#);
    assert_eq!(data.modules, [":apps:server", ":core"]);
    assert_eq!(data.targets, ["sample"]);
    assert!(data.unresolved);
    let nested = extract(Path::new("settings.gradle"), "include ':apps:server', ':lib'");
    assert_eq!(nested.modules, [":apps:server", ":lib"]);
    assert!(!nested.unresolved);
    let remap = extract(Path::new("settings.gradle"), "
        include ':app'
        project(':app').projectDir = file('elsewhere')
    ");
    assert!(remap.unresolved);
    let build = extract(Path::new("build.gradle"), r#"
        plugins { id 'java' }
        repositories { mavenCentral() }
        dependencies {
            implementation project(':core')
            testImplementation(project(path = ":apps:server"))
            implementation "org.example:lib:1.0"
            implementation computed()
            println("not-a-dependency")
        }
        tasks.register("verify") { doLast { println("ignored") } }
        configurations { create("extras") }
    "#);
    assert_eq!(build.dependencies, [
        "plugin:java", "repository:mavenCentral", ":core", ":apps:server",
        "org.example:lib:1.0", "config:extras",
    ]);
    assert_eq!(build.targets, ["verify"]);
    assert!(build.unresolved);
}

#[test]
fn maven_coordinates_observe_scope_and_never_expand_entities() {
    let data = extract(Path::new("pom.xml"), r#"
        <!DOCTYPE project [<!ENTITY hidden SYSTEM "file:///private">]>
        <project><parent><artifactId>base</artifactId><relativePath>../pom.xml</relativePath></parent>
        <artifactId>app</artifactId><modules><module>core</module><module>&hidden;</module></modules>
        <dependencyManagement><dependencies><dependency>
          <groupId>demo</groupId><artifactId>tools</artifactId>
        </dependency></dependencies></dependencyManagement>
        <dependencies><dependency><groupId>demo</groupId><artifactId>lib</artifactId></dependency></dependencies>
        </project>
    "#);
    assert_eq!(data.modules, ["core"]);
    assert_eq!(data.targets, ["app"]);
    assert_eq!(data.dependencies, ["parent:base", "../pom.xml", "managed:demo:tools", "demo:lib"]);
    assert!(data.unresolved);
}

#[test]
fn dotnet_keeps_conditions_and_solution_paths() {
    let data = extract(Path::new("App.fsproj"), r#"
        <Project>
          <PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
          <ItemGroup Condition="'$(TargetFramework)' == 'net8.0'">
            <PackageReference Include="Widget" />
          </ItemGroup>
          <ItemGroup><ProjectReference Include="..\Core\Core.csproj" /></ItemGroup>
        </Project>
    "#);
    assert_eq!(data.dependencies, ["conditional:Widget", "../Core/Core.csproj"]);
    assert_eq!(data.targets, ["net8.0", "net9.0"]);
    assert!(data.unresolved);
    let sln = extract(Path::new("App.sln"), r#"Project("{id}") = "App", "App\App.fsproj", "{id}""#);
    let slnx = extract(Path::new("App.slnx"), r#"<Solution><Project Path="App/App.fsproj" /></Solution>"#);
    assert_eq!(sln.modules, ["App/App.fsproj"]);
    assert_eq!(sln.modules, slnx.modules);
}

#[test]
fn package_scripts_are_names_only_and_tsconfig_preserves_reference_paths() {
    let data = extract(Path::new("package.json"), r#"{
        "name":"@org/app", "workspaces":{"packages":["packages/*"]},
        "dependencies":{"@org/lib":"file:../lib","peer":"https://alice:pwd@invalid/repo"},
        "scripts":{"build:dev":"printenv PASSWORD", "run;echo":"anything"}
    }"#);
    assert_eq!(data.modules, ["packages/*"]);
    assert_eq!(data.targets, ["@org/app", "build:dev"]);
    assert_eq!(data.dependencies, ["@org/lib", "../lib", "peer"]);
    assert!(data.unresolved);
    let data = extract(Path::new("tsconfig.json"), r#"{
        "references": [ // another project
            { "path": "../core", }, /* comment */
        ],
    }"#);
    assert_eq!(data.dependencies, ["../core"]);
}

#[test]
fn rejects_private_absolute_and_large_values_and_bounds_cardinality() {
    let mut data = Metadata::default();
    for name in ["/etc/passwd", "C:\\Users\\test", "https://alice:pwd@host", "../.env", ".git/config"] {
        data.module(name);
    }
    data.module(&format!("ghp_{}", "0".repeat(20)));
    assert!(data.modules.is_empty());
    assert!(data.unresolved);
    data.unresolved = false;
    for n in 0..MAX_ITEMS + 1 {
        data.target(&format!("name{n}"));
    }
    assert_eq!(data.targets.len(), MAX_ITEMS);
    assert!(data.unresolved);
    assert!(extract(Path::new("Cargo.toml"), &"x".repeat(MAX_BYTES + 1)).unresolved);
}

#[test]
fn shared_outline_supplies_native_targets_and_yaml_workspace_entries() {
    let make = extract(Path::new("Makefile"), "all: lib\n\t@echo hidden\nlib test:\n");
    assert_eq!(make.targets, ["all", "lib", "test"]);
    let cmake = extract(Path::new("CMakeLists.txt"), "
        add_subdirectory(lib)
        find_package(ZLIB)
        add_library(core lib.cpp)
        add_executable(cli main.cpp)
    ");
    assert_eq!(cmake.targets, ["core", "cli"]);
    assert_eq!(cmake.modules, ["lib"]);
    assert_eq!(cmake.dependencies, ["ZLIB"]);
    let pnpm = extract(Path::new("pnpm-workspace.yaml"), "
packages:
  - 'lib/*' # workspace glob
  - '!lib/example'
ignored:
  - forbidden
");
    assert_eq!(pnpm.modules, ["lib/*"]);
    assert_eq!(pnpm.dependencies, ["exclude:lib/example"]);
}

#[test]
fn pyproject_and_version_catalog_use_only_manifest_literals() {
    let py = extract(Path::new("pyproject.toml"), r#"
        [project]
        name = "web"
        dependencies = ["client[extra]>=1.2", "local @ git+https://user:pass@host/path"]
        [project.scripts]
        launch = "web.app:run"
        [tool.uv.workspace]
        members = ["packages/*"]
    "#);
    assert_eq!(py.targets, ["web", "launch"]);
    assert_eq!(py.modules, ["packages/*"]);
    assert_eq!(py.dependencies, ["client", "local"]);
    let catalog = extract(Path::new("libs.versions.toml"), r#"
        [libraries]
        io = { module = "org.example:io", version.ref = "io" }
        util = { group = "org.example", name = "util" }
        [plugins]
        lint = { id = "org.example.lint", version = "1" }
    "#);
    assert_eq!(catalog.dependencies, ["org.example:io", "org.example:util", "plugin:org.example.lint"]);
}

#[test]
fn scripted_manifests_never_emit_embedded_calls_or_repository_urls() {
    let swift = extract(Path::new("Package.swift"), r#"
        .target(name: "app", dependencies: ["lib"]),
        .package(path: "../lib"),
        .package(url: "https://user:pass@host/org/repo", from: "1.0.0"),
    "#);
    assert_eq!(swift.targets, ["app"]);
    assert_eq!(swift.dependencies, ["../lib"]);
    let gems = extract(Path::new("Gemfile"), "gem 'rails', '~> 8'\ngem fetch('ignored')\n");
    assert_eq!(gems.dependencies, ["rails"]);
    assert!(gems.unresolved);
}
