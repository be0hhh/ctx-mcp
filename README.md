# CTX

CTX gives coding agents a local index of a repository. Search across files,
read a symbol with its line numbers, check callers, and share the same code
with another agent. The CLI and MCP server use the same Rust engine, built
with the standard library.

[Install](#install) · [Try it](#try-it-in-this-repository) · [Measurements](#measurements) · [Setup and CLI reference](setup/README.md) · [Releases](https://github.com/be0hhh/ctx-mcp/releases)

## Install

The installer can configure Antigravity, Codex and Claude Code. Review the
[setup instructions](setup/README.md) for manual configuration, source builds,
read-only mode and update settings.

### Linux, macOS and WSL

```sh
curl -fsSL https://raw.githubusercontent.com/be0hhh/ctx-mcp/main/setup/install.sh | bash
```

### Windows PowerShell

```powershell
irm https://raw.githubusercontent.com/be0hhh/ctx-mcp/main/setup/install.ps1 | iex
```

Run `ctx doctor` to inspect the installation and `ctx status` to see the
responding daemon's version and mode. Use `ctx update` to update an installed
binary.

## Try it in this repository

Locate a function, read its definition and check its callers.

```sh
ctx search 'parse_create_specs' src/edit --code-only
ctx sym 'src/edit/apply/create.rs#parse_create_specs'
ctx impact 'src/edit/apply/create.rs#parse_create_specs'
```

For a build failure, inspect a saved log with `ctx diag --file build.log`.
To run a command and summarize its output, use `ctx diag -- cargo test` in a
trusted checkout. The command's exit status is preserved.

| Task | MCP tools | What the agent gets |
|---|---|---|
| Locate code | `ctx_inspect`, `ctx_outline`, `ctx_search` | File summaries, declaration ranges and scoped matches |
| Read code or configuration | `ctx_symbols`, `ctx_read` | Selected bodies, headings, keys or line ranges |
| Review a change | `ctx_impact`, `ctx_git` | Callers, related tests, working-tree state and diffs |
| Share context | `ctx_memo`, `ctx_capsule` | Reusable selections and handoffs between agents |
| Inspect a binary | `ctx_elf_audit` | Static ELF64 and optional assembly reports |
| Apply changes in write mode | `ctx_edit` | Hash-checked edits, creates and renames |

Read-only mode exposes ten tools. Write mode adds `ctx_edit`. An agent can
request line hashes before proposing an edit so CTX can reject a stale
anchor.

## Measurements

**CTX 2.7.0 · 12 December 2026** · [Full results and method](benchmarks/README.md)

With CTX, **GPT-6.3 Astra used 30.2% fewer input tokens solo and 13.4%
fewer with two subagents**. Both runs used more uncached tokens.
On Gemini, smaller tool replies came with more total input in the solo task.

Each row is one completed run. **Native** uses the client's built-in tools.
**Input** sums all prompts, including cache hits. **Peak prompt** is the
largest single request in tokens. **Tool bytes** counts the text returned
by search and read tools. Compare rows for the same model and task.

### Solo · Find a Rust function and its caller

All six runs found both lines. On Astra, one CTX search returned **750 bytes**
and saved **8,508 input tokens** across the session.

| Model | Tools | Input tokens | Uncached | Peak prompt | Tool bytes |
|---|---|---:|---:|---:|---:|
| GPT-6.3 Astra XHigh | Native | 28,165 | 9,861 | 9,688 | 1,467 |
| GPT-6.3 Astra XHigh | **CTX** | 19,657 | 9,929 | 9,981 | 750 |
| Gemini 4 Neon XHigh | Native | 46,337 | 18,369 | 14,058 | 6,377 |
| Gemini 4 Neon XHigh | **CTX** | 51,112 | 19,916 | 14,086 | 3,489 |
| Gemini 4 Carbon High | Native | 48,273 | 15,479 | 15,475 | 6,689 |
| Gemini 4 Carbon High | **CTX** | 66,764 | 23,371 | 15,464 | 6,408 |

Each Gemini session resumed once after a tool permission issue. Totals
include both turns. [See the split by turn](benchmarks/README.md#solo-task).

### Team · Find four references across Rust and Python

One coordinator combined results from two subagents. All five completed
runs found all four lines. Input includes all three participants.

| Model | Tools | Input tokens | Uncached | Peak prompt | Tool bytes |
|---|---|---:|---:|---:|---:|
| GPT-6.3 Astra XHigh | Native | 117,149 | 6,685 | 11,169 | 2,941 |
| GPT-6.3 Astra XHigh | **CTX** | 101,436 | 19,644 | 12,122 | 5,339 |
| Gemini 4 Neon XHigh | Native | 85,136 | 42,761 | 19,124 | 9,925 |
| Gemini 4 Neon XHigh | **CTX** | 167,153 | 61,617 | 16,435 | 7,941 |
| Gemini 4 Carbon High | **CTX** | 185,611 | 64,379 | 16,963 | 7,767 |

On Astra, CTX saved **15,713 input tokens** across the team. The share
served from cache fell from **94.3% to 80.6%** overall. After the first
request from each agent, both routes served **over 96%** from cache. [See the cache breakdown](benchmarks/README.md#astra-cache-breakdown).

The two Neon runs had different reporting conditions. Carbon completed
only with CTX. [Run notes](benchmarks/README.md#team-task) explain why
these two pairs have no savings estimate.

### Local workloads · Diagnostics and shared reads

| Workload | Reference size | CTX output | Reduction |
|---|---:|---:|---:|
| [Six diagnostic logs](benchmarks/README.md#diagnostic-output) | 375,634 B | 3,173 B | **99.2%** |
| [100 workers, eight worktrees](benchmarks/README.md#eight-linked-worktrees) | 16,800,396 B | 884,052 B | **94.7%** |

The diagnostic reference is the original log text. The worker replay
estimates a full read of each requested file. Both figures describe bytes.
Only the two navigation tasks above measured model tokens.

## Sharing a selection

For long Markdown plans, request a unique heading with
`ctx sym 'plan.md#Decisions'`. Share exact sections with
`ctx memo pack design -- 'plan.md#Decisions' 'src/main.rs:1-30'`.
Startup and capsule previews leave `ctx memo pack-get design` available.
Follow a partial result at the reported line or request a larger budget.
Use `--force` to repeat a full delivery and `--raw` for source formatting.
Optional `pack --diff` includes changed and untracked files under the
current directory. It uses rename destinations and reports skipped paths.
In a shared worktree prefer explicit selectors to keep unrelated edits out.

## Project navigation and builds

Run `ctx build PATH` for a static preview. Add `--json` for project metadata
and the exact argument array of each step. Specify a directory, a manifest,
or a supported source file. Select a system with `--system` if several match.
The CLI refuses ambiguous inputs before execution.

```sh
ctx sym 'Cargo.toml#workspace.members' 'Cargo.toml#dependencies.serde'
ctx sym 'Cargo.lock#package[1].name'   # zero-based array-of-tables index
ctx impact scripts/check.sh
ctx build ./service --system cargo --module core --action test
ctx build ./jvm --system gradle --module :app --action test
ctx build ./project.csproj --profile Release
ctx build scripts/check.sh --action check --run
ctx build scripts/check.sh --action script --run -- 'one literal argument'
ctx build kernel.S --action assemble --run
ctx build kernel.o --action disassemble --run > kernel.listing
ctx asm kernel.listing --arch x86_64 --baseline previous.listing
```

For MCP send `{"paths":["service"],"view":"build"}` to `ctx_inspect`.
This view accepts a single path inside the client root and optional `system`,
`action`, `module`, `profile`, `target`, `wrapper`, `deps` and `max_bytes`.
The current client reads bounded manifests directly. The request starts no
daemon, Git process, SDK or script. Ordinary MCP initialization is unchanged.
A client started before the upgrade needs to reconnect for the new schema.

### Launch contract

Only CLI `--run` launches the selected recipe. The working directory is the
selected project. Each step uses an installed executable from an absolute,
trusted SDK or system directory on PATH. User-managed tool installations
are trusted. Project-local tools, relative PATH entries and unverified
Windows batch launchers are rejected. Missing tools return `tool_missing`
and exit 127. A failed step stops the recipe and preserves the exit code.
A script requires its exact path and `--action script`. Only that action
accepts arguments after `--`. Syntax checks remove shell startup overrides.

Builds, tests, package scripts and wrappers execute project code. Use them
only with trusted inputs. CTX requests offline operation where supported
(Cargo and Gradle offline, Maven `-o`, Go proxy off, .NET no restore, CMake
FetchContent disconnected, Meson no downloads). This gives no network
isolation. `--deps normal` allows normal dependency resolution. It is
required for `--wrapper` (Gradle or Maven on Unix), Swift, Bun, uv, Poetry,
Composer, PHPUnit, Bundler, Zig and Dart. Wrappers can fetch their distribution.
CTX never retries a failure with different permissions or dependency options.

### Toolchain and language coverage

Each CI build fixture produces an artifact and checks an intentional failure.
Test fixtures require an observed passing and failing test. Check-only profiles
use a valid and invalid input. The Linux matrix runs on x86-64 except for
the additional ARM64 assembly job. SwiftPM runs on macOS. CLI portability
checks on Windows do not imply coverage of every SDK there.

| Level | Systems and scope |
|---|---|
| Build and test | Cargo, Go, Gradle (Groovy and Kotlin DSL), Maven, dotnet, CMake/CTest, Make, Ninja, Meson, npm, pnpm, Yarn Classic, Bun, Rake, Composer, SwiftPM |
| Build | rustc, javac, kotlinc, MSBuild via dotnet, gcc/g++ and clang/clang++ object files, tsc, Python build, uv, Poetry, Just, Task, Zig, Dart `bin/main.dart` |
| Test | pytest, PHPUnit |
| Checks | Cargo check, Go vet, Python py_compile, Deno check, ShellCheck, Bundler check |
| Shell syntax and explicit scripts | Bash, sh, zsh, ksh, fish, supported literal shebangs |
| Assembly | GAS, cc/Clang, NASM ELF64 on x86-64, GAS and Clang on AArch64. GNU and LLVM objdump, static instruction and baseline reports |
| Project observations | Cargo workspace and path edges, Go modules/workspaces, Gradle tasks/projects/catalogs, Maven parent/modules, .NET solution and references, JS/TS and Python metadata, native build targets |
| Declaration navigation | C/C++ and CUDA, Rust, Go, Java, Kotlin, Groovy, C#, F#, Python, JS/TS, Swift, Zig, Dart, Ruby, PHP, Shell, PowerShell, batch labels, assembly |
| Basic declaration patterns | Lua, Scala, Elixir, Erlang, Haskell, OCaml, R, Julia, Fortran, Objective-C, Solidity, Perl, Clojure |
| Keys, headings or structural patterns | TOML, JSON/JSONC, YAML, XML, INI, properties, HTML, CSS/SCSS, Vue, Svelte, SQL, GraphQL, Protobuf, HCL, Markdown/MDX, Dockerfile, Jenkinsfile, Bazel |
| Format or manifest detection | OpenAPI, Compose, Kubernetes and CI YAML use generic format navigation. Bazel, sbt and Flutter have no executable profile |

Project links and related tests are static hints. Manifests are limited to
256 KiB each. Computed or conditional declarations can be partial. XML entities
are never fetched. For repeated tables, indexed selectors distinguish records.
Symbol budgets prevent long sections from multiplying memory use. An upgrade
discards old cached outlines and rebuilds them on demand.

`ctx asm` accepts source or a standalone listing. Select `--arch aarch64`
or `--arch x86_64` when auto-detection is ambiguous. A compact disassembly can
be truncated. Use a complete listing for full-file counts. Counts and stack
operations describe the static text and cannot establish runtime latency.

See the [toolchain fixtures](tests/toolchain_matrix.py) for the individual
build, test and check scenarios.

## Updating an existing deployment

Run `./ctx install --binary-only --check` from a particular build to preview
a binary replacement. Omit `--check` to replace the managed executable and
its checksum and version stamps while preserving settings, hooks, PATH and
bridges. If the daemon is busy, let current sessions finish. For a legacy
daemon, use the old client's `ctx shutdown` when idle, then retry. Check
`ctx status` after installation. Reconnect existing MCP clients to pick up new
tool schemas.

[Setup and troubleshooting](setup/README.md) · [Full results and methodology](benchmarks/README.md)
