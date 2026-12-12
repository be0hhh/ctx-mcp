# CTX Setup, Manual Configuration & CLI

The one-line installer in the [main README](../README.md#install) downloads the
static/native release binary (or compiles locally via `rustc` with zero crates)
and configures your chosen AI clients automatically. Use this guide for
non-interactive installs, self-updates, manual client configs, diagnostics, and
CLI usage.

The installer configures Antigravity, Codex, and Claude Code automatically.

### Recommended Search Backends (`rg` & `git`)

For repo-wide `ctx_search` on repositories with `>256` files, `ctx` uses the following fallback chain automatically:
1. **`rg` (ripgrep — recommended):** discovered from `PATH`, standard OS dirs (`/opt/homebrew/bin`, `/usr/local/bin`, `~/.cargo/bin`, WinGet/Scoop/Choco), and bundled IDE / Claude Code ripgrep locations. *Note:* shell aliases or zsh/bash functions named `rg` are invisible to child processes — install a real binary (e.g. `brew install ripgrep` or `apt install ripgrep`). Running daemons detect newly installed `rg` automatically without a restart.
2. **`git grep`:** automatic `.gitignore`-aware fallback inside Git repositories when `rg` is absent.
3. **Pure-Rust BFS walker:** non-Git fallback that skips nested `.git` checkouts and explicitly reports `(INCOMPLETE scan)` if its `8,000`-file cap is reached (never silent `0 matches`).

Run `ctx doctor` to verify `search_backend` on your machine.

## Installer & Update Commands

```bash
# Interactive harness menu (Antigravity, Claude Code, Codex)
ctx setup

# Non-interactive selective or full install
ctx install --targets antigravity,codex
ctx install --all

# Control Antigravity eager tool exposure (default: core = 8 tools)
ctx install --targets antigravity --eager=core    # ctx_search, ctx_inspect, ctx_read, ctx_symbols, ctx_impact, ctx_memo, ctx_git, ctx_edit
ctx install --targets antigravity --eager=search  # ctx_search only
ctx install --targets antigravity --eager=all     # all catalog tools (11 write / 10 read-only)
ctx install --targets antigravity --eager=none    # lazy via call_mcp_tool

# Toggle persistent write mode (controls ctx_edit exposure; applies live on next call)
ctx mode                  # inspect current mode & flavor
ctx mode write            # enable atomic ctx_edit (11 MCP tools)
ctx mode read-only        # read-only mode (10 MCP tools)

# Verified self-update & auto-patch policy (FIPS 180-4 SHA-256 + pre-swap `mcp --protocol-check`)
ctx update --check        # ETag-aware release check without modifying files
ctx update                # download, verify SHA-256 + protocol-check, hot-swap daemon (custom-flavor safe)
ctx update --rebuild      # run configured local rebuild command on custom-flavor builds
ctx update --auto         # show active policy (upstream default: patch; custom flavors: off)
ctx update --auto patch   # auto-install verified X.Y.Z patch fixes in background (notify-only on minor/major)
ctx update --auto all     # auto-install all verified stable releases (never prereleases)
ctx update --auto off     # disable auto-install (notify-only; use AGENT_CTX_NO_UPDATE_CHECK=1 to disable checks completely)

# Optional flags & health check
ctx install --all --no-codex-rules   # keep ~/.codex/AGENTS.md managed externally
ctx install --targets antigravity --no-wsl-bridge
ctx install --check                  # verify zero drift without writing
ctx --version                        # print version & build flavor
ctx doctor [--json]
ctx uninstall --all
```

### Automatic Update Behavior & Opt-Out

Upstream `v2.5.0` and `v2.5.1` show release notices. Run `ctx update` once to move those installations to a version with automatic patch installation (introduced in `v2.5.2`). On macOS, verify the installed copy with `~/.local/bin/ctx --version`. If `ctx --version` reports another version, use `type -a ctx` to locate the copy selected by your shell.

- With the daemon running, CTX checks GitHub Releases every **30 minutes** by default (`AGENT_CTX_UPDATE_TTL_SECS=1800`). A background check can also discover a release. The daemon considers a known eligible patch on its next housekeeping tick.
- Upstream installations default to `auto=patch`. The daemon downloads stable patch releases in the installed major/minor series, verifies `SHA256SUMS`, runs the candidate with `--version` and `mcp --protocol-check`, replaces the binary atomically and exits. The previous binary is saved as `ctx.bak`. Restart the MCP connection in an open agent session if it still reports the previous version or cannot reconnect.
- **Custom flavors** (such as `ctx-custom`) are never overwritten by upstream binaries (`auto=off` enforced; use `ctx update --rebuild` manually).
- **Notices & opt-out:** MCP session update notices are strictly user-only advisories (agents are explicitly instructed not to run upgrades without user approval). Disable auto-install with `ctx update --auto off` (or `AGENT_CTX_AUTO_UPDATE=off`), or disable all release checks and notices completely with `AGENT_CTX_NO_UPDATE_CHECK=1`.

## Manual Client Configuration

### Codex

Add to your trusted workspace `.codex/config.toml` or `~/.codex/config.toml`,
then start a new session:

```toml
[mcp_servers.agent_ctx]
command = "ctx"
args = ["mcp"]
omit_tools_from = ["deferred", "code_mode"]
```

### Antigravity

Configure `~/.gemini/config/mcp_config.json` (and optional Windows WSL bridge)
automatically with:

```bash
ctx install --targets antigravity --eager=core
```

### Claude Code

Configure `~/.claude.json` and hooks automatically with:

```bash
ctx install --targets claude
```

## CLI Quick Reference

```bash
# Batched in-RAM search (1–6 scoped or unscoped queries, smart-case; 8 KiB single / 12 KiB batch CLI default, up to 14 KiB)
ctx search -q 'Engine:handleRequest' \
  -q 'AuthService:verifyToken' \
  --max-results 3 --max-bytes 2048

# Optional per-session CLI identity (auto-injected via CliLease in Antigravity hooks)
ctx read src/Engine.cpp --session my-agent
ctx sym 'Engine#handleRequest' --session my-agent
# Environment knobs:
#   AGENT_CTX_LARGE_READ_LINES=350  # 1-strike Large-Read Symbol-First Gate threshold (0 disables)
#   AGENT_CTX_SESSION=...           # session ID for dedup/delta reads across CLI calls
#   AGENT_CTX_CLI_TOKEN=...         # reusable 300s CliLease token for trusted CLI authorship

# Single search with optional context or verbose scopes
ctx search 'handleRequest' src/ --context-lines 1 --max-results 10
ctx search 'handleRequest' src/ --detail scopes --code-only

# Directory / file triage (exact line counts, includes/imports, symbol ranges)
ctx inspect src/ --max-files 80

# Exact symbol bodies (full body by default; --compact <=48L preview, --hashes for edit anchors)
ctx sym 'Engine#handleRequest'
ctx sym 'reconciler.rs#AccountReconciler::reconcile'
ctx sym 'reconciler.rs#impl:AccountReconciler'
ctx sym 'docs/Guide.md#Architecture'

# Full-file or line-slice reads (up to 1 MiB, zero 800-line truncation)
ctx read src/Engine.cpp:1-120 --hashes

# Impact analysis, atomic edits (edits + renames + creates + verify_absent), and read-only git
ctx impact 'Engine#handleRequest'
ctx edit --dry-run --json '{"edits":[{"path":"src/Engine.cpp","start_line":10,"end_line":10,"expected_hash":"a1b","replacement":"..."}]}'
ctx git diff --stat
ctx git status

# Universal build / test / Linux log / JSON compressor
ctx diag -- cargo test
ctx diag -- pytest -q
ctx diag --file /var/log/app.log

# Structural outlines (single file uncapped by symbol count; optional --max-symbols), shared memos & Packs
ctx outline src/exit.rs
ctx outline src/ --max-symbols 40
ctx memo put --topic arch --summary 'Key invariants' src/Engine.cpp
ctx memo pack --topic core-rules docs/Architecture.md#Core config.json#limits
ctx memo pack-get core-rules
ctx memo packs

# Static ELF64 + ASM audit & daemon management
ctx elf --elf ./build/app --asm ./build/app.s
ctx status | clear | save-snapshot | shutdown
ctx mcp [--read-only|--write] --protocol-check
```

## Build from Source

Zero external crates — builds identically with Cargo or bare `rustc`:

```bash
# Cargo (builds `ctx` and `ctx-bench`)
cargo build --release --bins

# Native CPU build (e.g. AVX2/BMI1/Zen 3/Apple Silicon)
RUSTFLAGS="-C target-cpu=native" cargo build --release --bin ctx

# Single-command bare rustc (no Cargo required)
rustc --edition 2021 -C opt-level=3 -C panic=abort -C lto=fat -C codegen-units=1 src/main.rs -o ctx
```
