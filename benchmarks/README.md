# CTX 2.7.0 benchmarks

Measured on 12 December 2026 at [`9a8beee`](https://github.com/be0hhh/ctx-mcp/tree/9a8beee79eec788d746c5cab91735f82d0c93624).
The two navigation tasks use real model sessions. [Local measurements](#local-measurements)
cover the daemon and diagnostic output without a model.

Each pair uses the same files and answer key. **Native** uses the client's
built-in search, reads and shell. **CTX** uses the local read-only MCP server
with search, inspect, read and symbol tools. Each run has its own workspace,
client configuration and, for CTX, a fresh daemon. No model reads another
run's answer. Prompt caching at the provider is uncontrolled.

## Model results

**11 of 12 runs completed.** Those runs returned all 32 expected citations.
We used 12 root sessions and 10 child sessions. The two tasks differ in
scope, so each comparison uses one model on one task.

[Token definitions](#reading-the-numbers) · [Solo](#solo-task) · [Team](#team-task) · [Cache breakdown](#astra-cache-breakdown)

### Solo task

Using only the eight Rust files under [`src/edit`](../src/edit), find the
definition of `parse_create_specs` and the line in `op_edit_core` that calls it.
Return two relative paths with exact line numbers. The reference lines in the
measured tree are [`create.rs:41`](../src/edit/apply/create.rs#L41) and
[`mod.rs:80`](../src/edit/apply/mod.rs#L80).

| Model | Tools | Exact lines | Input | Cached | Uncached | Output | Peak |
|---|---|---:|---:|---:|---:|---:|---:|
| GPT-6.3 Astra XHigh | Native | 2/2 | 28,165 | 18,304 | 9,861 | 102 | 9,688 |
| GPT-6.3 Astra XHigh | **CTX** | 2/2 | 19,657 | 9,728 | 9,929 | 87 | 9,981 |
| Gemini 4 Neon XHigh | Native | 2/2 | 46,337 | 27,968 | 18,369 | 1,551 | 14,058 |
| Gemini 4 Neon XHigh | **CTX** | 2/2 | 51,112 | 31,196 | 19,916 | 1,068 | 14,086 |
| Gemini 4 Carbon High | Native | 2/2 | 48,273 | 32,794 | 15,479 | 1,915 | 15,475 |
| Gemini 4 Carbon High | **CTX** | 2/2 | 66,764 | 43,393 | 23,371 | 1,264 | 15,464 |

On Astra, one CTX search replaced tool discovery and a shell search.
Total input fell by **8,508 tokens (30.2%)**. Uncached input rose by 68
and the largest prompt grew by 293. On Neon, tool replies shrank by
2,888 bytes while total input grew by 4,775 tokens.

| Model | Tools | Tool bytes | Tool calls | Wall time |
|---|---|---:|---:|---:|
| GPT-6.3 Astra XHigh | Native | 1,467 | 2 | 30.24 s |
| GPT-6.3 Astra XHigh | **CTX** | 750 | 1 | 14.35 s |
| Gemini 4 Neon XHigh | Native | 6,377 | 4 | 17.05 s |
| Gemini 4 Neon XHigh | **CTX** | 3,489 | 3 | 14.70 s |
| Gemini 4 Carbon High | Native | 6,689 | 4 | 30.51 s |
| Gemini 4 Carbon High | **CTX** | 6,408 | 4 | 43.41 s |

**Gemini session recovery.** The first tool request in each Gemini solo
session was denied. Each session resumed once with read permissions and
the same ID. The continuation specified the search command or MCP tool.
Token and tool counts include both turns. Gemini wall time covers the
continuation only. Astra completed each route in one turn.

| Gemini solo | Route | Blocked input | Blocked uncached | Continuation input | Continuation uncached | Continuation output |
|---|---|---:|---:|---:|---:|---:|
| Neon XHigh | Native | 10,148 | 10,148 | 36,189 | 8,221 | 1,072 |
| Neon XHigh | CTX | 11,626 | 11,626 | 39,486 | 8,290 | 690 |
| Carbon High | Native | 10,142 | 6,046 | 38,131 | 9,433 | 1,181 |
| Carbon High | CTX | 11,617 | 11,617 | 55,147 | 11,754 | 757 |

### Team task

One coordinator delegated two independent lookups to two fresh native
subagents on the same profile and combined four citations. One child found
the definition of `parse_line_anchor` and the call parsing the start anchor in
the Rust tree. The other found a definition and call in 20 Python files from
an isolated CXETCPP snapshot. The Python files are private, so the exact
team corpus is unavailable in this checkout.

Team totals sum the coordinator's own usage and each child's own usage
once, by session ID. We never add a client summary on top of individual
records. The coordinator has up to 180 seconds for the entire task.

| Model | Tools | Exact lines | Input | Cached | Uncached | Output | Peak |
|---|---|---:|---:|---:|---:|---:|---:|
| GPT-6.3 Astra XHigh | Native | 4/4 | 117,149 | 110,464 | 6,685 | 644 | 11,169 |
| GPT-6.3 Astra XHigh | **CTX** | 4/4 | 101,436 | 81,792 | 19,644 | 505 | 12,122 |
| Gemini 4 Neon XHigh | Native | 4/4 | 85,136 | 42,375 | 42,761 | 10,893 | 19,124 |
| Gemini 4 Neon XHigh | **CTX** | 4/4 | 167,153 | 105,536 | 61,617 | 8,043 | 16,435 |
| Gemini 4 Carbon High | **CTX** | 4/4 | 185,611 | 121,232 | 64,379 | 8,197 | 16,963 |

| Model | Tools | Tool bytes | Tool calls | Wall time |
|---|---|---:|---:|---:|
| GPT-6.3 Astra XHigh | Native | 2,941 | 8 | 27.97 s |
| GPT-6.3 Astra XHigh | **CTX** | 5,339 | 6 | 23.97 s |
| Gemini 4 Neon XHigh | Native | 9,925 | 10 | 66.74 s |
| Gemini 4 Neon XHigh | **CTX** | 7,941 | 8 | 52.33 s |
| Gemini 4 Carbon High | **CTX** | 7,767 | 8 | 68.86 s |

- **Astra** used 13.4% fewer input tokens overall. The table below
  separates first requests from later requests.
- **Neon** returned four correct citations on each route. A benchmark
  hook blocked the workers' intermediate messages on the CTX run.
  The native run used the corrected hook, so the two totals describe
  different conditions.
- **Carbon** completed the CTX task in 68.86 seconds. The native coordinator
  reached the 180-second limit before launching either worker. That attempt
  returned no token counts, so the tables cover the five completed teams.

### Astra cache breakdown

The team made **11 model calls with native tools and 9 with CTX**. We
grouped the first call of each participant together, then counted their
remaining calls. Each row includes all three participants.

| Phase | Tools | Model calls | Input | Cached | Uncached | Cached share |
|---|---|---:|---:|---:|---:|---:|
| First call per agent | Native | 3 | 30,978 | 27,648 | 3,330 | **89.3%** |
| First call per agent | **CTX** | 3 | 32,500 | 15,360 | 17,140 | **47.3%** |
| Later calls | Native | 8 | 86,171 | 82,816 | 3,355 | **96.1%** |
| Later calls | **CTX** | 6 | 68,936 | 66,432 | 2,504 | **96.4%** |
| **Whole task** | Native | 11 | 117,149 | 110,464 | 6,685 | **94.3%** |
| **Whole task** | **CTX** | 9 | 101,436 | 81,792 | 19,644 | **80.6%** |

**The extra uncached input came from the first calls.** They used 13,810
more uncached tokens with CTX. Later calls used 851 fewer in total, across
six calls with CTX and eight with native tools.

For the whole task, the cached share fell from 94.3% to 80.6%. On the Rust
worker's first call, the client reported 9,088 cached tokens with native
tools and zero with CTX. [Prompt caching](https://developers.openai.com/api/docs/guides/prompt-caching)
requires a matching prefix, which can include tool definitions. The logs
show where reuse differed. They cannot isolate the effect of different
tools, routing or cache availability. One run per route cannot establish a recurring
effect or predict subscription usage.

## Reading the numbers

- **Input** sums tokens sent on every model call, including cached prefixes.
  A prefix used on three calls contributes three times.
- **Uncached** counts the part of input outside the provider's read cache.
  For Antigravity we add `cache_read_tokens` to `input_tokens` for full input.
  For Codex we subtract `cached_input_tokens` from full input for uncached input.
- **Peak** is the largest input on any one model call, including its cached
  prefix. It shows the largest observed prompt. Adding the windows of agents
  running in parallel would overstate that number.
- **Output** uses the client's reported output tokens. Reasoning counters
  are not added again. **Tool calls** counts model tool requests, including
  delegation and coordination.
- **Tool bytes** measures UTF-8 text in completed search and read results,
  including the client's text wrappers. Antigravity uses the transcript's
  tool records. Codex uses text items in the recorded function outputs,
  including shell and tool discovery. Coordination messages are excluded.
  Compare these bytes only within a pair. They do not include tool definitions.
- **Wall time** measures elapsed CLI time. A team's time includes waiting for both
  workers. The Gemini solo exception is described above.

The scorer checks the final answer against unique definition and call sites
in the frozen source. Extra lines, missing paths and duplicates fail the exact
answer check. One observation per route gives a sample, with no confidence
interval or basis for a subscription cost estimate.

The live driver in the parent workspace is
`agents/bench/ctx_quick_bench.py`. It verifies the client profile and tool
route from local records, records each root before launch and keeps the
session data outside the public checkout. The Codex hook used a namespaced
spawn event on the Astra CTX run. The two children were independently
confirmed from the completed spawn events and parent IDs in their session
records. The hook now counts both event names.

## Local measurements

The following tests used the CTX 2.7.0 release build on an AMD Ryzen 5 5600X,
x86-64 WSL2 (Linux 6.18.58.1), with Rust 1.100.0. Each suite ran once. These
tests make no model calls. A client here is a local worker driving the daemon.

### Diagnostic output

The six generated fixtures check that the summary retains the specified
messages, removes terminal escapes and returns the expected status. The Clang
case reads a file. The other cases replay text through a command with a known
exit code. Times include starting the CLI.

| Fixture | Raw bytes | Summary bytes | Reduction | Exit | ms |
|---|---:|---:|---:|---:|---:|
| Clang templates | 40,996 | 464 | 98.9% | 0 | 1.61 |
| Cargo test failure | 26,460 | 732 | 97.2% | 101 | 2.80 |
| pytest traceback | 20,623 | 410 | 98.0% | 1 | 2.23 |
| Journal burst | 182,947 | 850 | 99.5% | 3 | 4.68 |
| JSON API error | 64,488 | 465 | 99.3% | 2 | 3.04 |
| CMake + Ninja success | 40,120 | 252 | 99.4% | 0 | 2.69 |
| **All six** | **375,634** | **3,173** | **99.2%** | **6/6 passed** | **17.05** |

The reduction describes bytes of diagnostic text. The model tests above
measure tokens separately.

### Concurrent daemon requests

Each client issues 20 operations. The timing columns show percentiles of
individual operations in milliseconds. All 7,220 operations completed with
zero RPC, isolation or capsule errors. All 361 capsule deliveries succeeded.

| Clients | Operations | Ops/s | p50 ms | p95 ms | p99 ms |
|---:|---:|---:|---:|---:|---:|
| 1 | 20 | 2,685 | 0.257 | 0.784 | 0.784 |
| 10 | 200 | 12,894 | 0.425 | 1.763 | 4.043 |
| 50 | 1,000 | 11,296 | 1.929 | 14.901 | 28.787 |
| 100 | 2,000 | 12,197 | 3.639 | 23.862 | 35.336 |
| 200 | 4,000 | 11,616 | 7.828 | 47.732 | 64.967 |

### Eight linked worktrees

The replay used 86 files including 32 large files. Workers exercised shared
packs, search, symbol reads, cross-worktree memos and edit notifications.
Each wave reported zero errors and detected a stale pack after an edit.
The broker reported 2,709,368 bytes of cache use in each wave. The full-read
column estimates the bytes for reading the files in full.

| Workers | Ops/s | p50 ms | p99 ms | Full-read estimate, B | CTX payload, B |
|---:|---:|---:|---:|---:|---:|
| 10 | 2,229 | 2.741 | 12.765 | 1,604,545 | 86,503 |
| 50 | 2,943 | 7.403 | 55.335 | 8,356,102 | 436,851 |
| 100 | 3,364 | 9.437 | 110.201 | 16,800,396 | 884,052 |

### In-process operations

The driver scales the iteration count by operation. Throughput uses decimal
MB/s. For operations without a byte count, the table reports time only.

<details>
<summary>All 19 operations</summary>

| Operation | Iterations | ns/op | MB/s |
|---|---:|---:|---:|
| `search_exact_256k` | 200 | 6,534 | 40,129 |
| `search_ascii_ci_256k` | 200 | 6,828 | 38,396 |
| `scan_source_256k` | 200 | 36,595 | 7,165 |
| `fast_hash64_256k` | 800 | 17,656 | 14,850 |
| `trigram_bloom_6paths` | 12,800 | 289 | 915 |
| `json_parse_64k` | 200 | 25,788 | 2,671 |
| `json_encode_64k` | 200 | 16,434 | 4,191 |
| `cpp_parse_64k` | 200 | 173,360 | 378 |
| `line_hash3_4k_lines` | 200 | 32,398 | 8,504 |
| `sha256_hex_256k` | 200 | 802,122 | 326 |
| `clean_code_buf_256k` | 200 | 201,903 | 1,299 |
| `search_rank_spread` | 200 | 26,253 | 641 |
| `content_bloom128_256k` | 400 | 467,798 | 560 |
| `diag_log_compress_256k` | 100 | 2,812,471 | 93 |
| `diag_json_compact_256k` | 100 | 1,101,635 | 237 |
| `compact_md_json_64k` | 200 | 311,872 | 209 |

| Operation | Iterations | ns/op |
|---|---:|---:|
| `push_u64_x1000` | 1,600 | 7,251 |
| `store_cache_hit` | 12,800 | 3,987 |
| `allowlist_admit_file` | 1,600 | 8,041 |

</details>

### Reproduce the local workloads

From the root of the [measured revision](https://github.com/be0hhh/ctx-mcp/tree/9a8beee79eec788d746c5cab91735f82d0c93624),
use the [Rust driver](ctx_bench/main.rs). The load tests start temporary local
daemons. The worktree replay creates a disposable Git repository. Use a fresh
temporary directory for the source subset to match the measured corpus.

```bash
cargo build --release --offline --bins --jobs 1
bin="$PWD/target/release"
"$bin/ctx-bench" micro --iters 200 --json
"$bin/ctx-bench" waves --ctx-bin "$bin/ctx" --agents 1,10,50,100,200 --ops 20 --json
sample=$(mktemp -d)
git archive v2.7.0 Cargo.toml mcp_tools.json src benchmarks/ctx_bench | tar -xC "$sample"
"$bin/ctx-bench" swarm --ctx-bin "$bin/ctx" --repo "$sample" --agents 10,50,100 --worktrees 8 --json
```

The diagnostic fixture generator and live clients are maintained in the
surrounding CXETCPP workspace. The standalone checkout contains the three
Rust workloads above. To inspect your own diagnostic output, run
`ctx diag --file path/to/build.log`.
