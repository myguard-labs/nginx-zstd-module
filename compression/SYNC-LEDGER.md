# Compression-branch catch-up ledger (phase0 ← master #149–#192)

Working audit of eilandert's standalone-module (`src/`) commits since the
phase0 merge-base (#148), one row per commit: how it maps to the unified
compression module, whether it also touches the brotli backend, and any
review notes (correctness / security first). "Port" = a compression-side
code commit; "WRINKLES" = a note explaining why no code change; "Skip" =
standalone-repo CI/tooling with no compression analogue (rolled into one
WRINKLES entry at the end).

Legend: ✅ done · 🔜 queued · 🔎 needs inspection · ➖ n/a

| # | commit | subject | disposition | brotli? | notes |
|---|--------|---------|-------------|---------|-------|
| 150 | e8dc483 | docs: zstd_min_length can't apply to chunked | ✅ 1ef0617 | n/a | WRINKLES.md #33 (README defers reference here) |
| 151 | 3434bf4 | ci: ab_bench.py request-path harness | Skip (CI tooling) | — | compression has own CI |
| 152 | 131b1a7 | ci: config_bench.py config-load harness | Skip (CI tooling) | — | proved dcz dedup O(n²) not worth fixing |
| 153 | 97fa10d | perf: drop unread request pointer from ctx | WRINKLES (already clean) | ➖ | compression ctx has no dead request field — every member is read |
| 154 | b6b50d7 | perf: config-time caching (preformat var, free dict buf) | ◑ preformat ✅ 778d0c2 | ➖ | preformat $compression_dicts_hashed at init_main_conf; free-dict-buf half N/A (refPrefix zero-copy keeps bytes) |
| 155 | 466dfb8 | perf: per-profile CCtx slot ring (4) | WRINKLES (N/A here) | ➖ | no worker-lifetime CCtx cache to ring — backend uses per-request createCCtx |
| 156 | b1557a3 | fix(ab_bench): escape % in help | Skip (CI tooling) | — | |
| 157 | 184ebcd | perf(filter): output/streaming alloc cleanups | ✅ f0c143e | 🔎 | O(1) input tail ported (with #176); first-buf sizing/prefix-precompute/no-op-skip skipped (N/A or risky here) |
| 158 | 8fce91d | security: secure-context (TLS) before dcz | ✅ 10868b4 | BOTH (dcz+dcb) | one gate at match_dict covers both codings; compression_dict_assume_secure_transport |
| 159 | 718958b | security: validate skippable .zst frames | ✅ eb4c02b | ➖ zstd-only | done with #162 (coupled) |
| 160 | 9ba4f81 | security(dcz): key caches on Sec-Fetch-Site | ✅ a236023 | YES (dcz+dcb) | done; Vary line covers both codings |
| 161 | 97ef7b3 | security(ci): trust-anchor downloads | Skip (CI) | — | |
| 162 | bc364ed | security: run .zst frame probe on Windows | ✅ eb4c02b | ➖ zstd-only | done with #159 (coupled) |
| 163 | 947a8b4 | security(vary): Vary by construction | ✅ 704ad03 | YES (both) | done; 2 warnings removed, tests inverted; brotli-fork has same gap |
| 164 | afcf5e6 | fix: SIGFPE zstd_long+zstd_max_cctx_memory | WRINKLES (N/A here) | ➖ | module exposes neither zstd_long nor max_cctx_memory — no config-load estimator to divide by zero |
| 165 | f64eaca | security(dict): reject non-regular paths, strict policy | ✅ acb2598 | YES (dict store shared) | done; +O_NONBLOCK-clear fixes a latent parent short-read hazard |
| 166 | e4c15c6 | feat: warn on large per-request memory | WRINKLES (N/A here) | ➖ | depends on the max_cctx_memory estimator the module doesn't have; revisit if a CCtx budget lands (see #188 note) |
| 167 | dc0cac1 | security(buffers): bound number*size | ✅ 34be27c | YES (both) | compression_buffers_unsafe; size-0 default unbounded |
| 168 | 70593d6 | batch G6 — 7 verified NITs | ◑ rows 6,7 ✅ | mixed | row 7 (d4c7d82) + row 6 bypass_vary token validation (62d910a); rows 1/2/3/4/5 dropped or N/A — see per-nit note |
| 169 | 4db03aa | ci: dcz CDict-vs-refPrefix equivalence probes | Skip (test-proof) | — | refutes config-time CDict cache |
| 170 | 6f672a5 | perf: cache zstd_dict_file CDicts in registry | WRINKLES (N/A here) | ➖ | no CDict at all — backend uses ZSTD_CCtx_refPrefix zero-copy, nothing to cache in a registry |
| 171 | 3256288 | perf(dict): trained CDicts by reference | WRINKLES (N/A here) | ➖ | CDict-specific; refPrefix path has no CDict |
| 172 | 6882c44 | refactor: dedup Available-Dictionary gate | WRINKLES (already unified) | ➖ | match_dict() is already the single AD/SFS gate for both codings |
| 173 | a357575 | perf(cctx): return loan through slot | WRINKLES (N/A here) | ➖ | CCtx-ring-specific; no ring |
| 174 | d7660e5 | perf(cctx): slot profile compare → portable unit | WRINKLES (N/A here) | ➖ | CCtx-ring-specific; no ring |
| 175 | 9852547 | perf(dcz): single-pass AD+SFS header collect | WRINKLES (already present) | ➖ | match_dict()'s one header walk already collects AD and SFS together |
| 176 | 4f8cef6 | perf: fuse chain-copy and tail-track | ✅ f0c143e | 🔎 | single-pass input-chain append + tail track; committed with #157 |
| 177 | 2979ca0 | perf: pack CCtx memory profile into 64-bit key | WRINKLES (N/A here) | ➖ | CCtx-ring-key-specific; no ring |
| 178 | — | perf: did_len shift expression | ➖ closed unmerged | ➖ | never merged upstream; nothing to mirror |
| 179 | c66cdeb | perf: HEAD fast path in static handler | ✅ 8e2d216 | ➖ static | HEAD returns after send_header (Vary/CE already set); TEST 34 pins header parity |
| 180 | ab77ca2 | feat: markdownlint config + fixes | Skip (repo infra) | — | |
| 181 | 569001a | refactor: extract token validation from bypass_vary | WRINKLES (N/A here) | ➖ | compression_bypass_vary is a plain ngx_conf_set_str_slot — no token validation to extract |
| 182 | 944e6ae | perf: skip hook reg when off everywhere | ✅ f16223c | YES b581707 | parse-time any_enabled latch in both compression modules (static grew a main conf); behavior unchanged, existing suite is the coverage. Fork twin (2026-09-08): both brotli modules latch the same way, t/00 TESTs 39-41, mutants never-latched / skips-if-confs killed |
| 183 | 04ada99 | config_bench: scale points | Skip (CI tooling) | — | |
| 184 | fbaca91 | perf: dynamically cacheable $zstd_ratio etc. | ✅ 0681ed1 | both | per-call no_cacheable; existing 00 TESTs 24a/24b cover the path |
| 185 | ec468ae | warn: couple bypass predicates to cache key | ✅ 34be27c | both | committed with #167 (shared merge) |
| 186 | dda136b | Add early subrequest guard to header_filter | WRINKLES (already present) | both | our early guard already checks `r != r->main` at module.c:1207, before Vary/negotiation — #186 moved the standalone's check to where ours already is. No-op. |
| 187 | ab66a42 | Raise dcz-dicts scale points | Skip (CI tooling) | — | |
| 188 | 62dc98b | fix: clamp dcz window to CCtx budget, key ring on it | WRINKLES (N/A here) | zstd-only | both failure modes structurally absent — see note |
| 189 | 75f4166 | Inline dcz 40-byte prefix into first buffer | WRINKLES (already present) | ➖ | the module already emits the prologue inline ahead of the first encoder buffer (ctx->prologue, prologue_sent) |
| 190 | c9f97ed | test: vendor testkit, reach libzstd failure arms | Skip (CI) | — | |
| 191 | 96d69eb | ci: run gate on push:master | Skip (CI) | — | |
| 192 | 24c29a2 | test: harness under memcheck/coverage + alloc oracle | Skip (CI) | — | |

## Review notes (correctness / security)

- **#163 (Vary by construction)** — clean. The dedup scan over response
  headers is the correct guard against a doubled `Vary` field; O(n) cost
  is negligible. No correctness or security concern in the parent's
  implementation.
- **#165 (dict path hardening)** — clean, and the shared store makes it
  strictly better placed than the parent: one hardened loader covers dcz
  and dcb both, versus the parent hardening only its zstd loader. One
  latent bug in the parent: it opens O_NONBLOCK and keeps the flag through
  the single full-file read, relying on regular-file reads ignoring
  O_NONBLOCK. That holds on ext4 but NOT on every filesystem — a 9p/drvfs
  mount returns a short read and the parent's loader would reject a valid
  large dictionary. Our port clears O_NONBLOCK once the file is confirmed
  regular (fcntl F_SETFL), before the read. **Filed upstream as
  myguard-labs/nginx-zstd-module#193** (branch mreiden:fix/dict-open-nonblock-
  shortread) — reproduced deterministically against an 8 MB /mnt/c dictionary.
  CodeRabbit (2026-08-26) flagged that a single ngx_read_fd() + reject-short
  rejects a valid dictionary on ANY short read (EINTR-after-partial,
  interruptible FS), not just the O_NONBLOCK case — the complete fix is a
  read-full loop behind the O_NONBLOCK clear. **PR #193 CLOSED (not merged)
  2026-08-26.** Two reasons from eilandert: (1) our pushed e1e98ff was
  actually INCOMPLETE — a bad `git commit --amend --only` dropped the staged
  read-full helper, so what shipped was the O_NONBLOCK clear alone despite the
  body/reply claiming the loop (my error; posted an honest correction on the
  PR; see [[git-amend-verify-commit]]); (2) fork PRs can't clear the
  myguard-labs CI gate from his side. He is landing the COMPLETE fix himself
  on an in-repo branch — same design (shared read-full helper, both loaders,
  EINTR + short + early-EOF-as-error, keep the O_NONBLOCK clear, tests for
  short/EINTR/truncated/zero-length). **MERGED as #195 (9251befb).** His
  ngx_http_zstd_read_dict_file(): loop + EINTR-retry guarded #if !(NGX_WIN32)
  + early-EOF fatal (distinct "changed size during load" message), both
  loaders, O_NONBLOCK clear kept, a unit test that extracts the helper and
  kills 3 mutants, and the path-hardening test finally wired into CI.
  Reviewed clean — better than ours (the NGX_WIN32 EINTR guard our dropped
  commit lacked would have broken the MSVC build). **MIRRORED into the
  compression loader (6943086):** ngx_http_compression_read_dict_file() —
  same loop + NGX_WIN32 guard, count-returning to preserve this loader's
  optional-skip logging (his standalone has no optional mode). 710 suite
  green. **Short-read UNIT test added both sides** (Mark, 2026-08-26,
  mirroring his extract-and-drive #195 fixture): compression
  compression/tools/test_read_dict_file_unit.{sh,c} (43d7bf2, wired into
  compression.yml) and brotli-fork tools/test_read_dict_file_unit.{sh,c}
  + the dcb loader's OWN read-full fix ngx_http_brotli_read_dict_file
  (7aeb301 on hardening, wired into its build-test.yml). Extraction strips
  CR (Windows CRLF working tree) and, for the brotli google-style, picks
  the definition over the identically-opening forward decl on the body
  brace. 7 assertions each (full/short/dribble/EINTR/early-EOF/error/
  immediate-EOF), non-vacuous by construction (multi-read totals kill the
  single-read mutant). Brotli hardening commit NOT pushed — awaiting
  Mark's push+ff word.
- **#194 (bump vendored testkit) — Skip (CI).** Standalone-repo testkit
  submodule bump; no compression analogue.
- **#196 (writer-legal zero-size last_buf on a terminal empty frame) —
  WRINKLES (already handled, cleaner).** The parent shipped a zero-size
  TEMP buf (ngx_create_temp_buf) at a content-less terminal FINISH, whose
  `temporary`+in-memory flags made nginx's writer reject it ("zero size buf
  in writer"); its fix clears those flags. The compression body filter
  never has the problem: at `ob->last == ob->pos` it ships a fresh
  ngx_calloc_buf (a genuine special buf, pos==last==NULL, no `temporary`),
  which ngx_buf_special() accepts by construction (module.c:2352, comment
  documents the intent). No zero-size temp buf ever reaches the writer.
- **#197 (align directio probe offset for a skippable-prefixed .zst) —
  DONE (0adc94c).** The skippable-frame walk moved the probe offset to the
  frame end (unaligned), which O_DIRECT rejects with EINVAL → declined the
  precompressed variant. Ported the round-down-to-align + two-block read +
  parse-at-frame-offset. 03-static TEST 35 pins it; NON-VACUITY is
  ext4-block-device-only (drvfs/tmpfs don't enforce O_DIRECT alignment) —
  confirmed fail-first with the servroot on the WSL ext4 root.
- **CATCH-UP STATUS (2026-08-26): merged work fully caught up.** Every
  merged upstream PR #150–#197 is Port / WRINKLES / Skip / mirrored.
  OPEN and NOT ported by decision: #198 (Mark disagrees) and #199 (looks
  useful — wait for merge, then port). Nothing else outstanding before the
  phase0 update.
- **#158 (secure-context gate)** — clean. Note a scope difference from the
  parent worth flagging back: the parent gates only dcz (its brotli/dcb
  negotiator is a separate fork). In the unified module dcb rides the same
  match_dict() election, so a dcb response over cleartext is the identical
  length-oracle exposure — our single gate closes both. The brotli fork
  (mreiden/ngx_brotli) needed the SAME gate on its dcb path; **DONE on the
  hardening branch (9f98219): brotli_dcb_assume_secure_transport +
  fail-closed gate in ngx_http_brotli_dcb_negotiate().**
- **#188 (dcz window clamp) — WRINKLES, does not apply yet.** The parent
  fixes two things that both depend on machinery the compression zstd
  backend does not have: (1) *ring contamination* — the parent keys a
  worker-lifetime CCtx ring on window_log and a dcz request poisoned a
  slot's retained workspace. Our backend calls ZSTD_createCCtx() ONCE per
  request, r->pool-cleaned (grep: a single createCCtx site, no ring, slot,
  or registry), so there is no shared slot to contaminate. (2) *budget
  escape* — the parent clamps the dcz window to zstd_max_cctx_memory. The
  compression module exposes no max_cctx_memory directive at all, so there
  is no budget to escape. And dcz does not yet size its window beyond the
  browser cap: ngx_http_compression_zstd_create()'s PHASE3 note defers the
  "size the window up to dictionary + content" work to attach_dictionary,
  unlanded. Nothing to clamp today. REVISIT when that phase-3 dcz
  window-up-sizing lands AND/OR a per-request CCtx memory ceiling is added
  — at that point port the pure-helper pattern (one function feeds both
  the applied windowLog and any ring key, so they cannot diverge).
- **Brotli fork follow-up (from #163): DONE (hardening 9f98219).**
  mreiden/ngx_brotli's static and filter modules carried the identical
  gzip_vary-directive dependency — a negotiated brotli response shipped
  without Vary under the default `gzip_vary off`. Fixed with a shared
  header-static ngx_http_brotli_vary_accept_encoding() (both modules),
  a combined "Vary: Accept-Encoding, Available-Dictionary" for dcb
  locations, and removal of the obsolete gzip_vary-off warning apparatus
  (main-conf counters + vary_handled_externally detector). Committed with
  the #158 brotli gate in the same hardening commit.
- **Brotli fork #160 (Sec-Fetch-Site in dcb Vary): DONE (hardening b66bea4).**
  The dcb combined Vary line now reads
  "Accept-Encoding, Available-Dictionary, Sec-Fetch-Site" (the gate already
  refused cross-site; this makes shared caches partition on it, including on
  the refused br fallback). The brotli fork's dcb Vary picture now matches
  the compression module's.

- **#168 (7-nit batch) per-nit disposition:** row 1 (HEAD fast path) the
  parent itself DROPPED — it caused a 500-after-headers-committed and a
  byte-ranges regression; not ported. Row 5 (dcz ceil-log2 helper) N/A —
  the module has no dcz window-log computation to replace (dcz
  window-up-sizing unlanded, #188 note); the window_cmd loop is over
  power-of-two size *values*, a different job. Rows 2/3/4 are N/A here:
  the module deliberately does NOT skip r->header_only (a HEAD must
  advertise the Content-Encoding a GET would have — parent-audit find, so row 2's
  reorder has nothing to reorder), never had the repeated ngx_buf_size()
  row 3 factors (grep: zero uses), and holds output in an ngx_buf_t*
  (ctx->ob) rather than the value-struct ctx->buffer_out row 4's
  memzero→NULL targets. Row 6 (bypass_vary field-name validation) PORTED
  (62d910a) — it emits a literal Vary field, so a malformed value is a
  cache-correctness issue worth rejecting at load. Row 7 (bounded header
  logging) PORTED (d4c7d82).
- **Deferred perf/refactor — ALL cleared.** #157+#176 (O(1) input-chain
  tail, f0c143e), #179 (static HEAD fast path, 8e2d216), #182 (skip hooks
  when off everywhere, f16223c), #168 row 6 (62d910a), and #154's
  preformat-variable half (778d0c2) are all ported. Nothing left open —
  every standalone commit #150–#192 is now Port / WRINKLES / Skip
  accounted for.
- **Leak detection (#192's alloc-neutral oracle) — DEFERRED, not skipped.**
  The compression CI (compression.yml) runs only the Test::Nginx suites +
  the two proxy tools; it has NO leak detection of any kind (no ASan, no
  valgrind, no per-request allocation oracle). #192's alloc-neutral oracle
  — snapshot cycle-pool counters + worker/master fds around one extra
  compressed request and assert flatness, with an anti-vacuity check —
  catches a per-request leak class that LSan-at-exit and every functional
  test miss (directly relevant: the body filter allocates chain links +
  output bufs per request). It is NOT a code port: it rests on #190's
  fault-injection testkit, so it means building/adapting a harness that
  drives the compression .so and snapshots pool/fd state — a real CI
  project. DEFERRED by Mark until phase0 is closer to merging (functional
  coverage is strong for now); revisit as its own scoped effort then.
  RELATED (2026-08-29, the A29 batch survey): our asan CI job runs with
  `detect_leaks=0` — LSan is deliberately OFF, so upstream #253 ("fail
  closed on indeterminate LSan") has nothing to attach to here yet. When
  the leak effort is picked up, do BOTH halves together: turn LSan on in
  the asan job (drop `detect_leaks=0`, budget for the known nginx-cycle
  suppressions) AND adopt #253's positive-control + fail-closed pattern
  so "the detector could not run" can never read as a pass. Same applies
  to the brotli fork's build-asan job (same detect_leaks=0 shape).

## Skipped (standalone-repo CI/tooling, no compression analogue)

Rows #151, #152, #156, #161, #169, #180, #183, #187, #190, #191, #192 — benchmark
harnesses, testkit vendoring, CI trust-anchoring, markdownlint, and
test-proofs that live in the standalone repo's `ci/` tree. The compression
module carries its own `compression.yml` and `compression/t/` suites; these
have no one-for-one target here. Recorded for completeness, not ported.

## Era 2: standalone PRs #193–#253 (2026-08-26 → 2026-08-29)

Continuation past the #150–#192 audit above, one row per merged
standalone PR (ours included where they round-tripped).

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 193 | (ours) dict read-to-completion, clear O_NONBLOCK | ➖ closed in favour of #195 | ➖ | our upstream filing of the #165 finding; his #195 landed the fix |
| 194 | testkit harness pin 5f7986c | ➖ N/A | ➖ | pin lineage; phase0 adopted the harness at 9864052 → b4d8ca9 (#306/#309) |
| 195 | read dictionary files to completion | ✅ 6943086 (+ unit 43d7bf2) | ✅ already present | dict.c cites #195; fork loader inspected: it has had the EINTR-retry, short-count-resuming read loop and the O_NONBLOCK clear since its #165/#199 lineage, so nothing to port |
| 196 | writer-legal zero-size last_buf on a terminal empty frame | WRINKLES | ➖ | the content-less terminal case already ships ngx_calloc_buf (a real special buf), never a zero-size temp buf |
| 197 | directio probe offset for skippable prefix | ✅ (earlier) | ➖ | $skip_dio fixture pins it in 03-static.t |
| 198 | verify supplied dict hashes | ✅ e6d6e1c era | YES | verify-default; see #220 |
| 199 | strict dict path walk | ✅ acb2598 lineage | YES | with #165 |
| 200 | MINOR/NIT batch (byte counter, Vary dedup, helpers) | ✅ where applicable | ◑ | adopted piecemeal across phase-3 commits |
| 201 | pin the lenient non-q Accept-Encoding parameter parse (m5) | ✅ contract pinned | ➖ | 09-ae-parser.t cites #201/m5: `foo=bar` is skipped, not refused |
| 202 | Vary from usable sidecar, probe before acceptance | ✅ 4561880 | YES 4f59f21-era | round-4 ruling |
| 203/204 | CCtx INVALID profile sentinel (n12; #203 closed for #204) | ➖ N/A | ➖ | no CCtx ring (#155 lineage) |
| 205, 221 | testkit fault sites (PALLOC, refPrefix failure) | DEFERRED | ➖ | joined to the #192 testkit item |
| 206, 216, 219, 228 | CI: apt cache, soak gate, leak positive control, gcc-multilib | ➖ N/A | ➖ | his CI estate |
| 207 | $bytes_* via %uL | ✅ by construction | ➖ | variables print %uL (module.c:1247) |
| 208–213, 233 | perf cluster (probe cap, block reuse, gate hoist) | ✅ b9d4717 (+cdda5b5 for #261) | ➖ | probe-read pass: 64 KB alignment clamp, cycle-owned scratch, 58-byte read-ahead reuse, probe_done discipline |
| 214 | Test::Nginx @0.32 pin | ✅ dff9033 → superseded by #249 row | YES 6ecfbf8 | |
| 215 | chained Accept-Encoding negotiation | ✅ aef9c95 (with #275) | YES 6987f6a | whole-field walk; refusal-only gzip veto via gzip_tested/gzip_ok, absence does not latch |
| 217, 223 | perf-stat recipe, dcz lookup workload bench | ➖ N/A | ➖ | tooling |
| 218 | prove ZSTD_freeCCtxParams exits | ➖ N/A | ➖ | no config-time cctx estimator here (#164/#240 lineage) |
| 220 | (ours) dict trust-hashes opt-in | ✅ e6d6e1c | YES 127d5f2 | |
| 222 | dict bypass: the main-request gate, and the static handler pushing the whole Vary key before it declines | ✅ f5ed798 (the gate) and 2302d80 (the Vary push, 2026-12-10) | ➖ | his review fixed our subrequest hole. This row recorded only the gate until 2026-12-10: the Vary push was never ported and never noted, so a response the filter declined after the handler stood aside (a type or a length it does not compress, or no filter module) went out as identity with no Vary at all. Found while porting the other direction (364), measured against the parent, closed in 2302d80 |
| 224 | remove CodeRabbit config | ➖ N/A | ➖ | |
| 225 | skip superseded libzstd parameters per dictionary mode | WRINKLES | ➖ | #225 drops the level/windowLog a CDict supersedes; refPrefix carries no parameters, so every one ours sets is live |
| 226 | single-pass Accept-Encoding parameter scan | ✅ 1472e9e | YES ce25952 | ported: eval_qvalue took its cursor by value and the walker rescanned every parameterised element; it now advances the caller's cursor (next top-level `,` or end on success, the offending byte on -1). A DQUOTE inside a parameter NAME is the one input where the resume position differs, so the cursor stays on the `;` there and the historical result holds. Fork twin proven under its differential fuzz oracle (3.28M execs, no divergence) |
| 227 | 32-bit off_t hardening of the streaming max_length cap | ✅ 181fc31 | ➖ N/A (brotli bounds at off_t width before its only cast) | ported: the cap check was `(off_t) bytes_in > (off_t) max_length`, truncating the uint64_t accumulator on a 4-byte off_t; it is now `ngx_http_compression_max_length_exceeded(uint64_t, ssize_t)`, an unsigned compare behind the unset/negative guard. tools/test_max_length_cap_unit.{c,sh} extracts it verbatim and runs it native and plain -m32 (CI installs gcc-multilib and sets REQUIRE_M32) |
| 229 | output-side zero-delta advance guard | WRINKLES | ➖ | input side already guarded (module.c:2550); ob->last provably non-NULL; sanitized CI would trap |
| 230 | (ours) filterless bypass warning, and the parse-time `dict_bypass_enabled` latch it reads | ✅ merged upstream; here the latch only, b17add5 (2026-12-10) | ➖ | the latch is ported for a different reader: postconfiguration takes the index of `$compression_dict_hit` only when the bypass is on somewhere. The warning itself is NOT ported: the static module here has no config-load warning for a bypass with no filter module in the cycle. A cycle without this filter is not necessarily one with no negotiator (the parent's standalone filter can be loaded beside this static module), so the parent's one-module name check does not carry over as it stands |
| 231/232 | style: log-text and doc-comment sweeps, named magic numbers | ➖ N/A | ➖ | nothing to port |
| 234–236 | perf leftovers | ◑ partial N/A | ➖ | per earlier survey |
| 237 | ZSTD_STATIC_LINKING_ONLY out of dynamic ABI | ✅ c73a5f3 (taken further) | ➖ | one accepted import, self-defined TU |
| 238 | README accuracy | ➖ docs | ➖ | |
| 239 | servroot gitignore | ✅ | ➖ | .gitignore analog |
| 240 | cctx budget test pin | ➖ N/A | ➖ | no zstd_max_cctx_memory here |
| 241 | static handler decomposition | ➖ N/A | ➖ | architecture differs; nothing to decompose |
| 242 | UBSan ignorelist attempt | ➖ closed unmerged | ➖ | validates our warn-level witness approach |
| 243 | (ours, parent CI) artifact pins | ➖ parent-only | ➖ | |
| 244 | docs: directive gaps | ✅ 914d2c6 (audit: no gaps; no-transform doc added) | ➖ | |
| 245 | A29 CI gates (CodeQL scope, TAP floor, dcz alloc test) | ➖ N/A | ➖ | no CodeQL job; our perl suites propagate exit codes (no `\|\| true`) |
| 246 | fuzz regression naming contract | 🔜 minor | ➖ | when fuzz regressions/ gains entries |
| 247/248 | Windows + arm64 smokes | 🔜 optional | 🔜 | free arm64 runners make it cheap |
| 249 | CPAN lock for Test::Nginx | ✅ 82bdd9b | YES 9bf378f | + LC_ALL=C sort fix, LF gitattribute |
| 250 | forbid static-only zstd imports | ✅ c3383cc (adapted) | ➖ | asserts the ONE import present + estimators absent |
| 251 | honor no-transform | ✅ 25257d0 | YES 2bde375 | unified delta: gzip veto; fork keeps standalone semantics |
| 252 | reserved descriptor bit | ✅ 06e8288 | ➖ | merged upstream after our review |
| 253 | fail closed on indeterminate LSan | DEFERRED | DEFERRED | joined to the #192 leak-effort TODO above (detect_leaks=0 today) |

### Batch: #254–#267 (2026-08-30)

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 254 | (ours) no-transform '=' cut | ✅ was ours; compression had it first (25257d0) | YES 2bde375 | merged upstream in <1h |
| 255/256 | A29 sweep/second-pass CI closes | ➖ N/A | ➖ | his linter estate; #255 retargeted linkage check at objs/nginx (our c3383cc shape) |
| 257 | probe decomposition (lizard CCN) | ✅ 13b40fe | ➖ | finished on our side too; superseded by the #278 header adoption |
| 258 | one-block buf+payload alloc; hex nibble helper | ✅ bebc57d (buf half; hex already our shape) | 🔎 | |
| 259 | fixed-width frame decodes | ✅ 14106ac | ➖ | LE memcpy + bytewise fallback |
| 260 | lazy input-chain retention | ✅ 5dd4955 | 🔎 | simpler here (per-link FINISH); drain-order oracle gap joined to deferred-testkit item |
| 261 | probe read-ahead reuse (58B) | ✅ cdda5b5 / b9d4717 | ➖ | landed with the probe-read pass |
| 262 | EVP digest ctx reuse | ✅ 16c65ae (self-contained; header signature owed nothing to his #262 change) | 🔎 | |
| 263 | shared vary token scanner | ➖ N/A | ➖ | our Vary is by-construction single-line; no scanner pair to dedup |
| 264–267 | linter work-list/LSan/docs/tarball-verify | ➖ N/A | ➖ | CI estate |

### Batch: #268–#308 (2026-08-31 → 2026-09-02)

phase0 synced through master d45e3b1 (#307) in 6730af6; our own
upstream PRs in this window are marked (ours). Fork twins reference
mreiden/ngx_brotli commits.

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 268/269 | ci: workflow scheduling, fan-out heuristic | ➖ N/A | ➖ | his runner estate |
| 270 | (ours) RFC: one authoritative frame probe | ✅ closed 2026-09-02 | ➖ | shape 1 via #278; every review condition met (adoption 9ee9a2b, seam guard #288/#291, claims narrowed); submodule shape shelved until a real third consumer |
| 271 | ci: relocate sanitizer suppressions | ✅ via sync | ➖ | |
| 272 | ci: unify persistent build inputs | ➖ N/A | ➖ | build-inputs manifest is his cache key |
| 273 | static: allow four skipped frames | ✅ 992f363 | ➖ | fail-first: the old `>=` bound logged "more than 4" on exactly four; TESTs 42/43 |
| 274 | quoted Cache-Control extensions | ✅ 992f363 | YES 1a0b664 | segment end computed once, quote-aware; TESTs 20/21 (07-bypass) |
| 275 | repeated Accept-Encoding on legacy nginx | ✅ aef9c95 (with #215) | YES 6987f6a | fork gets the true legacy list walk (<1.23); fork audit also closed `br x` and `br;;q=1` (df8e9e1) |
| 276/277 | ci: zizmor waivers, fork fallback deps | ➖ N/A | ➖ | |
| 278 | (ours) frame-probe header extraction | ✅ adopted 9ee9a2b | ➖ | −243 lines; probe_reuse byte-identical, probe_frame comments-only diff vs the header |
| 279 | (ours) gitattributes repair + gen_dict CR gate | ✅ e5c95bc (phase0 mirror came first) | YES 318db21 | union-merged on sync |
| 280 | harness pin → testkit #235 (61c6906) | ✅ via sync; interim prober patch dropped (ecd0104) | ➖ | |
| 281/282 | ci: sanitizer-suite verdict, assurance sweep | ➖ N/A | ➖ | |
| 283 | max-length diagnostics; bypass_vary validator | ✅ 7c3121b | YES af539c5 | declared vs unknown length named truthfully (ctx->pledged_size captured at election); contract + lying-mutant fixture |
| 284 | runtime libzstd feature floors | ✅ 95b6dfa | ➖ N/A | shares ../src/ngx_http_zstd_version.h; negative-level latch + init_module in the zstd backend TU; no target-cblock knob; NULL http conf is a pass (→ #308). Fork: no version-gated directives |
| 285 | docs: zstd_static always contract | ➖ docs | ➖ | |
| 286 | portability + config probes | ✅ 95b6dfa (F10/F11/F12) | YES 6cbbe05 | EVP header probe replaces the blind auto/have (the grafted bug was verbatim in both); reorder sources filter/reorder-static.sh fail-closed (fork inlines the checks); F8 was already our shape; C89 hunks have no analog |
| 287 | memoize malformed sidecar verdicts | ✅ 6e7d945 | ➖ N/A (validates no content) | cycle-owned in the static main conf, not file-scope static variables; deterministic verdicts only; TEST 44 = one SSI page including the malformed .zst three times (pipelined requests were not deterministic) |
| 288 | (ours) #278 claims narrowed; CI seam guard | ✅ merged; script on tree via sync | ➖ | his #291 improved it: counts definitions, scans ci/, stages the real fixture-redirect drift |
| 289 | (ours) no-transform detection header | ✅ merged 709e49d; adopted 8e52294 | 🔎 at handover | our transplant deleted (inline-seg_end shape) for the parent's header; coverage lives in test_encoding.py upstream, 07-bypass here |
| 290 | terminal observability | ◑ casts only (6e7d945) | ➖ | aborted flag N/A: done is set only on a successful FINISH (fork: ctx->success) |
| 291 | ci: scan probe test consumers | ✅ via sync | ➖ | |
| 292/293 | docs | ➖ docs | ➖ | |
| 294 | overflow-safe $zstd_ratio | ✅ ef602ac | YES 758a272 | exact long division; verbatim-extraction fixture vs an unsigned __int128 oracle; the fork also moves its counters to uint64_t (#200 m7 had never landed there). Extraction candidate: ratio_parts is now duplicated src/compression |
| 295 | first output buffer bound at off_t width (ILP32) | ➖ N/A | ➖ N/A | zstd out_size ignores the length; brotli bounds at off_t width before its only cast; fork SIZE_HINT clamps at 0xffffffff |
| 296 | legacy AE branch-equivalence unit | 🔜 | 🔎 | needs an AE unit shim compression does not have; the fold-helper factoring is the structural guard meanwhile |
| 297 | gitattributes: byte-exact rules → fuzz fixture dirs | ✅ via sync (union with ours) | ✅ earlier | |
| 298–300, 302, 304, 305, 307 | CI sweeps, refPrefix cost bench, docs | ➖ N/A | ➖ | |
| 301/308 | (ours) start without an http block | ✅ merged fe5db23; compression already passed | ➖ | binary gate test_no_http_block.sh |
| 303 | static/dynamic order agreement; anchor match | ✅ 92fee0b padding, then the shared selector adopted (CodeRabbit on #117) | YES 6cbbe05 (fork stays standalone) | registration order is chain order REVERSED, so anchoring after the last compressor makes this filter run FIRST and supersede a co-built standalone zstd/brotli; auto/reorder.sh layers a zstd-filter anchor over his selector; tools/test_static_filter_order.sh pins five shapes |
| 306 | harness pin "bump" to 9864052 | ⚠ NOT taken | ➖ | a rewind: 9864052 predates #235 (testkit main is linear); the gitlink was held forward at b4d8ca9 in 6730af6; repaired upstream by our #309 (merged 93df1b2) — the next sync met it as a no-op |

### Batch: #309–#322 (2026-09-02 → 2026-09-04)

phase0 synced through master 427608e (#326) in b6f1386 (2026-09-04, ours:
README's Bump row was the only conflict; proven on the ext4 clone with 938
assertions across the ten suites plus the seam, filter-order, ratio and
max-length tool tests). The 🔜 ports below run against that tree. RFC #312
(dict-file I/O consolidation) awaits his shape choice.

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 309 | (ours) harness pin forward to b4d8ca9 (repairs #306) | ✅ merged 93df1b2; phase0 had held it forward (6730af6) | ➖ | |
| 310 | (ours) ratio split header | ✅ merged 8fdd0b1; adopted 8e52294 | 🔎 at handover (fork keeps its verbatim copy) | our copy deleted; fixture includes the header, routing check bound to the handler body (the review's cardboard-lock finding); found and wired the parent's unwired #294 fixture; compression-side seam gate tools/test_shared_header_seam.sh |
| 311 | prove the CDict hoist is a wire-format change | ➖ N/A | ➖ | bench; our backend is refPrefix zero-copy with no CDict to hoist (#170/#171 lineage) |
| 313 | (ours) manual pins: nginx 1.31.5, pcre2 10.48 (Windows + harness) | ✅ merged dae83c1 (phase0 already at 1.31.5, a8265cc) | ➖ | eilandert's question there ("does bump.yml cover this?") became #319 |
| 314 | static: fail closed on duplicate Available-Dictionary; stale-errno probe log | ◑ (a) N/A by design, (b) ✅ efcfcf3 | ➖ | (a) no static→filter handoff here, and match_dict already counts and refuses duplicates; (b) ported: a short read that SUCCEEDED (n >= 0) is logged once at [error] with errno 0 and memoized as malformed; CRIT with ngx_errno is reserved for n < 0 (it was CRIT with a stale errno for both); t/03 TEST 22d |
| 315 | chain walker parses each field line once (`_ex` out-params) | ✅ ec3a30b | YES 542d9e5 | ported: fold_line_weight calls the `_ex` parser once per field line and reads explicit_q/star_q from its out-params (it called the single-line parser twice per line). phase0 dropped the non-ex wrapper (-Werror unused); the fork keeps it as the fuzz oracle's entry point and its extraction regex knows `_ex` |
| 316 | strict dict walk vets ancestor directories | ✅ 67770c1 (security) | YES b2c9d54 | ported: check_strict_dir vets the root and every intermediate directory fd for group/other write, not the leaf only (both walks checked the leaf only before). Fixtures moved from /tmp to $HOME with a vetted ancestor chain and skip_eval when unclean: t/01 TESTs 27a-27c, fork t/01-dcb TESTs 26a-26c |
| 317 | (ours) EVP probe sees a prepared OpenSSL tree on MSVC | ✅ merged 44ff884; phase0 had it first (3c5f7b2) | YES c0b96d6 | configure runs auto/modules before auto/lib/conf, so CORE_INCS lacks the OpenSSL dir at probe time; MSVC installs under $OPENSSL/openssl/include, not .openssl/ — found on the Windows build-script rig |
| 318 | (ours) build-windows.sh: pins file, module-derived library builds, fail-fast fetch | ✅ merged 5fd237e (phase0 unaffected) | ➖ | ci/tools/windows-pins.sh = single source of Windows pins (loud guard, no defaults; carries OpenSSL 4.0.2 where master had 4.0.1); WITH_COMPRESSION toggle ready for compression/ landing; enabler for #319. CodeRabbit rounds: verify() cache poisoning was real (download to .part, then verify BEFORE promoting into the slot; a wrong download is never cached); enable-static-vcruntime is a no-op under no-shared (static libs already /MT /Zl, same CRT as nginx's -MT) — recorded as a comment; source extraction now marker-guarded (extract_complete: an unmarked tree is re-extracted IN PLACE — complete whatever was there, non-members like objs/ and the OpenSSL pre-build kept; the last-member shortcut was unsound, tar continues past write errors) |
| 319 | (ours) bump-versions.sh learns the harness and Windows pins; windows-build.yml reads windows-pins.sh | ✅ merged dcaedab (phase0 unaffected) | ➖ (fork has no Windows pins, resolves mainline at run time) | eilandert asked for it on #313; harness pin in both workflows must agree, release-API pins move forward only, nginx digests through the PGP path; resolve phase (all network) before apply phase (all edits) after CodeRabbit; that test found master's script pins the EMPTY-file digest (e3b0c442…) when the angie fetch fails (set -e not inherited by `$(...)`) — fixed with fetch_or_die + inherit_errexit; apply phase edits STAGED copies installed together (a mutator failing on the second file edits nothing); nasm in the presence check (not discovery); test_bump_versions.sh 5→13 cases and now run by build-test.yml; live: re-derives the three hand-recorded digests |
| 320 | rate-limit the directio probe hard-error log | ✅ b940ebd | ➖ N/A | his window counter is file-static; ours goes in the cycle-owned static main conf beside the dio scratch (#103 rule) |
| 321 | A33 micro sweep P7–P11 | ◑ P7 ✅ efcfcf3, P8 ✅ 181fc31, P9 ✅ via sync b6f1386, P10/P11 N/A | ➖ | P7 bounds the bad-verdict scan by populated slots (our bad[64] memo can take it); P8 lowcase_key memcmp for Available-Dictionary (our walk uses strncasecmp, module.c:500); P9 changes the shared cache-control header's directive_end signature — we call only the top-level no_transform() and the seam test counts the same three definitions, so his sync is safe; P10 Vary token walk N/A (Vary by construction); P11 loc-conf threading N/A (one fetch, module.c:1876) |
| 322 | binary-search the dict negotiation lookup above 16 entries | ✅ 9789f63 | 🔎 | ported: match_dict goes through dict_lookup, a binary search over the digest-sorted pointer array above NGX_HTTP_COMPRESSION_DICT_BSEARCH_THRESHOLD (16) and the linear memcmp scan at or below it (it was the linear scan at every count). The array is sorted on OWN and on INHERIT, since http-level arrays only ever reach a location as `prev`. t/02 TESTs 30-34: mid-list, first-declared, miss, and both sides of the threshold; a sort-removal mutant fails TESTs 30/31 |

### Batch: #323–#326 (2026-09-04)

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 323 | gitignore the unit build outputs | ➖ N/A | ➖ | |
| 324 | fuse the two Vary walks in the dcz dict-bypass path | ➖ N/A, confirmed 2026-12-10 | ➖ | nothing to fuse: the bypass path emits one combined line through one helper, `ngx_http_compression_vary_dict()` (2302d80), a single walk of the response headers that leaves an existing line alone or widens an `Accept-Encoding` one; there was never a pair of walks here |
| 325 | cache the positive frame-probe verdict too | ✅ ae4537c | ➖ N/A | onto the cycle-owned bad-verdict memo (#287 port), same key (path, uniq, mtime, size); under directio the probe is a device read per request, which is the cost it removes |
| 326 | (ours) nginx stable/mainline from the GitHub releases feed | ✅ merged 427608e (phase0 unaffected) | ➖ | Mark's idea from the #319 review's HTML-parsing thread: nginx publishes signed Releases (asset bytes and .asc identical to nginx.org's, ci/tools/keys verifies); even minor = stable, odd = mainline; every page read until a short page (the feed is creation-ordered, so the first even entry can be a legacy line), a full page at the five-page cap is a refusal; his 21f5874 makes the eligibility flags strict booleans (schema drift = skipped record); 26 hermetic cases |

### Batch: #327–#335 (2026-09-14 → 2026-09-15) — all ours; synced by merge 471b062

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 327 | (ours) one nginx release resolver for the 8 workflow resolve steps, ci-build.sh and the bump | ➖ upstream tooling (phase0 unaffected: compression.yml pins NGINX_VERSION statically) | ➖ (the fork's ci-build.sh still scrapes nginx.org — vendor the resolver at handover) | merged 428c642 after his second exact-head round (per-job bootstrap check with a helgrind-strip control; no-odd feed control; provenance comments; nginx_lines() returns 1 where the read fails) |
| 328 | (ours) dict-file header, half 1: `ngx_http_zstd_dict_file_read()` + `ngx_http_zstd_hex_nibble()` | ✅ ADOPTED (this sync) | YES at handover (the fork's read loop is the same contract; rename one call) | dict.c now includes ../src/ngx_http_zstd_dict_file.h; its own read loop deleted (the call site already tested `n != len`), hex_decode decodes through the shared nibble; tools/test_read_dict_file_unit.{c,sh} + the compression.yml step deleted (the parent's fixture covers the header) |
| 329 | (ours) dict-file header, half 2: the strict walk returning a code | ✅ ADOPTED (this sync) | YES at handover (fork keeps its `brotli_dcb_dict_strict_path` message switch) | superseded upstream by #330 (closed, its commits merged there); check_strict_dir + open_dict_strict deleted from dict.c, replaced by `ngx_http_compression_log_dict_walk()` (the ten messages, verbatim, naming compression_dict_strict_path) and a shell over `ngx_http_zstd_dict_file_open_strict()` |
| 330 | (ours) component scanner split out of the walk; trailing separator names a directory; 6 config blocks | ✅ ADOPTED (this sync), behaviour change: `compression_dict_file /x/w.dict/;` under strict on is now REFUSED | YES at handover | t/01-dict-store.t TEST 27d pins the refusal on a regular-file leaf (twin of parent TEST 27); README strict paragraph gains the sentence; parent's fixture is the negative control (fails on the pre-fix walk on exactly the four separator assertions) |
| 331 | (ours) compress 410 Gone like 403/404 (core gzip parity, nginx/nginx#1466) | ✅ e3c78b5 (ported ahead of merge) | YES adc8a09 | merged 59cc19f + 2f34a57; t/00-election.t TESTs 20b2/20b3 |
| 332 | (ours) 02-conf-warn TEST 23 only on an estimator build; 23b pins the release-shape refusal | ➖ N/A (compression.yml builds with -DZSTD_STATIC_LINKING_ONLY only where its suites need it; no CI Deep flavour matrix here) | ➖ | merged 089479e; the `nginx -V` build-shape probe pattern is reusable if compression ever grows a release-shape lane |
| 333 | (ours) coverage floor recovered: hardening matrix under gcov + five unexecuted paths pinned | 🔜 partial twin worth doing: the log-phase `$compression_ratio`/`$compression_bytes_*` block (00-election has only `set`-based references, which never reach the formatted value) and a 17-dictionary block already exists (t/02 TESTs 30-34) | ➖ | merged 1bd8001; compression has no gcov job, so the floor itself is N/A — the tests are the transferable part |
| 334 | Arch package: `packaging/arch/` (PKGBUILD, .SRCINFO, local build script) and an `arch-package.yml` pull-request check | ➖ parent packaging (no compression bearing; the compression modules are not packaged for Arch) | ➖ | merged e603d9e; the workflow half was removed again by #344, the packaging files stay for local AUR builds |
| 335 | (ours) README: strict mode refuses a trailing separator | ✅ (this sync, README) | YES at handover (fork README) | merged 8a19b92 |

### Batch: #336 (2026-09-16) — his; synced by merge 24080cc

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 336 | config-load warning when dcz dictionaries meet an expensive profile (`zstd_comp_level` ≥ 9 or `zstd_long on`; names the count and the largest dictionary) | ✅ zstd arm, as a backend-declared `dict_advisory_level` in the vtable (zstd declares 9 with the parent's numbers; the merge warns per backend in the location's order); no long-mode arm (no `compression_long`). Brotli arm ➖ by measurement (`tools/dict_attach_cost_bench.sh`, libbrotli 1.2.0): `BrotliEncoderPrepareDictionary()` costs the same at every quality and scales with the dictionary alone (0.7 ms / 64 KB, 4.5 ms / 1 MB, ~150 ms / 8 MB at quality 1 and 11 alike), so no level can be named — the dcb lever is a prepared-dictionary cache keyed on (dictionary, quality), not an advisory | ➖ (the fork has no dictionary attach yet) | merged 58bda87; t/05-tuning.t TESTs 25-29 (level arm, default-level control, count + largest-size rendering, level-without-dicts control, zstd-not-in-order control) |

### Batch: #344 (2026-09-28) — his; synced by merge f4e845a

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 344 | the Arch packaging workflow removed as an automatic gate (it was meant for local AUR builds); `ci_topology.py` gains a negative control against reintroducing it | ➖ upstream CI topology (compression.yml is a separate workflow and never called it) | ➖ | merged ac748b2; it cleared the red Arch check every open pull request carried after Arch moved to nginx 1.30.5. Our #339 still bumps the PKGBUILD pin for the local build |

### Batch: #343 (2026-09-30) — his; synced by merge 00c2ba4

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 343 | `ci/tools/dcz_refprefix_profile.{c,sh}`: a warmed A/B profiler for the level-3 raw-prefix request cost (8 MiB dictionary, 1 MiB and 12 MiB bodies; measured setup cost 0.752 ms/request) | ➖ parent tooling; `compression/tools/dict_attach_cost_bench.sh` already measures the same path for both backends and got 0.61 ms at level 3 on 8 MB | ➖ | merged 79422ce; the groundwork for #345's per-configuration CDict cache |

### Batch: #342, #347 (2026-10-04) — his; synced by merge c37e0fd

| # | subject | disposition | brotli? | notes |
|---|---------|-------------|---------|-------|
| 342 | weekly pin bump (nginx 1.30.5 sha256 in ci-build.sh, angie 1.12.2, windows-pins, ci-deep/fault-arms workflow pins) plus a hand-added `fix(arch)` commit moving the PKGBUILD/.SRCINFO to `_nginxver=1.30.5 pkgrel=2` | ➖ upstream pins (compression.yml pins its own NGINX_VERSION) | ➖ | merged d20a673; the Arch half is byte-identical to our #339, which is now an empty patch against master — only its body (who owns the pin, archive-pinned lane + bumper reading the Arch JSON) is left to act on |
| 347 | per-configuration raw-content CDict cache for dcz: static-API builds (`ZSTD_STATIC_LINKING_ONLY`, libzstd ≥ 1.4) prepare one `ZSTD_dct_rawContent` CDict per (dictionary, level, reachable clamped window) at config load and attach it with `ZSTD_CCtx_refCDict()` after a full CCtx reset; 64 MiB aggregate budget per configuration cycle (one warning when a profile does not fit, that profile stays on refPrefix); `zstd_long` and `zstd_target_cblock_size` profiles stay on refPrefix because `ZSTD_createCDict_advanced()` bakes only `ZSTD_compressionParameters`; the #336 warning now covers only the profiles that still take the per-request path; compressed bytes may differ from refPrefix (different valid matches) | ⏳ decision pending — this is the WRINKLES "prepared dictionary cache" follow-up arriving upstream; the compression zstd backend already defines `ZSTD_STATIC_LINKING_ONLY`, so a twin would be eligible on every build; our level-9 `dict_advisory_level` keeps its meaning only for the fallback profiles once a cache exists | the brotli half is the same follow-up (`BrotliEncoderPrepareDictionary()`, keyed on dictionary + quality, measured 0.7 ms/64 KB … ~150 ms/8 MB per request) | merged d244366, superseding his #345 (closed: #345 expected a prepared CDict under `zstd_long on`, #347 keeps that profile on refPrefix) |

### Batch: #337, #338, #339, #341, #346, #352 (2026-10-20) — all ours; synced by merge 81af9a7

| # | subject | disposition | brotli? | notes |
|---|---|---|---|---|
| 337 | (ours) probe hooks: the "(Phase 3)" label dropped from the codec fault-injection comment | ➖ parent-only comment (compression has no probe hooks) | ➖ | merged f06d09b |
| 338 | (ours) `src/ngx_http_zstd_accept_encoding.h`: the parser family (skip_quoted, parse_q_fraction, eval_qvalue, coding_weight_ex, coding_weight, chain/request_coding_weight) moved verbatim out of common.h; common.h keeps accept_encoding/accepts/ok/push_header/vary; extract_parser.sh reads both, with anchored `^name(` checks | ✅ adopted 3c15912: `ngx_http_compression_ae.h` includes the header in place of its own copy of the family (about 460 lines) and keeps the two Vary helpers and the first-line lookup; the seven call sites pass the coding as data and length to `ngx_http_zstd_request_coding_weight()`. It waited on two things in the header: the request walker's field guard (353) and the single-value wrapper's `ngx_inline` (368). 6064 responses to 3032 Accept-Encoding header sets are identical before and after, with gzip and without it | YES at handover (the fork's parser is the same family, token-boundary and empty-parameter rules included) | merged 882d6c5; CodeRabbit's post-approval README nit (the "sliced out of" sentence names one of the two inputs) was not folded in before the merge |
| 339 | (ours) Arch package pinned to nginx 1.30.6, pkgrel 3 | ➖ parent packaging | ➖ | merged 0c78af4 on his merge of master into the branch; superseded by #352 for every future move |
| 341 | (ours) bump.yml: a fork without BUMP_PR_TOKEN skips green; anywhere else it fails by name; gh installed alone when the runner image lacks it | ➖ upstream CI (compression.yml has no bump) | ➖ (the fork's bump.yml was disabled on 2026-09-21; with this merged it could be re-enabled and would skip green) | merged eeebefa |
| 346 | (ours) static module: the directio probe's scratch buffer kept in the main conf, allocated from the conf's own pool, instead of four file-scope static variables over `ngx_cycle->pool` | ✅ already here (compression's static module recorded `dio_scratch_pool` in create_main_conf before this was filed upstream) | ➖ | merged 4cb1d4f |
| 352 | (ours) bump-versions.sh carries the Arch pin: archlinux.org's package JSON for nginx and nginx-src (must agree), `_nginxver` forward-only, pkgrel stepped, the three .SRCINFO lines rewritten in the same staged transaction; seven regression cases | ➖ upstream tooling | ➖ | merged 2571f4d, same day as filed |

### Batch: #354 (2026-10-21) — hsw's; synced by merge d1d038b

| # | subject | disposition | brotli? | notes |
|---|---|---|---|---|
| 354 | the filter returns its CCtx (ring loan or uncached context) when the frame ends, from the body filter's two terminal exits, instead of at request end via the pool cleanup; the cleanup stays armed as the path for requests finalized without another body-filter call, guarded on `ctx->cctx` being NULL after the first return | ➖ for now: both backends here free their context only in the request pool cleanup, so the same tail exists, but there is no shared slot ring to contend for — the cost is one per-request context held until finalization, not a loan blocking the next request. Revisit together with any shared context pool (the deferred prepared-dictionary cache would be the first) | ➖ (the fork has no ring either) | merged 28570f3, closing hsw's issue #351; third outside contributor to the parent. ci/tools/test_cctx_early_release.py is the witness (single worker, debug-log lines, every body decoded byte-exact) |

### Batch: #362 (2026-12-05) — ours; carried here ahead of its merge as d1dc47b + 895d60b + 4c8abf5 (merged 2026-12-22, see the batch synced by c1b9a75)

| # | subject | disposition | brotli? | notes |
|---|---|---|---|---|
| 362 | `ci/tools/build-windows.sh` builds OpenSSL with the compression libraries the build already has, so nginx's `ssl_certificate_compression on` (RFC 8879) takes effect instead of being accepted and ignored: `WITH_CERT_COMPRESSION=1` by default, zlib always, zstd and brotli when their libraries are built; the complete zlib from zlib's own makefile (nginx's Windows rule compiles nine files and OpenSSL needs a tenth); brotli's decoder and the rest on nginx's link through `--with-ld-opt`; the OpenSSL completion marker records the option line | ✅ carried d1dc47b and 895d60b, cherry-picks of the pull request's two commits (the script and its pre-build fixture are byte-identical to the pull request's). The second exists because the first went up without it: `test_build_windows_openssl_recovery.sh` evaluates the pre-build block under `set -u` and failed on the new variable until the fixture learned the block. A third, 4c8abf5, is the pull request's fix for a finding CodeRabbit raised there: after a run with certificate compression off, nginx's nine-object zlib archive was newer than every object and the next run kept it, so the complete archive is now made afresh every run. The parent has been quiet since 2026-10-21 and the Windows build of this branch needs it now; when the pull request merges, the sync changes nothing in these two files | ➖ (the fork has no build script; its Windows build is this script with `WITH_BROTLI=1`) | verified with a full MSVC build of this branch's module at c01dff4: before, `nginx -t` warns and the handshake carries Certificate; after, no warning and CompressedCertificate (brotli, of brotli, zlib and zstd offered) |

### Batch: #364 (2026-12-10) — ours; the compression twin is ec31e49 + 88e3db5 + 102811f + 2302d80 (merged 2026-12-22, see the batch synced by c1b9a75)

| # | subject | disposition | brotli? | notes |
|---|---|---|---|---|
| 364 | `zstd_static_dict_bypass` stands aside only for a request the filter module would answer with dcz: the filter defines `$zstd_dcz_dict_hit`, the static module finds it by name at configuration load, asks it before standing aside, and keeps the `.zst` sidecar on a miss; the complete Vary key is still pushed before the answer is read; without the filter module the handler stands aside as before | ✅ ec31e49, 88e3db5 and 102811f, written here first and the model for the pull request: `$compression_dict_hit`, the same by-name lookup, read with `ngx_http_get_flushed_variable()`, no `compression_bypass` predicate evaluated in the variable, and a sidecar kept on a miss sent under the filter's one combined `Accept-Encoding, Available-Dictionary, Sec-Fetch-Site` line. When the pull request merges, the sync brings `src/` and `ci/t/` only; nothing in `compression/` changes | 🔜 the fork's `brotli_static` has no dictionary bypass at all, so a `.br` sidecar always wins over dcb there; its twin is the bypass and a `$brotli_dcb_dict_hit` together, once this pull request's review has settled the shape | the parent pushes its three-field Vary key before it asks and so needed no Vary change. Here two things were missing: a sidecar kept on a miss went out under `Accept-Encoding` alone (102811f), and the handler pushed nothing as it stood aside, which is the unported half of 222 (2302d80; see that row). WRINKLES 34 has the two variable-cache lessons and both Vary corrections |

### Batch: #353, #356, #362, #364, #366 (2026-12-22) — ours except 366; synced by merge c1b9a75

| # | subject | disposition | brotli? | notes |
|---|---|---|---|---|
| 353 | (ours) the shared Accept-Encoding header's request walker reads `r->headers_in.accept_encoding` only where nginx declares the field (nginx 1.23 and later built with NGX_HTTP_GZIP or NGX_HTTP_HEADERS) and walks the header list otherwise; the unit runner compiles the fixture against a gzip-less shim and proves, by mutating the guard back to its version-only form, that the shim would refuse it | ✅ the first of the two things 338's adoption waited on (3c15912): the walker could not compile on this module's gzip-less lane (no `--with-compat`, so no NGX_HTTP_HEADERS either) | YES at handover, with 338 | merged 6c31663. Review: the mutation control grepped the compiler output for `accept_encoding`, which the fixture's own file name also matches, so a missing include passed as the missing member; it now greps for the `no member named` diagnostic |
| 356 | (ours) bump-versions.sh reads OpenSSL from the paged release list for the pinned major line instead of GitHub's "latest release", which is the most recently created one and flips between maintained lines; a newer major is reported every run and never written; a feed that is not JSON, shows nothing on the pinned major, or is still full at the page cap is a refusal with no edit | ➖ upstream tooling | ➖ | merged d6d876b; 41 hermetic cases |
| 362 | (ours) the Windows build's OpenSSL takes the compression libraries the build already has (see the 362 batch above) | ✅ carried since d1dc47b, 895d60b and 4c8abf5; the sync changed nothing in `ci/tools/build-windows.sh` or its recovery fixture, as that row expected | ➖ | merged 138a363 |
| 364 | (ours) `zstd_static_dict_bypass` asks the filter module first (see the 364 batch above). Two things were added in review: the comment above the bypass test names `ngx_http_zstd_static_dict_hit()` as what decides, and the README stopped promising the sidecar on a miss, because under `zstd_static on` a client that accepts only `dcz` never accepted the sidecar's coding and gets none | ✅ the twin was already here; the sync brought `src/`, `ci/t/`, README and CHANGES only. The README correction applies here too and is made in this batch: `compression/README.md` said a miss "serves the sidecar", and under `compression_static on` the client still has to accept the sidecar's own coding (03-static.t TEST 28a pins it) | 🔜 unchanged: the fork has no bypass to correct | merged 4dbbf32. A second review point was ruled out of scope there: a sidecar served to a request with no `Available-Dictionary` varies on `Accept-Encoding` alone, so a shared cache can hand it to a client whose dictionary the filter holds. That predates the bypass, costs that client the smaller response and never a wrong body, and is the same here |
| 366 | weekly pin bump: nginx stable 1.30.9 and Angie 1.12.7 in the flavor matrix, the harness pin 1.31.11, the Windows sources (nginx 1.31.11, pcre2 10.50, zlib 1.4, OpenSSL 4.1.1, zstd 1.6.0) and the Arch package (1.30.9, pkgrel 4); with it a fix to the bump script itself, which installed its rewritten files with mktemp's 0600 mode and cost `ci-build.sh` its executable bit | ➖ upstream pins (compression.yml pins its own NGINX_VERSION); the Windows build of this branch reads `ci/tools/windows-pins.sh`, so its next build takes those five sources | ➖ | merged 9847ddd |

### Batch: #367, #368 (2026-12-22) — ours; 368 was carried here ahead of its merge as 90075c4 (merged 2026-12-31 and 2027-01-01, see the batch synced by 2127deb)

| # | subject | disposition | brotli? | notes |
|---|---|---|---|---|
| 367 | (ours) the pin-bump test's OpenSSL feed carries two lines on the pinned major, 4.0.3 ahead of the newest release and 4.1.0 after it, so a reader that kept the first or the last release it met on that major no longer passes all 41 cases | ➖ upstream tooling; arrives with the sync | ➖ | from CodeRabbit's last comment on 356, made after the merge |
| 368 | (ours) `ngx_http_zstd_coding_weight()`, the shared Accept-Encoding header's single-value wrapper, becomes `static ngx_inline`: this module asks only about the whole field and never calls it, and as a plain static it was an unused-function error in both modules here, the second thing 338's adoption waited on | ✅ carried as 90075c4, a cherry-pick of the pull request's commit, with the adoption in 3c15912 behind it; if the pull request merges as filed, the sync changes nothing in that file | YES at handover, with 338 | no code changes: the machine code of the parent's two modules is byte-identical before and after |

### Batch: #369 (2026-12-30) — ours; written here first as 205876e (merged 2027-01-01, see the batch synced by 2127deb)

| # | subject | disposition | brotli? | notes |
|---|---|---|---|---|
| 369 | (ours) `zstd_static_verify_mtime` (`off`, `not_older` or `exact`; default `off`): the static handler compares a `.zst`'s modification time with that of the file at the request's own path before serving it. Off, it opens the `.zst` alone, as gzip_static does, and so keeps serving a replaced file's old `.zst` in the new file's name, and a deleted file's `.zst` as if the file were there | ✅ 205876e, written here first: `compression_static_verify_mtime`, the same three values, looked up once per request for whichever sidecar the order reaches (WRINKLES 35). The default followed the parent's to `off` in e1e2763, and the README recommends `not_older` at the top of its static section | 🔜 pull request 1 on mreiden/ngx_brotli: `brotli_static_verify_mtime`, the same rule and the same default | it was filed with `not_older` as the default, here and there. Review asked for `off`: a tree that publishes only the `.zst` under `zstd_static always` would have answered 404 after an upgrade. It also asked that the README claim a comparison of two times and nothing more (a file replaced by one with the same time passes `exact`, one with an earlier time passes `not_older`), and the wording here follows |

### Batch: #370 (2026-12-31) — ours; its request timeouts applied here as 5c62850 (merged 2026-12-31, see the batch synced by 2127deb)

| # | subject | disposition | brotli? | notes |
|---|---|---|---|---|
| 370 | (ours) the Windows MinGW job's request smoke runs without Python: MSYS2 stopped building `python-zstandard` for MINGW64 on 2026-12-26 and the job could no longer install it, so the step asks with curl, decodes with the `zstd` CLI and compares SHA-256 hashes. Review added a two-second limit on each request and a check of the decoder's exit status before the hashes are compared: a frame one byte short gave every expected byte while zstd reported the error | ➖ upstream Windows CI; nothing here installs that package. Both review points were checked against this tree. Nothing here compares a decoder's output without its status: the suites' `cli_decode` and the three Python tools refuse a failed decode, and the shell callers compare the bytes as sent. Four curl calls to a test server had no time limit, in the static-sidecar shape step and in `test_dict_hit_dynamic.sh`, and have one since 5c62850 | ➖ its tools check the decoder's status and set a timeout on each request, and its suites and workflow make no curl request to a test server | the MinGW failure among this pull request's checks is that job |

### Batch: #367, #368, #369, #370 (2027-01-01) — all ours; synced by merge 2127deb

| # | subject | disposition | brotli? | notes |
|---|---|---|---|---|
| 367 | (ours) the pin-bump test's OpenSSL feed carries two lines on the pinned major (see the 367 batch above) | ➖ upstream tooling | ➖ | merged 595f6f0 |
| 368 | (ours) `ngx_http_zstd_coding_weight()` is `static ngx_inline` (see the 368 batch above). Review added a compile-only fixture to the unit runner: `ci/tests/unit/test_accept_encoding_request_only.c` includes the header whole, through stand-in nginx headers, and calls `ngx_http_zstd_request_coding_weight()` alone, and a control puts the wrapper back to plain `static` and requires the unused-function error. The extracted slice could not show it, because it carries `ngx_http_zstd_accept_encoding()`, which calls the wrapper | ✅ carried since 90075c4. The sync changed one sentence of the header's comment and no code, and `src/` is master's, file for file: this tree carries nothing of its own there. Both modules include the header as it stands and build with `-Werror` | YES at handover, with 338 | merged 444c65a. The fixture is this module's kind of consumer, checked in the parent's own runner |
| 369 | (ours) `zstd_static_verify_mtime` (see the 369 batch above) | ✅ 205876e and e1e2763, already in the merged form: the same three values, default `off` | 🔜 pull request 1 on mreiden/ngx_brotli, default `off` as well | merged a85d294 |
| 370 | (ours) the Windows MinGW job's request smoke runs without Python (see the 370 batch above) | ➖ upstream Windows CI; the curl time limits it prompted here are 5c62850 | ➖ | merged 891f209; it was the MinGW failure among this pull request's checks |

## brotli/ subtree refreshes

The subtree is the fork's tree, verbatim. It is never edited in this
repository; each row is one `git subtree pull --prefix=brotli`.

| date | merge | fork head | what arrived |
|------|-------|-----------|--------------|
| 2026-08-15 | e625e09 | 25798ed | the graft: full fork history under `brotli/` |
| 2026-09-29 | b1e82e2 | 5aae753 | six weeks of hardening ports (hook registration skipped when off everywhere, the Accept-Encoding token-boundary and empty-parameter rules, 410 in the status set), the build script's pinned release signers, the dcb tool decoding every fallback, quoted paths in the generated dictionary include, the inherited Travis rig removed |
| 2026-09-29 | 0d38542 | b734b9e | the dcb example config's header says the file belongs inside `http{}` |
| 2026-10-28 | f82b8af | a1aa36a | the bundled brotli pin moved to the v1.2.1 release (2026-10-21, CVE-2026-111497 in the decoder; the fork links the encoder only, so the bump is pin policy, not an exposure here): gitlink, ci-build.sh tag/SHA pair, bundled job name, README. The compression backends link the system libbrotli and carry no pin |
