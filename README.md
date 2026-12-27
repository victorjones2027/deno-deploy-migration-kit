# deno-deploy-migration-kit

Zero-dependency **Node 22 TypeScript** CLI to audit Deno Deploy repositories offline and generate **Cloudflare Workers + Durable Objects SQLite / D1** migration skeletons.

> **Why this exists:** Following the announcement that the Deno team is joining Cloudflare, **Deno Deploy will be sunset in April 2027** (see [deno.com/blog/cloudflare](https://deno.com/blog/cloudflare) and [docs.deno.com/deploy/](https://docs.deno.com/deploy/)). Official migration support focuses on paying customers, leaving free-tier indie developers and small OSS teams without a turnkey codemod CLI.

## The 3 Hard Migration Pitfalls (Where Naive AI Ports Break)

1. **`Deno.openKv()` & `kv.atomic()` vs. Workers KV:** Cloudflare Workers KV is **eventually consistent** and has **no atomic check-and-set (CAS)**. Blindly swapping `kv.atomic()` onto Workers KV causes silent race conditions and corrupted counters/ledgers. Stateful apps must migrate to **Durable Objects SQLite** (`transactionSync()`) or conditional **D1** updates.
2. **Top-level `Deno.env.get()` crashes:** In Cloudflare Workers, secrets and variables are passed through the per-request `env` binding — reading `Deno.env.get()` at module top level fails or evaluates to `undefined` during isolate initialization.
3. **128 MB isolate memory cliff & config sprawl:** Heavy native/WASM/SDK packages (`puppeteer`, `sharp`, `canvas`, `ffmpeg`, `prisma`, `tesseract.js`, etc.) risk hitting Workers' **128 MB isolate memory limit**, while `Deno.cron()`, `npm:`, `jsr:`, and `deployctl` workflows must be consolidated into `wrangler.toml`, `package.json`, and GitHub Actions (`wrangler-action`).

## What This Toolkit Does

- **Offline Static Auditor (`audit`)**: Scans `deno.json`, `deno.jsonc`, `*.ts` / `*.tsx` / `*.mts` / `*.js` / `*.jsx` / `*.mjs`, and `.github/workflows/*.yml` for:
  - `Deno.openKv()`, `kv.atomic()` (including aliased handles like `const store = await Deno.openKv()`), `kv.enqueue()` / `kv.listenQueue()`, `kv.watch()`
  - Top-level (`BLOCKER`) vs. function-scope (`WARN`) `Deno.env.get()` / `has()` / `toObject()`
  - `Deno.cron()` (string & object schedules -> `[triggers] crons`)
  - `Deno.serve()`, `Deno.readTextFile()` / `Deno.writeTextFile()`
  - `npm:`, `jsr:`, and remote `deno.land` / `esm.sh` imports
  - Heavy dependency **128 MB isolate memory** heuristics
  - `deployctl` tasks & GitHub Actions workflows
  - Automatic secret redaction (`ddp_`, `ghp_`, `sk_live_`, JWTs, URL passwords, secret assignments) so plaintext tokens never leak into reports or generated files
- **Cloudflare Workers Starter Skeleton Generator (`generate` / `migrate`)**: Emits a **zero-secret** bundle:
  - `wrangler.toml` (current `compatibility_date`, `[observability]` + `[observability.traces]` enabled, extracted Cron Triggers, `new_sqlite_classes` Durable Object binding or D1 binding, commented Queues/R2 templates, zero secrets)
  - `package.json` & optional `.npmrc` (`@jsr:registry=https://npm.jsr.io`) summarizing parsed `npm:` / `jsr:` deps
  - `.dev.vars.example` with `<SET_ME>` placeholders for every discovered env var
  - `src/worker.ts` ES module entry skeleton (`fetch`, `scheduled`, optional `queue` stub) with `TODO` markers linking back to original Deno file/line numbers
  - `src/storage/do-sqlite-kv.ts`: Durable Objects SQLite `KvStoreDO` adapter with `encodeKvKey`, TTL alarm cleanup, and `transactionSync()` CAS commit engine
  - `src/storage/d1-kv.ts` (+ `migrations/0001_kv.sql` in D1 mode): D1 optimistic-locking single-key `compareAndSet()` adapter
  - `scripts/kv-export-verify.ts`: Deno KV NDJSON export checklist + Node 22 SHA-256 & BOM-safe integrity verifier
  - `MIGRATION.md`: cutover, secret rotation, concurrency testing, and dry-run memory audit checklist

## Quick Start

Requires **Node.js `>=22.6.0`** (zero runtime dependencies; native TypeScript stripping).

```bash
git clone https://github.com/victorjones2027/deno-deploy-migration-kit.git
cd deno-deploy-migration-kit

# 1. Audit a local Deno project (text, markdown, or json)
node --experimental-strip-types bin/deno-cf-migrate.ts audit --input ./examples/sample-deno-app --format markdown

# 2. Fail CI (exit code 2) if any BLOCKER finding exists
node --experimental-strip-types bin/deno-cf-migrate.ts audit --input ./path/to/your-deno-app --format json --fail-on-blocker --out ./audit.json

# 3. Generate a zero-secret Cloudflare Workers skeleton (auto | do-sqlite | d1)
node --experimental-strip-types bin/deno-cf-migrate.ts migrate --input ./examples/sample-deno-app --out ./out/my-worker

# 4. Run the test suite
npm test
```

## Example Audit Output

From running `audit --input examples/sample-deno-app --format text`:

```text
deno-deploy-migration-kit v1.0.0 (Deno Deploy sunset: April 2027)
Project: ledger-bot | Files scanned: 3 (skipped: 0)
Risk: CRITICAL (100/100) | Findings: 20 (BLOCKER: 6, WARN: 14, INFO: 0)
Recommended Storage: do-sqlite — Detected `kv.atomic()` CAS transactions, `kv.enqueue()`/`listenQueue()`.
Estimated Fixed-Price PR Tier: $350-$400 (Stateful DO SQLite Atomic + Queues/Memory Audit + Cutover PR)
```

## Done-For-You Migration PR (Fixed Price, Async)

Want a clean, tested migration pull request landed well before **April 2027** without burning a week debugging `kv.atomic()` races or Wrangler bundling? I offer fixed-price, **100% async** migration PRs (zero video calls):

| Scope | What You Get | Fixed Price | Checkout |
| --- | --- | --- | --- |
| **Production Setup Pack & Priority Support** | Deployment checklist, config review & same-day async Q&A | **$49** | [Pay via Creem →](https://www.creem.io/product/prod_wruZuMHHoLCgZgMmSAb58) |
| **Done-For-You Migration Sprint (Async PR)** | Adapter wiring, tests & rollback runbook (72h) | **$149** | [Pay via Creem →](https://www.creem.io/product/prod_5aRRJnZCU4jIUqDwNRQKH) |
| **Stateless / Cron Refactor** | `Deno.serve` + `Deno.cron` + top-level `Deno.env.get` -> `wrangler.toml` / `env` bindings + `wrangler-action` CI | **$250–$290** | Email invoice |
| **Stateful KV -> D1 / DO SQLite** | `Deno.openKv()` + `kv.atomic()` ported to Durable Objects SQLite (`transactionSync()`) or D1 with concurrency tests & KV export/checksum script | **$300–$360** | Email invoice |
| **Full Stateful + Queues / Heavy Deps** | Multi-key CAS + `kv.enqueue`/`listenQueue` -> Cloudflare Queues/Alarms + 128 MB bundle audit + cutover checklist PR | **$350–$400** | Email invoice |

- **Payment:** Creem Instant Checkout (cards / Apple Pay / Google Pay), Payoneer, Upwork Direct Contracts, or PayPal Invoice.
- **Contact:** `victorjones2027@gmail.com`

## License

MIT — see [LICENSE](./LICENSE).
