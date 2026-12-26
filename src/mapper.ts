import type { AuditReport, AuditSummary, ResolvedStorage, ScanResult } from "./types.ts";

export const TOOL_NAME = "deno-deploy-migration-kit";
export const TOOL_VERSION = "1.0.0";
export const DENO_DEPLOY_SUNSET_DATE = "April 2027";

export function buildAuditSummary(scan: ScanResult): AuditSummary {
  let blockerCount = 0;
  let warnCount = 0;
  let infoCount = 0;

  for (const f of scan.findings) {
    if (f.severity === "BLOCKER") blockerCount += 1;
    else if (f.severity === "WARN") warnCount += 1;
    else infoCount += 1;
  }

  let riskScore = 0;
  if (scan.hasKvAtomic) riskScore += 32;
  if (scan.hasKvQueue) riskScore += 22;
  if (scan.hasKvOpen && !scan.hasKvAtomic) riskScore += 18;
  if (scan.hasKvWatch) riskScore += 12;

  const topLevelEnvCount = scan.findings.filter((f) => f.category === "DENO_ENV_TOP_LEVEL").length;
  if (topLevelEnvCount > 0) riskScore += Math.min(20, 10 + topLevelEnvCount * 3);

  if (scan.heavyDependencies.length > 0) riskScore += Math.min(18, 10 + scan.heavyDependencies.length * 4);
  if (scan.cronJobs.length > 0) riskScore += Math.min(10, 4 + scan.cronJobs.length * 2);
  if (scan.hasFsAccess) riskScore += 10;
  if (scan.hasDeployctl) riskScore += 6;
  if (scan.imports.some((i) => i.kind === "npm" || i.kind === "jsr")) riskScore += 6;
  if (scan.redactedSecretsCount > 0) riskScore += 5;

  riskScore = Math.min(100, riskScore);

  let riskLevel: AuditSummary["riskLevel"] = "LOW";
  if (riskScore >= 70 || (scan.hasKvAtomic && topLevelEnvCount > 0)) {
    riskLevel = "CRITICAL";
  } else if (riskScore >= 45 || scan.hasKvAtomic || scan.hasKvQueue) {
    riskLevel = "HIGH";
  } else if (riskScore >= 20 || blockerCount > 0) {
    riskLevel = "MEDIUM";
  }

  let recommendedStorage: ResolvedStorage = "none";
  let recommendedStorageReason =
    "No `Deno.openKv()` usage detected; migrate as a stateless Cloudflare Worker (with Cron Triggers if applicable).";

  if (scan.hasKvAtomic || scan.hasKvQueue || scan.hasKvWatch) {
    recommendedStorage = "do-sqlite";
    const triggers: string[] = [];
    if (scan.hasKvAtomic) triggers.push("`kv.atomic()` CAS transactions");
    if (scan.hasKvQueue) triggers.push("`kv.enqueue()`/`listenQueue()`");
    if (scan.hasKvWatch) triggers.push("`kv.watch()` live subscriptions");
    recommendedStorageReason = `Detected ${triggers.join(", ")}. Workers KV is eventually consistent without CAS; use Durable Objects SQLite (\`transactionSync()\`) for strict linearizable consistency.`;
  } else if (scan.hasKvOpen) {
    recommendedStorage = "d1";
    recommendedStorageReason =
      "Detected `Deno.openKv()` without `kv.atomic()`/`listenQueue()`. Cloudflare D1 provides relational SQLite durability and `db.batch()`; upgrade to Durable Objects SQLite if you add multi-key CAS later.";
  }

  let estimatedPackageTier = "$250 (Stateless Worker / Cron + Env Refactor)";
  if (riskLevel === "CRITICAL" || (scan.hasKvAtomic && (scan.hasKvQueue || scan.heavyDependencies.length > 0))) {
    estimatedPackageTier = "$350-$400 (Stateful DO SQLite Atomic + Queues/Memory Audit + Cutover PR)";
  } else if (scan.hasKvAtomic || scan.hasKvQueue || scan.hasKvOpen) {
    estimatedPackageTier = "$290-$360 (Stateful Deno KV -> DO SQLite or D1 Migration PR)";
  } else if (topLevelEnvCount > 0 || scan.heavyDependencies.length > 0 || scan.cronJobs.length > 0) {
    estimatedPackageTier = "$250-$300 (Env Binding + Cron + Bundling PR)";
  }

  const topPitfalls: string[] = [];
  if (scan.hasKvAtomic) {
    topPitfalls.push(
      "kv.atomic() vs Workers KV: Workers KV is eventually consistent with no atomic CAS; must use Durable Objects SQLite transactionSync() or conditional D1 updates."
    );
  }
  if (topLevelEnvCount > 0) {
    topPitfalls.push(
      `${topLevelEnvCount} top-level Deno.env call(s): crashes or returns undefined at Worker module init; must read from handler env binding.`
    );
  }
  if (scan.heavyDependencies.length > 0) {
    const names = [...new Set(scan.heavyDependencies.map((d) => d.packageName))].slice(0, 4).join(", ");
    topPitfalls.push(
      `128 MB isolate memory risk from heavy dependency(s): ${names}.`
    );
  }
  if (scan.hasKvQueue) {
    topPitfalls.push("Deno KV Queue usage (`enqueue`/`listenQueue`) requires Cloudflare Queues or Durable Object Alarms.");
  }
  if (scan.cronJobs.length > 0) {
    topPitfalls.push(`${scan.cronJobs.length} Deno.cron() job(s) must move to wrangler.toml [triggers] crons.`);
  }
  if (scan.redactedSecretsCount > 0) {
    topPitfalls.push(`${scan.redactedSecretsCount} potential hardcoded secret value(s) detected and redacted; rotate before cutover.`);
  }

  return {
    totalFindings: scan.findings.length,
    blockerCount,
    warnCount,
    infoCount,
    riskScore,
    riskLevel,
    recommendedStorage,
    recommendedStorageReason,
    estimatedPackageTier,
    topPitfalls,
  };
}

export function buildAuditReport(scan: ScanResult): AuditReport {
  return {
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      sunsetDate: DENO_DEPLOY_SUNSET_DATE,
      generatedAt: new Date().toISOString(),
    },
    scan,
    summary: buildAuditSummary(scan),
  };
}
