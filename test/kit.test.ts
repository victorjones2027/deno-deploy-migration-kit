import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { runCli } from "../src/cli.ts";
import { generateMigrationSkeleton } from "../src/generator.ts";
import { buildAuditReport } from "../src/mapper.ts";
import { formatReportJson, formatReportMarkdown } from "../src/reporter.ts";
import { parsePackageSpecifier, redactSecrets, scanProject, stripJsoncComments } from "../src/scanner.ts";

function makeTempProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "deno-cf-kit-test-"));
  for (const [rel, content] of Object.entries(files)) {
    const dest = path.join(dir, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, content, "utf8");
  }
  return dir;
}

describe("scanner & static analysis", () => {
  it("strips JSONC comments and trailing commas without corrupting URLs", () => {
    const raw = `{
      // comment
      "imports": {
        "foo": "https://esm.sh/foo@1", /* inline */
      },
    }`;
    const parsed = JSON.parse(stripJsoncComments(raw)) as { imports: Record<string, string> };
    assert.equal(parsed.imports.foo, "https://esm.sh/foo@1");
  });

  it("parses scoped and unscoped npm: and jsr: specifiers including heavy dependencies", () => {
    const npmScoped = parsePackageSpecifier("npm:@hono/zod-validator@0.4.1/dist", "a.ts", 1);
    assert.equal(npmScoped?.kind, "npm");
    assert.equal(npmScoped?.packageName, "@hono/zod-validator");
    assert.equal(npmScoped?.version, "0.4.1");
    assert.equal(npmScoped?.subpath, "/dist");

    const jsrScoped = parsePackageSpecifier("jsr:@std/encoding@^1.0.5/base64", "a.ts", 2);
    assert.equal(jsrScoped?.kind, "jsr");
    assert.equal(jsrScoped?.packageName, "@std/encoding");
    assert.equal(jsrScoped?.version, "^1.0.5");
    assert.equal(jsrScoped?.subpath, "/base64");

    const heavy = parsePackageSpecifier("npm:puppeteer@^23.0.0", "b.ts", 3);
    assert.ok(heavy?.heavyReason?.includes("128 MB"));
  });

  it("detects kv.atomic blocker including aliased openKv handles and ignores comments/strings", () => {
    const dir = makeTempProject({
      "main.ts": [
        '// const commented = kv.atomic().commit();',
        'const text = "Deno.openKv() kv.atomic()";',
        'const store = await Deno.openKv();',
        'await store.atomic().check({ key: ["a"], versionstamp: null }).set(["a"], 1).commit();',
        'await store.enqueue({ job: 1 });',
        'store.listenQueue((m) => console.log(m));',
        'console.log(text);',
      ].join("\n"),
    });
    try {
      const scan = scanProject(dir);
      const report = buildAuditReport(scan);
      assert.equal(scan.hasKvOpen, true);
      assert.equal(scan.hasKvAtomic, true);
      assert.equal(scan.hasKvQueue, true);
      const atomicFindings = scan.findings.filter((f) => f.category === "DENO_KV_ATOMIC");
      assert.equal(atomicFindings.length, 1);
      assert.equal(atomicFindings[0].severity, "BLOCKER");
      assert.equal(atomicFindings[0].line, 4);
      assert.equal(report.summary.recommendedStorage, "do-sqlite");
      assert.equal(report.summary.riskLevel, "HIGH");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("distinguishes top-level BLOCKER Deno.env.get from inside-function WARN Deno.env.get", () => {
    const dir = makeTempProject({
      "env_test.ts": [
        'const TOP_SECRET = Deno.env.get("TOP_KEY");',
        'if (Deno.env.get("FLAG") === "1") {',
        '  console.log("branch");',
        '}',
        'const lazyRead = () => Deno.env.get("LAZY_KEY");',
        'export default {',
        '  async fetch(req: Request): Promise<Response> {',
        '    const runtimeVal = Deno.env.get("RUNTIME_KEY");',
        '    return new Response(`${TOP_SECRET}-${lazyRead()}-${runtimeVal}`);',
        '  },',
        '};',
        'export function helper() {',
        '  return Deno.env.get("HELPER_KEY");',
        '}',
      ].join("\n"),
    });
    try {
      const scan = scanProject(dir);
      const top = scan.findings.filter((f) => f.category === "DENO_ENV_TOP_LEVEL");
      const fn = scan.findings.filter((f) => f.category === "DENO_ENV_RUNTIME");
      assert.deepEqual(
        top.map((f) => f.line),
        [1, 2]
      );
      assert.ok(top.every((f) => f.severity === "BLOCKER"));
      assert.deepEqual(
        fn.map((f) => f.line),
        [5, 8, 13]
      );
      assert.ok(fn.every((f) => f.severity === "WARN"));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("maps Deno.cron string and object schedules and extracts deployctl workflows", () => {
    const dir = makeTempProject({
      "cron.ts": [
        'Deno.cron("nightly", "0 3 * * *", async () => {',
        '  console.log(Deno.env.get("CRON_TOKEN"));',
        '});',
        'Deno.cron("every5", { minute: { every: 5 } }, () => {});',
      ].join("\n"),
      ".github/workflows/deploy.yml": [
        "name: Deploy",
        "jobs:",
        "  deploy:",
        "    steps:",
        "      - uses: denoland/deployctl@v1",
        "        env:",
        "          DENO_DEPLOY_TOKEN: ${{ secrets.DENO_DEPLOY_TOKEN }}",
      ].join("\n"),
    });
    try {
      const scan = scanProject(dir);
      assert.equal(scan.cronJobs.length, 2);
      assert.equal(scan.cronJobs[0].schedule, "0 3 * * *");
      assert.equal(scan.cronJobs[0].isCronExpression, true);
      assert.equal(scan.cronJobs[1].schedule, "*/5 * * * *");
      assert.equal(scan.hasDeployctl, true);
      assert.equal(scan.envVars[0].scope, "function");
      assert.ok(scan.findings.some((f) => f.category === "DEPLOYCTL_WORKFLOW"));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("redacts fake secret tokens in audit JSON, Markdown, and generated skeletons", () => {
    const fakeDdp = "ddp_" + "AbCdEfGhIjKlMnOpQrSt1234";
    const fakeSk = "sk_live_" + "999988887777666655554444";
    const fakeUrl = "https://admin:supersecretpass@db.example.com/app";

    const quick = redactSecrets(`const a = "${fakeDdp}";`);
    assert.equal(quick.count, 1);
    assert.equal(quick.redacted.includes(fakeDdp), false);

    const dir = makeTempProject({
      "secrets.ts": [
        `const deployToken = "${fakeDdp}";`,
        `const stripe = "${fakeSk}";`,
        `const dbUrl = "${fakeUrl}";`,
        'const apiKey = "not-a-placeholder-secret-value-998877";',
        "export default { fetch: () => new Response(deployToken + stripe + dbUrl + apiKey) };",
      ].join("\n"),
    });
    try {
      const scan = scanProject(dir);
      const report = buildAuditReport(scan);
      const json = formatReportJson(report);
      const md = formatReportMarkdown(report);
      const generated = generateMigrationSkeleton(report);

      assert.ok(scan.redactedSecretsCount >= 4);
      for (const secret of [fakeDdp, fakeSk, "supersecretpass", "not-a-placeholder-secret-value-998877"]) {
        assert.equal(json.includes(secret), false, `Secret leaked in JSON: ${secret}`);
        assert.equal(md.includes(secret), false, `Secret leaked in Markdown: ${secret}`);
        for (const f of generated) {
          assert.equal(f.content.includes(secret), false, `Secret leaked in ${f.relativePath}`);
        }
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("skeleton generator & CLI integration", () => {
  it("generates zero-secret Cloudflare Workers DO SQLite skeleton with crons, npm/jsr deps, and observability", () => {
    const sampleDir = path.resolve("examples/sample-deno-app");
    const scan = scanProject(sampleDir);
    const report = buildAuditReport(scan);
    const files = generateMigrationSkeleton(report, { compatibilityDate: "2026-12-26" });
    const byPath = new Map(files.map((f) => [f.relativePath, f.content]));

    const wrangler = byPath.get("wrangler.toml") ?? "";
    assert.ok(wrangler.includes('compatibility_date = "2026-12-26"'));
    assert.ok(wrangler.includes("[observability]"));
    assert.ok(wrangler.includes("[observability.traces]"));
    assert.ok(wrangler.includes('new_sqlite_classes = ["KvStoreDO"]'));
    assert.ok(wrangler.includes('crons = ["15 * * * *", "*/5 * * * *"]'));
    assert.ok(wrangler.includes('compatibility_flags = ["nodejs_compat"]'));

    const pkg = JSON.parse(byPath.get("package.json") ?? "{}") as { dependencies: Record<string, string> };
    assert.ok(pkg.dependencies.hono);
    assert.ok(pkg.dependencies.zod);
    assert.ok(pkg.dependencies["@jsr/std__encoding"]);
    assert.ok(byPath.has(".npmrc"));
    assert.ok(byPath.has("src/worker.ts"));
    assert.ok(byPath.has("src/storage/do-sqlite-kv.ts"));
    assert.ok(byPath.has("src/storage/d1-kv.ts"));
    assert.ok(byPath.has("scripts/kv-export-verify.ts"));
    assert.ok((byPath.get("MIGRATION.md") ?? "").includes("April 2027"));
    assert.ok((byPath.get("MIGRATION.md") ?? "").includes("sharp"));
    assert.ok((byPath.get(".dev.vars.example") ?? "").includes("STRIPE_SECRET_KEY=<SET_ME>"));
  });

  it("supports explicit --storage d1 mode emitting D1 bindings and SQL migration", () => {
    const dir = makeTempProject({
      "app.ts": 'const kv = await Deno.openKv(); Deno.serve(async () => Response.json(await kv.get(["k"])));',
    });
    try {
      const report = buildAuditReport(scanProject(dir));
      assert.equal(report.summary.recommendedStorage, "d1");
      const files = generateMigrationSkeleton(report, { storage: "d1" });
      const byPath = new Map(files.map((f) => [f.relativePath, f.content]));
      assert.ok((byPath.get("wrangler.toml") ?? "").includes("[[d1_databases]]"));
      assert.ok(byPath.has("migrations/0001_kv.sql"));
      assert.ok((byPath.get("src/worker.ts") ?? "").includes("D1KvStore"));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("executes CLI migrate and audit --fail-on-blocker end-to-end", async () => {
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "deno-cf-cli-out-"));
    try {
      const sampleDir = path.resolve("examples/sample-deno-app");
      const codeFail = await runCli(["audit", "--input", sampleDir, "--format", "json", "--fail-on-blocker", "--out", path.join(outDir, "audit.json")]);
      assert.equal(codeFail, 2);
      const parsedAudit = JSON.parse(fs.readFileSync(path.join(outDir, "audit.json"), "utf8")) as {
        summary: { blockerCount: number; riskLevel: string };
      };
      assert.ok(parsedAudit.summary.blockerCount >= 4);
      assert.equal(parsedAudit.summary.riskLevel, "CRITICAL");

      const codeMigrate = await runCli(["migrate", "--input", sampleDir, "--out", path.join(outDir, "bundle")]);
      assert.equal(codeMigrate, 0);
      assert.ok(fs.existsSync(path.join(outDir, "bundle", "audit-report.json")));
      assert.ok(fs.existsSync(path.join(outDir, "bundle", "audit-report.md")));
      assert.ok(fs.existsSync(path.join(outDir, "bundle", "wrangler.toml")));
      assert.ok(fs.existsSync(path.join(outDir, "bundle", "src", "storage", "do-sqlite-kv.ts")));
    } finally {
      fs.rmSync(outDir, { recursive: true, force: true });
    }
  });

  it("returns non-zero exit code for missing input directory", async () => {
    const code = await runCli(["audit", "--input", path.join(os.tmpdir(), "definitely-missing-deno-dir-xyz")]);
    assert.equal(code, 1);
  });

  it("emits BOM-safe kv-export-verify.ts that validates NDJSON snapshots and flags malformed lines", async () => {
    const dir = makeTempProject({
      "main.ts": "const kv = await Deno.openKv(); await kv.atomic().commit();",
    });
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "deno-cf-verify-"));
    try {
      const report = buildAuditReport(scanProject(dir));
      const files = generateMigrationSkeleton(report);
      const verifySrc = files.find((f) => f.relativePath === "scripts/kv-export-verify.ts");
      assert.ok(verifySrc);
      const verifyPath = path.join(outDir, "kv-export-verify.ts");
      fs.writeFileSync(verifyPath, verifySrc.content, "utf8");
      const snapPath = path.join(outDir, "snap.ndjson");
      fs.writeFileSync(
        snapPath,
        '\uFEFF{"key":["balance","u1"],"value":42,"versionstamp":"001"}\n{"not_a_key":true}\n',
        "utf8"
      );
      const mod = (await import(`file:///${verifyPath.replace(/\\/g, "/")}`)) as {
        verifyKvNdjson: (p: string) => { entries: number; invalidLines: number; sha256: string };
      };
      const manifest = mod.verifyKvNdjson(snapPath);
      assert.equal(manifest.entries, 1);
      assert.equal(manifest.invalidLines, 1);
      assert.equal(manifest.sha256.length, 64);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(outDir, { recursive: true, force: true });
    }
  });

  it("detects exact deno.jsonc deploy block line separately from tasks.deploy", () => {
    const sampleDir = path.resolve("examples/sample-deno-app");
    const scan = scanProject(sampleDir);
    const configFinding = scan.findings.find((f) => f.category === "DENO_CONFIG");
    const taskFinding = scan.findings.find((f) => f.category === "DEPLOYCTL_WORKFLOW" && f.file === "deno.jsonc");
    assert.equal(configFinding?.line, 13);
    assert.equal(taskFinding?.line, 11);
  });
});
