import type { AuditReport } from "./types.ts";

export function formatReportJson(report: AuditReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatReportText(report: AuditReport): string {
  const { scan, summary, tool } = report;
  const lines: string[] = [
    `${tool.name} v${tool.version} (Deno Deploy sunset: ${tool.sunsetDate})`,
    `Project: ${scan.projectName} | Files scanned: ${scan.scannedFiles} (skipped: ${scan.skippedFiles})`,
    `Risk: ${summary.riskLevel} (${summary.riskScore}/100) | Findings: ${summary.totalFindings} (BLOCKER: ${summary.blockerCount}, WARN: ${summary.warnCount}, INFO: ${summary.infoCount})`,
    `Recommended Storage: ${summary.recommendedStorage} — ${summary.recommendedStorageReason}`,
    `Estimated Fixed-Price PR Tier: ${summary.estimatedPackageTier}`,
  ];

  if (scan.redactedSecretsCount > 0) {
    lines.push(`Security Notice: ${scan.redactedSecretsCount} potential secret value(s) were redacted.`);
  }

  if (summary.topPitfalls.length > 0) {
    lines.push("", "Top Migration Pitfalls:");
    for (const pitfall of summary.topPitfalls) {
      lines.push(`  - ${pitfall}`);
    }
  }

  if (scan.findings.length > 0) {
    lines.push("", "Findings:");
    for (const f of scan.findings) {
      lines.push(`  [${f.severity}] ${f.file}:${f.line} (${f.category}) ${f.message}`);
    }
  }

  return lines.join("\n");
}

export function formatReportMarkdown(report: AuditReport): string {
  const { scan, summary, tool } = report;
  const uniqueEnvNames = [...new Set(scan.envVars.map((e) => e.name))].sort();
  const npmImports = [...new Set(scan.imports.filter((i) => i.kind === "npm").map((i) => i.packageName))].sort();
  const jsrImports = [...new Set(scan.imports.filter((i) => i.kind === "jsr").map((i) => i.packageName))].sort();

  const md: string[] = [
    `# Deno Deploy -> Cloudflare Workers Migration Audit`,
    "",
    `- **Tool:** \`${tool.name}\` v${tool.version}`,
    `- **Deno Deploy Sunset:** **${tool.sunsetDate}** (official free-tier migration gap)`,
    `- **Project:** \`${scan.projectName}\``,
    `- **Generated:** ${tool.generatedAt}`,
    `- **Files Scanned:** ${scan.scannedFiles} (skipped ${scan.skippedFiles})`,
    `- **Risk Score:** **${summary.riskLevel} (${summary.riskScore}/100)**`,
    `- **Findings:** ${summary.totalFindings} total (**${summary.blockerCount} BLOCKER**, **${summary.warnCount} WARN**, ${summary.infoCount} INFO)`,
    `- **Recommended Storage Target:** \`${summary.recommendedStorage}\` — ${summary.recommendedStorageReason}`,
    `- **Estimated Async PR Scope:** ${summary.estimatedPackageTier}`,
    "",
  ];

  if (summary.topPitfalls.length > 0) {
    md.push("## Top Pitfalls (Where Naive AI Ports Break)", "");
    for (const pitfall of summary.topPitfalls) {
      md.push(`- ${pitfall}`);
    }
    md.push("");
  }

  md.push("## Inventory Snapshot", "");
  md.push(`- **Cron Jobs (\`Deno.cron\`):** ${scan.cronJobs.length}`);
  md.push(`- **Unique Env Vars (\`Deno.env\`):** ${uniqueEnvNames.length}${uniqueEnvNames.length > 0 ? ` (${uniqueEnvNames.map((n) => `\`${n}\``).join(", ")})` : ""}`);
  md.push(`- **\`npm:\` Packages:** ${npmImports.length}${npmImports.length > 0 ? ` (${npmImports.map((n) => `\`${n}\``).join(", ")})` : ""}`);
  md.push(`- **\`jsr:\` Packages:** ${jsrImports.length}${jsrImports.length > 0 ? ` (${jsrImports.map((n) => `\`${n}\``).join(", ")})` : ""}`);
  md.push(`- **Heavy Dependencies (128 MB Memory Risk):** ${scan.heavyDependencies.length}`);
  md.push(`- **Potential Secrets Redacted:** ${scan.redactedSecretsCount}`);
  md.push("");

  if (scan.cronJobs.length > 0) {
    md.push("## Extracted `Deno.cron()` Jobs", "", "| Job Name | Cron Expression | Valid 5-Field | Source |", "| --- | --- | --- | --- |");
    for (const job of scan.cronJobs) {
      md.push(`| ${job.name} | \`${job.schedule}\` | ${job.isCronExpression ? "Yes" : "Review"} | \`${job.file}:${job.line}\` |`);
    }
    md.push("");
  }

  md.push("## Findings Detail", "");
  if (scan.findings.length === 0) {
    md.push("_No Deno Deploy-specific blockers or warnings detected._", "");
  } else {
    md.push("| ID | Severity | Location | Category | Summary | Migration Mapping |");
    md.push("| --- | --- | --- | --- | --- | --- |");
    for (const f of scan.findings) {
      const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
      md.push(
        `| ${f.id} | **${f.severity}** | \`${esc(f.file)}:${f.line}\` | \`${f.category}\` | ${esc(f.message)} | ${esc(f.migrationHint)} |`
      );
    }
    md.push("");
  }

  if (scan.denoConfigs.length > 0) {
    md.push("## Detected Deno Configs", "");
    for (const cfg of scan.denoConfigs) {
      md.push(
        `- \`${cfg.file}\`: ${cfg.importsCount} import(s), ${cfg.tasksCount} task(s), deploy block: ${cfg.hasDeployConfig ? "yes" : "no"}${cfg.parseError ? ` (parse error: ${cfg.parseError})` : ""}`
      );
    }
    md.push("");
  }

  md.push("## Next Step", "");
  md.push(
    "Generate a zero-secret Cloudflare Workers starter skeleton with `deno-cf-migrate generate --input <project> --out <dir>` and review `MIGRATION.md` before deploying to Cloudflare."
  );

  return md.join("\n");
}
