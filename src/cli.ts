import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { generateMigrationSkeleton } from "./generator.ts";
import { buildAuditReport } from "./mapper.ts";
import { formatReportJson, formatReportMarkdown, formatReportText } from "./reporter.ts";
import { scanProject } from "./scanner.ts";
import type { StorageStrategy } from "./types.ts";

interface CliArgs {
  command: string;
  input?: string;
  out?: string;
  format: "text" | "json" | "markdown";
  storage: StorageStrategy;
  workerName?: string;
  failOnBlocker: boolean;
  help: boolean;
}

function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    command: argv[0] ?? "help",
    format: "text",
    storage: "auto",
    failOnBlocker: false,
    help: false,
  };

  for (let i = 1; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--help" || token === "-h") {
      args.help = true;
    } else if (token === "--input" || token === "-i") {
      args.input = argv[++i];
    } else if (token === "--out" || token === "-o") {
      args.out = argv[++i];
    } else if (token === "--format" || token === "-f") {
      const val = argv[++i];
      if (val !== "text" && val !== "json" && val !== "markdown") {
        throw new Error(`Invalid --format "${val}". Use text, json, or markdown.`);
      }
      args.format = val;
    } else if (token === "--storage") {
      const val = argv[++i];
      if (val !== "auto" && val !== "do-sqlite" && val !== "d1") {
        throw new Error(`Invalid --storage "${val}". Use auto, do-sqlite, or d1.`);
      }
      args.storage = val;
    } else if (token === "--name") {
      args.workerName = argv[++i];
    } else if (token === "--fail-on-blocker") {
      args.failOnBlocker = true;
    } else {
      throw new Error(`Unknown option: ${token}`);
    }
  }

  return args;
}

function printHelp(): void {
  console.log(`deno-deploy-migration-kit (v1.0.0)
Offline Deno Deploy -> Cloudflare Workers auditor & skeleton generator (sunset: April 2027)

Usage:
  node --experimental-strip-types bin/deno-cf-migrate.ts <command> [options]

Commands:
  audit      Scan a local Deno project and emit a JSON, Markdown, or text audit report
  generate   Generate a zero-secret Cloudflare Workers / DO SQLite / D1 starter skeleton
  migrate    Run both audit (writes audit-report.json + audit-report.md) and generate

Options:
  --input, -i <dir>          Path to local Deno project directory (required)
  --out, -o <dir>            Output directory for generate/migrate (or optional report file for audit)
  --format, -f <fmt>         Report format for audit: text | json | markdown (default: text)
  --storage <mode>           Target KV storage: auto | do-sqlite | d1 (default: auto)
  --name <worker-name>       Override generated Worker name in wrangler.toml / package.json
  --fail-on-blocker          Exit with code 2 when any BLOCKER finding is detected
  --help, -h                 Show this help text`);
}

function writeGeneratedFiles(outDir: string, files: Array<{ relativePath: string; content: string }>): void {
  const absOut = path.resolve(outDir);
  fs.mkdirSync(absOut, { recursive: true });
  for (const file of files) {
    const dest = path.join(absOut, file.relativePath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, file.content, "utf8");
  }
}

export async function runCli(argv: string[]): Promise<number> {
  try {
    const args = parseArgs(argv);
    if (args.help || args.command === "help" || args.command === "--help" || args.command === "-h") {
      printHelp();
      return 0;
    }

    if (!["audit", "generate", "migrate"].includes(args.command)) {
      console.error(`Unknown command: ${args.command}`);
      printHelp();
      return 1;
    }

    if (!args.input) {
      console.error("Missing required --input <dir> option.");
      return 1;
    }

    const scan = scanProject(args.input);
    const report = buildAuditReport(scan);

    if (args.command === "audit") {
      const rendered =
        args.format === "json"
          ? formatReportJson(report)
          : args.format === "markdown"
            ? formatReportMarkdown(report)
            : formatReportText(report);

      if (args.out) {
        const dest = path.resolve(args.out);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, rendered + "\n", "utf8");
        console.log(`Audit report written to ${dest}`);
      } else {
        console.log(rendered);
      }

      return args.failOnBlocker && report.summary.blockerCount > 0 ? 2 : 0;
    }

    if (!args.out) {
      console.error(`Command "${args.command}" requires --out <dir>.`);
      return 1;
    }

    const generated = generateMigrationSkeleton(report, {
      storage: args.storage,
      workerName: args.workerName,
    });
    writeGeneratedFiles(args.out, generated);

    if (args.command === "migrate") {
      writeGeneratedFiles(args.out, [
        { relativePath: "audit-report.json", content: formatReportJson(report) + "\n" },
        { relativePath: "audit-report.md", content: formatReportMarkdown(report) + "\n" },
      ]);
    }

    console.log(
      `Generated ${generated.length} file(s) in ${path.resolve(args.out)} (storage: ${
        args.storage === "auto" ? report.summary.recommendedStorage : args.storage
      }, risk: ${report.summary.riskLevel} ${report.summary.riskScore}/100).`
    );
    return args.failOnBlocker && report.summary.blockerCount > 0 ? 2 : 0;
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const code = await runCli(process.argv.slice(2));
  if (code !== 0) process.exitCode = code;
}
