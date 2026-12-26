export type Severity = "BLOCKER" | "WARN" | "INFO";

export type FindingCategory =
  | "DENO_KV_OPEN"
  | "DENO_KV_ATOMIC"
  | "DENO_KV_QUEUE"
  | "DENO_KV_WATCH"
  | "DENO_ENV_TOP_LEVEL"
  | "DENO_ENV_RUNTIME"
  | "DENO_CRON"
  | "DENO_SERVE"
  | "DENO_FS"
  | "IMPORT_NPM"
  | "IMPORT_JSR"
  | "IMPORT_URL"
  | "HEAVY_DEP_MEMORY"
  | "DEPLOYCTL_WORKFLOW"
  | "DENO_CONFIG"
  | "SECRET_REDACTED";

export type StorageStrategy = "auto" | "do-sqlite" | "d1";

export type ResolvedStorage = "none" | "do-sqlite" | "d1";

export interface Finding {
  id: string;
  severity: Severity;
  category: FindingCategory;
  file: string;
  line: number;
  column: number;
  snippet: string;
  message: string;
  migrationHint: string;
  symbol?: string;
}

export interface PackageImport {
  kind: "npm" | "jsr" | "url";
  specifier: string;
  packageName: string;
  version: string | null;
  subpath: string | null;
  file: string;
  line: number;
  heavyReason?: string;
}

export interface CronJob {
  name: string;
  schedule: string;
  rawSchedule: string;
  isCronExpression: boolean;
  file: string;
  line: number;
}

export interface EnvVarUsage {
  name: string;
  scope: "top-level" | "function";
  file: string;
  line: number;
}

export interface DenoConfigSummary {
  file: string;
  name?: string;
  importsCount: number;
  tasksCount: number;
  hasDeployConfig: boolean;
  deployProject?: string;
  deployEntrypoint?: string;
  nodeModulesDir?: string;
  parseError?: string;
}

export interface ScanResult {
  rootDir: string;
  projectName: string;
  scannedFiles: number;
  skippedFiles: number;
  denoConfigs: DenoConfigSummary[];
  findings: Finding[];
  imports: PackageImport[];
  cronJobs: CronJob[];
  envVars: EnvVarUsage[];
  redactedSecretsCount: number;
  hasKvOpen: boolean;
  hasKvAtomic: boolean;
  hasKvQueue: boolean;
  hasKvWatch: boolean;
  hasFsAccess: boolean;
  hasDenoServe: boolean;
  hasDeployctl: boolean;
  heavyDependencies: PackageImport[];
}

export interface AuditSummary {
  totalFindings: number;
  blockerCount: number;
  warnCount: number;
  infoCount: number;
  riskScore: number;
  riskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  recommendedStorage: ResolvedStorage;
  recommendedStorageReason: string;
  estimatedPackageTier: string;
  topPitfalls: string[];
}

export interface AuditReport {
  tool: {
    name: string;
    version: string;
    sunsetDate: string;
    generatedAt: string;
  };
  scan: ScanResult;
  summary: AuditSummary;
}

export interface GeneratedFile {
  relativePath: string;
  content: string;
}

export interface GenerateOptions {
  storage?: StorageStrategy;
  workerName?: string;
  compatibilityDate?: string;
}
