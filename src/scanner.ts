import fs from "node:fs";
import path from "node:path";
import type {
  CronJob,
  DenoConfigSummary,
  EnvVarUsage,
  Finding,
  FindingCategory,
  PackageImport,
  ScanResult,
  Severity,
} from "./types.ts";

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "out",
  ".wrangler",
  ".deno",
  ".next",
  "coverage",
]);

const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const CONFIG_NAMES = new Set(["deno.json", "deno.jsonc"]);

const HEAVY_DEPENDENCY_RULES: Array<{ match: RegExp; reason: string }> = [
  {
    match: /^(puppeteer|puppeteer-core|playwright|playwright-core|chromium|@sparticuz\/chromium)$/,
    reason: "Headless browser runtime exceeds 128 MB Workers isolate memory & lacks local Chromium. Use Cloudflare Browser Rendering.",
  },
  {
    match: /^(sharp|canvas|skia-canvas|jimp|imagemagick|gm|@napi-rs\/canvas)$/,
    reason: "Native image processing addon/buffer footprint easily hits the 128 MB Workers isolate limit. Use Cloudflare Images or WASM-lite resizing.",
  },
  {
    match: /^(ffmpeg|fluent-ffmpeg|@ffmpeg\/ffmpeg|@ffmpeg\/core)$/,
    reason: "Video/audio transcoding binary & memory usage exceeds Workers isolate limits (128 MB). Offload to a container/queue worker or Cloudflare Stream.",
  },
  {
    match: /^(tesseract\.js|onnxruntime-node|onnxruntime-web|@tensorflow\/tfjs|@tensorflow\/tfjs-node|@xenova\/transformers|@huggingface\/transformers)$/,
    reason: "ML/OCR runtime & model weights quickly breach Workers 128 MB memory & CPU time limits. Use Cloudflare Workers AI or external inference API.",
  },
  {
    match: /^(pdfkit|pdf-parse|pdfjs-dist|jspdf|exceljs|xlsx)$/,
    reason: "Document/spreadsheet generation or parsing allocates large in-memory buffers; benchmark bundle + heap against the 128 MB isolate cliff.",
  },
  {
    match: /^(prisma|@prisma\/client|duckdb|sqlite3|better-sqlite3|mongoose|typeorm|mikro-orm)$/,
    reason: "Heavy ORM or native DB engine increases bundle size/memory & often needs TCP/native bindings. Prefer D1, DO SQLite, Drizzle ORM, or Hyperdrive.",
  },
  {
    match: /^(aws-sdk|googleapis|@aws-sdk\/client-s3|@google-cloud\/.+)$/,
    reason: "Large SDK tree can bloat Worker bundle and startup memory. Prefer aws4fetch, minimal REST fetch calls, or Workers R2 bindings.",
  },
  {
    match: /^(esbuild|webpack|@swc\/core|typescript)$/,
    reason: "Compiler/bundler toolchain exceeds Workers isolate memory and relies on filesystem/WASM startup overhead.",
  },
  {
    match: /^(three|echarts|recharts|d3|mermaid|@fontsource\/.+)$/,
    reason: "Large visualization or embedded font payload risks bundle/memory bloat inside a 128 MB Worker isolate.",
  },
  {
    match: /^(langchain|@langchain\/.+|chromadb)$/,
    reason: "Large dependency graph increases cold-start memory & bundle size toward the 128 MB Workers isolate ceiling.",
  },
];

const CONTROL_KEYWORDS = new Set([
  "if",
  "for",
  "while",
  "switch",
  "catch",
  "with",
  "try",
  "else",
  "do",
  "finally",
]);

const SECRET_TOKEN_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "deno_deploy_token", regex: /\bddp_[A-Za-z0-9_-]{12,}\b/g },
  { label: "github_token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/g },
  { label: "github_pat", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { label: "openai_or_api_key", regex: /\bsk-[A-Za-z0-9_-]{20,}\b/g },
  { label: "stripe_key", regex: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { label: "google_api_key", regex: /\bAIza[0-9A-Za-z_-]{20,}\b/g },
  { label: "slack_token", regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g },
  { label: "aws_access_key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { label: "jwt", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { label: "url_credentials", regex: /(https?:\/\/[^/\s:@]+:)([^/\s@]+)(@)/gi },
];

const SECRET_ASSIGNMENT_REGEX =
  /((?:api[_-]?key|secret|token|password|passwd|private[_-]?key|client[_-]?secret|access[_-]?key|webhook[_-]?secret)\s*[:=]\s*["'`])([^"'`\r\n]{10,})(["'`])/gi;

const PLACEHOLDER_VALUE_REGEX =
  /^(?:your[_-]|example|changeme|placeholder|replace[_-]?me|dummy|sample|test[_-]?placeholder|<[^>]+>|\$\{\{[^}]+\}\}|\$\{[^}]+\}|xxx+|\*{3,})/i;

export function redactSecrets(input: string): { redacted: string; count: number } {
  let redacted = input;
  let count = 0;

  for (const rule of SECRET_TOKEN_PATTERNS) {
    if (rule.label === "url_credentials") {
      redacted = redacted.replace(rule.regex, (_m, p1: string, _secret: string, p3: string) => {
        count += 1;
        return `${p1}<REDACTED:url_password>${p3}`;
      });
    } else {
      redacted = redacted.replace(rule.regex, (match) => {
        count += 1;
        const prefix = match.slice(0, Math.min(4, match.indexOf("_") > 0 ? match.indexOf("_") + 1 : 3));
        return `${prefix}<REDACTED:${rule.label}>`;
      });
    }
  }

  redacted = redacted.replace(SECRET_ASSIGNMENT_REGEX, (full, p1: string, value: string, p3: string) => {
    if (value.includes("<REDACTED:") || PLACEHOLDER_VALUE_REGEX.test(value.trim())) {
      return full;
    }
    count += 1;
    return `${p1}<REDACTED:secret_literal>${p3}`;
  });

  return { redacted, count };
}

function toPosixRelative(rootDir: string, filePath: string): string {
  return path.relative(rootDir, filePath).split(path.sep).join("/");
}

function sanitizeSnippet(lineText: string): { snippet: string; redactedCount: number } {
  const trimmed = lineText.trim();
  const clipped = trimmed.length > 180 ? `${trimmed.slice(0, 177)}...` : trimmed;
  const { redacted, count } = redactSecrets(clipped);
  return { snippet: redacted, redactedCount: count };
}

function walkProjectFiles(rootDir: string): { files: string[]; skippedFiles: number } {
  const files: string[] = [];
  let skippedFiles = 0;

  function visit(currentDir: string): void {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) {
          skippedFiles += 1;
          continue;
        }
        visit(fullPath);
        continue;
      }
      if (!entry.isFile()) {
        continue;
      }
      const rel = toPosixRelative(rootDir, fullPath);
      const ext = path.extname(entry.name).toLowerCase();
      const isWorkflow =
        (rel.startsWith(".github/workflows/") || rel.includes("/.github/workflows/")) &&
        (ext === ".yml" || ext === ".yaml");
      if (CONFIG_NAMES.has(entry.name) || CODE_EXTENSIONS.has(ext) || isWorkflow) {
        files.push(fullPath);
      } else {
        skippedFiles += 1;
      }
    }
  }

  visit(rootDir);
  files.sort((a, b) => toPosixRelative(rootDir, a).localeCompare(toPosixRelative(rootDir, b)));
  return { files, skippedFiles };
}

export function stripJsoncComments(raw: string): string {
  let out = "";
  let inString = false;
  let escape = false;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    const next = raw[i + 1];

    if (inString) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === "/" && next === "/") {
      while (i < raw.length && raw[i] !== "\n") {
        i += 1;
      }
      if (i < raw.length) out += "\n";
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < raw.length && !(raw[i] === "*" && raw[i + 1] === "/")) {
        if (raw[i] === "\n") out += "\n";
        i += 1;
      }
      i += 1;
      continue;
    }

    out += ch;
  }

  // Strip trailing commas outside strings
  let cleaned = "";
  inString = false;
  escape = false;
  for (let i = 0; i < out.length; i += 1) {
    const ch = out[i];
    if (inString) {
      cleaned += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < out.length && /\s/.test(out[j])) j += 1;
      if (out[j] === "}" || out[j] === "]") {
        continue;
      }
    }
    cleaned += ch;
  }

  return cleaned;
}

/**
 * Strips comments and replaces string contents with spaces while keeping
 * exact string length and newline positions so line/column offsets match raw source.
 */
function maskCommentsAndStrings(source: string): string {
  const chars = source.split("");
  const out = new Array<string>(chars.length);
  let i = 0;

  while (i < chars.length) {
    const ch = chars[i];
    const next = chars[i + 1];

    // Single-line comment
    if (ch === "/" && next === "/") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < chars.length && chars[i] !== "\n") {
        out[i] = chars[i] === "\r" ? "\r" : " ";
        i += 1;
      }
      continue;
    }

    // Block comment
    if (ch === "/" && next === "*") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < chars.length && !(chars[i] === "*" && chars[i + 1] === "/")) {
        out[i] = chars[i] === "\n" || chars[i] === "\r" ? chars[i] : " ";
        i += 1;
      }
      if (i < chars.length) {
        out[i] = " ";
        out[i + 1] = " ";
        i += 2;
      }
      continue;
    }

    // Single/double/template strings
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out[i] = quote;
      i += 1;
      while (i < chars.length) {
        const sc = chars[i];
        if (sc === "\\" && i + 1 < chars.length) {
          out[i] = " ";
          out[i + 1] = chars[i + 1] === "\n" || chars[i + 1] === "\r" ? chars[i + 1] : " ";
          i += 2;
          continue;
        }
        if (quote === "`" && sc === "$" && chars[i + 1] === "{") {
          out[i] = "$";
          out[i + 1] = "{";
          i += 2;
          let depth = 1;
          while (i < chars.length && depth > 0) {
            const ic = chars[i];
            out[i] = ic;
            if (ic === "{") depth += 1;
            else if (ic === "}") depth -= 1;
            i += 1;
          }
          continue;
        }
        if (sc === quote) {
          out[i] = quote;
          i += 1;
          break;
        }
        out[i] = sc === "\n" || sc === "\r" ? sc : " ";
        i += 1;
      }
      continue;
    }

    out[i] = ch;
    i += 1;
  }

  return out.join("");
}

/**
 * Strips comments only, keeping string literal contents intact for import/env extraction.
 */
function maskCommentsOnly(source: string): string {
  const chars = source.split("");
  const out = new Array<string>(chars.length);
  let i = 0;

  while (i < chars.length) {
    const ch = chars[i];
    const next = chars[i + 1];

    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out[i] = ch;
      i += 1;
      while (i < chars.length) {
        out[i] = chars[i];
        if (chars[i] === "\\" && i + 1 < chars.length) {
          i += 1;
          out[i] = chars[i];
          i += 1;
          continue;
        }
        if (chars[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "/") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < chars.length && chars[i] !== "\n") {
        out[i] = chars[i] === "\r" ? "\r" : " ";
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < chars.length && !(chars[i] === "*" && chars[i + 1] === "/")) {
        out[i] = chars[i] === "\n" || chars[i] === "\r" ? chars[i] : " ";
        i += 1;
      }
      if (i < chars.length) {
        out[i] = " ";
        out[i + 1] = " ";
        i += 2;
      }
      continue;
    }

    out[i] = ch;
    i += 1;
  }

  return out.join("");
}

function indexToLineCol(source: string, index: number): { line: number; column: number } {
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < index; i += 1) {
    if (source[i] === "\n") {
      line += 1;
      lastNewline = i;
    }
  }
  return { line, column: index - lastNewline };
}

/**
 * Determines whether each character offset in a masked JS/TS source is inside
 * a function body (including expression-bodied arrow functions) vs module top-level.
 */
function buildFunctionScopeMap(codeOnly: string): Uint8Array {
  const inFnMap = new Uint8Array(codeOnly.length);
  const stack: Array<"function" | "block"> = [];
  let fnDepth = 0;

  let lastWord = "";
  let prevNonSpaceChar = "";
  let parenDepth = 0;
  let pendingParenFn = false;
  let arrowPending = false;
  let arrowExprActive = false;
  let arrowExprParenBase = 0;
  let arrowExprBraceBase = 0;
  let waitingForBlockIsFn = false;
  let methodParenDepth = -1;
  let methodCandidate = false;
  let arrowParenSkip = false;

  const isIdentChar = (c: string): boolean => /[A-Za-z0-9_$]/.test(c);

  let i = 0;
  while (i < codeOnly.length) {
    const ch = codeOnly[i];

    // Check expression-body arrow terminator
    if (
      arrowExprActive &&
      parenDepth === arrowExprParenBase &&
      stack.length === arrowExprBraceBase &&
      (ch === ";" || ch === "," || ch === ")" || ch === "]")
    ) {
      arrowExprActive = false;
      fnDepth = Math.max(0, fnDepth - 1);
    }

    inFnMap[i] = fnDepth > 0 ? 1 : 0;

    if (isIdentChar(ch)) {
      let end = i + 1;
      while (end < codeOnly.length && isIdentChar(codeOnly[end])) end += 1;
      const word = codeOnly.slice(i, end);
      for (let k = i; k < end; k += 1) {
        inFnMap[k] = fnDepth > 0 ? 1 : 0;
      }

      if (word === "function") {
        pendingParenFn = true;
        waitingForBlockIsFn = true;
        methodCandidate = false;
      } else if (CONTROL_KEYWORDS.has(word)) {
        pendingParenFn = false;
        methodCandidate = false;
        waitingForBlockIsFn = false;
      } else if (!CONTROL_KEYWORDS.has(word)) {
        lastWord = word;
        if (arrowPending && ch !== " ") {
          arrowPending = false;
          arrowExprActive = true;
          arrowExprParenBase = parenDepth;
          arrowExprBraceBase = stack.length;
          fnDepth += 1;
          for (let k = i; k < end; k += 1) inFnMap[k] = 1;
        }
      }

      prevNonSpaceChar = word[word.length - 1];
      i = end;
      continue;
    }

    if (ch === "=" && codeOnly[i + 1] === ">") {
      arrowPending = true;
      arrowParenSkip = false;
      inFnMap[i] = fnDepth > 0 ? 1 : 0;
      inFnMap[i + 1] = fnDepth > 0 ? 1 : 0;
      prevNonSpaceChar = ">";
      i += 2;
      continue;
    }

    if (ch === "(") {
      if (
        !pendingParenFn &&
        lastWord &&
        !CONTROL_KEYWORDS.has(lastWord) &&
        prevNonSpaceChar !== "=" &&
        prevNonSpaceChar !== ":" &&
        prevNonSpaceChar !== "," &&
        prevNonSpaceChar !== "(" &&
        prevNonSpaceChar !== "{" &&
        prevNonSpaceChar !== "!" &&
        prevNonSpaceChar !== "?" &&
        prevNonSpaceChar !== "&" &&
        prevNonSpaceChar !== "|"
      ) {
        // Possible method definition like `fetch(req, env) {` or `async scheduled(...) {`
        methodCandidate = true;
        methodParenDepth = parenDepth;
      }
      if (arrowPending) {
        arrowPending = false;
        arrowExprActive = true;
        arrowExprParenBase = parenDepth;
        arrowExprBraceBase = stack.length;
        fnDepth += 1;
        inFnMap[i] = 1;
      }
      parenDepth += 1;
      prevNonSpaceChar = ch;
      i += 1;
      continue;
    }

    if (ch === ")") {
      parenDepth = Math.max(0, parenDepth - 1);
      if (methodCandidate && parenDepth === methodParenDepth) {
        // Keep waiting to see if `{` or `: Type {` follows
        arrowParenSkip = true;
      }
      prevNonSpaceChar = ch;
      i += 1;
      continue;
    }

    if (ch === "{") {
      if (arrowPending || (pendingParenFn && waitingForBlockIsFn)) {
        stack.push("function");
        fnDepth += 1;
        arrowPending = false;
        pendingParenFn = false;
        waitingForBlockIsFn = false;
        methodCandidate = false;
        arrowParenSkip = false;
      } else if (methodCandidate && arrowParenSkip && (prevNonSpaceChar === ")" || prevNonSpaceChar === ">" || isIdentChar(prevNonSpaceChar) || prevNonSpaceChar === "]")) {
        // Look back briefly to make sure it's not `if (...) {` or `return foo() {`
        const lookback = codeOnly.slice(Math.max(0, i - 40), i);
        if (!/\b(?:new|return|throw|await|yield)\s/.test(lookback)) {
          stack.push("function");
          fnDepth += 1;
        } else {
          stack.push("block");
        }
        methodCandidate = false;
        arrowParenSkip = false;
      } else {
        stack.push("block");
        methodCandidate = false;
        arrowParenSkip = false;
      }
      prevNonSpaceChar = ch;
      lastWord = "";
      i += 1;
      continue;
    }

    if (ch === "}") {
      if (arrowExprActive && stack.length === arrowExprBraceBase && parenDepth === arrowExprParenBase) {
        arrowExprActive = false;
        fnDepth = Math.max(0, fnDepth - 1);
      }
      const popped = stack.pop();
      if (popped === "function") {
        fnDepth = Math.max(0, fnDepth - 1);
      }
      prevNonSpaceChar = ch;
      lastWord = "";
      methodCandidate = false;
      arrowParenSkip = false;
      i += 1;
      continue;
    }

    if (ch === ";" ) {
      pendingParenFn = false;
      waitingForBlockIsFn = false;
      methodCandidate = false;
      arrowParenSkip = false;
      lastWord = "";
      prevNonSpaceChar = ch;
      i += 1;
      continue;
    }

    if (!/\s/.test(ch)) {
      if (arrowPending && ch !== "\r" && ch !== "\n") {
        arrowPending = false;
        arrowExprActive = true;
        arrowExprParenBase = parenDepth;
        arrowExprBraceBase = stack.length;
        fnDepth += 1;
        inFnMap[i] = 1;
      }
      prevNonSpaceChar = ch;
      if (ch !== ":" && ch !== "?" && ch !== "<" && ch !== ">" && ch !== "|" && ch !== "&" && ch !== "[" && ch !== "]" && ch !== "." && ch !== ",") {
        if (!arrowParenSkip) {
          methodCandidate = false;
        }
      }
    }

    i += 1;
  }

  return inFnMap;
}

export function parsePackageSpecifier(specifier: string, file: string, line: number): PackageImport | null {
  if (specifier.startsWith("npm:") || specifier.startsWith("jsr:")) {
    const kind = specifier.startsWith("npm:") ? "npm" : "jsr";
    const body = specifier.slice(4);
    let packageName = "";
    let rest = body;

    if (body.startsWith("@")) {
      const firstSlash = body.indexOf("/");
      if (firstSlash === -1) return null;
      const afterScope = body.slice(firstSlash + 1);
      const nextSlash = afterScope.indexOf("/");
      const pkgAndVersion = nextSlash === -1 ? afterScope : afterScope.slice(0, nextSlash);
      const atIdx = pkgAndVersion.indexOf("@");
      if (atIdx === -1) {
        packageName = `${body.slice(0, firstSlash)}/${pkgAndVersion}`;
        rest = nextSlash === -1 ? "" : afterScope.slice(nextSlash);
        return enrichHeavyDependency({
          kind,
          specifier,
          packageName,
          version: null,
          subpath: rest || null,
          file,
          line,
        });
      }
      packageName = `${body.slice(0, firstSlash)}/${pkgAndVersion.slice(0, atIdx)}`;
      const version = pkgAndVersion.slice(atIdx + 1) || null;
      const subpath = nextSlash === -1 ? null : afterScope.slice(nextSlash);
      return enrichHeavyDependency({
        kind,
        specifier,
        packageName,
        version,
        subpath,
        file,
        line,
      });
    }

    const slashIdx = body.indexOf("/");
    const pkgAndVersion = slashIdx === -1 ? body : body.slice(0, slashIdx);
    const atIdx = pkgAndVersion.indexOf("@");
    if (atIdx === -1) {
      packageName = pkgAndVersion;
      return enrichHeavyDependency({
        kind,
        specifier,
        packageName,
        version: null,
        subpath: slashIdx === -1 ? null : body.slice(slashIdx),
        file,
        line,
      });
    }
    packageName = pkgAndVersion.slice(0, atIdx);
    return enrichHeavyDependency({
      kind,
      specifier,
      packageName,
      version: pkgAndVersion.slice(atIdx + 1) || null,
      subpath: slashIdx === -1 ? null : body.slice(slashIdx),
      file,
      line,
    });
  }

  if (specifier.startsWith("https://deno.land/") || specifier.startsWith("https://esm.sh/")) {
    const clean = specifier.replace(/^https?:\/\//, "");
    return {
      kind: "url",
      specifier,
      packageName: clean.split("/").slice(0, 3).join("/"),
      version: null,
      subpath: null,
      file,
      line,
    };
  }

  return null;
}

function enrichHeavyDependency(imp: PackageImport): PackageImport {
  for (const rule of HEAVY_DEPENDENCY_RULES) {
    if (rule.match.test(imp.packageName)) {
      return { ...imp, heavyReason: rule.reason };
    }
  }
  return imp;
}

function normalizeDenoCronObject(raw: string): { schedule: string; isCron: boolean } {
  const trimmed = raw.trim();
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    const expr = trimmed.slice(1, -1).trim();
    const parts = expr.split(/\s+/);
    if (parts.length === 5) {
      return { schedule: expr, isCron: true };
    }
    return { schedule: expr, isCron: false };
  }

  // Handle simple Deno.cron object syntax like { minute: { every: 5 } } or { hour: { exact: 3 }, minute: { exact: 0 } }
  const everyMin = trimmed.match(/minute\s*:\s*\{\s*every\s*:\s*(\d+)\s*\}/);
  if (everyMin && !/hour\s*:/.test(trimmed)) {
    return { schedule: `*/${everyMin[1]} * * * *`, isCron: true };
  }
  const everyHour = trimmed.match(/hour\s*:\s*\{\s*every\s*:\s*(\d+)\s*\}/);
  if (everyHour) {
    const exactMin = trimmed.match(/minute\s*:\s*\{\s*exact\s*:\s*(\d+)\s*\}/);
    return { schedule: `${exactMin ? exactMin[1] : "0"} */${everyHour[1]} * * *`, isCron: true };
  }
  const exactHour = trimmed.match(/hour\s*:\s*\{\s*exact\s*:\s*(\d+)\s*\}/);
  const exactMin = trimmed.match(/minute\s*:\s*\{\s*exact\s*:\s*(\d+)\s*\}/);
  if (exactHour) {
    return { schedule: `${exactMin ? exactMin[1] : "0"} ${exactHour[1]} * * *`, isCron: true };
  }

  return { schedule: "0 * * * *", isCron: false };
}

function pushFinding(
  findings: Finding[],
  counter: { seq: number },
  entry: {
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
): void {
  counter.seq += 1;
  findings.push({
    id: `F-${String(counter.seq).padStart(4, "0")}`,
    ...entry,
  });
}

export function scanProject(inputDir: string): ScanResult {
  const rootDir = path.resolve(inputDir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Input directory does not exist or is not a directory: ${rootDir}`);
  }

  const { files, skippedFiles } = walkProjectFiles(rootDir);
  const findings: Finding[] = [];
  const imports: PackageImport[] = [];
  const cronJobs: CronJob[] = [];
  const envVars: EnvVarUsage[] = [];
  const denoConfigs: DenoConfigSummary[] = [];
  const counter = { seq: 0 };

  let projectName = path.basename(rootDir);
  let redactedSecretsCount = 0;
  let hasKvOpen = false;
  let hasKvAtomic = false;
  let hasKvQueue = false;
  let hasKvWatch = false;
  let hasFsAccess = false;
  let hasDenoServe = false;
  let hasDeployctl = false;

  const seenImportKeys = new Set<string>();
  const addImport = (imp: PackageImport | null): void => {
    if (!imp) return;
    const key = `${imp.kind}|${imp.specifier}|${imp.file}|${imp.line}`;
    if (seenImportKeys.has(key)) return;
    seenImportKeys.add(key);
    imports.push(imp);

    if (imp.kind === "npm" || imp.kind === "jsr") {
      pushFinding(findings, counter, {
        severity: "WARN",
        category: imp.kind === "npm" ? "IMPORT_NPM" : "IMPORT_JSR",
        file: imp.file,
        line: imp.line,
        column: 1,
        snippet: imp.specifier,
        symbol: imp.packageName,
        message: `Uses Deno ${imp.kind}: specifier (${imp.specifier}).`,
        migrationHint:
          imp.kind === "npm"
            ? `Move "${imp.packageName}" into package.json dependencies and verify compatibility under Wrangler (add compatibility_flags = ["nodejs_compat"] if Node built-ins are used).`
            : `Add "${imp.packageName}" via JSR npm compatibility registry (@jsr:registry=https://npm.jsr.io in .npmrc, or \`npx jsr add ${imp.packageName}\`).`,
      });
    } else {
      pushFinding(findings, counter, {
        severity: "INFO",
        category: "IMPORT_URL",
        file: imp.file,
        line: imp.line,
        column: 1,
        snippet: imp.specifier,
        symbol: imp.packageName,
        message: `Uses remote URL import (${imp.specifier}).`,
        migrationHint: "Replace remote URL imports with pinned npm/jsr packages in package.json for deterministic Wrangler bundling.",
      });
    }

    if (imp.heavyReason) {
      pushFinding(findings, counter, {
        severity: "WARN",
        category: "HEAVY_DEP_MEMORY",
        file: imp.file,
        line: imp.line,
        column: 1,
        snippet: imp.specifier,
        symbol: imp.packageName,
        message: `Heavy dependency "${imp.packageName}" risks hitting the Cloudflare Workers 128 MB isolate memory limit.`,
        migrationHint: imp.heavyReason,
      });
    }
  };

  for (const filePath of files) {
    const rel = toPosixRelative(rootDir, filePath);
    const baseName = path.basename(filePath);
    const ext = path.extname(filePath).toLowerCase();
    const raw = fs.readFileSync(filePath, "utf8");
    const lines = raw.split(/\r?\n/);

    // 1. Secret redaction scan across file lines
    for (let idx = 0; idx < lines.length; idx += 1) {
      const check = redactSecrets(lines[idx]);
      if (check.count > 0) {
        redactedSecretsCount += check.count;
        pushFinding(findings, counter, {
          severity: "WARN",
          category: "SECRET_REDACTED",
          file: rel,
          line: idx + 1,
          column: 1,
          snippet: check.redacted.trim().slice(0, 180),
          message: `Potential hardcoded secret detected (${check.count} value(s) redacted from report).`,
          migrationHint: "Rotate this credential immediately and store it via `wrangler secret put <NAME>` (never commit plaintext tokens).",
        });
      }
    }

    // 2. deno.json / deno.jsonc
    if (CONFIG_NAMES.has(baseName)) {
      const stripped = stripJsoncComments(raw);
      try {
        const parsed = JSON.parse(stripped) as Record<string, unknown>;
        const importsObj = (parsed.imports && typeof parsed.imports === "object" ? parsed.imports : {}) as Record<
          string,
          unknown
        >;
        const tasksObj = (parsed.tasks && typeof parsed.tasks === "object" ? parsed.tasks : {}) as Record<
          string,
          unknown
        >;
        const deployObj =
          parsed.deploy && typeof parsed.deploy === "object"
            ? (parsed.deploy as Record<string, unknown>)
            : null;
        if (typeof parsed.name === "string" && parsed.name.trim()) {
          projectName = parsed.name.trim().replace(/^@[^/]+\//, "");
        }

        const cfgSummary: DenoConfigSummary = {
          file: rel,
          name: typeof parsed.name === "string" ? parsed.name : undefined,
          importsCount: Object.keys(importsObj).length,
          tasksCount: Object.keys(tasksObj).length,
          hasDeployConfig: Boolean(deployObj),
          deployProject: typeof deployObj?.project === "string" ? deployObj.project : undefined,
          deployEntrypoint: typeof deployObj?.entrypoint === "string" ? deployObj.entrypoint : undefined,
          nodeModulesDir: typeof parsed.nodeModulesDir === "string" ? parsed.nodeModulesDir : undefined,
        };
        denoConfigs.push(cfgSummary);

        if (deployObj) {
          const deployLine = Math.max(
            1,
            lines.findIndex((l) => /"deploy"\s*:\s*\{/.test(l)) + 1
          );
          pushFinding(findings, counter, {
            severity: "WARN",
            category: "DENO_CONFIG",
            file: rel,
            line: deployLine,
            column: 1,
            snippet: `"deploy": { project: ${cfgSummary.deployProject ?? "(unset)"}, entrypoint: ${cfgSummary.deployEntrypoint ?? "(unset)"} }`,
            message: "Deno Deploy configuration block found in config file (platform sunsets April 2027).",
            migrationHint: "Replace the `deploy` block with `wrangler.toml` (`name`, `main`, `compatibility_date`, bindings, and `[triggers]`).",
          });
        }

        for (const [alias, spec] of Object.entries(importsObj)) {
          if (typeof spec !== "string") continue;
          const lineNo = Math.max(
            1,
            lines.findIndex((l) => l.includes(`"${alias}"`) || l.includes(spec)) + 1
          );
          addImport(parsePackageSpecifier(spec, rel, lineNo));
        }

        for (const [taskName, cmd] of Object.entries(tasksObj)) {
          if (typeof cmd === "string" && /\bdeployctl\b/.test(cmd)) {
            hasDeployctl = true;
            const lineNo = Math.max(1, lines.findIndex((l) => l.includes(`"${taskName}"`)) + 1);
            pushFinding(findings, counter, {
              severity: "WARN",
              category: "DEPLOYCTL_WORKFLOW",
              file: rel,
              line: lineNo,
              column: 1,
              snippet: sanitizeSnippet(lines[lineNo - 1] ?? cmd).snippet,
              symbol: taskName,
              message: `Deno task "${taskName}" invokes deployctl (Deno Deploy sunsets April 2027).`,
              migrationHint: "Replace with `wrangler deploy` in package.json scripts.",
            });
          }
        }
      } catch (err) {
        denoConfigs.push({
          file: rel,
          importsCount: 0,
          tasksCount: 0,
          hasDeployConfig: false,
          parseError: err instanceof Error ? err.message : String(err),
        });
      }
      continue;
    }

    // 3. GitHub Actions workflow files
    if (ext === ".yml" || ext === ".yaml") {
      for (let idx = 0; idx < lines.length; idx += 1) {
        const lineText = lines[idx];
        if (/^\s*#/.test(lineText)) continue;
        if (/\bdeployctl\b|denoland\/deployctl|denoland\/deploy-action|\bDENO_DEPLOY_TOKEN\b/.test(lineText)) {
          hasDeployctl = true;
          const { snippet } = sanitizeSnippet(lineText);
          pushFinding(findings, counter, {
            severity: "WARN",
            category: "DEPLOYCTL_WORKFLOW",
            file: rel,
            line: idx + 1,
            column: 1,
            snippet,
            message: "GitHub Actions workflow references Deno Deploy (`deployctl` / `DENO_DEPLOY_TOKEN`).",
            migrationHint: "Replace with `cloudflare/wrangler-action@v3` using `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` GitHub Secrets.",
          });
        }
      }
      continue;
    }

    // 4. TS/JS source scanning
    if (!CODE_EXTENSIONS.has(ext)) continue;

    const commentsMasked = maskCommentsOnly(raw);
    const codeOnly = maskCommentsAndStrings(raw);
    const fnScopeMap = buildFunctionScopeMap(codeOnly);

    // 4a. Collect Deno.openKv variable aliases in this file
    const kvAliases = new Set<string>(["kv", "denoKv"]);
    const kvAliasRegex = /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s+)?Deno\.openKv\s*\(/g;
    let aliasMatch: RegExpExecArray | null;
    while ((aliasMatch = kvAliasRegex.exec(codeOnly)) !== null) {
      kvAliases.add(aliasMatch[1]);
    }
    const kvPropAliasRegex = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s+)?Deno\.openKv\s*\(/g;
    while ((aliasMatch = kvPropAliasRegex.exec(codeOnly)) !== null) {
      kvAliases.add(aliasMatch[1]);
    }
    // Also support common names `db`/`store` when this file references Deno.openKv
    const fileHasOpenKv = /\bDeno\.openKv\s*\(/.test(codeOnly);
    if (fileHasOpenKv) {
      kvAliases.add("db");
      kvAliases.add("store");
    }

    const scanRegex = (
      source: string,
      regex: RegExp,
      handler: (match: RegExpExecArray, line: number, column: number, inFn: boolean, rawLine: string) => void
    ): void => {
      regex.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = regex.exec(source)) !== null) {
        const pos = indexToLineCol(source, m.index);
        const inFn = fnScopeMap[m.index] === 1;
        handler(m, pos.line, pos.column, inFn, lines[pos.line - 1] ?? "");
      }
    };

    // Imports (npm:, jsr:, https://deno.land, https://esm.sh) from commentsMasked
    const importSpecRegex =
      /(?:\bfrom\s+|\bimport\s*(?:\(\s*)?|\bexport\s+[^;"']+\s+from\s+)["']((?:npm|jsr):[^"']+|https:\/\/(?:deno\.land|esm\.sh)\/[^"']+)["']/g;
    scanRegex(commentsMasked, importSpecRegex, (m, line) => {
      addImport(parsePackageSpecifier(m[1], rel, line));
    });

    // Deno.openKv
    scanRegex(codeOnly, /\bDeno\.openKv\s*\(/g, (_m, line, col, _inFn, rawLine) => {
      hasKvOpen = true;
      pushFinding(findings, counter, {
        severity: "BLOCKER",
        category: "DENO_KV_OPEN",
        file: rel,
        line,
        column: col,
        snippet: sanitizeSnippet(rawLine).snippet,
        symbol: "Deno.openKv",
        message: "Stateful `Deno.openKv()` relies on Deno Deploy's managed KV (shutting down April 2027).",
        migrationHint:
          "Do NOT blindly swap to Cloudflare Workers KV if you rely on strong consistency or transactions (Workers KV is eventually consistent). Migrate to Durable Objects SQLite (strong consistency + `transactionSync()`) or D1 (SQLite with `batch()`), and export existing KV entries before April 2027.",
      });
    });

    // kv.atomic()
    const escapedAliases = [...kvAliases].map((a) => a.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
    const atomicRegex = new RegExp(`(?:\\b(?:${escapedAliases})\\b|Deno\\.openKv\\([^)]*\\))\\s*\\??\\.\\s*atomic\\s*\\(`, "g");
    scanRegex(codeOnly, atomicRegex, (_m, line, col, _inFn, rawLine) => {
      hasKvAtomic = true;
      pushFinding(findings, counter, {
        severity: "BLOCKER",
        category: "DENO_KV_ATOMIC",
        file: rel,
        line,
        column: col,
        snippet: sanitizeSnippet(rawLine).snippet,
        symbol: "kv.atomic",
        message: "Critical consistency hazard: `kv.atomic()` requires strong-consistency check-and-set (CAS).",
        migrationHint:
          "Cloudflare Workers KV is eventually consistent and has NO atomic CAS — naive AI ports cause race conditions and lost ledger/balance updates. Port this block to Durable Objects SQLite (`this.ctx.storage.transactionSync(...)`) or conditional D1 `UPDATE ... WHERE versionstamp = ?` inside `db.batch()`.",
      });
    });

    // kv.enqueue() / kv.listenQueue()
    const queueRegex = new RegExp(
      `(?:\\b(?:${escapedAliases})\\b|Deno\\.openKv\\([^)]*\\))\\s*\\??\\.\\s*(enqueue|listenQueue)\\s*\\(`,
      "g"
    );
    scanRegex(codeOnly, queueRegex, (m, line, col, _inFn, rawLine) => {
      hasKvQueue = true;
      pushFinding(findings, counter, {
        severity: "BLOCKER",
        category: "DENO_KV_QUEUE",
        file: rel,
        line,
        column: col,
        snippet: sanitizeSnippet(rawLine).snippet,
        symbol: `kv.${m[1]}`,
        message: `\`kv.${m[1]}()\` relies on Deno KV built-in background queues.`,
        migrationHint:
          "Cloudflare Workers KV has no queue consumer. Replace with Cloudflare Queues (`env.QUEUE.send()` + `queue()` handler) for high-throughput jobs, or Durable Object Alarms (`this.ctx.storage.setAlarm()`) for per-entity delayed retries.",
      });
    });

    // kv.watch()
    const watchRegex = new RegExp(
      `(?:\\b(?:${escapedAliases})\\b|Deno\\.openKv\\([^)]*\\))\\s*\\??\\.\\s*watch\\s*\\(`,
      "g"
    );
    scanRegex(codeOnly, watchRegex, (_m, line, col, _inFn, rawLine) => {
      hasKvWatch = true;
      pushFinding(findings, counter, {
        severity: "WARN",
        category: "DENO_KV_WATCH",
        file: rel,
        line,
        column: col,
        snippet: sanitizeSnippet(rawLine).snippet,
        symbol: "kv.watch",
        message: "`kv.watch()` live key change streaming has no Workers KV equivalent.",
        migrationHint: "Replace with Durable Objects WebSockets (Hibernation API) broadcasting mutations after `transactionSync()` commits.",
      });
    });

    // Deno.env.get / has / toObject
    const envRegex = /\bDeno\.env\.(get|has|toObject)\s*\(\s*(?:["']([^"']+)["'])?/g;
    scanRegex(commentsMasked, envRegex, (m, line, col, inFn, rawLine) => {
      // Skip if this exact match is in a comment (commentsMasked already removed comments, now verify not in a string)
      if (codeOnly[m.index] === " ") return;
      const fnName = m[1];
      const varName = m[2] ?? (fnName === "toObject" ? "*" : "DYNAMIC_KEY");
      const scope = inFn ? "function" : "top-level";

      if (varName !== "*" && varName !== "DYNAMIC_KEY") {
        envVars.push({ name: varName, scope, file: rel, line });
      }

      if (scope === "top-level") {
        pushFinding(findings, counter, {
          severity: "BLOCKER",
          category: "DENO_ENV_TOP_LEVEL",
          file: rel,
          line,
          column: col,
          snippet: sanitizeSnippet(rawLine).snippet,
          symbol: `Deno.env.${fnName}(${varName})`,
          message: `Top-level \`Deno.env.${fnName}()\` executes during Worker module init where \`env\` bindings do NOT exist.`,
          migrationHint:
            "Workers throws or reads undefined at top-level startup. Move env access inside `fetch(req, env, ctx)` / `scheduled(controller, env, ctx)` / Durable Object constructor and bind secrets via `wrangler secret put`.",
        });
      } else {
        pushFinding(findings, counter, {
          severity: "WARN",
          category: "DENO_ENV_RUNTIME",
          file: rel,
          line,
          column: col,
          snippet: sanitizeSnippet(rawLine).snippet,
          symbol: `Deno.env.${fnName}(${varName})`,
          message: `Runtime \`Deno.env.${fnName}()\` must be refactored to read from Worker \`env\` binding.`,
          migrationHint: `Replace with \`env.${varName !== "*" && varName !== "DYNAMIC_KEY" ? varName : "<BINDING>"}\` passed into your handler.`,
        });
      }
    });

    // Deno.cron(name, schedule, handler)
    const cronRegex =
      /\bDeno\.cron\s*\(\s*["'`]([^"'`]+)["'`]\s*,\s*(["'`][^"'`]+["'`]|\{[^}]*(?:\{[^}]*\}[^}]*)*\})/g;
    scanRegex(commentsMasked, cronRegex, (m, line, col, _inFn, rawLine) => {
      if (codeOnly[m.index] === " ") return;
      const jobName = m[1].trim();
      const rawSchedule = m[2].trim();
      const normalized = normalizeDenoCronObject(rawSchedule);
      cronJobs.push({
        name: jobName,
        schedule: normalized.schedule,
        rawSchedule,
        isCronExpression: normalized.isCron,
        file: rel,
        line,
      });

      pushFinding(findings, counter, {
        severity: "WARN",
        category: "DENO_CRON",
        file: rel,
        line,
        column: col,
        snippet: sanitizeSnippet(rawLine).snippet,
        symbol: jobName,
        message: `\`Deno.cron("${jobName}")\` must be moved to Cloudflare Cron Triggers in \`wrangler.toml\`.`,
        migrationHint: normalized.isCron
          ? `Add "${normalized.schedule}" under \`[triggers] crons = [...]\` and dispatch inside \`export default { async scheduled(controller, env, ctx) }\`.`
          : `Convert Deno object schedule (${rawSchedule}) into a 5-field UTC cron expression inside \`[triggers] crons = [...]\` and handle it in \`scheduled()\`.`,
      });
    });

    // Deno.serve
    scanRegex(codeOnly, /\bDeno\.serve\s*\(/g, (_m, line, col, _inFn, rawLine) => {
      hasDenoServe = true;
      pushFinding(findings, counter, {
        severity: "WARN",
        category: "DENO_SERVE",
        file: rel,
        line,
        column: col,
        snippet: sanitizeSnippet(rawLine).snippet,
        symbol: "Deno.serve",
        message: "`Deno.serve()` listener is replaced by an ES module `fetch()` export in Cloudflare Workers.",
        migrationHint: "Replace `Deno.serve(handler)` with `export default { async fetch(request, env, ctx) { return handler(request, env, ctx); } }`.",
      });
    });

    // Deno filesystem read/write
    scanRegex(
      codeOnly,
      /\bDeno\.(readTextFile|writeTextFile|readTextFileSync|writeTextFileSync|readFile|writeFile)\s*\(/g,
      (m, line, col, _inFn, rawLine) => {
        hasFsAccess = true;
        const isWrite = /write/i.test(m[1]);
        pushFinding(findings, counter, {
          severity: isWrite ? "BLOCKER" : "WARN",
          category: "DENO_FS",
          file: rel,
          line,
          column: col,
          snippet: sanitizeSnippet(rawLine).snippet,
          symbol: `Deno.${m[1]}`,
          message: `\`Deno.${m[1]}()\` relies on local POSIX filesystem access (not persistent in Cloudflare Workers).`,
          migrationHint: isWrite
            ? "Store runtime-written files in Cloudflare R2 (`env.BUCKET.put()`), D1, or Durable Objects SQLite."
            : "Bundle static assets via Wrangler `[assets]` / static ES imports, or read dynamic files from Cloudflare R2 (`env.BUCKET.get()`).",
        });
      }
    );
  }

  const heavyDependencies = imports.filter((imp) => Boolean(imp.heavyReason));

  return {
    rootDir,
    projectName,
    scannedFiles: files.length,
    skippedFiles,
    denoConfigs,
    findings,
    imports,
    cronJobs,
    envVars,
    redactedSecretsCount,
    hasKvOpen,
    hasKvAtomic,
    hasKvQueue,
    hasKvWatch,
    hasFsAccess,
    hasDenoServe,
    hasDeployctl,
    heavyDependencies,
  };
}
