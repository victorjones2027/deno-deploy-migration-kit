import { Hono } from "hono";
import { z } from "npm:zod@^3.23.8";
import { encodeBase64 } from "jsr:@std/encoding@^1.0.5/base64";

// BLOCKER: Top-level Deno.env.get() crashes or yields undefined on Worker init
const BOOTSTRAP_API_KEY = Deno.env.get("STRIPE_SECRET_KEY") ?? "";

const app = new Hono();
const kv = await Deno.openKv();

// BLOCKER: Strong-consistency CAS transaction (breaks on eventually consistent Workers KV)
app.post("/credit", async (c) => {
  const schema = z.object({ userId: z.string(), delta: z.number().int() });
  const body = schema.parse(await c.req.json());
  const key = ["balance", body.userId];
  const current = await kv.get<number>(key);
  const res = await kv
    .atomic()
    .check(current)
    .set(key, (current.value ?? 0) + body.delta)
    .commit();
  if (!res.ok) return c.json({ error: "conflict" }, 409);

  // WARN: Inside-handler Deno.env.get() must use Worker `env` binding
  const webhookUrl = Deno.env.get("AUDIT_WEBHOOK_URL");
  const digest = encodeBase64(new TextEncoder().encode(`${body.userId}:${body.delta}`));

  // BLOCKER: Built-in Deno KV Queue
  await kv.enqueue({ type: "ledger_audit", digest, webhookUrl });
  return c.json({ ok: true, digest });
});

// BLOCKER: Deno KV queue listener
kv.listenQueue(async (msg) => {
  console.log("queue msg", msg);
  await Deno.writeTextFile("./last-audit.json", JSON.stringify(msg));
});

// WARN: Deno.cron -> wrangler.toml [triggers] crons
Deno.cron("hourly-reconcile", "15 * * * *", async () => {
  const mode = Deno.env.get("RECONCILE_MODE") ?? "full";
  console.log("reconcile", mode, BOOTSTRAP_API_KEY.length);
});

// WARN: Deno.cron object schedule
Deno.cron("quick-ping", { minute: { every: 5 } }, () => {
  console.log("ping");
});

Deno.serve(app.fetch);
