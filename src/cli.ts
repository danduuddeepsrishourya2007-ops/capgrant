#!/usr/bin/env node
import { parseArgs } from "node:util";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import {
  createIdentity,
  fingerprint,
  mintToken,
  attenuate,
  serializeToken,
  deserializeToken,
  verifyToken,
  FileLedger,
} from "./index.js";
import type { Grant, Scope, Budget, Identity, SignedToken } from "./types.js";

const [, , command, ...rest] = process.argv;

function parseDuration(input: string): number {
  const m = /^(\d+)(ms|s|m|h|d)$/.exec(input.trim());
  if (!m) {
    throw new Error(`Invalid duration "${input}". Use e.g. 30s, 10m, 2h, 1d.`);
  }
  const n = Number(m[1]);
  const unit = m[2] as "ms" | "s" | "m" | "h" | "d";
  const mult = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[unit];
  return n * mult;
}

function parseScopes(scopeArgs: string[]): Scope[] {
  return scopeArgs.map((s) => {
    const [tool, maxCallsStr] = s.split(":");
    const scope: Scope = { tool };
    if (maxCallsStr) scope.maxCalls = Number(maxCallsStr);
    return scope;
  });
}

function parseBudget(usd?: string, calls?: string): Budget | undefined {
  if (!usd && !calls) return undefined;
  const budget: Budget = {};
  if (usd) budget.maxUsd = Number(usd);
  if (calls) budget.maxCalls = Number(calls);
  return budget;
}

function loadIdentity(path: string): Identity {
  const raw = JSON.parse(readFileSync(path, "utf8"));
  if (!raw.publicKeyPem || !raw.privateKeyPem) {
    throw new Error(
      `${path} does not look like an identity file (need publicKeyPem + privateKeyPem)`
    );
  }
  return raw;
}

function loadPublicKey(input: string): string {
  if (existsSync(input)) {
    const raw = JSON.parse(readFileSync(input, "utf8"));
    if (raw.publicKeyPem) return raw.publicKeyPem;
    throw new Error(`${input} does not contain a publicKeyPem field`);
  }
  if (input.includes("BEGIN PUBLIC KEY")) return input;
  throw new Error(
    `Could not resolve a public key from "${input}" -- pass an identity file path or a PEM string`
  );
}

function loadToken(path: string): SignedToken {
  const wire = readFileSync(path, "utf8").trim();
  return deserializeToken(wire);
}

function saveOut(outPath: string | undefined, content: string, label: string): void {
  if (outPath) {
    writeFileSync(outPath, content);
    console.log(`${label} written to ${outPath}`);
  } else {
    console.log(content);
  }
}

function usage(): never {
  console.log(`capgrant -- scoped delegation tokens for AI agents

Commands:
  identity create [--out <file>]
      Generate a new Ed25519 identity.

  mint --issuer <identity-file> --subject <identity-file|pem>
       --scope <tool[:maxCalls]> [--scope ...]
       [--budget-usd <n>] [--budget-calls <n>]
       --expires-in <duration>   (e.g. 10m, 1h, 2d)
       [--purpose <text>] [--out <file>]
      Mint a root token.

  attenuate --holder <identity-file> --parent <token-file>
            --subject <identity-file|pem>
            --scope <tool[:maxCalls]> [--scope ...]
            [--budget-usd <n>] [--budget-calls <n>]
            --expires-in <duration>
            [--purpose <text>] [--out <file>]
      Narrow an existing token for a further subagent.
      Throws if you try to widen anything beyond the parent's grant.

  verify --token <token-file> --tool <name>
         [--cost <usd>] [--param key=value ...] [--ledger <file>] [--no-ledger]
      Check whether an action is permitted. Exits 0 if allowed, 1 if not.

  inspect --token <token-file>
      Pretty-print a token chain. No private key needed.
`);
  process.exit(1);
}

function main(): void {
  if (!command) usage();

  if (command === "identity" && rest[0] === "create") {
    const { values } = parseArgs({
      args: rest.slice(1),
      options: { out: { type: "string" } },
    });
    const id = createIdentity();
    console.error(`Identity created. Fingerprint: ${fingerprint(id.publicKeyPem)}`);
    saveOut(values.out, JSON.stringify(id, null, 2), "Identity");
    return;
  }

  if (command === "mint") {
    const { values } = parseArgs({
      args: rest,
      options: {
        issuer: { type: "string" },
        subject: { type: "string" },
        scope: { type: "string", multiple: true },
        "budget-usd": { type: "string" },
        "budget-calls": { type: "string" },
        "expires-in": { type: "string" },
        purpose: { type: "string" },
        out: { type: "string" },
      },
    });
    if (!values.issuer || !values.subject || !values.scope || !values["expires-in"]) {
      console.error("mint requires --issuer, --subject, --scope, --expires-in");
      usage();
    }
    const issuer = loadIdentity(values.issuer);
    const subject = loadPublicKey(values.subject);
    const grant: Grant = {
      subject,
      scopes: parseScopes(values.scope),
      budget: parseBudget(values["budget-usd"], values["budget-calls"]),
      expiresAt: Date.now() + parseDuration(values["expires-in"]),
      purpose: values.purpose,
    };
    const token = mintToken(issuer, grant);
    console.error(`Minted token ${token.payload.tokenId}`);
    saveOut(values.out, serializeToken(token), "Token");
    return;
  }

  if (command === "attenuate") {
    const { values } = parseArgs({
      args: rest,
      options: {
        holder: { type: "string" },
        parent: { type: "string" },
        subject: { type: "string" },
        scope: { type: "string", multiple: true },
        "budget-usd": { type: "string" },
        "budget-calls": { type: "string" },
        "expires-in": { type: "string" },
        purpose: { type: "string" },
        out: { type: "string" },
      },
    });
    if (
      !values.holder ||
      !values.parent ||
      !values.subject ||
      !values.scope ||
      !values["expires-in"]
    ) {
      console.error("attenuate requires --holder, --parent, --subject, --scope, --expires-in");
      usage();
    }
    const holder = loadIdentity(values.holder);
    const parentToken = loadToken(values.parent);
    const subject = loadPublicKey(values.subject);
    const grant: Grant = {
      subject,
      scopes: parseScopes(values.scope),
      budget: parseBudget(values["budget-usd"], values["budget-calls"]),
      expiresAt: Date.now() + parseDuration(values["expires-in"]),
      purpose: values.purpose,
    };
    try {
      const token = attenuate(holder, parentToken, grant);
      console.error(`Attenuated token ${token.payload.tokenId}`);
      saveOut(values.out, serializeToken(token), "Token");
    } catch (err) {
      console.error(`Rejected: ${(err as Error).message}`);
      process.exit(1);
    }
    return;
  }

  if (command === "verify") {
    const { values } = parseArgs({
      args: rest,
      options: {
        token: { type: "string" },
        tool: { type: "string" },
        cost: { type: "string" },
        param: { type: "string", multiple: true },
        ledger: { type: "string" },
        "no-ledger": { type: "boolean" },
      },
    });
    if (!values.token || !values.tool) {
      console.error("verify requires --token and --tool");
      usage();
    }
    const token = loadToken(values.token);
    const params: Record<string, string> = {};
    for (const p of values.param ?? []) {
      const idx = p.indexOf("=");
      if (idx === -1) throw new Error(`--param must be key=value, got "${p}"`);
      params[p.slice(0, idx)] = p.slice(idx + 1);
    }
    const ledger = values["no-ledger"]
      ? undefined
      : new FileLedger(values.ledger ?? ".capgrant-ledger.json");
    const cost = values.cost ? Number(values.cost) : undefined;
    const result = verifyToken(
      token,
      {
        tool: values.tool,
        params: Object.keys(params).length ? params : undefined,
        costUsd: cost,
      },
      ledger
    );
    console.log(JSON.stringify(result, null, 2));
    if (result.ok && ledger) {
      ledger.record(token.payload.tokenId, values.tool, cost ?? 0);
    }
    process.exit(result.ok ? 0 : 1);
  }

  if (command === "inspect") {
    const { values } = parseArgs({
      args: rest,
      options: { token: { type: "string" } },
    });
    if (!values.token) {
      console.error("inspect requires --token");
      usage();
    }
    const leaf = loadToken(values.token);
    const chain: SignedToken[] = [];
    let current: SignedToken | undefined = leaf;
    while (current) {
      chain.unshift(current);
      current = current.parent;
    }
    let depth = 0;
    for (const t of chain) {
      depth++;
      const p = t.payload;
      console.log(`Level ${depth} -- token ${p.tokenId}`);
      console.log(`  issuer:   ${fingerprint(p.issuerPublicKey)}`);
      console.log(`  subject:  ${fingerprint(p.subject)}`);
      console.log(
        `  scopes:   ${p.scopes
          .map((s) => `${s.tool}${s.maxCalls ? ` (max ${s.maxCalls})` : ""}`)
          .join(", ")}`
      );
      if (p.budget) console.log(`  budget:   ${JSON.stringify(p.budget)}`);
      console.log(`  expires:  ${new Date(p.expiresAt).toISOString()}`);
      if (p.purpose) console.log(`  purpose:  ${p.purpose}`);
      console.log("");
    }
    return;
  }

  usage();
}

try {
  main();
} catch (err) {
  console.error((err as Error).message ?? err);
  process.exit(1);
}
