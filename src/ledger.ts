import { readFileSync, writeFileSync, existsSync } from "node:fs";

export interface Usage {
  calls: number;
  usd: number;
  perTool: Record<string, number>;
}

export interface Ledger {
  getUsage(tokenId: string): Usage;
  record(tokenId: string, tool: string, costUsd: number): void;
}

function emptyUsage(): Usage {
  return { calls: 0, usd: 0, perTool: {} };
}

/**
 * In-memory ledger. Fine for a single process. If your subagent runs as a
 * long-lived server, this survives for its lifetime; if it's a short-lived
 * script, use FileLedger below so budget state survives restarts.
 */
export class MemoryLedger implements Ledger {
  private usage = new Map<string, Usage>();

  getUsage(tokenId: string): Usage {
    return this.usage.get(tokenId) ?? emptyUsage();
  }

  record(tokenId: string, tool: string, costUsd: number): void {
    const u = this.usage.get(tokenId) ?? emptyUsage();
    u.calls += 1;
    u.usd += costUsd;
    u.perTool[tool] = (u.perTool[tool] ?? 0) + 1;
    this.usage.set(tokenId, u);
  }
}

/**
 * File-backed ledger for the common real case: a subagent is a short-lived
 * CLI process that gets invoked repeatedly (e.g. once per tool call) and
 * needs its budget state to persist between invocations without a database.
 */
export class FileLedger implements Ledger {
  constructor(private path: string) {}

  private readAll(): Record<string, Usage> {
    if (!existsSync(this.path)) return {};
    return JSON.parse(readFileSync(this.path, "utf8"));
  }

  private writeAll(data: Record<string, Usage>): void {
    writeFileSync(this.path, JSON.stringify(data, null, 2));
  }

  getUsage(tokenId: string): Usage {
    return this.readAll()[tokenId] ?? emptyUsage();
  }

  record(tokenId: string, tool: string, costUsd: number): void {
    const all = this.readAll();
    const u = all[tokenId] ?? emptyUsage();
    u.calls += 1;
    u.usd += costUsd;
    u.perTool[tool] = (u.perTool[tool] ?? 0) + 1;
    all[tokenId] = u;
    this.writeAll(all);
  }
}
