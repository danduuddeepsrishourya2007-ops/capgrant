import { canonicalize, verifyBytes } from "./identity.js";
import type { ActionRequest, SignedToken, VerifyResult } from "./types.js";
import type { Ledger } from "./ledger.js";

/**
 * Verifies a token chain against a requested action. Checks, in order:
 *   1. Every signature in the chain is valid.
 *   2. Chain of custody: each link's issuer is the previous link's subject
 *      (i.e. only the entity a token was issued to can attenuate it further).
 *   3. Nothing in the chain has expired.
 *   4. The requested tool is within scope at every level of the chain.
 *   5. Param constraints (if any) are satisfied at every level.
 *   6. Budget, via the supplied ledger (call-count and $ caps), checked at
 *      the leaf token -- attenuate() already guarantees leaf budget/scope is
 *      a subset of every ancestor's, so checking the leaf is sufficient.
 *
 * No network call, no central authority -- this all runs offline against
 * the token bytes the caller was handed.
 */
export function verifyToken(
  token: SignedToken,
  action: ActionRequest,
  ledger?: Ledger
): VerifyResult {
  const now = Date.now();
  let depth = 0;
  let current: SignedToken | undefined = token;

  while (current) {
    depth++;
    const payload = current.payload;
    const signature = current.signature;
    const parentTok: SignedToken | undefined = current.parent;

    const sigOk = verifyBytes(
      canonicalize(payload),
      signature,
      payload.issuerPublicKey
    );
    if (!sigOk) {
      return { ok: false, reason: `invalid signature at depth ${depth}` };
    }

    // Chain of custody: this token's issuer must be the entity the parent
    // token was issued TO. Only the holder of a token may attenuate it.
    if (parentTok && payload.issuerPublicKey !== parentTok.payload.subject) {
      return {
        ok: false,
        reason: `chain-of-custody broken at depth ${depth}: issuer is not the parent token's subject`,
      };
    }

    if (payload.expiresAt < now) {
      return { ok: false, reason: `token expired at depth ${depth}` };
    }

    if (parentTok && payload.parentTokenId !== parentTok.payload.tokenId) {
      return {
        ok: false,
        reason: `parentTokenId mismatch at depth ${depth}`,
      };
    }

    const scope = payload.scopes.find((s) => s.tool === action.tool);
    if (!scope) {
      return {
        ok: false,
        reason: `tool "${action.tool}" not permitted at depth ${depth}`,
      };
    }

    if (scope.allowedParams && action.params) {
      for (const [key, allowed] of Object.entries(scope.allowedParams)) {
        const actual = action.params[key];
        const allowedSet = new Set(allowed.map((v) => JSON.stringify(v)));
        if (!allowedSet.has(JSON.stringify(actual))) {
          return {
            ok: false,
            reason: `param "${key}"=${JSON.stringify(actual)} not permitted at depth ${depth}`,
          };
        }
      }
    }

    current = parentTok;
  }

  if (ledger) {
    const usage = ledger.getUsage(token.payload.tokenId);
    const budget = token.payload.budget;
    if (budget?.maxCalls !== undefined && usage.calls >= budget.maxCalls) {
      return { ok: false, reason: "budget.maxCalls exhausted", chainDepth: depth };
    }
    if (
      budget?.maxUsd !== undefined &&
      usage.usd + (action.costUsd ?? 0) > budget.maxUsd
    ) {
      return { ok: false, reason: "budget.maxUsd exhausted", chainDepth: depth };
    }
    const scope = token.payload.scopes.find((s) => s.tool === action.tool);
    if (scope?.maxCalls !== undefined) {
      const perTool = usage.perTool[action.tool] ?? 0;
      if (perTool >= scope.maxCalls) {
        return {
          ok: false,
          reason: `scope maxCalls exhausted for "${action.tool}"`,
          chainDepth: depth,
        };
      }
    }
  }

  return { ok: true, chainDepth: depth };
}
