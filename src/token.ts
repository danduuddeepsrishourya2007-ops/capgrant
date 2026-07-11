import { randomUUID } from "node:crypto";
import { canonicalize, signBytes } from "./identity.js";
import type { Grant, Identity, Scope, SignedToken, TokenPayload } from "./types.js";

/**
 * Mints a root token: an issuer with no parent grants a subject some scopes.
 * This is what a top-level agent calls when it first spawns a subagent.
 */
export function mintToken(issuer: Identity, grant: Grant): SignedToken {
  const payload: TokenPayload = {
    ...grant,
    tokenId: randomUUID(),
    issuerPublicKey: issuer.publicKeyPem,
    issuedAt: Date.now(),
  };
  const signature = signBytes(canonicalize(payload), issuer.privateKeyPem);
  return { payload, signature };
}

/**
 * Attenuates an existing token: the current holder (whose identity must
 * match `parent.payload.subject`) mints a *narrower* token for a further
 * subagent it is spawning. Throws if the requested grant tries to widen
 * scope, budget, or expiry beyond what the parent allows -- that's the
 * core safety property: delegation can only shrink authority, never grow it.
 */
export function attenuate(
  holder: Identity,
  parent: SignedToken,
  narrowerGrant: Grant
): SignedToken {
  assertIsNarrowing(parent.payload, narrowerGrant);

  const payload: TokenPayload = {
    ...narrowerGrant,
    tokenId: randomUUID(),
    issuerPublicKey: holder.publicKeyPem,
    parentTokenId: parent.payload.tokenId,
    issuedAt: Date.now(),
  };
  const signature = signBytes(canonicalize(payload), holder.privateKeyPem);
  return { payload, signature, parent };
}

function assertIsNarrowing(parent: TokenPayload, child: Grant): void {
  if (child.expiresAt > parent.expiresAt) {
    throw new Error(
      `attenuate: child expiresAt (${child.expiresAt}) exceeds parent's (${parent.expiresAt})`
    );
  }

  if (child.budget) {
    if (
      child.budget.maxUsd !== undefined &&
      (parent.budget?.maxUsd === undefined ||
        child.budget.maxUsd > parent.budget.maxUsd)
    ) {
      throw new Error("attenuate: child budget.maxUsd exceeds parent's");
    }
    if (
      child.budget.maxCalls !== undefined &&
      (parent.budget?.maxCalls === undefined ||
        child.budget.maxCalls > parent.budget.maxCalls)
    ) {
      throw new Error("attenuate: child budget.maxCalls exceeds parent's");
    }
  }

  for (const childScope of child.scopes) {
    const parentScope = parent.scopes.find((s) => s.tool === childScope.tool);
    if (!parentScope) {
      throw new Error(
        `attenuate: child grants tool "${childScope.tool}" not present in parent scopes`
      );
    }
    if (
      childScope.maxCalls !== undefined &&
      (parentScope.maxCalls === undefined ||
        childScope.maxCalls > parentScope.maxCalls)
    ) {
      throw new Error(
        `attenuate: child maxCalls for "${childScope.tool}" exceeds parent's`
      );
    }
    assertParamsAreSubset(childScope, parentScope);
  }
}

function assertParamsAreSubset(child: Scope, parent: Scope): void {
  if (!child.allowedParams) return;
  // If the parent didn't constrain a param at all, the child is free to
  // constrain it (that's narrowing). If the parent DID constrain it, the
  // child's allowed values must be a subset of the parent's.
  for (const [key, childValues] of Object.entries(child.allowedParams)) {
    const parentValues = parent.allowedParams?.[key];
    if (!parentValues) continue;
    const parentSet = new Set(parentValues.map((v) => JSON.stringify(v)));
    for (const v of childValues) {
      if (!parentSet.has(JSON.stringify(v))) {
        throw new Error(
          `attenuate: child allowedParams["${key}"] contains value not permitted by parent`
        );
      }
    }
  }
}

/** Serialize a full token chain to a single portable string (base64url JSON). */
export function serializeToken(token: SignedToken): string {
  return Buffer.from(JSON.stringify(token), "utf8").toString("base64url");
}

export function deserializeToken(str: string): SignedToken {
  return JSON.parse(Buffer.from(str, "base64url").toString("utf8"));
}
