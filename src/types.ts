/**
 * A single permission: which tool/action this token allows, and an optional
 * cap on how many times it can be invoked and what parameters it accepts.
 *
 * v0 param matching is deliberately simple (exact-match allowlist per key).
 * It's not a general policy language -- it's enough to stop a subagent from
 * calling a tool it wasn't given, or calling an allowed tool with a
 * disallowed argument (e.g. send_email limited to one recipient domain).
 */
export interface Scope {
  tool: string;
  maxCalls?: number;
  allowedParams?: Record<string, unknown[]>;
}

export interface Budget {
  maxUsd?: number;
  maxCalls?: number;
}

/**
 * What the issuer is granting. This is the human-authored (or parent-agent
 * authored) intent before it gets wrapped in a signed, chainable token.
 */
export interface Grant {
  subject: string; // identifier (e.g. public key or agent id) of who this is issued to
  scopes: Scope[];
  budget?: Budget;
  expiresAt: number; // epoch ms
  purpose?: string; // human-readable, shows up in audit trail
}

export interface TokenPayload extends Grant {
  tokenId: string;
  issuerPublicKey: string;
  parentTokenId?: string;
  issuedAt: number;
}

export interface SignedToken {
  payload: TokenPayload;
  signature: string; // base64, over canonicalized payload
  parent?: SignedToken; // full chain embedded so verification needs no network call
}

export interface Identity {
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface VerifyResult {
  ok: boolean;
  reason?: string;
  chainDepth?: number;
}

export interface ActionRequest {
  tool: string;
  params?: Record<string, unknown>;
  costUsd?: number;
}
