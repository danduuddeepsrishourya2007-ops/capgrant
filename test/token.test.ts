import assert from "node:assert/strict";
import {
  createIdentity,
  mintToken,
  attenuate,
  verifyToken,
  MemoryLedger,
} from "../src/index.js";

let passed = 0;
function test(name: string, fn: () => void) {
  try {
    fn();
    passed++;
    console.log(`  ok - ${name}`);
  } catch (err) {
    console.error(`  FAIL - ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

const parent = createIdentity();
const child = createIdentity();
const stranger = createIdentity();

test("a valid token grants its declared scope", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search" }],
    expiresAt: Date.now() + 60_000,
  });
  const r = verifyToken(t, { tool: "search" });
  assert.equal(r.ok, true);
});

test("a token rejects a tool it never granted", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search" }],
    expiresAt: Date.now() + 60_000,
  });
  const r = verifyToken(t, { tool: "delete_everything" });
  assert.equal(r.ok, false);
});

test("an expired token is rejected", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search" }],
    expiresAt: Date.now() - 1,
  });
  const r = verifyToken(t, { tool: "search" });
  assert.equal(r.ok, false);
  assert.match(r.reason ?? "", /expired/);
});

test("attenuation cannot widen scope beyond the parent", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search", maxCalls: 2 }],
    expiresAt: Date.now() + 60_000,
  });
  assert.throws(() =>
    attenuate(child, t, {
      subject: stranger.publicKeyPem,
      scopes: [{ tool: "search", maxCalls: 5 }],
      expiresAt: Date.now() + 60_000,
    })
  );
});

test("attenuation cannot grant a tool absent from the parent", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search" }],
    expiresAt: Date.now() + 60_000,
  });
  assert.throws(() =>
    attenuate(child, t, {
      subject: stranger.publicKeyPem,
      scopes: [{ tool: "send_email" }],
      expiresAt: Date.now() + 60_000,
    })
  );
});

test("attenuation cannot extend expiry beyond the parent", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search" }],
    expiresAt: Date.now() + 60_000,
  });
  assert.throws(() =>
    attenuate(child, t, {
      subject: stranger.publicKeyPem,
      scopes: [{ tool: "search" }],
      expiresAt: Date.now() + 120_000,
    })
  );
});

test("a valid narrowing attenuation is accepted and verifies", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search", maxCalls: 5 }],
    expiresAt: Date.now() + 60_000,
  });
  const narrower = attenuate(child, t, {
    subject: stranger.publicKeyPem,
    scopes: [{ tool: "search", maxCalls: 2 }],
    expiresAt: Date.now() + 30_000,
  });
  const r = verifyToken(narrower, { tool: "search" });
  assert.equal(r.ok, true);
  assert.equal(r.chainDepth, 2);
});

test("chain-of-custody: a token forged by someone who never held the parent is rejected", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search" }],
    expiresAt: Date.now() + 60_000,
  });
  // stranger was never the subject of `t`, but forges a child token as if they were.
  const forged = attenuate(stranger, t, {
    subject: stranger.publicKeyPem,
    scopes: [{ tool: "search" }],
    expiresAt: Date.now() + 30_000,
  });
  const r = verifyToken(forged, { tool: "search" });
  assert.equal(r.ok, false);
  assert.match(r.reason ?? "", /chain-of-custody/);
});

test("tampering with payload after signing invalidates the token", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search" }],
    expiresAt: Date.now() + 60_000,
  });
  t.payload.scopes.push({ tool: "delete_everything" });
  const r = verifyToken(t, { tool: "delete_everything" });
  assert.equal(r.ok, false);
  assert.match(r.reason ?? "", /invalid signature/);
});

test("budget.maxCalls is enforced via the ledger", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search" }],
    budget: { maxCalls: 1 },
    expiresAt: Date.now() + 60_000,
  });
  const ledger = new MemoryLedger();
  const first = verifyToken(t, { tool: "search" }, ledger);
  assert.equal(first.ok, true);
  ledger.record(t.payload.tokenId, "search", 0);
  const second = verifyToken(t, { tool: "search" }, ledger);
  assert.equal(second.ok, false);
});

test("param constraints restrict allowed values", () => {
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "send_email", allowedParams: { to: ["ok@example.com"] } }],
    expiresAt: Date.now() + 60_000,
  });
  const good = verifyToken(t, { tool: "send_email", params: { to: "ok@example.com" } });
  const bad = verifyToken(t, { tool: "send_email", params: { to: "bad@example.com" } });
  assert.equal(good.ok, true);
  assert.equal(bad.ok, false);
});

test("a token with an explicit undefined-valued key still verifies after a JSON round-trip", () => {
  // Regression test: budget objects sometimes get built with an explicit
  // `undefined` for an unset field (e.g. { maxUsd: 0.5, maxCalls: undefined }).
  // JSON.stringify silently drops such keys on serialization, so the
  // canonical form used for signing must drop them too, or a token signed
  // in-memory won't verify after being written to and read back from disk.
  const t = mintToken(parent, {
    subject: child.publicKeyPem,
    scopes: [{ tool: "search" }],
    budget: { maxUsd: 0.5, maxCalls: undefined },
    expiresAt: Date.now() + 60_000,
  });
  const roundTripped = JSON.parse(JSON.stringify(t));
  const r = verifyToken(roundTripped, { tool: "search" });
  assert.equal(r.ok, true);
});

console.log(`\n${passed} test(s) passed.`);
