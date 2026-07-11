import {
  createIdentity,
  fingerprint,
  mintToken,
  attenuate,
  serializeToken,
  deserializeToken,
  verifyToken,
  MemoryLedger,
} from "../src/index.js";

function section(title: string) {
  console.log(`\n--- ${title} ---`);
}

// Three separate identities: a parent agent, a subagent it spawns, and a
// grandchild subagent the subagent spawns in turn. In a real system each
// of these would be a different process, container, or even different
// machine -- they only ever share the token bytes, never a private key.
const parent = createIdentity();
const subagent = createIdentity();
const grandchild = createIdentity();

console.log("Parent agent:     ", fingerprint(parent.publicKeyPem));
console.log("Subagent:         ", fingerprint(subagent.publicKeyPem));
console.log("Grandchild agent: ", fingerprint(grandchild.publicKeyPem));

section("1. Parent spawns a subagent, mints a scoped token");

const rootToken = mintToken(parent, {
  subject: subagent.publicKeyPem,
  scopes: [
    { tool: "web_search", maxCalls: 5 },
    { tool: "send_email", allowedParams: { to: ["ops@skillcredit.app"] } },
  ],
  budget: { maxUsd: 0.5, maxCalls: 5 },
  expiresAt: Date.now() + 10 * 60 * 1000, // 10 minutes
  purpose: "research task: find competitor pricing pages",
});

console.log("Minted token", rootToken.payload.tokenId, "for subagent.");
console.log(
  "Serialized (this is what actually gets handed to the subagent process):"
);
const wire = serializeToken(rootToken);
console.log(wire.slice(0, 80) + "...");

const ledger = new MemoryLedger();

section("2. Subagent uses the token for an allowed action");

const received = deserializeToken(wire);
const result1 = verifyToken(received, { tool: "web_search" }, ledger);
console.log("web_search call:", result1);
if (result1.ok) ledger.record(received.payload.tokenId, "web_search", 0.05);

section("3. Subagent tries a tool it was never granted");

const result2 = verifyToken(received, { tool: "delete_database" }, ledger);
console.log("delete_database call:", result2);

section("4. Subagent tries send_email to a disallowed recipient");

const result3 = verifyToken(
  received,
  { tool: "send_email", params: { to: "attacker@evil.example" } },
  ledger
);
console.log("send_email to attacker@evil.example:", result3);

const result4 = verifyToken(
  received,
  { tool: "send_email", params: { to: "ops@skillcredit.app" } },
  ledger
);
console.log("send_email to ops@skillcredit.app:", result4);

section("5. Subagent spawns its own grandchild, narrowing the grant");

const childToken = attenuate(subagent, received, {
  subject: grandchild.publicKeyPem,
  scopes: [{ tool: "web_search", maxCalls: 2 }], // narrower than parent's 5
  budget: { maxUsd: 0.1, maxCalls: 2 }, // narrower than parent's $0.50/5
  expiresAt: Date.now() + 5 * 60 * 1000, // narrower expiry too
  purpose: "sub-task: check one specific competitor's page",
});
console.log("Attenuated token minted for grandchild:", childToken.payload.tokenId);

const grandchildResult = verifyToken(
  childToken,
  { tool: "web_search" },
  ledger
);
console.log("Grandchild web_search call:", grandchildResult);

section("6. Grandchild tries to widen its own authority (should fail)");

try {
  attenuate(grandchild, childToken, {
    subject: "someone-else",
    scopes: [{ tool: "web_search", maxCalls: 999 }], // trying to grant itself more
    budget: { maxUsd: 100 },
    expiresAt: Date.now() + 60 * 60 * 1000,
  });
  console.log("ERROR: widening attempt should have thrown but didn't");
} catch (err) {
  console.log("Widening attempt correctly rejected:", (err as Error).message);
}

section("7. Budget exhaustion");

const budgetTestToken = mintToken(parent, {
  subject: subagent.publicKeyPem,
  scopes: [{ tool: "web_search" }],
  budget: { maxCalls: 2 },
  expiresAt: Date.now() + 60 * 1000,
});
const budgetLedger = new MemoryLedger();
for (let i = 1; i <= 3; i++) {
  const r = verifyToken(budgetTestToken, { tool: "web_search" }, budgetLedger);
  console.log(`  call ${i}:`, r);
  if (r.ok) budgetLedger.record(budgetTestToken.payload.tokenId, "web_search", 0);
}

section("8. Someone tampers with a token in transit (should fail)");

const tampered = deserializeToken(wire);
tampered.payload.scopes.push({ tool: "delete_database" });
const tamperedResult = verifyToken(tampered, { tool: "delete_database" }, ledger);
console.log("Tampered token result:", tamperedResult);

console.log("\nDemo complete.\n");
