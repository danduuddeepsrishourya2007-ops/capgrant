# capgrant

Scoped, attenuable, expiring delegation tokens for AI agents that spawn subagents.

## The problem

When an agent spawns a subagent — or hands a task off to another agent it doesn't
fully trust — the common pattern today is to just give the subagent the same API
keys and tool access the parent has. There's no lightweight way to say "you can
call `web_search` up to 5 times, spend at most $0.50, and this expires in 10
minutes" without buying into enterprise identity infrastructure built for
KYC'd companies, not solo developers running a background agent on a laptop.

`capgrant` is that missing piece: a small, dependency-light TypeScript
library for minting, attenuating, and verifying capability tokens between
agents. No server required for the core loop — verification happens entirely
offline against the token bytes you were handed, using Ed25519 signatures
from Node's built-in `crypto` module.

## The core guarantee

A token can only be **narrowed**, never widened, as it's passed down a chain
of subagents. If agent A grants agent B "5 calls to `web_search`, $0.50,
10-minute expiry," B can delegate a subset of that to agent C — but B
mathematically cannot mint a token that grants C more than B itself was
given. Attempting to widen scope, budget, or expiry throws at mint time, not
at verification time three hops later.

Every token also carries a chain-of-custody check: a token is only valid if
each link's issuer is the entity the previous link actually named as its
subject. A stranger who intercepts a token cannot mint a valid child from it.

## Quickstart

```bash
npm install
npm run demo   # runs a full scenario: mint, use, attenuate, tamper, exhaust budget
npm test       # runs the automated test suite
npm run build  # compiles to dist/, produces the capgrant CLI binary
```

## CLI

```bash
npm run build            # once, to produce dist/cli.js
node dist/cli.js --help  # or, once published: npx capgrant --help
```

```bash
# Create identities for a parent agent and a subagent it's about to spawn
capgrant identity create --out parent.json
capgrant identity create --out subagent.json

# Parent mints a scoped token instead of handing over a raw API key
capgrant mint --issuer parent.json --subject subagent.json \
  --scope "web_search:5" --budget-usd 0.5 --expires-in 10m \
  --purpose "research task" --out token.txt

# See what a token actually grants, no private key needed
capgrant inspect --token token.txt

# Check whether an action is allowed -- exit code 0/1, safe to script
capgrant verify --token token.txt --tool web_search --cost 0.05

# Subagent delegates a narrower slice to its own child -- widening throws
capgrant attenuate --holder subagent.json --parent token.txt \
  --subject grandchild.json --scope "web_search:2" --expires-in 5m \
  --out child_token.txt
```

```ts
import { createIdentity, mintToken, verifyToken, MemoryLedger } from "capgrant";

const parent = createIdentity();
const subagent = createIdentity();

// Parent spawns a subagent and hands it a scoped token instead of a raw API key.
const token = mintToken(parent, {
  subject: subagent.publicKeyPem,
  scopes: [{ tool: "web_search", maxCalls: 5 }],
  budget: { maxUsd: 0.5 },
  expiresAt: Date.now() + 10 * 60 * 1000,
  purpose: "research task: competitor pricing",
});

// Inside the subagent's tool-calling wrapper, before executing anything:
const ledger = new MemoryLedger();
const result = verifyToken(token, { tool: "web_search", costUsd: 0.05 }, ledger);
if (!result.ok) throw new Error(`Blocked: ${result.reason}`);
// ... actually call the tool ...
ledger.record(token.payload.tokenId, "web_search", 0.05);
```

## Where this fits in a real agent loop

Wrap your existing tool-calling layer's dispatch function. Wherever a
subagent process currently does `callTool(name, params)`, insert
`verifyToken(token, { tool: name, params }, ledger)` first and refuse to
execute on a rejection. The token itself is just a base64url string
(`serializeToken` / `deserializeToken`) — pass it as an env var, CLI arg, or
message payload to the subagent process; no shared database required.

## What this is NOT (yet)

- **Not a general policy language.** Param matching is an exact-value
  allowlist per key, not arbitrary predicates. Good enough to stop a
  subagent emailing the wrong recipient; not a full authorization DSL.
- **Not networked revocation.** A compromised token is only as dangerous as
  its expiry window — keep expiries short for now. A revocation-list
  service is the natural v2 once there's a real multi-machine use case.
- **Not a standards-track protocol.** The identity/delegation standards
  space (W3C DIDs, MCP-I, IETF drafts) is actively forming as of mid-2026.
  This library is deliberately unopinionated about which one wins — it's
  usable today, and the token payload shape is simple enough to bridge to
  whichever standard matures, if any single one does.

## Project layout

```
src/
  identity.ts   Ed25519 keypair creation, signing, canonical serialization
  token.ts      mintToken() / attenuate() — the narrowing enforcement lives here
  verify.ts     verifyToken() — chain walk, signature checks, scope matching
  ledger.ts     budget tracking (in-memory and file-backed variants)
  cli.ts        capgrant CLI: identity/mint/attenuate/verify/inspect
  index.ts      public API
demo/run-demo.ts   runnable end-to-end scenario, including attack attempts
test/token.test.ts automated tests for every security-relevant behavior
```
