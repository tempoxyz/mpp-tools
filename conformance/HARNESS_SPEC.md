# Conformance Harness Spec

Target shape for a simpler cross-language harness.

Goal: every SDK exposes one small adapter executable with the same JSON ABI. The
runner owns discovery, vector loading, flow orchestration, comparison, output,
and CI formatting. Language adapters only translate ABI operations into SDK
calls.

The normative contract lives in JSON Schema:

- [`schemas/adapter-manifest.schema.json`](./schemas/adapter-manifest.schema.json)
- [`schemas/adapter-request-envelope.schema.json`](./schemas/adapter-request-envelope.schema.json)
- [`schemas/adapter-request.schema.json`](./schemas/adapter-request.schema.json)
- [`schemas/adapter-response.schema.json`](./schemas/adapter-response.schema.json)
- [`schemas/operation-registry.schema.json`](./schemas/operation-registry.schema.json)
- [`schemas/protocol.schema.json`](./schemas/protocol.schema.json)
- [`schemas/vector.schema.json`](./schemas/vector.schema.json)
- [`schemas/flow-cases.schema.json`](./schemas/flow-cases.schema.json)
- [`schemas/flow-results.schema.json`](./schemas/flow-results.schema.json)
- [`schemas/server-verification-cases.schema.json`](./schemas/server-verification-cases.schema.json)
- [`schemas/pair-scenarios.schema.json`](./schemas/pair-scenarios.schema.json)
- [`schemas/pair-snapshots.schema.json`](./schemas/pair-snapshots.schema.json)

The operation list lives in [`operations.json`](./operations.json). Examples
live in [`examples/`](./examples/).

## Reference Implementation

The pinned TypeScript `mppx` package is the executable reference implementation.
It defines canonical serialization and flow behavior where the protocol
specification permits multiple interpretations. Hand-authored vectors remain
normative for their explicit inputs and expected outputs.

Only the TypeScript adapter may regenerate `flows/golden-results.json`. Golden
changes must be reviewed and committed with the fixture or pinned `mppx` change
that caused them. Other adapters are always compared with the checked-in golden
results and never update them.

## Execution model

Run `make install` once. `make test` runs the four offline suites.
Use `make test SUITE=payments` for the reference flows, SDK pairs and local settlement matrix.
Use `make test SUITE=settlement REPORT=/tmp/settlement.json` for the node checks alone.
`SDK=go CASE=settle_push` selects one client against all four servers in push mode. Narrow it without
changing a fixture or editing the CI workflow:

```sh
make test SDK=go SUITE=flow REPORT=/tmp/flow.json
make test CASE=replay_rejected
make test SUITE=pairs
make test-all  # legacy vectors-only target
```

```text
adapter.json + fixtures                  hand-authored expectations / checked-in goldens
          |                                                |
   scripts/run.py or per-suite CI entry point              |
          |                                                |
      vector / flow / server_verify / pair runners         |
          |                                                |
      harness.AdapterClient.call → native SDK → observations
                                             |             |
                                             +→ results.compute_diff
                                                       |
                                              case results / CI
```

The CLI selects suites and exact case names. It calls the same Python functions as
the individual CI jobs. The existing entry points still support CI artifacts,
pin updates and snapshot maintenance. Runs do not regenerate expected results.
The mandatory requirements audit is separate: a link to a test does not mean an
SDK ran it.

### What counts as evidence

- **Call:** pass the fixture to the SDK. Semantic format tests compare the
  parsed reference and emitted wire values to the fixture object, not just to
  one another. Exact format tests compare the wire directly.
- **Exchange:** the SDK client's payment request calls a real local endpoint.
  The flow server independently counts requests and authorization headers across
  both listeners. Run client cases serially to isolate their observations.
  TypeScript, Python, Go and Rust use the SDK to handle every payment flow.
  A missing client operation is unsupported, never a Python fallback. The payment method is
  synthetic: these are tests of HTTP behavior, not of signing or settlement.
  The client reports method calls. The fixture checks request order, method,
  body and idempotency key without recording bodies or credentials. For a
  repeated rejection the client can stop after any of one to three attempts.
  The full flow job fails separately if any required native case disappears,
  skips or changes execution path. Java and Ruby have no native payment client
  yet. Their full flow jobs report unsupported cases, not passes. Explicit
  single-case selections still require execution; an unsupported settlement
  selection writes its report and exits nonzero. Run a native flow with
  `make test SDK=go SUITE=flow CASE=idempotent_post_side_effect`.
- **Probes:** `scripts/flow_server.py` builds malformed requests and replays
  against the reference server. These run once, not once per client. Select
  one with `make test SUITE=server CASE=mismatched_request`. CI runs them
  alongside the TypeScript flow job. They never count as client passes.
  Pair scenarios with
  no pay step are server probes. A mixed scenario may also send manual requests.
  For happy path, multiple offers and application authentication, compare the
  server's per-step challenge, credential, handled and settlement counters.
  Policy callbacks exercise SDK hooks, not built-in spending rules. Rust uses
  the SDK payment loop with a caller-supplied redirect-safe HTTP exchange;
  this does not establish the default transport's redirect policy.
- **Harness:** discovery, JSON-RPC, the plain HTTP control and simulated replay
  are not SDK payment evidence. The adapter input guard and Java's custom-header ID helper also
  exercise harness code. For noncanonical received header spelling, mppx
  verifies a fixture ID rather than issuing one; that is not an issuance pass.
  These checks still fail the run on disagreement.
- **Comparison:** object key order is irrelevant. Array order, duplicate entries,
  JSON scalar types, problem details and media types matter. For a parser error
  only the SDK-specific message suffix is ignored. Nonce-bound IDs are dynamic;
  the ID vectors check fixed inputs. The two replay responses are unordered.
  Pair exceptions remain scoped to their declared steps and fields.

`REPORT` groups rows by suite and SDK (or directed pair). Status is pass, fail,
error, skip, unsupported, xfail, xpass or harness. A vector skip counts one
scenario, not every possible assertion. Do not add the suite totals together.
The report contains identifiers and categories, not raw exchanges. An absent
case, an empty selection, or a run consisting only of unsupported, skipped or
harness checks cannot establish conformance.

Pull request jobs check each capable adapter against itself and TypeScript in
both directions. The pinned monitor's scheduled Rust flow job also includes the
remaining directed pairs. Local `make test SUITE=pairs` runs the entire matrix.
SDK-head monitoring remains scoped to the SDK under test.

## Directory Contract

Each language lives under `conformance/adapters/<name>/`.

```text
adapters/python/
  adapter.json
  adapter.py
  ...
adapters/go/
  adapter.json
  main.go
  ...
```

`adapter.json` is the only file the runner needs to know. It must validate
against `schemas/adapter-manifest.schema.json`.

```json
{
  "$schema": "../../schemas/adapter-manifest.schema.json",
  "schema": 1,
  "name": "python",
  "language": "python",
  "command": ["uv", "run", "--project", ".", "--python", "3.12", "adapter.py"],
  "build": ["uv", "sync", "--locked", "--python", "3.12"],
  "cwd": ".",
  "capabilities": [
    "challenge.parse",
    "challenge.format",
    "credential.parse",
    "credential.format",
    "receipt.parse",
    "receipt.format",
    "base64url.encode",
    "base64url.decode",
    "challenge.id",
    "http.payment_redirect",
    "http.payment_request",
    "stripe.external_id_binding",
    "server.verify"
  ]
}
```

Rules:

- `cwd` is relative to the manifest directory.
- `build` is optional.
- `profile` is optional: the drafts the SDK claims to implement, by the
  short name requirement IDs use (`core`, `tempo-charge`). `make gap-report`
  reports coverage per claimed draft; see [GAP_REPORT.md](./GAP_REPORT.md).
- `command` must start a process that reads one JSON request from stdin and
  writes one JSON response to stdout.
- stderr is free for logs. stdout must contain only the response JSON.
- `serve` is optional: a command that stays alive, reads one JSON request per
  stdin line and writes one JSON response line for each, in order. Runners
  that send many requests, such as `scripts/diff_fuzz.py`, use it to skip
  process startup; others start `command` once per request.

## Adapter ABI

Adapter requests normally validate against `schemas/adapter-request.schema.json`.
Negative vectors whose expected result is an error validate only against
`schemas/adapter-request-envelope.schema.json`, allowing deliberately invalid
operation inputs to reach the SDK under test. All adapter responses must
validate against `schemas/adapter-response.schema.json`.

Request:

```ts
type AdapterRequest = {
  schema: 1
  op: Operation
  input: unknown
  context?: {
    caseName?: string
    vectorName?: string
    timeoutMs?: number
  }
}
```

Response:

```ts
type AdapterResponse =
  | { ok: true; value: unknown }
  | {
      ok: false
      error: {
        type:
          | 'parse_error'
          | 'format_error'
          | 'encoding_error'
          | 'generation_error'
          | 'verification_error'
          | 'http_error'
          | 'unsupported_operation'
          | 'unknown_error'
        message: string
      }
    }
```

Exit codes:

- `0`: valid `AdapterResponse` was written.
- non-zero: adapter crashed or could not produce a valid response.

The runner treats non-zero exits, invalid JSON, missing fields, and timeouts as
adapter failures.

## Operations

`operations.json` is the maintainer-facing operation registry. It names each
operation, points to input/output schemas, lists allowed error types, and tells
the runner which comparison mode to use.

```json
{
  "$schema": "./schemas/operation-registry.schema.json",
  "schema": 1,
  "operations": {
    "challenge.parse": {
      "category": "vector",
      "inputRef": "protocol.schema.json#/$defs/HeaderInput",
      "successRef": "protocol.schema.json#/$defs/Challenge",
      "errorTypes": ["parse_error"],
      "comparison": "semantic",
      "description": "Parse a WWW-Authenticate Payment challenge header into a canonical challenge object."
    }
  }
}
```

Comparison modes:

| Mode | Meaning |
|---|---|
| `exact` | Compare JSON values directly. |
| `semantic` | Normalize protocol values before compare, for example header field order or embedded request encoding. |
| `http` | Compare normalized HTTP status, headers, receipt, body, and problem details. |

Optional EVM verification vector:

| Operation | Input | Output |
|---|---|---|
| `evm.charge.verification` | empty object | ordered case:HTTP status:cumulative settlement calls |

Use a single local EVM Charge route and one Credential. Re-sign with a
different recipient, amount, future start and past expiry separately, then
sign the original terms with a different key. Each refusal must include a
retry Challenge and no Receipt. Finally submit the original Credential,
check the Receipt reference and count calls to a synthetic settlement hook.
Do not broadcast a transaction or expose signing material.

Optional discovery vector:

| Operation | Input | Output |
|---|---|---|
| `discovery.pricing` | advertised price, live prices and client limit | published offer and ordered Challenge, authorization, Credential and Receipt events |
| `discovery.operations` | OpenAPI document | `valid` and the SDK’s normalized `operations` |

Run the SDK discovery validator without fetching a service. Warnings do
not invalidate a document. For documents without errors, list operations
with their payment offers. The offers are advisory, not authorization.

For `discovery.pricing`, generate a document from an SDK route and use the
listed path and method. Retain the same client as the live price changes.
Only the current Challenge supplies terms to the spending policy. Both the
payment method and HTTP transport are local stand-ins.

Optional EVM charge vector:

| Operation | Input | Output |
|---|---|---|
| `evm.charge.authorization` | EVM Charge scenario | signing call count and verified or refused outcome |

For `evm.charge.authorization`, use a fresh local signer, Base (8453), a
single allowed token and an atomic limit of 9007199254740995. At the limit,
check the Credential fields and recover the signer from the EIP-3009 message
using the configured domain, recipient, exact amount, zero start, Challenge
expiry and returned nonce. Do not return signing material. Refuse a different
chain or token, one unit over the limit, splits or a hash-only offer before
signing. No RPC or settlement is involved.

Required for vector conformance:

| Operation | Input | Output |
|---|---|---|
| `challenge.parse` | `{ "header": string }` | challenge object |
| `challenge.format` | challenge object | `{ "header": string }` |
| `credential.parse` | `{ "header": string }` | credential object |
| `credential.format` | credential object | `{ "header": string }` |
| `mcp.credential.format` | Credential with optional string source | `{ "org.paymentauth/credential": Credential }` |
| `receipt.parse` | `{ "header": string }` | receipt object |
| `receipt.format` | receipt object | `{ "header": string }` |
| `base64url.encode` | `{ "text": string }` | `{ "text": string }` |
| `base64url.decode` | `{ "text": string }` | `{ "text": string }` |
| `challenge.id` | challenge id params | `{ "id": string }` |
| `tempo.fee_payer.cosign` | fee-payer transaction params plus sponsor config | cosigned transaction summary |
| `tempo.charge.validate_transaction` | fee-payer transaction params, sponsor config, challenge and request | `{ "mode": "pull", "payer": string }` |
| `tempo.subscription.activation` | synthetic settlement `subscriptionId` | activation count, stored ID and responses to the initial request, concurrent attempts and replay |
| `tempo.session.need_voucher` | one SSE block, without its blank-line delimiter | `event` is the parsed payment-need-voucher data or null for any other result. Tests the shared field shape only, not server emission, pause or recovery. |
| `tempo.subscription.terms` | billing period and optional changed verification field | period rejection or mapped seconds and verification outcome for an SDK-issued grant |
| `tempo.receipt.verify` | Tempo Credential plus Receipt fixture. The TypeScript payer case also sets `includePayer: true`. | `{ "status": "success", "reference": string }`. With `includePayer`, also return `payer`, the lowercase address from standalone validation, or fail if no single payer was identified. |
| `tempo.session.sequence` | deposit and ordered voucher or charge steps | outcome, highest voucher, spend and units after each step |
| `tempo.receipt.verify_sequence` | ordered `steps`, each a `tempo.receipt.verify` input | `{ "results": StepResult[] }` |
| `tempo.proof.verify` | zero-amount Tempo proof credential plus AccountKeychain fixture | `{ "status": "success", "reference": string }` |
| `stripe.external_id_binding` | Stripe request, credential payload, and PaymentIntent fixture | verification outcome |
| `tempo.session.voucher_digest` | v2 channel ID, cumulative amount, escrow and chain ID | EIP-712 signing digest as lowercase prefixed hex; `format_error` outside uint96 |
| `tempo.session.channel_id` | v2 descriptor by default, or `sessionProtocol: "v1"` without operator or expiringNonceHash (Rust); both include escrow and chain ID | 32-byte channel ID as lowercase prefixed hex |
| `tempo.charge.credential` | a Tempo charge challenge | `{ "payload": object, "source"?: string }` |
| `tempo.charge.credential_node` | a Tempo charge challenge plus the runner's `rpcUrl` | `{ "payload": object, "source"?: string }`, compared as its decoded view |
| `tempo.subscription.reuse` | terminal state: canceled, revoked or expired | HTTP statuses, stored periods, Receipt IDs and ordered renewal and access events |
| `tempo.subscription.renew_sequence` | subscription state and initial refusal flag | billing attempts, reservation state, receipt IDs and stored period after racing and retrying |
| `stripe.charge.authorize` | expected and offered amounts in USD minor units | ordered challenge, authorization, token creation, retry and simulated settlement events with an exact-amount policy |
| `stripe.charge.verify` | Stripe route request, credential payload, PaymentIntent fixture, optional Connect settlement, challenge changes and attempts | `{ "results": Result[], "paymentIntents": PaymentIntentCreate[] }` |

Optional MCP server vector:

| Operation | Input | Output |
|---|---|---|
| `mcp.payment.sequence` | `method`: `tools/call`, `resources/read` or `prompts/get` | `{ "errors": object[], "response": object, "verified": boolean[] }` |

Request a paid operation, submit a declined proof, then use the Challenge
returned by that refusal for a successful attempt. Compare the RPC IDs and
codes, absence of Receipts on errors, verification calls, and the result
metadata. Replace the returned Receipt’s Challenge ID with a boolean
comparison to the fulfilled Challenge. For `tools/call`, first send a valid
Credential in `params._meta` without an ID. Require a Challenge without
verification or tool execution. Retry with ID 3 and root `_meta` only.
In the in-memory MCP server, register a free tool and gate only the paid
tool. Check the same Credential reaches both, with verification and a
Receipt only for the paid call.
For `resources/read` and `prompts/get`, use `params._meta` with a string ID
and ID zero respectively; both are requests.

`mcp.payment.race` is an optional server vector. Before racing, try an unknown
ID and a correctly signed but expired Challenge. Return the problem type
URIs as `unknown` and `expired`; neither may settle. Race two copies of one
Stripe Credential on one route, then replay it after both calls finish.
Simulate Stripe idempotency by marking repeated keys as replayed. Sort
the two race outcomes lexicographically (`paid` before `refused`) before
returning them. Report the later replay separately. Only one call may
deliver a result with a Receipt matching the original Challenge. Count
distinct settlement keys, not provider API attempts.

`mcp.credential.format` compares the Credential entry of MCP request
metadata as JSON. The echoed Challenge request and the payload stay objects,
not HTTP header strings. This tests the SDK codec, not the server’s choice
of metadata location or verification of the payment.

Optional MCP client and server vector:

| Operation | Input | Output |
|---|---|---|
| `mcp.payment.choice` | `supported`: `tempo` or `stripe` | `offers`, `events`, `refusals`, Receipt `method` and `bound` |

The client supports one payment method. Compare the offers, Credential
creation and verification events, refusal codes for each changed Challenge
field, and Receipt binding after a retry with reordered request keys.

Then wrap an in-memory MCP client with both methods installed. Advertise
only the other method. Call a free tool, then challenge for `supported` on
a second tool. Check that the first two calls carry no Credential and that
the retry pays the actual Challenge, not the advertised method.

`tempo.subscription.activation` is optional. Configure a subscription route
that requires a Credential. Issue a Challenge, sign it with the SDK client,
race two identical requests and replay once more. Sort only the concurrent
responses by status. Compare caching, Challenge presence, Receipts and the
stored subscription ID. The settlement hook and account commitment are
synthetic; this does not check on-chain settlement.

`tempo.receipt.verify` is an optional staged vector capability. Adapters that do
not advertise it are skipped; passing it demonstrates conformance for supplied
receipt fixture verification, not full signed Tempo transaction verification.

The access vector rejects ten altered opening Credentials before accepting
the original. Simulate settlement and capture at and above their limits
without changing channel state. On a fresh channel reject nine altered close
Credentials before accepting the original. Each refusal must return 402
without a Receipt. With 100 deposited, 30 authorized and 10 spent, require
a 204 response, a matching Receipt and a payer balance increase of 90.

The top-up, settlement and access vectors open a channel through a paid HTTP
request. Check the 200 response body and its Payment-Receipt before the next
step. The Receipt must identify the opening Challenge and channel, with one
unit spent at a cost of 10 base units and 10 accepted.

`tempo.session.sequence` starts one funded v2 channel with zero spend. The SDK
verifies locally signed vouchers against a supplied deposit. `wrongSigner` uses
another account. `highS` reflects the signature and flips the recovery bit,
then checks that the same signer still recovers. With `delegated: true`, set a distinct authorized signer in
the descriptor and stored state. That signer signs vouchers and the payer
signs `wrongSigner` attempts. `closing` supplies a pending close for that read. A `race`
starts two equal deductions together; compare their success count, not order.
With a `key`, both attempts use the same idempotency key. Count replays
separately from new deductions and check persisted spend and units.
For `amountBounds` (TypeScript), check open, top-up, voucher and close credentials,
then top-up, settle, close cumulative and capture transaction amounts in that order.
At the uint96 maximum, report local signatures or the first attempted RPC (stubbed).
One unit above, require a range error before any RPC. No transaction is submitted.
For `recover`, give a fresh TypeScript or Python buyer a snapshot from the last payer
voucher and request one more unit. Supply the channel balance through a local
RPC stub. Change the salt, replace the ID, or derive the ID with a different
chain or escrow. Each mismatch must fail before lookup or signing. The intact
snapshot must produce one voucher without advancing server state.
With an intact snapshot, vary only the RPC result. For `empty`, return
zero deposit. For `exhausted`, set the deposit and settlement to the
accepted voucher. For `exact`, add one unit to the deposit. For `closing`,
also set a pending close. Require a channel read in each case and a
signature only for `exact`.
For `negotiate`, offer a v2-only buyer v1 and an unknown version first.
Neither may select a payment, read channel state or sign. Append a v2
offer with the same terms and require a single valid recovered voucher
that answers the v2 Challenge. Use HTTP selection in TypeScript and
PaymentRuntime selection in Python.
For `invalidPayloads`, start a separate protected HTTP route. Verify the
initial v2 Challenge advertises Moderato (42431) and the supplied `escrow`
address or the default channel precompile when omitted. Echo each new
Challenge in the next Credential, first without an action, then with an
unknown action and each of the four actions missing its required fields.
Expect six HTTP 402 Problem Details responses with distinct replacement
Challenges, no Receipt and no RPC. This tests the protected resource, not
a separate management endpoint.
For `extensions`, add an unknown nested field to a session request, the
last signed voucher payload and a Receipt. Check the SDK codecs preserve
the known payment terms. Change only the voucher action to an unknown
value and require rejection. Do not submit a new payment.
For `needVoucher`, open a fresh client state machine from the current
channel accounting, then supply `amount` as the requested cumulative value.
Compare its sole next effect: `voucher` or `topUp:<shortfall>`. Do not
execute the effect or change the server balance.
For `credit`, return the indicated amount and one unit of spend to the
channel with the supplied key. For `raceCredit`, start two identical credits
together using lowercase and uppercase hex digits after the same `0x` prefix.
Sort the outcomes lexicographically, suffix replays with `:replayed` before
sorting, and join with `;`. Report `conflict` if a recorded charge or credit
key is reused for the same operation with a different amount.
For `failVoucher` or `failCharge`, reject the backing store write before it
commits. Report `writeFailed` only for that injected failure. Read back the
same channel and restore writes for the next normal step. No restart or
external database is required.
For `loseChargeAck`, commit a keyed charge, then throw from the backing
store instead of returning the successful write result. Report `ackLost`
only for this injected error. Reopen the SDK channel adapter over the same
store before reading state or retrying. The retry must count as a replay.
For `stream`, start with exactly one tick funded and deliver two metered
items. The TypeScript adapter uses a temporary SQLite store. Read the
signed voucher through a new connection before the first charge and before
resuming. Before yielding each item, independently read back the signed
voucher, spent amount and unit count. At exhaustion, return an
equal voucher first; the stream must still wait. Advance to twice the tick
cost and compare the ordered messages, voucher request and final Receipt.
The outcome encodes `need:accepted:required` and `receipt:spent:units`.
For `cancelStream`, cancel the same two-item stream at the first voucher
request without submitting a voucher. Report the delivered item count.
The next steps fund and spend the remaining tick outside the stream.
`load` invokes the server channel loader with descriptor validation enabled.
Keep the stored channel and ID fixed; `change` varies one supplied descriptor
field or the chain or escrow used to rederive the ID. Without it, load the
original channel. `quoteClose` computes a proposed capture from stored spend,
a close voucher amount and the supplied on-chain deposit and settled amount.
It does not submit a transaction or finalize the channel. Read the store after each step, including rejections. This tests SDK accounting,
not HTTP status codes, durable storage or on-chain settlement.

`tempo.receipt.verify_sequence` is optional and staged too. The adapter verifies
each step's credential against its receipt fixture, in order, with one replay
store shared by every step, as one server keeps one accepted-transfer record
across requests. A step result is `{ "ok": true, "value": { "status", "reference" } }`
for an accepted credential or `{ "ok": false, "errorType": "verification_error" }`
for a rejected one. Any other failure, such as a call the fake node can't
serve, fails the whole operation. Declare it only when the SDK accepts a store
the adapter can pass to every verification.

`tempo.proof.verify` is also optional and staged. The adapter verifies a
`{ "type": "proof", "signature": string }` credential with its SDK's
server-side Tempo charge against a fake node on chain 4217 that answers
`eth_chainId`, `AccountKeychain.getKey` from the vector's `accessKeys` (any
other key reads as the zero key, expiry 0), and, for SDKs that check contract
signatures first, the ERC-6492 universal validator as a node runs it for an
account without code. Any other RPC call is an adapter failure, not a
rejection.

`tempo.charge.credential` is optional and staged. The adapter asks its SDK's
client Tempo charge for the credential it sends for `challenge`, signing as
the fixed payer key
`0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80`
(address `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`). Its node answers only
`eth_chainId`, with the challenge's `methodDetails.chainId`: an SDK that
needs the chain for the credential (a transaction or hash credential) fails
with `unsupported_operation` rather than reaching a network. The result is the credential's `payload` and `source`, with the
source's address in lowercase and a 65-byte signature's last byte as 27 or 28,
so SDKs that differ only in those encodings compare equal.

Optional local node vectors:

| Operation | Input | Output |
|---|---|---|
| `tempo.session.access_node` | loopback `rpcUrl` on chain 1337 | with `attribution: true` (TypeScript), match two service receipts to their challenges and stored signed vouchers and return accepted amounts, spending and units; otherwise simulated settle, close, top-up and close-request outcomes for payer, payee and unrelated caller, with no operator; read the dev escrow’s `CLOSE_GRACE_PERIOD` (900 seconds) and simulate withdrawals before, at and after `closeRequestedAt + CLOSE_GRACE_PERIOD` using per-call time overrides |
| `tempo.session.settle_node` | loopback `rpcUrl` on chain 1337, optional `action` (`settle` by default, `close`, `settleDeltas`, or `voucherSigners`) | for `voucherSigners` (TypeScript), HTTP statuses for a forged signer claim, wrong signature and valid retry with the signer unset and then delegated; for `settleDeltas`, mined payouts and settled totals for 12 then 37, and the simulated payer refund at the withdrawal deadline; otherwise simulated outcomes for the valid voucher, high-s twin, other signer, other chain and other contract; then payer and delegate with a zero signer and with the delegate authorized |
| `tempo.session.top_up_node` | loopback `rpcUrl` on chain 1337 | deposits after opening, refusal and top-up; management status, replacement Challenge freshness and sponsored top-up sender matches (canonical, wrong domain, absent placeholder, nonempty fee token); deposit after cancelling a pending close with a separate top-up. With `stream: true` (TypeScript), return the ordered session actions, SSE items and final Receipt totals instead. With `receiptCheck: "interrupt"`, check the initial Receipt and stop after one item. With `receiptCheck: "account"`, check each paid response header and read the stored voucher and spend before delivering every item. With `feePayer: true` (TypeScript, non-streaming), check server and payer balances and return only the three deposits. |
| `tempo.session.open_node` | loopback `rpcUrl` on chain 1337, optional operator and feePayer | descriptor and signed open call operators, channel ID binding and fee token, without broadcast by default. With `verify: true` (TypeScript, self-paid), return the rejected descriptor fields in `refusedFields` and verify the original open succeeds. With `omitOpenEvent: true` (TypeScript), return the on-chain deposit and problem type when the server sees the mined receipt without ChannelOpened. |
| `tempo.charge.sponsored_node` | runner-supplied loopback `rpcUrl` on chain 1337 | `refused` and `rounds` with sponsor match, transfer count and amounts in recipient order |

For a forced close on the reference dev chain, the payer must wait 15 minutes (900 seconds)
from the close request’s block timestamp before withdrawing. Clients should read
`CLOSE_GRACE_PERIOD()` from the escrow they use: other deployments can differ.

These operations reject non-loopback URLs, including Compose service names.
Use the runner’s default local node or an HTTP `TEMPO_RPC_URL` on localhost,
127.0.0.1 or [::1].

For the TypeScript session checks, send the first amount above uint96 on
open, top-up, voucher and close. Require HTTP 402 with `verification-failed`
and no Receipt, then retry the valid Credential. For sponsored opens and
top-ups, swap in a mismatched signed transaction and require the same
refusal before any fee signature. Check that valid payments reach the signer.

For session top-ups, use a local dev node to open with 100 base units.
Answer a new Challenge with a top-up of 17. Change only the echoed Challenge
ID and require an HTTP 402 with a fresh Challenge, no Receipt and no change
in deposit. Retry the original Credential. Check the 204 Receipt references
the channel and Challenge and the response has no content. For TypeScript,
trace the server's escrow read after broadcast separately from the control
client. The active server record must retain a deposit of 100 after refusal
and show 117 after acceptance, with 10 spent and nothing settled throughout.

For session opens, compare the operator in the descriptor and the second
ABI word of the signed open call. The two must match the requested operator
or the zero address when omitted. Check the channel ID against the descriptor
and inspect the client-paid fee token. For sponsored opens, recover the
known payer from the sender signature over the 0x76 domain with an empty
fee token and a 0x00 fee payer placeholder. Report the signed fee token
as `0x`, not the envelope hint. Do not submit or return signed bytes.

For sponsored splits, reject the first payment with a zero-balance sponsor and
check that the recipient balance is unchanged. Fund the sponsor with dev
tokens. Use fresh Challenges to settle payments with 0, 3, 6 and
10 splits, reusing earlier recipients. Check that the sponsor has enough
pathUSD before each broadcast and that its debit matches the mined gas
used times the effective gas price, rounded up to atomic units. Compare successful on-chain transfers
from the payer, not fee transfers. This checks a growing recipient set, not
the gas required to initialize ten new recipients in one payment.

`tempo.charge.credential_node` is optional and staged. It covers what the
client builds when it pays a non-zero challenge, which needs a chain. The
adapter configures its SDK's client Tempo charge with the same fixed payer key
and `rpcUrl` as its RPC, with no spending limits, and returns the credential
it sends for `challenge` (payload and source, the source's address in
lowercase); in push mode the SDK broadcasts the transaction itself. Vectors
leave `rpcUrl` out: the runner starts one local Tempo dev node
(`ghcr.io/tempoxyz/tempo:1.17.0`, chain ID 1337, whose genesis funds the
payer with pathUSD and the other test stablecoins) and adds its URL, or uses
the node at `TEMPO_RPC_URL`. Node scenarios run only with
`vector_runner.py --tempo-node` (or `MPP_CONFORMANCE_TEMPO_NODE=1` or
`TEMPO_RPC_URL`); otherwise they are reported as skipped. They run one at a
time, since every SDK pays from the same account.

`policy`, when given, is the client's payment policy, set through the SDK's
own options: `currencies` it accepts, `maxAtomicAmount` (the most it pays,
in base units, including splits) and `recipients` it expects (primary and
split). An adapter whose SDK has no such option answers
`unsupported_operation`, and the scenarios that use it list the adapters
they run on.

The runner compares a decoded view of the credential, not its bytes:

```json
{
  "type": "transaction",
  "source": "did:pkh:eip155:1337:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
  "transaction": {
    "calls": [
      { "to": "<token>", "function": "transferWithMemo", "recipient": "<address>", "amount": "1000000", "memo": "0x…" }
    ],
    "chainId": 1337,
    "feePayer": "none"
  },
  "settled": true
}
```

- `transaction` is decoded from a `type="transaction"` credential's
  signature, or, for `type="hash"`, from the transaction the node holds
  under that hash (`eth_getRawTransactionByHash`).
- `calls` lists each call as `transfer` or `transferWithMemo` with its
  token (`to`), recipient, amount and memo, in the order the transaction
  makes them; any other call is `{ "to", "data" }`. An attribution memo
  has its clientId segment (bytes 15 to 24) zeroed, since the client chooses
  it.
- `feePayer` is `none`, `pending` (the `0x00` placeholder, the `0x78`
  fee payer format, or a `0x76` transaction followed by the sender and the
  `feefeefeefee` marker) or `signed`. `feeToken` (an address or `null`)
  is reported only when `feePayer` is not `none`. Otherwise,
  `explicitUsdFeeToken` reports whether the signed transaction specifies a
  TIP-20 address whose `currency()` returns USD on the dev node. Settlement
  alone cannot distinguish an explicit token from a node default.
- `validBeforeWithinExpires` (validBefore is set and at most one second past
  the challenge's `expires`) is reported only in scenarios whose expected
  view lists it.
- `settled` is whether the transaction succeeded on the node: the runner
  broadcasts a `type="transaction"` credential that needs no fee payer, as
  a server would, and reads a `type="hash"` credential's receipt.

Nonces, gas, fees and signatures are not compared.

`stripe.charge.verify` is optional and staged. The adapter configures its
SDK's server-side Stripe charge for the vector's `request` (and, when given,
the server-side Connect settlement `connect`) with a stand-in Stripe API, and
verifies through the server path a request takes: it asks the route for its
challenge first, then builds the credential from that challenge. `challenge`
changes it: `intent`, `expires` and `request` are re-signed with the
server's secret, so the id is a valid HMAC; `id` replaces the id without
signing. The same credential is presented `attempts` times (default 1) to the
same server. With `concurrent: true`, `attempts` must be 2. Start both
verifications together against one server and one shared Stripe stand-in.
Report successes first without dropping either result. This checks settlement
and permission to serve the resource, not delivery by the application.
Without this option, preserve sequential execution and presentation order.
Only TypeScript, Python, Rust and Go implement concurrent verification;
restrict concurrent scenarios to those adapters.
The stand-in answers each PaymentIntent create with the vector's
`paymentIntent` id and status, and with `idempotent-replayed: true` when the
fixture sets `replayed` or the create repeats an earlier idempotency key, as
Stripe does; any other Stripe call is an adapter failure. Each result is
`{ "ok": true, "receipt": Receipt }` (timestamp fixed to
`2026-01-29T12:00:30Z`) or `{ "ok": false }`. `paymentIntents` lists the
distinct create calls in order: `amount`, `currency`, `confirm`,
`shared_payment_granted_token`, `application_fee_amount`, `on_behalf_of`,
`transfer_data` and `transfer_group` when sent, each value as Stripe's form
encoding sends it (a string), the `Stripe-Account` context as
`stripeAccount`, and `idempotencyKey` with `bindsChallengeId` and
`bindsSpt`, whether the key contains the credential's challenge id and the
SPT. With `issuedRequest: true`, the result also carries `issuedRequest`,
the decoded request of the challenge the route issued, so a vector can check
what the server put in it; declare it only where the SDK, not the adapter,
builds that request from the route's configuration. An adapter whose SDK takes no server-side Connect settlement still
declares the operation; Connect scenarios list the adapters they run on.

Required for flow conformance:

| Operation | Input | Output |
|---|---|---|
| `http.payment_redirect` | initial scheme, optional redirect scheme and status, optional relay (Payment first, last or stripped) | ordered synthetic requests, credential calls and outcome with HTTPS enforcement enabled |
| `http.payment_request` | normalized HTTP request plus payment config | normalized HTTP response |

For a `client_flow`, the runner invokes `http.payment_request` once per exchange.
The SDK handles the 402 challenge, credential and retries. The fixture checks
the credential against the expected request and payload without reporting it.
The runner compares the observed result with the reference golden. Only
`server_probe` tests construct requests by hand; `server_only` declares an
endpoint that does not run independently. Plain HTTP is a no-payment control.

Run `make charge-lifecycle LIFECYCLE_ARGS='--seed 0'` after building the TypeScript, Python, Go and Rust adapters. The runner replays fixed HTTP cases before generating variations. Select adapters with `--adapters typescript,python`. Replay a single case from the conformance directory with `uv run --locked python scripts/charge_lifecycle.py --case '["GET","success","hash",1]'`.

Use `make charge-lifecycle LIFECYCLE_ARGS='--policy-only --seed 0'` to isolate client spending policies. The suite tests prices below, at and above the cap, plus matching and nonmatching currency and recipient lists. A refusal must name the expected reason, call no credential provider and send no paid request. An allowed offer must produce one credential and one paid request.

Run `uv run --locked python scripts/charge_binding.py --seed 0` from conformance to check server behavior. The Go adapter encodes credentials for all four servers. Each case changes one request term, first keeping the issued ID, then computing a matching ID for the changed terms. Neither variant may settle or serve the resource. The server receives two simultaneous copies of one unchanged credential, then a later replay. Require one 200, two 402s, one settlement and one resource delivery in total. A different valid credential must still succeed. Pass `--examples 50` to generate more terms. This exercises the adapters' synthetic methods, not a chain.

### Cross-SDK settlement

`PaymentStep.send` delegates the payment exchange to the SDK. The reference and pair targets
use synthetic providers. Only the settlement target runs `tempo.charge.http_node` against
`tempo.charge.server_node` on an isolated Docker dev chain (unset `TEMPO_RPC_URL`).
The loopback bridge forwards a server Challenge and the client's POST Credential.
The server adapter presents it to two routes that share one store, in order, replaying
only after acceptance. The client must receive the first route's Receipt. The second
route must reject the replay without a Receipt.

Each direction uses a fresh recipient. After two further blocks, require a balance
increase of 1000 pathUSD base units, a successful transaction whose hash matches the
Receipt, and one matching Transfer event from the dev payer. No snapshot or SDK votes
can override these checks. The test does not wait for inclusion before presenting a
push Credential: delays here would mask an interoperability problem.

Run `make charge-race` (docker, or `TEMPO_RPC_URL`) to check two servers behind a load balancer that share one store (core's Concurrent Request Handling and Replay Protection). `tempo.charge.race_node` builds one store of the SDK's own in-memory type and two instances of its server-side Tempo charge, each with its own method and server engine and the same secret key and realm, charging 1000 base units of pathUSD to `recipient` on chain 1337 with `supportedModes: [mode]` and no fee payer. Instance A issues a challenge for a `POST` without a body digest, so no SDK recovers a settled payment's receipt for the same credential sent again (mppx and pympp do for `GET` and `HEAD`). The SDK's client Tempo charge pays it as the fixed payer of `tempo.charge.credential_node`, and each instance's request path gets that one credential, both at once (`concurrent`) or A then B (`sequential`). The adapter returns `{ "results": [{ "status", "receipt" }, ...] }` sorted by status. The runner uses a fresh recipient for every case and requires one `200` with a receipt, one `402` without one, and exactly 1000 more pathUSD at the recipient. An adapter without the operation shows `unsupported`, which never passes.

The TypeScript transfer-record vectors also use these pull-mode orders on the local dev node:

- `included`: confirm the transaction mined before a fresh server checks it. Return both responses and the refusal problem, with no second broadcast.
- `recover`: check a definite RPC rejection removes the pending record. Then lose the response to a mined transaction, hide the receipt until retry and return the unknown and recovered responses in order. Check that only the originating store settles, once.
- `shared-memo`: sponsor two transfers with the same explicit memo. Return their settlement statuses and check both stored claims last through the later Challenge expiry.

Run `make session-lifecycle` (docker, or a dev node at `TEMPO_RPC_URL`) to check a whole Tempo session on chain. Each adapter's optional `tempo.session.lifecycle_node` runs its SDK's session client against its SDK's session server, with the fixed payer and payee, on a node behind the runner's JSON-RPC proxy: open with `deposit`, `requests` paid requests at `price`, an automatic top-up of `topUp` when the deposit runs out, then a cooperative close. It returns `accepted`, `topUps`, the server's accepted cumulative `voucherAmounts` and `closed`. The runner requires every request accepted, exactly one top-up, vouchers rising by `price`, a closed channel, at least the payer's open and top-up broadcasts, and pathUSD balances that moved by exactly `requests * price` plus each account's fees from the broadcasts' receipts. An adapter without the operation prints `unsupported` and fails the run.

Differential Fuzzing reports these checks without blocking the existing job. Pull requests run fixed cases (`--fixed-only` for the lifecycle runner). Scheduled and manual runs generate more cases. Supply the printed seed to replay a run.

For these cases, `http.payment_request` accepts `observeCredentialCalls: true`. Supporting adapters include `credentialCalls` on the response envelope, including errors. Count calls to the synthetic credential provider during this request, not HTTP sends, signatures or settlements. Omit the field when not requested. The lifecycle runner requires an observed count; missing does not mean zero.

Run `make charge-effects` (docker, or `TEMPO_RPC_URL`) to check what a client's real Tempo charge does, not only what it sends. `tempo.charge.http_node` sends one request through the SDK's payment-aware HTTP client with its client Tempo charge, as the fixed payer, its `mode` option and the `policy` of `tempo.charge.credential_node`, against a local dev node whose `rpcUrl` is the runner's proxy. The adapter puts `effects: { "credentials": n }` on the response envelope, including errors: the credentials the charge method created, where a call it refuses creates none. The runner counts broadcasts (`eth_sendRawTransaction` and `eth_sendRawTransactionSync`) at the proxy, and serves a real challenge that answers each credential with `200`, `503` or a fresh `402`. In push mode the client creates and broadcasts one payment and never pays the fresh `402`. In pull mode it broadcasts nothing and may pay each fresh challenge, up to three times, sending every credential it creates. A policy that refuses the offer creates and broadcasts nothing. An adapter without the operation, or without `effects`, shows `unsupported`, which never passes. Differential Fuzzing reports it beside the other charge checks.

Optional for server verification conformance:

| Operation | Input | Output |
|---|---|---|
| `server.verify` | server route params plus a credential object | `{ "ok": boolean, "errorType"?: string, "receipt"?: Receipt }` |

Optional for client-server pair conformance:

| Operation | Input | Output |
|---|---|---|
| `http.server` | realm, secret key, port, `requiresAuth` and routes of offers, optionally with `bearerAuth`, `deniedPaidRequests` and `gonePaidRequests` | `{ "url": string, "countersUrl": string }` |

A pair client needs `http.payment_request`, `challenge.parse`, `challenge.id`
and `credential.format`; a pair server needs `http.server`. Adapters declaring
neither are skipped.

To add a new operation:

1. Add the operation name to `Operation` in `schemas/protocol.schema.json`.
2. Add shared input/output value definitions to `schemas/protocol.schema.json`.
3. Add an entry in `operations.json`.
4. Add an `if`/`then` input rule to `schemas/adapter-request.schema.json`.
5. Add one example request and response under `examples/`.
6. Document the operation in this table.
7. Add vector or flow coverage.

The runner should load `operations.json`, validate it, and use it to drive:

- manifest capability validation
- request validation
- response success-value validation
- allowed error type validation
- comparison mode selection

Adapters should not import `operations.json`; it is a runner contract.

## Example Files

Example adapter manifest:

```json
{
  "$schema": "../schemas/adapter-manifest.schema.json",
  "schema": 1,
  "name": "example",
  "language": "example",
  "command": ["./adapter"],
  "build": ["make", "adapter"],
  "cwd": ".",
  "capabilities": ["challenge.parse"]
}
```

Example request:

```json
{
  "schema": 1,
  "op": "challenge.parse",
  "input": {
    "header": "Payment id=\"ch_abc123\", realm=\"api.example.com\", method=\"tempo\", intent=\"charge\", request=\"e30\""
  }
}
```

Example response:

```json
{
  "ok": true,
  "value": {
    "id": "ch_abc123",
    "realm": "api.example.com",
    "method": "tempo",
    "intent": "charge",
    "request": {}
  }
}
```

### Flow Operation

The runner starts the compliance server and passes one request at a time to the
adapter. The adapter uses the SDK's payment-aware HTTP client/transport and
returns the final HTTP response. The runner validates the response.

Input:

```json
{
  "url": "http://127.0.0.1:43999/charge/success",
  "method": "GET",
  "headers": {},
  "body": null,
  "payment": {
    "payload": {
      "type": "transaction",
      "signature": "0xabc123"
    },
    "source": null
  },
  "mode": "payment"
}
```

`mode` values:

| Mode | Meaning |
|---|---|
| `payment` | Use the SDK payment transport normally. |
| `plain` | Send without payment handling. |
| `invalid_payload` | Use payment transport with the provided invalid payload. |
| `mismatched_request` | Pay a challenge after mutating the embedded request. |
| `invalid_challenge_id` | Pay a challenge after mutating the challenge id. |

Output:

```json
{
  "status": 200,
  "headers": {
    "payment-receipt": "eyJzdGF0dXMiOiJzdWNjZXNzIn0"
  },
  "body": ""
}
```

### Server Operation

`http.server` is the one long-running operation. The adapter reads the request,
starts an HTTP server on `127.0.0.1` at `port` (`0` picks a free port), writes
one response line with its URL, flushes stdout, and serves until it receives
`SIGTERM`. The runner starts it in its own process group and terminates the
group, so an adapter may serve from a child process such as `uv run`'s Python.
An adapter whose SDK cannot serve returns `unsupported_operation` and exits;
the runner skips that server.

Input:

```json
{
  "port": 0,
  "realm": "pairs.conformance",
  "secretKey": "pair-conformance-secret-key-32-bytes-minimum",
  "requiresAuth": false,
  "routes": [
    {
      "path": "/paid",
      "offers": [
        {
          "method": "tempo",
          "intent": "charge",
          "request": { "amount": "1000", "currency": "USD", "recipient": "merchant" },
          "expires": "2099-01-01T00:00:00Z",
          "meta": { "account": "alice" }
        }
      ],
      "echoHeaders": ["authorization"]
    }
  ]
}
```

Each route answers `GET` and `POST` through the SDK's server engine, passing
the request body to it: one offer uses that method's route handler, several are
composed. Every offer's method is a stand-in method named by `method` with the
intent `intent` (`charge` unless a scenario tests intents), with the request fields above and
the payload `{ "type": "transaction", "signature": string }`; it is not a real
Tempo charge, so no chain is needed. Its verification:

- declines the signature `0xdecline` with the SDK's verification-failed error;
- rejects a challenge id it already settled the way the SDK's own charge
  methods reject a replay;
- otherwise returns the receipt `{ "status": "success", "method": <method>,
  "reference": "ref-<signature>", "timestamp": "2026-01-01T00:00:00Z" }`.

`expires` and `meta` are the SDK's challenge expiry and opaque metadata route
options, and `requiresAuth` moves credentials to `Payment-Authorization`.
A route's optional `bearerAuth` (`{ "token": string, "deniedToken"?: string }`)
is other authentication the route requires alongside payment: the adapter
passes it to the SDK as a route identity verifier that reads `Authorization`
and answers missing (no header), invalid (another token) or forbidden
(`deniedToken`), so the SDK decides when it runs and how it answers. A server
adapter whose SDK cannot serve an offer's intent or has no route identity
verifiers returns `unsupported_operation`, and the pair runner skips that
scenario for it. A paid
response is the SDK's receipt-wrapped `200` with the JSON body
`{ "ok": true, "path": <path> }` plus each `echoHeaders` request header's value
(or `null`); every other response is returned as the SDK builds it. A route's
optional `deniedPaidRequests` (an integer, default `0`) stands for a resource
whose own policy denies access after the payment verified: the route answers
that many paid requests, counted per route, with `403`
`application/problem+json` (`{ "type": "about:blank", "title": "Forbidden",
"status": 403, "detail": … }`), no challenge and no receipt, in place of the
paid `200`. A route's optional `gonePaidRequests` (an integer, default `0`)
stands for a resource missing after the payment verified: the route answers
that many requests whose credential the SDK validates without settling it
(mppx's `validateCredential()`, with the stand-in method split into a
read-only validate stage and a settling broadcast stage) with `404`
`application/problem+json`, no challenge and no receipt, and settles nothing,
so the same credential pays once the route serves again. A credential that
fails validation gets the SDK's usual `402`. A server adapter whose SDK cannot
validate a credential without settling it returns `unsupported_operation`.
A route's optional `digest` (a boolean) is the SDK's digest
route option: each challenge issued for a request with a body binds that body's
digest, and a credential pays only with the same body. An adapter whose SDK
always binds the digest, or has no such option, ignores it.

The server's info carries `countersUrl`, which answers `GET` with its
running totals `{ "handled": integer, "settled": integer, "credentials":
integer, "challenged": integer }`: paid `200` resource responses its routes
produced, settlements its stand-in method made, requests to its routes that
carried a Payment credential (in `Authorization`, or `Payment-Authorization`
when `requiresAuth` is set), and `402` responses its routes sent. For a
scenario with `server.counters`, the pair runner reads it after every step
and records what the step changed: `handled` and `settled` when it is
`true`, or the counters it lists.

The pair runner's `request` steps ([`pairs/scenarios.json`](./pairs/scenarios.json))
send `GET` by default, or `POST` with a text `body`, so a scenario can bind a
credential to a request body digest. Besides the protocol fields, a step's
snapshot carries `exposed` only when a response carries a secret it must not:
`credential` for the Payment credential the step sent, in a non-2xx response,
and `secretKey` for the server's challenge-binding secret, in any response.
For a step with a `body`, each challenge records `digestMatchesBody` in place
of its `digest`: `true` when the `digest` parameter contains `sha-256=:`
and the base64 that follows it, up to the next `:`, decodes to the SHA-256 of
the body; `false` otherwise, including when `digest` is absent. The runner
parses the value no further. An expected failure's `fields` reach into lists:
`challenges.digestMatchesBody` covers that field of every challenge of the step.

A scenario's `transport` says how its steps reach the server. `loopback` (the
default) uses the adapter's own `127.0.0.1` URL. `http` and `https` put a
reverse proxy in front of it at a non-loopback IPv4 address of the runner's
machine, passing `Host` through: `http` serves plain HTTP and drops `Forwarded`
and `X-Forwarded-*` request headers; `https` terminates TLS 1.2 or later with a
certificate for that address from a test CA the runner creates with `openssl`,
and sets `X-Forwarded-Proto: https`, as a TLS-terminating proxy in front of a
server does. The proxy does each TLS handshake in the connection's own thread,
drops a connection that stays silent for 10 s, and closes every connection when
the scenario ends. Client adapters trust the CA through `NODE_EXTRA_CA_CERTS`,
`SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`, and reach the address without an
environment proxy (`NO_PROXY`). The runner skips such a scenario on a machine
with no non-loopback IPv4 address. A scenario's `httpsOnly` (`client`, `server`)
starts that side's adapter with `MPP_REQUIRE_HTTPS=1`, the switch for the SDK's
HTTPS-only mode; every other adapter process gets `MPP_REQUIRE_HTTPS=0`.

## Canonical Values

Adapters return protocol objects, not SDK-native wrappers.

Challenge:

```json
{
  "id": "ch_abc123",
  "realm": "api.example.com",
  "method": "tempo",
  "intent": "charge",
  "request": {
    "amount": "1000",
    "currency": "USD",
    "recipient": "merchant"
  },
  "expires": "2099-01-01T00:00:00Z",
  "description": "optional",
  "digest": "optional",
  "opaque": "optional"
}
```

Credential:

```json
{
  "challenge": {
    "id": "ch_abc123",
    "realm": "api.example.com",
    "method": "tempo",
    "intent": "charge",
    "request": {}
  },
  "payload": {
    "type": "transaction",
    "signature": "0xabc123"
  },
  "source": null
}
```

Receipt:

```json
{
  "status": "success",
  "method": "tempo",
  "timestamp": "2026-01-29T12:00:00Z",
  "reference": "ref_123",
  "externalId": "optional",
  "extra": {}
}
```

Normalization rules:

- Omit absent optional fields, except `source` may be `null`.
- Use RFC3339 UTC timestamps with `Z`.
- Decode embedded `request` values to JSON objects.
- Header field order is never significant.
- JSON object key order is never significant.
- Base64url output uses RFC4648 URL-safe alphabet without padding.

## Example Calls

Parse a challenge:

```bash
printf '%s\n' '{
  "schema": 1,
  "op": "challenge.parse",
  "input": {
    "header": "Payment id=\"ch_abc123\", realm=\"api.example.com\", method=\"tempo\", intent=\"charge\", request=\"e30\""
  }
}' | ./adapter
```

Response:

```json
{
  "ok": true,
  "value": {
    "id": "ch_abc123",
    "realm": "api.example.com",
    "method": "tempo",
    "intent": "charge",
    "request": {}
  }
}
```

Format a receipt:

```json
{
  "schema": 1,
  "op": "receipt.format",
  "input": {
    "status": "success",
    "method": "tempo",
    "timestamp": "2026-01-29T12:00:00Z",
    "reference": "ref_123"
  }
}
```

Response:

```json
{
  "ok": true,
  "value": {
    "header": "eyJzdGF0dXMiOiJzdWNjZXNzIiwibWV0aG9kIjoidGVtcG8iLCJ0aW1lc3RhbXAiOiIyMDI2LTAxLTI5VDEyOjAwOjAwWiIsInJlZmVyZW5jZSI6InJlZl8xMjMifQ"
  }
}
```

Parse error:

```json
{
  "ok": false,
  "error": {
    "type": "parse_error",
    "message": "missing request parameter"
  }
}
```

## Minimal Adapter Skeletons

### TypeScript

```ts
type Req = { schema: 1; op: string; input: any }
type Res = { ok: true; value: any } | { ok: false; error: { type: string; message: string } }

const success = (value: any): Res => ({ ok: true, value })
const failure = (type: string, message: string): Res => ({ ok: false, error: { type, message } })

async function main() {
  const req: Req = JSON.parse(await new Promise<string>((resolve) => {
    let data = ''
    process.stdin.on('data', (chunk) => (data += chunk))
    process.stdin.on('end', () => resolve(data))
  }))

  let res: Res
  try {
    switch (req.op) {
      case 'challenge.parse':
        res = success(Challenge.deserialize(req.input.header))
        break
      case 'challenge.format':
        res = success({ header: Challenge.serialize(Challenge.from(req.input)) })
        break
      default:
        res = failure('unsupported_operation', req.op)
    }
  } catch (err) {
    res = failure(req.op.includes('parse') ? 'parse_error' : 'unknown_error', String(err))
  }
  process.stdout.write(JSON.stringify(res) + '\n')
}
```

### Python

```python
import json
import sys

def ok(value):
    return {"ok": True, "value": value}

def err(error_type, message):
    return {"ok": False, "error": {"type": error_type, "message": message}}

def handle(req):
    op = req["op"]
    data = req["input"]
    if op == "challenge.parse":
        challenge = parse_www_authenticate(data["header"])
        return ok(challenge_to_dict(challenge))
    if op == "challenge.format":
        challenge = Challenge(**data)
        return ok({"header": format_www_authenticate(challenge, challenge.realm)})
    return err("unsupported_operation", op)

try:
    print(json.dumps(handle(json.load(sys.stdin))))
except Exception as exc:
    print(json.dumps(err("unknown_error", str(exc))))
```

### Go

```go
type Request struct {
	Schema int             `json:"schema"`
	Op     string          `json:"op"`
	Input  json.RawMessage `json:"input"`
}

type Response struct {
	OK    bool        `json:"ok"`
	Value any         `json:"value,omitempty"`
	Error *ErrorValue `json:"error,omitempty"`
}

type ErrorValue struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

func main() {
	var req Request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		writeErr("unknown_error", err.Error())
		return
	}

	switch req.Op {
	case "challenge.parse":
		var in struct{ Header string `json:"header"` }
		json.Unmarshal(req.Input, &in)
		challenge, err := mpp.ParseChallenge(in.Header)
		if err != nil {
			writeErr("parse_error", err.Error())
			return
		}
		writeOK(toMap(challenge))
	default:
		writeErr("unsupported_operation", req.Op)
	}
}
```

### Rust

```rust
#[derive(serde::Deserialize)]
struct Request {
    schema: u8,
    op: String,
    input: serde_json::Value,
}

fn main() {
    let req: Request = serde_json::from_reader(std::io::stdin()).unwrap();
    let res = match req.op.as_str() {
        "challenge.parse" => {
            let header = req.input["header"].as_str().unwrap();
            match mpp::Challenge::parse(header) {
                Ok(challenge) => serde_json::json!({ "ok": true, "value": challenge }),
                Err(err) => serde_json::json!({
                    "ok": false,
                    "error": { "type": "parse_error", "message": err.to_string() }
                }),
            }
        }
        _ => serde_json::json!({
            "ok": false,
            "error": { "type": "unsupported_operation", "message": req.op }
        }),
    };
    println!("{}", res);
}
```

## Runner Shape

Pseudo-code:

```python
for manifest in discover("adapters/*/adapter.json"):
    adapter = Adapter(manifest)
    adapter.build()
    assert "challenge.parse" in adapter.capabilities

for vector in vectors:
    for scenario in vector.scenarios:
        if not matches_sdk_version(adapter, scenario.sdkVersions):
            continue
        for op, input_value, expected in expand_scenario(vector, scenario):
            actual = adapter.call(op, input_value)
            compare(normalize(expected), normalize(actual))
```

`scenario.sdkVersions` is an optional object keyed by adapter name. Values use
npm-style SemVer constraints with `=`, `<`, `<=`, `>`, or `>=`; whitespace-
separated comparators are combined with AND. Adapters not named in the object
remain applicable. Invalid expressions and non-SemVer installed versions are
runner errors, not skips. Unknown adapter keys are also runner errors.

Flow pseudo-code:

```python
server = ComplianceServer(flows)
for flow_case in flows:
    request = build_http_request(server.url, flow_case)
    response = adapter.call("http.payment_request", request)
    compare_response(flow_case, response)
```

The runner should never know language-specific commands. Adapters should never
know vector files, expected values, or comparison rules.
