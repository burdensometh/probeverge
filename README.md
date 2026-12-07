# ProbeVerge

ProbeVerge measures the largest datagram that an owned loopback route has actually proved safe, then binds message fragmentation and reassembly to that route generation. It is a small infrastructure product for exercising path-MTU decisions without scanning external hosts or requiring raw-socket privileges.

The important result is not “the last size that happened to receive a reply.” Every published value carries a proof interval for one exact path generation. A signed `ack` advances the safe lower bound, a signed `too_big` response narrows the upper bound, and an ordinary timeout remains ambiguous. Messages are split only with the current published value. Each fragment records byte range, total length, path generation, contract version, per-fragment digest and full-message digest; the assembly path rejects stale, overlapping, corrupt or cross-generation input before it counts coverage.

## What runs

- `probeverge demo` starts a real UDP server on loopback, probes a non-round maximum datagram, optionally interleaves a deterministic loss, fragments a byte sample, feeds the fragments to the receiver in reverse order and compares the completed bytes with the source.
- `probeverge serve` exposes the same product through an HTTP API bound to loopback. It can register multiple isolated route generations, measure them, produce fragments, accept fragments one at a time and retain evidence while a delivered message still references it.
- `probeverge sample-v1` is the historical v1 writer. It creates a genuine legacy evidence file rather than a hand-authored approximation.
- `probeverge replay` reads v1 or v2 evidence. V1 is migrated into the current interval and event model; unknown fields or inconsistent old records are rejected.
- `probeverge bench` runs a repeatable large-message fragmentation workload and checks every result through an independent ordered byte join plus SHA-256.

All networking entry points enforce loopback addresses. The simulated router understands `ack`, `drop`, `too_big`, delayed reply and corrupt reply actions keyed by attempt number. These actions exist to make product behavior repeatable; author-only defect probes and alternate expected results are not stored in this repository.

## Quick start

Use Go 1.23 or later.

```text
go test ./...
go run ./cmd/probeverge demo --route-max 1437 --bytes 8193 --interleave-loss=true
go run ./cmd/probeverge serve --listen 127.0.0.1:8088 --auto-route=true
```

The demo JSON contains the exact attempts, bound before and after every result, final published datagram, fragment ranges and source/completed digests. A successful default run publishes `1437`, produces fragments whose payload plus protocol overhead never exceeds that value and reports `byte_equal: true`.

The server starts one default route unless `--auto-route=false` is supplied. Its endpoints are:

| Method and path | Result |
| --- | --- |
| `GET /healthz` | process state and active route count |
| `GET /v1/routes` | active definitions plus any current evidence |
| `POST /v1/routes` | create an isolated loopback router from a path definition and optional failure plan |
| `POST /v1/routes/transition` | increment a logical route generation and invalidate unreferenced old evidence |
| `POST /v1/probes` | measure the current route under its per-route budget/low-peak policy and publish a safe datagram |
| `POST /v1/probes/receipts` | submit a late signed receipt for an attributed pending attempt |
| `GET /v1/probes/pending` | list unresolved attempts for a logical entry (`route_id/source/target/family` query) |
| `GET /v1/governance/budgets` | list durable per-entry probe time budgets |
| `POST /v1/fragments` | split base64 bytes using current proof without delivering them |
| `POST /v1/deliveries` | split and feed the frames through the production assembly path |
| `POST /v1/assemblies/accept` | accept one frame and return coverage or a precise rejection |
| `GET /v1/assemblies/{id}` | inspect coverage and retrieve completed bytes as base64 |
| `POST /v1/assemblies/{id}/ack` | release the completed message’s evidence lease |
| `POST /v1/cleanup` | release idle incomplete or acknowledged completed state |
| `GET /v1/snapshot` | export current evidence in version 2 format |

For example, after starting the default service:

```text
curl -sS http://127.0.0.1:8088/v1/routes
curl -sS -X POST http://127.0.0.1:8088/v1/probes \
  -H 'content-type: application/json' \
  -d '{"key":{"route_id":"loop-a","source":"127.0.0.1:41000","target":"127.0.0.1:42000","family":"ipv4"}}'
```

The `source` and `target` fields identify the simulated path; the router itself uses a separate ephemeral loopback UDP address returned by the route registration response.

## Correctness model

Path identity includes family, route ID and logical source/target. A generation is incremented whenever a change affects the packet contract. Evidence from old generations stays inspectable but cannot be used to fragment new traffic. A current evidence record maintains these invariants:

1. `conservative_seed <= published_datagram <= proven_safe`;
2. when present, `proven_safe < proven_too_big`;
3. attempt numbers and trusted receipt sequences are strictly increasing;
4. drop and untrusted outcomes do not advance either proof bound;
5. journal persistence succeeds before a new record becomes visible;
6. an active delivery lease prevents evidence invalidation.

Fragmentation subtracts the route family, transport and application header budgets from the published datagram. The receiver checks the same published budget, path digest and generation before accepting the payload. Coverage is an ordered set of non-overlapping half-open byte intervals. A message completes only when the union is exactly `[0,total)` and the assembled SHA-256 matches the declared message digest. Repeated identical frames are idempotent; a repeated offset with different bytes and any partial overlap are rejected without changing coverage.

## Per-route probe budgets and low-peak windows

Some loopback routes are fully verifiable, but the same logical entry is only
allowed to send **active** probes during a low-peak window. ProbeVerge models
this as a per-route governance contract attached when a route is registered
or configured:

```json
"governance": {
  "probe_time_budget": "2s",
  "late_receipt_window": "2m",
  "wait_for_window": false,
  "max_wait": "30s",
  "low_peak": {
    "enabled": true,
    "timezone": "UTC",
    "windows": [{"start": "01:00", "end": "06:00", "days": [1, 2, 3, 4, 5]}]
  }
}
```

- `probe_time_budget` is the cumulative active-probe time allowance for one
  **logical entry** (the generation-independent `family|route_id|source|target`
  key). Measured attempt time is deducted as probes run; `0` (the default)
  means unlimited. Distinct entries own separate ledgers and never deduct from
  each other; a generation transition of the same logical entry carries the
  remaining budget forward.
- `low_peak.windows` are daily recurring `HH:MM`/`HH:MM:SS` windows in the
  configured timezone (empty timezone is UTC); a start later than the end
  wraps past midnight, and optional `days` use `0=Sunday..6=Saturday`. When the
  gate is closed, `POST /v1/probes` returns `state: "low_peak_closed"` without
  sending a packet. With `wait_for_window: true` the call blocks until a window
  opens, bounded by `max_wait` and the request context; a timeout yields
  `state: "window_wait_timeout"`.
- A route whose current generation already has converged verified evidence is
  answered `state: "proven", already_proven: true` with **zero new attempts and
  zero budget charge**. Waiting for a window likewise never records the
  already-published value as new evidence.
- When the budget is reached the run stops with `state: "budget_exhausted"` and
  every attempt whose receipt had not arrived is retained as a durable
  **pending attempt** carrying entry, exact generation, attempt number, nonce,
  probed size, phase, budget epoch and a validity deadline. The budget ledger
  and pending registry are journaled (`budget_upsert`, `budget_charge`,
  `pending_open`, `pending_resolve`); on restart with the same journal file the
  service replays them and **continues spending the original remaining
  budget**, with the same pending attribution available.
- A late receipt is accepted through `POST /v1/probes/receipts` only when its
  nonce matches an open pending attempt, its HMAC and path/generation/nonce/
  size bindings verify, its sequence was not already counted, and the attempt
  is still inside its validity window and belongs to the current generation.
  A valid late receipt is counted once (the original attempt number is kept in
  `evidence.original_attempt`), advances the proof interval, and marks the
  pending `accepted`; duplicates return HTTP 409, expired/tampered/superseded
  receipts are rejected and mark the pending `expired`/`invalid`.
- The shard interface makes the distinction explicit: `POST /v1/fragments`
  and `POST /v1/deliveries` responses carry `evidence_state` as `"proven"`
  (trusted `ack`/`too_big` evidence exists for the generation) or
  `"pending_probe"` (only the conservative seed or unresolved work), plus
  `converged` and `pending_count`. A never-measured route can still be
  fragmented with the conservative seed, and the response labels that budget
  as pending rather than verified. `GET /v1/routes` includes the same
  projection under `governance` (policy, budget remaining/exhausted, window
  status, evidence state and pending attempts).

The default `probeverge serve` auto-route accepts the same controls as flags:

```text
probeverge serve --listen 127.0.0.1:8088 --journal var/journal.jsonl \
  --probe-budget 2s --low-peak-window 02:00-05:00
```

`configs/governed.json` is a runnable two-route example with separate budgets
and a low-peak window.

## Evidence persistence and old material

The optional `--journal` flag writes one JSON object per state transition, opens it with owner-only permissions and synchronizes each append before publishing the new in-memory record. Snapshots use an atomic temporary-file rename.

Generate and replay the representative old sample with the product’s real writer and reader:

```text
go run ./cmd/probeverge sample-v1 --out fixtures/evidence-v1.json
go run ./cmd/probeverge replay --in fixtures/evidence-v1.json --out var/evidence-v2.json
```

V1 named the total datagram `safe_size` and stored single-result strings. The v2 reader preserves the original timestamps and attempts, maps `ok`, `large` and `lost` to typed outcomes, and exposes a current record with a generation-bound published value. V2 never writes the old shape.

## Repeatable workload

```text
go run ./cmd/probeverge bench --bytes 16777216 --capacity 257 --rounds 3
```

The deliberately small capacity creates more than sixty-five thousand frames and exercises allocation plus range metadata at a representative scale. Each round reports split duration separately from the correctness reference, frame count, digest and byte equality. The reference concatenates exact ordered ranges and computes SHA-256; it does not call the receiver or reuse its completion decision.

## Repository map

- `internal/path`: route identity, generation registry, loopback UDP router and deterministic action plans.
- `internal/probe`: expansion/narrowing strategy, loss budget, bound transitions, per-path single-flight service, per-route time budgets, low-peak windows and late-receipt settlement.
- `internal/cache`: evidence invariants, durable journal, v1 migration, v2 snapshots, delivery leases, the per-entry budget ledger and pending-attempt registry.
- `internal/fragment`: byte-range frame contract, binary encoding, budget calculation and splitter.
- `internal/assembly`: interval index, bounded message state, duplicate/overlap behavior and cleanup.
- `internal/verify`: HMAC receipt binding, key rotation, fragment policy and final digest checks.
- `internal/control`: product service and HTTP API connecting those responsibilities.
- `cmd/probeverge`: process lifecycle and user commands.

The native tests cover route changes, receipt tampering, ambiguous loss, explicit too-big convergence, journal failure atomicity, old-sample migration, fragmentation budgets, out-of-order assembly, corrupt/overlapping fragments, evidence leases, the service flow and HTTP request validation.
