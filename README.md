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
go run ./cmd/probeverge serve --listen 127.0.0.1:8088 --route-journal var/routes.txlog
```

The `--route-journal` flag persists the route lifecycle log; on startup the service replays it and continues committed route changes or rolls back prepared-but-uncommitted ones before registering the default demo route only when recovery restored none. The same log path can be declared as `route_journal.path` in a JSON config file.

The demo JSON contains the exact attempts, bound before and after every result, final published datagram, fragment ranges and source/completed digests. A successful default run publishes `1437`, produces fragments whose payload plus protocol overhead never exceeds that value and reports `byte_equal: true`.

The server starts one default route unless `--auto-route=false` is supplied. Its endpoints are:

| Method and path | Result |
| --- | --- |
| `GET /healthz` | process state and active route count |
| `GET /v1/routes` | active definitions plus any current evidence |
| `POST /v1/routes` | create an isolated loopback router from a path definition and optional failure plan; accepts `idempotency_key` |
| `POST /v1/routes/transition` | increment a logical route generation and rotate the UDP process, transport table and evidence disposition in one transaction; accepts `idempotency_key` |
| `GET /v1/routes/transactions` | every route lifecycle transaction with its state and explainable outcome |
| `GET /v1/routes/transactions/{id}` | one transaction view (commit state, lease disposition, close failures) |
| `POST /v1/routes/recover` | replay the route transaction log and continue committed changes or roll back prepared ones |
| `POST /v1/probes` | measure the current route and publish a safe datagram |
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

## Route lifecycle transactions

Route registration and generation rotation touch four coupled pieces: the `pathspec.Registry` (logical definitions and history), the loopback UDP router process, the service transport/route table and the evidence records with their delivery leases. Each change runs as an explicit `prepare → commit → abort` transaction in `internal/control` backed by the append-only, fsynced `internal/routetx` log:

1. **Prepare** validates the definition and action plan, resolves the exact after-generation (including the registry's generation assignment), durably appends a `prepared` record, snapshots the old evidence leases and starts the new UDP router. Nothing is visible yet: readers still see the old route (or no route for a registration).
2. **Commit** first appends a `committed` record and syncs it — the atomic commit point. It then swaps the registry and the dual-key route table (identity key plus path key) under one lock, publishing the complete new route (definition + live router + transport) at once. The old router is closed only after the swap; a close failure is recorded on the transaction as `close_failures` rather than rolling back an already committed route.
3. **Abort** appends an `aborted` record when possible and closes the staged router. A failure before the durable commit leaves the route set exactly as it was; the original error and any cleanup error are both returned and retained in the transaction view.

Because the commit record is durable before the in-memory swap, crash recovery (`Service.RecoverRouteTransactions`, also exposed as `POST /v1/routes/recover` and run automatically by `serve --route-journal <path>`) folds the log per transaction id and decides:

- latest state `committed` → **continue**: the folded final route set is reconstructed in the registry and table and its UDP routers are restarted;
- latest state `prepared` → **rollback**: a live staged router is aborted and closed, and a log-only intent receives a recovery `aborted` record;
- latest state `aborted` → settled. A torn final JSON line from a mid-write crash is treated as an incomplete intent and rolled back; corruption in an earlier complete line is an error.

Retries are explainable too. A request carrying `idempotency_key` with the same payload returns the original transaction result (marked `idempotent_replay` and starting no second router); the same key with a different payload is an `idempotency_key_conflict`; concurrent identical keys coalesce onto one in-flight transaction. Without a key, the registry's route uniqueness check gives the same guarantee.

Old message leases keep a deterministic outcome. A transition whose old evidence has active `DeliveryRefs` reports `evidence.action = retained_lease` with the lease list and registers the old generation for deferred retirement; the old evidence stays active (the store refuses invalidation while refs exist). When the last lease is released through `POST /v1/assemblies/{id}/ack` or `POST /v1/cleanup`, the retired evidence is invalidated durably with a reason referencing the transaction id, and the audit converges to a healthy report. A transition with no leases invalidates the old evidence at commit and reports `evidence.action = invalidated`; a journal failure during invalidation is reported as `invalidation_failed` and retried on later lease release. `Service.Close` aborts any prepared transaction and closes every router, aggregating per-route close errors instead of losing the first one.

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
- `internal/routetx`: durable prepare/commit/abort route transaction log, folding and recovery decisions.
- `internal/probe`: expansion/narrowing strategy, loss budget, bound transitions and per-path single-flight service.
- `internal/cache`: evidence invariants, durable journal, v1 migration, v2 snapshots and delivery leases.
- `internal/fragment`: byte-range frame contract, binary encoding, budget calculation and splitter.
- `internal/assembly`: interval index, bounded message state, duplicate/overlap behavior and cleanup.
- `internal/verify`: HMAC receipt binding, key rotation, fragment policy and final digest checks.
- `internal/control`: product service and HTTP API connecting those responsibilities.
- `cmd/probeverge`: process lifecycle and user commands.

The native tests cover route changes, receipt tampering, ambiguous loss, explicit too-big convergence, journal failure atomicity, old-sample migration, fragmentation budgets, out-of-order assembly, corrupt/overlapping fragments, evidence leases, the service flow and HTTP request validation. The route transaction tests additionally cover prepare/commit/abort atomicity, injected router and log failures, idempotent replay and key conflicts, concurrent duplicate coalescing, lease retention and deferred invalidation, close-failure aggregation, durable crash recovery (continue versus rollback, torn log tails and repeated recovery), and the transaction HTTP API.
