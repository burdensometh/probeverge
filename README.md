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
| `POST /v1/probes` | measure the current route and publish a safe datagram |
| `POST /v1/fragments` | split base64 bytes using current proof without delivering them |
| `POST /v1/deliveries` | split and feed the frames through the production assembly path |
| `POST /v1/assemblies/accept` | accept one frame and return coverage or a precise rejection |
| `GET /v1/assemblies` | list views, with `?state=`, `?outcome=delivered\|revoked`, `?reason=` and `?limit=` filters |
| `GET /v1/assemblies/delivered` | completed/delivered messages only, with delivery and lease status |
| `GET /v1/assemblies/revoked` | terminal revocation tombstones only, each with its reason and original-evidence attribution |
| `GET /v1/assemblies/{id}` | inspect coverage and retrieve completed bytes as base64 |
| `GET /v1/assemblies/{id}/revocation` | the immutable revocation record (reason, time, path generation, digest, budget) |
| `POST /v1/assemblies/{id}/revoke` | place a message in the irreversible `revoked` terminal state; body `{"reason":"...","detail":"..."}` (the `/cancel` and `/abort` routes and `cancel_reason`/`revoke_reason` aliases are accepted) |
| `POST /v1/revocations` | collection-style revocation with `{"message_id":"...","reason":"..."}`; `GET /v1/revocations` lists tombstones |
| `POST /v1/assemblies/{id}/ack` | release the completed message’s evidence lease |
| `POST /v1/cleanup` | release idle incomplete or aged completed/revoked state |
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

### Revocation terminal state

A message that the upper layer abandons after reassembly (a cancelled receive) gets an explicit `revoked` terminal state instead of looking like a normal acknowledgement. The revocation is attributed to the exact original evidence — path identity with generation, contract, total length, full-message digest and published budget — and records a non-empty machine-readable reason plus timestamp. The invariants are:

1. `revoked` is terminal and idempotent: repeating the revocation returns the same verdict and preserves the first reason and timestamp; no operation (including `ack`) transitions a revoked message back to `complete`.
2. Any later frame carrying the revoked message id — a network retry, a late fragment or a re-delivered split — receives the `revoked` receipt (`code: message_revoked`, HTTP `409`) before policy evaluation and never creates or re-declares the message.
3. Delivered (`complete`) and revoked outcomes are queried through separate collections (`Manager.Delivered`/`Manager.Revoked`, `GET /v1/assemblies/delivered` and `/revoked`, or `?outcome=...`); revoked entries always carry their reason.
4. Revocation does **not** release the path evidence lease. The pin on the generation record stays until the revoked tombstone ages past `revoked_keep_time` and `POST /v1/cleanup` purges the record and its lease together; only then is the old message evidence considered unused and route invalidation allowed.
5. Assembly snapshots persist revoked tombstones; restoring them reinstalls the terminal verdict, and replaying their frames still yields `revoked`.

The evidence store’s `Record.Clone` deep-copies `delivery_refs` so lease accounting visible through `Get`/`List`, the audit report and journal analysis matches the pins held by the assembly manager.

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
- `internal/probe`: expansion/narrowing strategy, loss budget, bound transitions and per-path single-flight service.
- `internal/cache`: evidence invariants, durable journal, v1 migration, v2 snapshots and delivery leases.
- `internal/fragment`: byte-range frame contract, binary encoding, budget calculation and splitter.
- `internal/assembly`: interval index, bounded message state, duplicate/overlap behavior, the attributed `revoked` terminal tombstone with separate delivered/revoked queries and lease-aware cleanup.
- `internal/verify`: HMAC receipt binding, key rotation, fragment policy and final digest checks.
- `internal/control`: product service and HTTP API connecting those responsibilities.
- `cmd/probeverge`: process lifecycle and user commands.

The native tests cover route changes, receipt tampering, ambiguous loss, explicit too-big convergence, journal failure atomicity, old-sample migration, fragmentation budgets, out-of-order assembly, corrupt/overlapping fragments, evidence leases, revocation terminality (retry/duplicate/reopen immutability, separate outcome queries and lease release only after tombstone retention), the service flow and HTTP request validation.
