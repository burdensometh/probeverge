# ProbeVerge

ProbeVerge measures the largest datagram that an owned loopback route has actually proved safe, then binds message fragmentation and reassembly to that route generation. It is a small infrastructure product for exercising path-MTU decisions without scanning external hosts or requiring raw-socket privileges.

The important result is not “the last size that happened to receive a reply.” Every published value carries a proof interval for one exact path generation. A signed `ack` advances the safe lower bound, a signed `too_big` response narrows the upper bound, and an ordinary timeout remains ambiguous. Messages are split only with the current published value. Each fragment records byte range, total length, path generation, contract version, per-fragment digest and full-message digest; the assembly path rejects stale, overlapping, corrupt or cross-generation input before it counts coverage.

## What runs

- `probeverge demo` starts a real UDP server on loopback, probes a non-round maximum datagram, optionally interleaves a deterministic loss, fragments a byte sample, feeds the fragments to the receiver in reverse order and compares the completed bytes with the source.
- `probeverge serve` exposes the same product through an HTTP API bound to loopback. It can register multiple isolated route generations, measure them, produce fragments, accept fragments one at a time and retain evidence while a delivered message still references it.
- `probeverge sample-v1` is the historical v1 writer. It creates a genuine legacy evidence file rather than a hand-authored approximation.
- `probeverge replay` reads v1, v2 or v3 evidence. V1 and v2 are migrated into the current interval and event model; unknown fields or inconsistent old records are rejected. Migrations write version 3 only.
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
| `GET /v1/assemblies/{id}` | inspect coverage and retrieve completed bytes as base64 |
| `POST /v1/assemblies/{id}/ack` | release the completed message’s evidence lease |
| `POST /v1/cleanup` | release idle incomplete or acknowledged completed state |
| `GET /v1/snapshot` | export current evidence in version 3 format |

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
6. an active delivery lease prevents evidence invalidation;
7. the compaction watermark stays below the surviving evidence, and the pending attempt boundary covers every settled attempt.

Fragmentation subtracts the route family, transport and application header budgets from the published datagram. The receiver checks the same published budget, path digest and generation before accepting the payload. Coverage is an ordered set of non-overlapping half-open byte intervals. A message completes only when the union is exactly `[0,total)` and the assembled SHA-256 matches the declared message digest. Repeated identical frames are idempotent; a repeated offset with different bytes and any partial overlap are rejected without changing coverage.

## Evidence persistence and old material

The optional `--journal` flag writes one JSON object per state transition, opens it with owner-only permissions and synchronizes each append before publishing the new in-memory record. Snapshots use an atomic temporary-file rename.

Snapshots are version 3. Every record carries, next to the v2 proof fields, the receipt `key_generation` that vouched for its trusted receipts, the `last_compacted_event` log-compaction watermark and the `pending_attempt_boundary` below which all attempts are settled. Trusted evidence events also record the signing `key_id`. After a recovery these fields decide whether old receipts are still trustworthy under the current keyring (`receipt_trust` in the audit report) and which events the stored bounds already fold in. Journal compaction stamps the watermark of the last dropped event into the record. Recovery replays the surviving events over the compaction base — the seed bounds when nothing was compacted, the stored bounds otherwise — and accepts the record only when the replay lands exactly on the stored interval, so the recovered interval always matches an event-by-event replay of the pre-migration history.

Generate and replay the representative old sample with the product’s real writer and reader:

```text
go run ./cmd/probeverge sample-v1 --out fixtures/evidence-v1.json
go run ./cmd/probeverge replay --in fixtures/evidence-v1.json --out var/evidence-v3.json
```

V1 named the total datagram `safe_size` and stored single-result strings. The reader preserves the original timestamps and attempts, maps `ok`, `large` and `lost` to typed outcomes, and exposes a current record with a generation-bound published value. V2 lacked the key generation and the compaction watermark; the migration derives the watermark from the first surviving event, sets the pending boundary to the last settled attempt and leaves the key generation unknown. Migration reads v1, v2 and v3 but writes v3 only. It never modifies the source file — migrating a file onto itself is refused — and the atomic destination write plus preserved timestamps make an interrupted migration safe to retry: every retry of the same input converges to one unique result.

## Repeatable workload

```text
go run ./cmd/probeverge bench --bytes 16777216 --capacity 257 --rounds 3
```

The deliberately small capacity creates more than sixty-five thousand frames and exercises allocation plus range metadata at a representative scale. Each round reports split duration separately from the correctness reference, frame count, digest and byte equality. The reference concatenates exact ordered ranges and computes SHA-256; it does not call the receiver or reuse its completion decision.

## Repository map

- `internal/path`: route identity, generation registry, loopback UDP router and deterministic action plans.
- `internal/probe`: expansion/narrowing strategy, loss budget, bound transitions and per-path single-flight service.
- `internal/cache`: evidence invariants, durable journal, v1/v2 migration, v3 snapshots and delivery leases.
- `internal/fragment`: byte-range frame contract, binary encoding, budget calculation and splitter.
- `internal/assembly`: interval index, bounded message state, duplicate/overlap behavior and cleanup.
- `internal/verify`: HMAC receipt binding, key rotation, fragment policy and final digest checks.
- `internal/control`: product service and HTTP API connecting those responsibilities.
- `cmd/probeverge`: process lifecycle and user commands.

The native tests cover route changes, receipt tampering, ambiguous loss, explicit too-big convergence, journal failure atomicity, old-sample migration, fragmentation budgets, out-of-order assembly, corrupt/overlapping fragments, evidence leases, the service flow and HTTP request validation.
