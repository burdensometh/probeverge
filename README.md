# ProbeVerge

ProbeVerge measures the largest datagram that an owned loopback route has actually proved safe, then binds message fragmentation and reassembly to that route generation. It is a small infrastructure product for exercising path-MTU decisions without scanning external hosts or requiring raw-socket privileges.

The important result is not “the last size that happened to receive a reply.” Every published value carries a proof interval for one exact path generation. A signed `ack` advances the safe lower bound, a signed `too_big` response narrows the upper bound, and an ordinary timeout remains ambiguous. Messages are split only with the current published value. Each fragment records byte range, total length, path generation, contract version, per-fragment digest and full-message digest; the assembly path rejects stale, overlapping, corrupt or cross-generation input before it counts coverage.

## What runs

- `probeverge demo` starts a real UDP server on loopback, probes a non-round maximum datagram, optionally interleaves a deterministic loss, fragments a byte sample, feeds the fragments to the receiver in reverse order and compares the completed bytes with the source.
- `probeverge dual` runs the two-candidate story: two local paths for one logical target are probed in parallel, the largest *trusted* payload wins, one path is then failed, in-flight traffic keeps its original path while new traffic fails over, and every decision is explained. `--alpha-lossy=true` shows the untrusted-path exclusion branch.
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
go run ./cmd/probeverge dual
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
| `GET /v1/snapshot` | export current evidence in version 2 format |
| `POST /v1/dual/groups` | register two local candidate paths for one logical target |
| `GET /v1/dual/groups` | list candidate-pair groups |
| `GET /v1/dual/groups/{name}` | inspect candidate states and message bindings |
| `POST /v1/dual/groups/{name}/probe` | probe both candidates in parallel |
| `POST /v1/dual/groups/{name}/select` | select the largest current-generation trusted payload |
| `POST /v1/dual/groups/{name}/fail` | mark one candidate failed and force failover for new traffic |
| `GET /v1/dual/groups/{name}/explain` | per-candidate evidence replay and full decision history |
| `POST /v1/dual/deliveries` | route a message: reuse its binding or select a path, then split and deliver |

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

## Two-candidate routing

`internal/dualpath` keeps exactly two local candidates for one logical target (same source, target and family; distinct route IDs). Its invariants are:

1. **Parallel probing, isolated evidence.** `ProbeBoth` measures the candidates concurrently, but each writes only to its own `cache.Record` keyed by its exact path generation. No bound, seed or published value is ever copied between candidates.
2. **Only current-generation trusted proofs route.** A candidate is selectable only when it is in the `proven` state, holds a proof containing at least one signed `ack`/`too_big` receipt, and its evidence record is still active at the matching generation. Drop-only or untrusted runs land in `failed` and never participate.
3. **Largest proven payload for new messages.** Among selectable candidates the selector maximizes `published_datagram - path overhead`, breaking ties by label for determinism.
4. **In-flight messages stay on their original path.** The first split for a message binds it to the chosen path identity. Later selections (including failover) change only new messages; the bound message keeps using the original path's pinned evidence until released.
5. **A failed path cannot export unproven values.** Marking a candidate failed removes it from selection while leaving its own record and leases intact. The surviving candidate's record is provably unchanged; `Explain` re-derives each record's bounds independently from its own receipts.
6. **Every decision is explainable.** Selection, unchanged re-selection, switch and failure each append a sequenced `DecisionEvent` with the reason, the chosen/previous/failed labels, the published payload and a snapshot of both candidates at that instant.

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
- `internal/dualpath`: two-candidate groups, parallel probing, trusted-only selection, message bindings and the explainable decision timeline.
- `internal/probe`: expansion/narrowing strategy, loss budget, bound transitions and per-path single-flight service.
- `internal/cache`: evidence invariants, durable journal, v1 migration, v2 snapshots and delivery leases.
- `internal/fragment`: byte-range frame contract, binary encoding, budget calculation and splitter.
- `internal/assembly`: interval index, bounded message state, duplicate/overlap behavior and cleanup.
- `internal/verify`: HMAC receipt binding, key rotation, fragment policy and final digest checks.
- `internal/control`: product service and HTTP API connecting those responsibilities.
- `cmd/probeverge`: process lifecycle and user commands.

The native tests cover route changes, receipt tampering, ambiguous loss, explicit too-big convergence, journal failure atomicity, old-sample migration, fragmentation budgets, out-of-order assembly, corrupt/overlapping fragments, evidence leases, the service flow and HTTP request validation. The dual-path tests additionally cover parallel probing, trusted-only selection, drop-only exclusion, deterministic tie-breaks, evidence-expiry exclusion, failover, in-flight message pinning across a switch, the guarantee that a failed candidate's values never reach the survivor, and the completeness of the decision timeline.
