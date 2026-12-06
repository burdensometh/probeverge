# ProbeVerge

ProbeVerge measures the largest datagram that an owned loopback route has actually proved safe, then binds message fragmentation and reassembly to that route generation. It is a small infrastructure product for exercising path-MTU decisions without scanning external hosts or requiring raw-socket privileges.

The important result is not “the last size that happened to receive a reply.” Every published value carries a proof interval for one exact path generation. A signed `ack` advances the safe lower bound, a signed `too_big` response narrows the upper bound, and an ordinary timeout remains ambiguous. Messages are split only with the current published value. Each fragment records byte range, total length, path generation, contract version, per-fragment digest and full-message digest; the assembly path rejects stale, overlapping, corrupt or cross-generation input before it counts coverage.

## What runs

- `probeverge demo` starts a real UDP server on loopback, probes a non-round maximum datagram, optionally interleaves a deterministic loss, fragments a byte sample, feeds the fragments to the receiver in reverse order and compares the completed bytes with the source.
- `probeverge serve` exposes the same product through an HTTP API bound to loopback. It can register multiple isolated route generations, measure them, produce fragments, accept fragments one at a time and retain evidence while a delivered message still references it. With `--state-dir` it durably logs accepted intervals and recovers unfinished messages after a restart, verifying each recovered interval set against the exact evidence commit it was accepted under.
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
| `GET /v1/assemblies/{id}` | inspect coverage and retrieve completed bytes as base64 |
| `POST /v1/assemblies/{id}/ack` | release the completed message’s evidence lease |
| `POST /v1/cleanup` | release idle incomplete or acknowledged completed state |
| `POST /v1/recover` | replay the durable receiver log and verify every interval against its evidence commit |
| `GET /v1/recovery` | report the startup/current recovery result |
| `GET /v1/snapshot` | export current evidence in version 2 format |
| `GET /v1/audit` | consistency report over routes, evidence leases and assembly state |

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

## Evidence persistence and old material

The optional `--journal` flag writes one JSON object per state transition, opens it with owner-only permissions and synchronizes each append before publishing the new in-memory record. Snapshots use an atomic temporary-file rename.

Generate and replay the representative old sample with the product’s real writer and reader:

```text
go run ./cmd/probeverge sample-v1 --out fixtures/evidence-v1.json
go run ./cmd/probeverge replay --in fixtures/evidence-v1.json --out var/evidence-v2.json
```

V1 named the total datagram `safe_size` and stored single-result strings. The v2 reader preserves the original timestamps and attempts, maps `ok`, `large` and `lost` to typed outcomes, and exposes a current record with a generation-bound published value. V2 never writes the old shape.

## Receiver recovery across restarts

A receiver started with durable state keeps accepting unfinished messages across process restarts. The `serve` command accepts `--state-dir DIR`, which writes `DIR/evidence.journal` (the same evidence journal as `--journal`) and `DIR/assembly.journal` (an append-only, owner-only, fsynced JSON event log of accepted frames, completions, acknowledgements and releases). The explicit `--journal` and `--assembly-journal` flags override the derived locations; the strict JSON config supports the same pair through `journal.path` and `journal.assembly_path`. The standalone `probeverge recover --state-dir DIR` command replays and verifies the state without serving HTTP and exits non-zero when recovery is blocked.

Recovery is commit-bound, not just keyed by path:

- Every durable frame event carries an `evidence_commit` binding: the evidence journal line sequence and SHA-256 hash plus the path identity, path digest, generation, published budget and record timestamp of the exact commit that authorized the acceptance.
- On restart the evidence journal is replayed into a full commit index. Each recovered interval set is re-verified against the **exact bound commit** — the frame policy is rebuilt from that historical record, with evidence-age enforcement disabled — and the frame digests and byte ranges are rechecked. The current path record is never substituted for a missing or different commit.
- If the original evidence commit is absent, altered or disagrees with the recovered ranges, recovery fails closed with a typed `recovery_blocked` error (`evidence_commit_missing` / `evidence_commit_mismatch` / `contract_disagreement` / …). With `serve` this aborts startup (non-zero exit and a precise log line); `POST /v1/recover` and `GET /v1/recovery` return HTTP 409 with the same code. Operators must restore the original evidence journal or quarantine the state directory rather than silently continuing on the current route.

The message lifecycle survives restart with its guarantees intact:

- **Collecting** messages restore their exact non-overlapping intervals and buffered payloads; the caller can post the missing frames and complete the message.
- **Complete but unacknowledged** messages restore their assembled bytes and digest, so `GET /v1/assemblies/{id}` returns the same `data_base64` and receipt; the evidence delivery lease is reconstructed from the replayed `pin`/`unpin` references (recovery reconciles lease flags without re-pinning, which would double-count).
- **Acknowledged** messages persist an `ack` event and release the evidence lease. A repeated submission still returns the same completion while the state is retained; once `POST /v1/cleanup` evicts it (or the retention window elapses), a durable `release` marker becomes a tombstone. Any later frame for that ID is answered `state=released, code=message_released` without creating state, pinning evidence or counting buffer bytes, even after another restart. Repeated acknowledgement is idempotent.
- Cleanup only removes path/evidence records whose delivery references are zero: `Store.Invalidate` and route transitions refuse records with active leases, and assembly cleanup unpins before deleting. A narrow crash window between a `pin` append and the first durable frame is reconciled by releasing the orphaned reference during recovery.

## Repeatable workload

```text
go run ./cmd/probeverge bench --bytes 16777216 --capacity 257 --rounds 3
```

The deliberately small capacity creates more than sixty-five thousand frames and exercises allocation plus range metadata at a representative scale. Each round reports split duration separately from the correctness reference, frame count, digest and byte equality. The reference concatenates exact ordered ranges and computes SHA-256; it does not call the receiver or reuse its completion decision.

## Repository map

- `internal/path`: route identity, generation registry, loopback UDP router and deterministic action plans.
- `internal/probe`: expansion/narrowing strategy, loss budget, bound transitions and per-path single-flight service.
- `internal/cache`: evidence invariants, durable journal, exact commit index, v1 migration, v2 snapshots and delivery leases.
- `internal/fragment`: byte-range frame contract, binary encoding, budget calculation and splitter.
- `internal/assembly`: interval index, bounded message state, duplicate/overlap behavior, durable event log, commit-verified restart recovery, ack tombstones and cleanup.
- `internal/verify`: HMAC receipt binding, key rotation, fragment policy and final digest checks.
- `internal/control`: product service and HTTP API connecting those responsibilities.
- `cmd/probeverge`: process lifecycle and user commands.

The native tests cover route changes, receipt tampering, ambiguous loss, explicit too-big convergence, journal failure atomicity, old-sample migration, fragmentation budgets, out-of-order assembly, corrupt/overlapping fragments, evidence leases, the service flow and HTTP request validation. The recovery tests additionally cover partial-message continuation across a real process restart, identical results for completed-unacknowledged messages, commit-missing/mismatch blocking without current-path substitution, durable ack/release tombstones that keep repeated submissions out of the buffer, lease reconstruction and audit consistency.
