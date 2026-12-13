# cells-controller

## Live fleet library

`fleet::Controller` runs inside the operator CLI today, not as an HTTP service.
It serializes placement with a local file lock and stores name, host and ID in
SQLite before/after dispatch. Scheduling prefers free CPU, then RAM, then disk.
The host independently charges guest RAM plus overhead and verifies each start.
Do not share the SQLite file over a network or run independent controllers for
one fleet. Hosts are authoritative for live inventory and deadlines. A failed
transport is never automatically retried on a second host. Refresh inventory
before manually retrying; there is no distributed exactly-once protocol yet.

## Offline simulator

Stage 1 is a local, single-user simulation library backed by SQLite. It has
no HTTP listener, credentials, background workers, or access to live hosts.
Check out [cells-core](https://github.com/bitop-cells/cells-core) alongside it
and run `cargo test --locked`. The [CLI](https://github.com/bitop-cells/cells-cli)
provides the `cells-ctl sim` command.

## Reservations and deletion

One database represents a trusted test fleet and a single idempotency scope.
Use a new file for each simulation. Create requests serialize in an immediate
transaction, replan against remaining capacity, and persist the request key,
random Cell ID, original deadline and reservation together. Retrying the key
returns the current record, including after deletion. Reusing the key for a
different spec fails. Starts increment the generation and never extend the lease.

Stop releases compute but preserves disks. Delete is terminal. The simulated
object inventory tracks access, VM, network, root and scratch independently of
the reservation. Delete first revokes access. An offline host or a leftover
object keeps the state at `deleting` with the previous reservation charged.
Only an empty inventory on a reachable host permits `deleted`. Capacity is
derived from live reservations, not incremented on every delete request.

Every operation checks expirations and retries pending cleanup. There is no
background expiration when the CLI is idle. The simulated objects are rows,
not a proof of physical teardown. Stage 2 must replace this assumption with
independent host supervision, generation checks and observed cleanup. Do not
use this unauthenticated library as a network service.
