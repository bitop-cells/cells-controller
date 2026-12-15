# cells-controller

Start with [Install Bitop Cells](https://docs.cells.bitop.dev/docs/operators/installation)
and [Register a worker](https://docs.cells.bitop.dev/docs/operators/hosts).
Build with `--features pg`. Use `deploy/bootstrap.py` once for a new
authority and `deploy/schedule.py --local` to prepare a private controller
directory and separate client bundles offline. Install only `_controller/`
on the controller. The other folders hold client material. Keep the CA
key offline. The Linux service in `deploy/self-host/` expects a dedicated
`cells-control` user, private bind addresses and a persistent state directory.
The existing cluster publication option is separate.

## Cluster controller

Build and test with `cargo build --locked --features pg --release` and
`cargo test --locked --features pg`. Set CELLS_PG_DIR to a read-only
projection of password and ca.crt and CELLS_PG_HOST to a verified DNS name
(database and role: cells). The server requires TLS 1.3 with X25519MLKEM768.
With PG configured, the ready subcommand checks ledger access. One writer
session and a separate placement lock protect a single deployment. Never run
an independent SQLite scheduler against these hosts. CELLS_SITES points to
an operator-managed JSON map from each enrolled alias to region, zone, pool,
arch and trust labels. The roster must match exactly.

To verify quota recovery and audit updates in a disposable database, put
PostgreSQL's `initdb` and `pg_ctl` on PATH and run as an unprivileged user.
This test uses a private Unix socket and disables TCP. It was tested with
PostgreSQL 17.

```sh
cargo test --locked --features pg isolated_postgres_quota_recovery -- --ignored
```

## Isolated terminal checks

The optional `terminal` feature includes PostgreSQL and adds
`POST /v1/cells/{id}/terminal` to the private management API. The normal
`pg` build omits this route. Use `../cells-web/check terminal` with
disposable identities and the test helper described in that repository.

Each exchange requires a dedicated, linked compute runner and an exact
assignment to its running Ubuntu Cell. The controller checks launch
network approval, host, generation and lease. It binds the guest session
key to the runner, owner, Cell, generation and terminal ID. The ledger
records the request ID and outcome without terminal content. Each runner
can submit 32 requests in a rolling second per controller process.
A request with an uncertain outcome is never resubmitted. Read the
previous cursor with a fresh request ID before deciding what to do next.

## Member application snapshots in isolation

The `previews` feature includes PostgreSQL and adds the private share,
revoke, list and open operations in the [preview contract](https://github.com/bitop-cells/cells-docs/blob/main/API.md#experimental-member-app-snapshots).
The normal `pg` build omits them. Use `../cells-web/check previews`
with the isolated Firecracker and renderer fixtures. Keep them out of
the live deployment.

The runner can offer one service on its own isolated Ubuntu Cell to
its linked member. A member open consumes the offer before any guest
read. Cancellation can still withhold an in-flight result. Process
restart, link replacement or a lifecycle or project change on that
worker invalidates outstanding offers. The ledger retains operation
metadata only. A successful capture does not prove browser delivery.

The disposable renderer uses a private `app-preview.sock` in the state
directory, mode 0600 under the same owner. The controller accepts one
capture at a time. It sends a bounded document, shuts down its write
half and expects one PNG followed by EOF. The controller needs no
browser, Docker access or new network port.

## Temporary member access in isolation

Build the [disposable stack](https://github.com/bitop-cells/cells-web#verify-browser-access)
with `member`. The standard `pg` build omits the routes. The lab uses a
separate proof key at `state/member-portal.key`. Without it the controller
refuses offers and personal access. A member certificate alone cannot
establish an active portal login.

A linked runner can offer files or a terminal on one generation of an
offline Ubuntu Cell for 15 to 120 seconds. One login binds the grant.
Every operation checks the original assignment and worker connection.
The first successful resume transfers the attachment to the new tab.
After an uncertain open, recover by reading the existing channel. Never
resend input to learn whether it arrived.

The registry is in memory. A controller restart, worker replacement or
a lifecycle change on the worker can invalidate several offers at once.
Audit rows record the runner, Cell, operation and outcome. They omit login
bindings, paths, input and output. Follow the
[wire contract](https://github.com/bitop-cells/cells-docs/blob/main/API.md#experimental-browser-access).

## Opt-in two-worker relay

The cross-worker library is exercised by `python3 -B tests/relay.py` and
the full controller check. It creates disposable identities and binds
only ephemeral loopback sockets. By default project connections still
require one worker. To allow one runner to connect two members on different
workers, set `CELLS_RELAY_RUNNER` to that dedicated runner's label on the
controller. The runner also needs project approval, both workers need
the opt-in marker and the matching supervisor and link, and the project
must have exactly one directed rule. Placement still prefers one worker.
No host selection or new public port is exposed.

Data connections use a distinct TLS protocol. The controller pairs only
the exact worker leaves pinned to the current control sessions. A pair
reserves one of 16 slots, has two seconds to join and expires with the
policy. Each worker gets a separate 32-byte ticket. The registry drops a pending pair
when its timer or control session ends. The controller can
read relayed traffic. Applications needing end-to-end secrecy must do
their own encryption.

The controller takes fresh worker observations, records both hosts and
rechecks the ledger before issuing tickets for each stream. Only one split
grant may be active at a time. Loss of either control session cuts the
streams. Both workers must confirm withdrawal to release the membership
hold early. If a reply is missing, request withdrawal with a fresh key or
wait for expiry and the five-second accounting margin. Before rollback
withdraw the grant, delete both project guests, remove the markers and
restore the runner policy. Remove `CELLS_RELAY_RUNNER` to disable the data
protocol on the existing worker gateway.

## Delegated tasks

The PG build adds durable task history on startup. Configure
`CELLS_TASK_GRANTS` with a read-only JSON array of approved plans to
enable execution through a service submitter and a dedicated service
runner. A member can read only their own history. A submitter needs an
active grant. Neither identity can touch fleet operations. Use a separate
executor with a persistent journal and a pinned project directory.

Plans omit `service_port` by default. A reviewed plan can bind exactly one
integer port from 1024 to 65535 in the digest for a private, first-boot
Cell. The caller never chooses it. Only its submitting agent
can request a single audited `GET /` during the active task. The controller
selects the target and rechecks authority before returning any guest text.
See the [service contract](https://github.com/bitop-cells/cells-docs/blob/main/API.md#one-use-task-service).

See the [task protocol](https://github.com/bitop-cells/cells-docs/blob/main/API.md#delegated-tasks)
and [executor setup](https://github.com/bitop-cells/cells-mcp#controller-managed-tasks).
The roster and grant file are read at startup. Coordinate any rollout
with existing claims, credentials, and the current single writer.

## Sandbox inventory

`GET /v1/sandboxes` lets a dedicated service runner (service kind, quota 1
to 8, no task grant) recover its own recorded sandboxes. Every other role,
method, idempotency key, query or body is refused. One read-only snapshot
returns `{"cells":[{"id","name","request_id"}]}` ordered by ID. Each entry
is the actor's unreleased ownership of a current assignment from its own
successful launch. Its name must be `sandbox-` and the first 12 hex digits
of the original key. Hosts, addresses and other actors are never returned.
A released, reassigned or renamed Cell is omitted. More than 8 rows or a
malformed row fails with 503 rather than a partial list. The controller
calls no worker. Query each Cell's status separately.

## Workspace inventory

`GET /v1/workspace` lets an authenticated `member` inspect its explicitly owned
dedicated service runners. Each runner opts in through an optional
`compute_owner` string in `accounts.json` naming an existing `member`, validated
after task grants are applied (task-granted runners and all other roles are
rejected, and ownership is never inferred). Every other role, method,
idempotency key, query, `Origin` header or body is refused. One read-only
snapshot returns `{"task_owner","observed_at","agents":[{"name","quota","used","cells":[{"id","name","created_at"}]}]}`
with agents ordered by name and cells ordered by ID, including empty owned
runners. `used` counts unreleased ownership reservations with the same quota
predicate (including pending and unconfirmed launches); `cells` lists only
assigned successful sandboxes using the `/v1/sandboxes` joins, with `created_at`
floored from launch `started_at`. Request IDs, hosts, team fields and guest
content are never returned. More than 32 agents, more than 8 listed cells on
any runner, or any malformed or ambiguous row fails with 503 rather than a
partial view. The controller calls no worker and writes no ledger row.

`GET /v1/workspace/observed` applies the same member and request checks.
It adds an optional `observation` with power state, generation, lease expiry
and sample time. The authenticated session keeps recent inventory. On a
cache miss the controller can request a list from each relevant idle worker
at most once per ten seconds, unless lifecycle dispatch clears the cache.
It waits up to 1.5 seconds across all workers, then checks ownership again.
The list skips ledger reconciliation and guest commands. The worker still
performs its standard cleanup of expired leases. A slow inventory can keep
the worker link busy after the member response has returned. Missing,
stale or near-expiry samples leave the assignment visible without status.
Upgrade the controller before the portal and reverse that order for rollback.

`GET /v1/workspace/streams` uses the same member credential and fixed
request shape. It lists unclosed, unexpired project receipts by linked
runner with a single established TCP stream total per project. A confirmed
receipt records the original acknowledgement. Only a current worker
reading can supply a count. Zero means idle at observation time. A missing
or inconsistent reading gives `open: null`, including after approval
withdrawal or a worker reconnect. A shared worker receives at most one
batch of up to eight keys. More keys leave that worker's counts unknown.
Stream sampling uses the existing advisory slot and never sends commands
to guests. It does not change assignments, permissions, quota or grants.
Only the runner's existing API returns directed rules and per-rule counts.

### Cell activity in the disposable stack

The optional `insights` build adds the [member activity read](https://github.com/bitop-cells/cells-docs/blob/main/API.md#member-cell-activity).
The log shows the last 20 operations attributable to the linked agent on
one current assignment. Times indicate when the request was recorded.
The state is the latest recorded outcome. No command, file name, terminal
data or guest output is included.

Only an idle worker advertising bounded measurements is sampled. One
sample can run every two seconds per worker until a lifecycle operation
resets the limit. The controller leaves one queue position available
for ordinary commands. It waits at most 1.5 seconds for the reading,
then checks the assignment, boot history and link again. A missing
measurement leaves the history available if ownership still matches.

Access follows the runner's **current** `compute_owner`. Before changing
that link, retire the old owner's assignments and verify cleanup.
Otherwise the new member can see those assignments and the associated
runner history. Leave this feature off in a standard installation.

### Member lifecycle controls in the disposable stack

The `lifecycle` feature lets a linked runner offer one change on an
isolated Ubuntu Cell. The [test portal](https://github.com/bitop-cells/cells-web/blob/main/PORTAL.md#one-approved-cell-action)
must also sign the member's confirmation with a separate short-lived
login binding. A member certificate alone cannot dispatch a change.

The controller holds approvals in memory. A worker connection change,
a conflicting lifecycle change or a controller restart invalidates
outstanding offers. Only the first matching confirmation consumes
an offer. Revocation or sign-out can cancel that attempt through its
final check at the worker link. Neither can recall an admitted command.

The writer records both the member confirmation and the runner operation.
A command that missed its deadline before transmission retains its spent
IDs with an `-unsent` suffix on the operation verbs. A lost reply after
transmission leaves an uncertain outcome. Check the ledger and worker.
An empty inventory alone cannot release quota for an unconfirmed member
deletion. Verify both the unit and the disk before resolving a reservation.
Keep this experiment out of the standard deployment.

### Shared team budgets in a disposable installation

The optional `budgets` feature adds a second limit across dedicated
service runners. A team shares capacity. Each runner keeps its own
quota, member, network approvals and exclusive access to its Cells.
There is no team API or change to the standard client.

1. Use a disposable PostgreSQL primary, private credentials and test
   workers. Build with `cargo build --locked --features budgets`.
   Start with the private API configured and no workers connected.
   The first start creates an installation ID. Read it in that database
   with `SELECT ledger_id FROM team_budget_ledger`. Stop the controller.
2. Put `budgets.json` in `STATE_DIRECTORY`. Use a regular file owned by
   the directory owner with mode `0600` and no other links. Replace
   the example ID and names with the ones from your test installation.
   Each `owner` must match the runner's `compute_owner` in the roster.

```json
{
  "version": 1,
  "ledger_id": "0123456789abcdef0123456789abcdef",
  "teams": [{
    "team": "engineering",
    "cells": 3,
    "vcpu": 4,
    "memory_mib": 4096,
    "scratch_gib": 6,
    "runners": [
      {"runner": "build", "owner": "alex"},
      {"runner": "test", "owner": "sam"}
    ]
  }]
}
```

3. Restart the controller before connecting the test workers. A team
   may hold up to its limits in all four columns at once. A nano Cell
   uses one slot, one vCPU, 768 MiB including host overhead and 1 GiB
   of scratch. A micro plus a nano would use 5 GiB of scratch here.
   Another micro would exceed the disk budget despite the free slot.
4. Check the following read-only query against the test database.
   Teams without any reservations have no row.

```sql
SELECT c.team, count(*) AS cells, sum(c.vcpu) AS vcpu,
       sum(c.memory_mib) AS memory_mib, sum(c.scratch_gib) AS scratch_gib
FROM team_charges c JOIN ownership o USING (request_id)
WHERE o.released_at IS NULL
GROUP BY c.team ORDER BY c.team;
```

Sort teams and their runners by name. Limit the file to 16 KiB, 16 teams,
16 runners per team and 64 runner bindings overall. Existing account
limits also apply. A runner can appear once and cannot hold a task grant.
Cell and vCPU caps are each 1–128, memory is 768–163840 MiB in 128 MiB
steps, and scratch is 1–512 GiB. Only new allocations consume the team
budget. A retained volume or saved snapshot has separate storage limits.

Before changing a team, drain all old and new runners in it. Check stopped
Cells, pending launches and uncertain deletions. Reconcile worker state
before resolving an uncertain reservation. Keep both the ledger and
the file across restarts. Replacing initial pins or the certificate
calendar also requires a restart. Scheduled rotations still apply.

To retire all limits, drain every team. Restart once with the same
ledger ID and `"teams": []`. Verify the latest policy in
`team_budget_versions` is `[]` and the query above returns no rows.
Then remove the file before starting a standard build. Keep the ledger
history. Never point an older controller at this test database. A
matching installation ID cannot prove a restored backup is current.

See [the signed tests](https://github.com/bitop-cells/cells-web#verify-shared-team-budgets)
for the two-runner race and snapshot launch checks.

### Approve a recurring check in the disposable lab

Build with `--features schedules`. Use a private API and a fresh
PostgreSQL ledger. Start once without `schedule.json` to initialize
the installation. Read `SELECT ledger_id FROM schedule_ledger`. Keep
the ledger and all credentials separate from a live installation.

Use one dedicated service runner linked to a member through
`compute_owner`, with no task grant or network approval. Launch
Ubuntu 24.04 on the private ARM64 worker with `network: "isolated"`.
Keep the Cell running. Save its ID, generation and original Unix expiry
from `sandbox_status`. Select one short, trusted check and review it
with the runner. The command runs in the guest as ordinary guest work.
Keep credentials and confidential data out of the command and its
output. It must fit in 1,024 UTF-8 bytes.

Stop the test controller. Create `schedule.json` in the private state
directory as a regular file owned by the controller with mode `0600`.
Replace the sample values below, including the two IDs and the expiry.
Generate a new schedule ID with `openssl rand -hex 16`.

```json
{
  "version": 1,
  "ledger_id": "a123456789abcdef0123456789abcdef",
  "approval": {
    "schedule_id": "d2314bb155be425d91821de7b3592639",
    "runner": "dev-agent",
    "owner": "alice",
    "host": "lab-arm",
    "cell_id": "c-11111111111111111111111111111111",
    "generation": 1,
    "expires_at": 1800000000,
    "workload": "build-ready",
    "command": "test -s /work/build.ok",
    "interval_seconds": 20,
    "count": 3
  }
}
```

Restart with the same ledger. Give the approved runner the schedule ID
and the exact reviewed command through a trusted channel. The launcher
shows a digest. Compare it with the result of
`printf %s 'test -s /work/build.ok' | shasum -a 256` for this example.
The runner explicitly starts the series. Choose 2–8 checks spaced
10–3,600 seconds apart. Leave at least ten seconds between the last due
time and lease expiry. No new allocation or lease extension occurs.

On restart, a spent check without a confirmed result stays unconfirmed
and stops later checks. Read the schedule before changing enrollment.
Cancel active work through the runner first. To withdraw the approval,
restart once with the same version and ledger ID and `"approval": null`.
Verify `SELECT count(*) FROM runner_schedules WHERE retired_at IS NULL`
returns zero before removing the file or using a standard build.
Retired IDs remain spent. Preserve this ledger for investigation.
Never point a second writer or an older controller at it.

### Enroll a runner in the disposable event lab

Build with `--features events` and use the private API with a fresh
PostgreSQL ledger. The feature is off by default. Keep this lab separate
from running installations. Start the controller once without a feed
policy to initialize the schema. Stop it and read the installation ID
with `SELECT ledger_id FROM runner_event_ledger`.

Choose a dedicated service runner with an explicit `compute_owner`
link to a member and no task grants. Drain that runner's allocations,
including pending reservations. Generate a fresh feed ID with
`openssl rand -hex 16`. Write `runner-events.json` in the private
controller state directory, owned by the controller with mode `0600`.
Replace both sample IDs.

```json
{
  "version": 1,
  "ledger_id": "a123456789abcdef0123456789abcdef",
  "feeds": [
    {
      "feed_id": "40e45eb64898411c88a12fca19ebaa59",
      "runner": "dev-agent",
      "owner": "alice"
    }
  ]
}
```

Restart and give the feed ID to that runner. The controller accepts up to
16 unique runners and binds each feed to its owner and both initial
certificate pins. It records eligible operations from enrollment onward.
An unchanged enrollment resumes after restart. Keep using fresh IDs for
replacement ledgers or a different owner. A feed change grants no Cell
access. Do not reassign runner names while they have outstanding work.

To withdraw access, remove the entry and restart. Leave an explicit
`"feeds": []` to retire all feeds before removing the policy or disabling
the feature. Retired IDs cannot be enrolled again. Records remain on
the disposable ledger. There is no retention sweep or automatic resume
after database rollback. Preserve the audit history with the feed index.
The private page endpoint is separate from fleet `/v1/events`.

### Transfer command access between two agents

The optional `handoff` feature lets a member authorize a sender and a
recipient for one running, first-generation Ubuntu Cell. Keep the test
on a disposable PostgreSQL ledger and a private ARM64 worker. Use an
offline dedicated runner explicitly linked to the member. The runner
keeps its original quota, access and responsibility for deletion.

Run `python3 -B deploy/project_reader.py DISPOSABLE-BUNDLE NEW-DIRECTORY --handoff`
twice with distinct output directories on the offline issuer. Each
invocation prints a leaf fingerprint. Give each agent only its own
directory. Keep both agents out of the roster and pin schedules.
Install `handoff.json` in the controller state directory with mode
`0600` before startup. Substitute the actual labels and fingerprints.

```json
{
  "version": 1,
  "owner": "member-one",
  "runner": "runner-one",
  "host": "worker-east",
  "sender": "<first leaf SHA-256>",
  "recipient": "<second leaf SHA-256>"
}
```

The linked member binds the exact Cell, lease and pair through
`POST /v1/compute/handoff/bind`. Retain the request ID as the binding
ID. The agents use only `/v1/handoff`. A pending offer freezes commands.
Acceptance transfers new command access once. The member can revoke at
any time during the binding. Revocation does not undo admitted work or
stop a background process.

Recover a missing reply by the original participant's request ID. A
command without a confirmed outcome blocks subsequent agent work.
Preserve the ledger, withdraw access, then stop and delete through
the original runner. Require verified disk and unit removal. See the
[private protocol](https://github.com/bitop-cells/cells-docs/blob/main/API.md#agent-handoff)
and [lab guide](https://docs.cells.bitop.dev/docs/operators/management#hand-off-a-running-cell).

### Project readers in a disposable installation

The `project-reader` feature enables a separate client certificate for
one project. In the [signed test](https://github.com/bitop-cells/cells-web#verify-project-specific-credentials),
`deploy/project_reader.py` creates a fresh key and 30-minute leaf from
the disposable issuer. Keep the issuer offline. Only the new reader
directory goes to the launcher. Never add the reader to `accounts.json`.

The operator pre-registers the certificate fingerprint, runner, linked
member and project in `STATE_DIRECTORY/project-readers.json`. The member
then approves the exact revision, complete membership and an expiry
within 15 minutes. Each certificate can receive one grant. A reader
may only request `GET /v1/project/cells`. The controller checks the
current assignments and grant together on every read. It sends no
commands to workers. Issuance and withdrawal create private receipts.

If an answer is lost, use the member's
[receipt lookup](https://github.com/bitop-cells/cells-docs/blob/main/API.md#project-specific-credentials)
and compare the original request ID. Revoke the old grant before
removing its registration or issuing a replacement. Preserve the
ledger. Removing a file alone does not record a withdrawal.

### One-use synthetic checks in a disposable installation

The [signed guest test](https://github.com/bitop-cells/cells-web#verify-a-one-use-synthetic-check)
builds the controller with `secrets`. It sets up an isolated PostgreSQL
ledger and a private ARM64 worker dedicated to `verify-synthetic-v1`.
Its `STATE_DIRECTORY/secret-check.json` is an owner-only regular file
with mode `0600`. It names the workload, worker, service runner and
linked member. The worker must have the same policy.

Only the member certificate can approve or revoke. The runner's
certificate can request a check and read its result. At the worker
queue the controller compares the original launch and link, then
commits consumption under the ledger lock before sending anything.
A replacement link or restarted controller invalidates unused approvals.
Spent attempts remain readable by the same runner and owner.

For an uncertain result, preserve both IDs and use the
[read-only lookup](https://github.com/bitop-cells/cells-docs/blob/main/API.md#one-use-synthetic-checks).
Do not send the request again. The supervisor makes a test value locally.
There is no field for a secret in this protocol.

### Runner quotas in the disposable stack

The optional `policy` feature supports [administrator review](https://github.com/bitop-cells/cells-web/blob/main/PORTAL.md#runner-policy-in-the-disposable-stack)
of dedicated runners linked to members. The controller accepts a listed
human manager only with an independent signed assertion from the portal.
The configured quota remains the ceiling. Neither an owner nor a network
approval can be changed through this interface.

The controller records the decision and audit event as a single row in
`runner_policy_events`. It compares the reviewed runner, revision and
reservation count while holding the same PostgreSQL transaction lock
as launch and inventory reconciliation. A pause only blocks new
allocations. Current assignments, including stopped Cells, stay charged.

Restore each original quota and clear pauses before changing a roster
binding, removing the administration key or downgrading. Drain a runner
before assigning its name to another member. This build refuses to start
with unresolved restrictions it cannot enforce. Older builds predate
that guard. Use only a disposable ledger for this experiment.

An ordinary delete needs the matching Cell and host plus evidence of
unit and disk removal. An uncertain result holds the reservation even
after an empty listing. A confirmed stale generation or unsent request
records `delete-refused` and leaves the allocation intact. Only independent
cleanup can then release that allocation.

### Preview the architecture of a launch template

The optional `templates` build accepts `arch` on `POST /v1/placements/preview`
from a dedicated service runner. Use `arm64` or `amd64` with `nano` or
`micro` and `ubuntu` or `busybox`. The controller checks quota and
inspects private sites of that architecture only. An ordinary preview
still selects AMD64. Standard builds reject the extra field.

The catalog stays with the launcher. The controller sees ordinary,
explicit launch settings and enforces its own admission policy. A preview
neither reserves capacity nor guarantees the same worker at launch.
Use the [disposable stack](https://github.com/bitop-cells/cells-web#verify-reusable-launch-templates)
to test this feature.

### Reconcile a snapshot in the disposable stack

The [snapshot test](https://github.com/bitop-cells/cells-web#verify-agent-snapshots-and-clones)
uses a separate PostgreSQL database and an optional `snapshots` build.
The controller reads `snapshot.json` from its state directory. The file
must be a regular file with a single link, mode `0600` and the same owner
as that directory. Its version, snapshot ID, dedicated runner, linked
member and private ARM64 host must match the worker reservation.
Keep those identities fixed for the life of the test.

After an uncertain operation, suspend further changes and preserve the
launcher journal. Inspect the slot with `cell_snapshot`. Use read-only
access to the test ledger. For save and delete use the original request
ID. For launch use the runner-derived key in `launch-<key>.json`. Check
that the journal matches the intended snapshot and revision.

```sql
SELECT op.request_id, op.actor, op.verb, op.state, op.host, op.cell_id,
       l.saved_by, r.member_id, r.snapshot_id, r.revision, r.receipt
FROM operations AS op
LEFT JOIN snapshot_launches AS l ON l.request_id = op.request_id
LEFT JOIN snapshot_receipts AS r
  ON r.request_id = COALESCE(l.saved_by, op.request_id)
WHERE op.request_id = :'key';
```

Set the `key` variable in `psql` to the full 32-digit hex key. Match
the runner, owner, worker, ID and revision against the original request.
For an `ok` save or delete, compare the stored successor receipt with
the expected source or empty slot. For an `ok` clone, verify `saved_by`
against the reviewed save, then check the assignment, lease and running
Cell with the launcher. A launch records one ordinary `run` operation.

A lost worker acknowledgement can leave an image without a confirmed
save or a clone with a pending charge. Missing receipts, conflicting
state, `dispatched` and `unconfirmed` all require inspection. Keep the
reservation until the worker and ledger agree. Do not replay a request,
edit the ledger or infer deletion from an empty list. There is no
automatic recovery for these cases.

## Compute groups

Deploy the additive ledger schema and controller before enabling the new
client. A dedicated runner with `compute_owner` can read and replace its
own groupings through `/v1/compute/projects`. No new route on the portal,
worker revision, roster field or task grant is required. Reads and edits
share the assignment check used by `/v1/sandboxes`. Edits hold the
assignment and ownership rows until the operation and membership commit.
After a lost response, read the inventory before deciding on another edit.

Before reassigning a runner, clear its project memberships and release
its Cells. A new owner cannot inspect the old namespace or claim its
members. Restoring the original mapping restores visibility of its groups.
Only eight projects may be active at a time. Deleting a group frees its
slot. Reusing its name continues the revision counter. Each operation
has a private receipt in `project_changes` with owner, name and revision.
Roll back the MCP before the controller. Leave the three additional
tables and audit history intact.

## Internet sandboxes

A dedicated service runner with an explicit `compute_owner` may also carry
`"compute_network": "internet"` in `accounts.json`. Any other value, `null`,
or the field on any other account rejects the whole roster at load, as does
`deploy/schedule.py`. Without the field nothing changes. `GET /v1/me`
reports `"compute_network": "internet"` only for such an approved runner.

`POST /v1/cells` accepts `"network": "internet"` only from that runner or the
operator. The runner's request must start immediately (`"start": true`),
use the Ubuntu 24.04 image on a private AMD64 site, stay within the normal
runner bounds (1 vCPU, 1 GiB, 4 GiB disk, 1 hour), and be named `sandbox-`
plus the first 12 hex digits of its `Idempotency-Key`. Managers, task and
project runners, and linked runners without the opt-in get 403 before any
intent is recorded. Preview stays offline.

The ledger records each launch's network and name with its intent, before
dispatch, and a trigger keeps them immutable. A clone with no worker flags
records `inherited`. `POST /v1/cells/{id}/start` and `exec` and file
transfers then require current internet approval when the Cell's launch
was `internet`. From RC26 an `inherited` launch or an unknown assignment
needs both internet and project approval, which only the operator holds
(see below). A manager cannot
restart such a guest. A runner whose approval is withdrawn keeps stop,
delete and status only. The check shares the existing ownership read (one
for a manager's start) and calls no worker. The operator is unrestricted.

### Internet rollout and rollback

Deploy workers and `cells-core` with internet support first. Deploy this
controller with the existing roster so the ledger columns exist. Install a reviewed, expiring
[worker policy](https://github.com/bitop-cells/cells-runtime#trusted-compute-internet-profile)
on eligible workers. Check that the owner intends omitted network choices
in the new compute MCP to enable internet for AMD64 Ubuntu. Then add
`compute_network` to one linked runner, restart the controller and check
`/v1/me` for it and for an unmapped runner. To withdraw, remove the field
and restart. Existing guests stay but only the operator can start them or
use them. Delete them to stop their network use. Delete every internet guest
before starting an older controller, worker or MCP client. An older controller ignores the record
and lets a manager restart them, and it rejects a roster with this field.

## Network project sandboxes (RC26)

A linked dedicated runner may instead carry `"compute_network": "project"`.
The field holds one exact string, so a runner is approved for internet or
for a network project, never both, and neither approval implies the other.
Any other value fails the roster at load and in `deploy/schedule.py`.
`GET /v1/me` reports the roster value as written, `"internet"` or
`"project"`, and only for such a runner.

`POST /v1/cells` accepts `"network": "project"` only from a project runner
or the operator, with the internet launch shape: immediate, Ubuntu 24.04,
private AMD64, normal runner bounds and TTL, and named `sandbox-` plus the
first 12 hex digits of its `Idempotency-Key`. Internet runners, managers,
task and project-grant runners and unmapped runners get 403 before any
intent is recorded. Preview stays offline. Core keeps the profile separate:
no internet, TAP or proxy.

The ledger records `project` with the intent; the trigger keeps it immutable.
`start`, `exec` and file transfers need project approval for a `project`
launch (resolved or unresolved by launch name), internet approval for an
`internet` launch, and both, so operator only, for an `inherited` clone or
an unknown assignment. Conflicting restricted flags record `inherited`.
Managers cannot restart these guests. A runner whose approval is withdrawn
or changed keeps status, stop and delete only. The operator is unrestricted.

Project launches prefer the first eligible worker reporting its own
authenticated alias as `project_host`. Leave the worker opt-in file absent
until the matching supervisor and guest are verified. The existing roster
does not grant this profile.

`POST /v1/compute/connections` accepts only a project name, revision,
seconds and an array of directed TCP rules. By default each group must fit
on one worker. The two-worker exception is described above. An immutable launch record, current assignment, ownership and
current worker observation are required for every member. The controller
commits a private policy receipt before sending a fixed command on the
existing worker link. A pending or ambiguous grant blocks membership
changes until withdrawal or expiry plus a five-second margin. A controller
restart does not renew it. No retries are automatic. A zero-second request
with no rules withdraws the whole grant. The caller must use a fresh key.
For an urgent cutoff remove the worker opt-in file or stop a member.
Withdrawing only a runner approval leaves existing grants until cutoff or
expiry.

`GET /v1/compute/connections` takes no key, body or query and lists, from
one read-only primary snapshot without worker calls, the caller's unclosed
grants before their recorded expiry for its owner and each project's
current revision, sorted by name: `{observed_at, connections: [{name,
revision, rules, expires_at, state}]}`. `confirmed` means the worker
acknowledged the open; `unconfirmed` is a receipt only. Neither proves the
grant is live. It needs no current member or approval, so a grant held
after a stop or release can still be found and withdrawn. Any malformed or
misbound record fails the whole read.

### Observe established streams

A linked runner can call `GET /v1/compute/streams` without a body, key or
query. The caller sees its own outstanding projects, rules and deadlines.
Each rule has an `open` count of established TCP streams, including idle
ones. A confirmed zero differs from an unknown count (`null`).

The controller checks the grant and membership in a primary snapshot,
sends at most one advisory batch per relevant idle link and waits up to
1.5 seconds total. It rechecks the ledger, worker session and policy
before projecting counts. Both halves of a split stream must agree and
count once. Missing, stale or incompatible readings leave the entire
project unknown. A runner that loses project network approval can still
list receipts and withdraw, with no worker probes for counts. Use this
read on demand. It shares idle link capacity with other advisory requests.

### Network project rollout and rollback

Deploy workers and `cells-core` with project network support first, then
this controller with the existing roster so the `operations_project_launch`
index exists. Inherited clones and Cells without an assignment become
operator-only for start, exec and transfers on this upgrade; check none are
in use by an internet runner first. Add `"compute_network": "project"` to one
linked runner, restart, and check `/v1/me` for it, an internet runner and an
unmapped runner. Switching a runner between `internet` and `project` leaves
its existing guests usable only by the operator until deleted. To withdraw,
remove the field and restart, then delete project guests. Delete every
project guest before starting an older controller: it ignores the
`project` record, lets a manager restart them, and rejects a roster with
this value.

## Offline tooling

Use Python cryptography 50.
- `deploy/roster.py CURRENT` checks current public client pins. Use
  `--issuer CA_KEY --out NEW --renew` to reissue still-valid client leaves
  on their existing keys. Use --enroll HOST SPKI_DER VERIFIED_SHA256 instead
  for an independently authenticated host, or --out NEW --revoke HOST to
  exclude a host. Run tests/test_roster.py on disposable identities.
  This does not deploy changes, renew a server or recover a compromised key.
  Update the site map, create a fresh server identity with the new pins,
  stop new work, coordinate the client and server switch and reconnect.
  Do not remove an owner until all its allocations have been reconciled.
- `deploy/release.py verify PUBLIC_DIR RELEASE.json --bin BINARY_DIR`
  requires both Ed25519 and ML-DSA-65 signatures and compares the Linux
  binaries to their signed SHA-256 hashes. Verify the emitted registry
  digest against the actual deployment. Pin the public keys separately.

## Separate listeners

CELLS_LISTEN is the operator protocol. Set CELLS_GATEWAY to a separate
address:port for worker-only ingress. Leave CELLS_TRANSITION unset; when a
gateway is configured hosts cannot authenticate on the operator port. The
optional PostgreSQL-backed CELLS_API HTTPS listener authenticates the operator
and API-specific user/service pins. See [API v1](https://github.com/bitop-cells/cells-docs/blob/main/API.md)
and [enrollment](https://github.com/bitop-cells/cells-docs/blob/main/ENROLLMENT.md)
for the roles, bounded certificate calendar and isolated rotation drill.

## Standalone single-writer service

The Rust binary uses the shared router with persistent [hybrid TLS 1.3](https://github.com/bitop-cells/cells-docs/blob/main/CONTROL-PLANE.md)
sessions. No SSH or HTTP listener is required. Build with `cargo build --locked`.
The example systemd unit in deploy/ binds a literal private address from
/etc/bitop-cells/listen (CELLS_LISTEN=IP:PORT). The roster and public pins
must match the unit's LoadCredential directives. Keep the private key on its
originating host. Protect the SQLite StateDirectory and back it up before migration.

For pilot enrollment generate a fresh Ed25519 PKCS#8 DER key locally on
the controller and each agent. Export only SubjectPublicKeyInfo DER files,
verify ownership out of band and name host public files ALIAS.pub.
Run `python3 deploy/issue.py NEW-DIR ADDRESS:PORT SERVER.pub HOST.pub ...`
on the trusted Mac with Python cryptography. This creates a *new* trust set,
not a renewal. The controller receives only controller/ files alongside its
original key.der. Each host gets only its named directory alongside its own
key.der. The operator keeps operator/ as the CLI link directory, and ca.key
separate and offline. Never commit generated files. The CLI enabled marker
is created only after the previous writer is quiesced.

## Live fleet library

`fleet::Controller` runs on the service or inside the legacy operator CLI.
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

## Mixed architectures

With a configured site inventory, create, run and clone default to amd64.
This includes host pins and pool filters. Pass `--arch arm64 --network none`
to target an ARM worker. Placement preview uses the default architecture.
The controller tags ARM launches after site selection. The ARM worker
rejects untagged launches and network modes other than none.

## Private service rollout

Upgrade the controller, console, portal, submitter and executor before
approving any port other than 8080. Before a downgrade, drain those jobs,
verify deletion and retire the grants. Older controllers reject the entire
grant file and older consoles reject a mixed-port inventory.

### Isolated peer experiment

The PostgreSQL fixture alone installs `src/pg/tasks/peer.sql`. There is no
peer API, worker listener or live peer grant. Trusted test code approves
one direction between two specific tasks under independently verified
plans in one project. The destination has **one read total**. A peer
request and its submitting agent compete for the same key. After dispatch,
failure or loss of either endpoint consumes that read.

The test exercises DNS registration, withdrawal, paired observations and
the audit record. A restart loses in-memory permits. The durable receipt
prevents reissue for that destination. A busy writer can delay a revocation
receipt, so retry recording it after local denial. A future live integration
needs authenticated worker observations of the originating TAP, control of
query rates and a release procedure for the separate approval table.

### Workspace rollout and rollback

Deploy the controller with the existing roster first. Verify a member can
read an empty workspace. Before adding a link, check both the accounts
and the loaded task grants. The schedule generator cannot see the grants.
Confirm the runner has no task grant and that the member may see **all**
its sandbox assignments and quota usage. Keep the previous policy for
rollback. Apply the explicit `compute_owner` link, verify both mapped and
unmapped reads, then deploy the portal and enable only GET /api/workspace.

To roll back, withdraw the member route and revert the portal first.
Restore the previous roster without `compute_owner` before starting an
older controller. Older controllers reject the whole roster with this field.
