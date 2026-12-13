# Controller

`src/lib.rs` simulates leases. The deployed path uses `api.rs`, `router.rs` and `pg.rs`. Review authorization, accounting and recovery together when changing a write.

Keep `cells-core` beside this checkout. Full checks need Python cryptography, initdb and pg_ctl on PATH. Use `./check fast` while iterating and `./check` before handoff.

Use disposable identities and databases. Reconcile ambiguous operations before retrying. Deployment and live smoke scripts are separate.
