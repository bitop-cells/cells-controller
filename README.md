# cells-controller

Planned Rust control plane. Own authenticated API operations, policy decisions,
capacity reservations, leases and the audit trail. Do not run guest code.

First test: two concurrent requests compete for the final slot. Exactly one
succeeds; replaying its idempotency key returns the original Cell ID. An expired
generation cannot destroy a subsequently provisioned Cell.
