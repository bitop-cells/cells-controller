#!/usr/bin/env python3
"""Offsite encrypted backup and restore verification drill (RC58).

Repeatable, zero-external-credentials verification tool for the Cells
PostgreSQL ledger backup/restore path. Runs on macOS and Linux with Python 3,
``cryptography``, and local PostgreSQL 18 binaries (no Docker required).

Modes:
  --self-test           Run offline cryptographic, store-layout, replay, and
                        fail-closed verification tests without PostgreSQL.
  --pg-bin <dir|auto>   Run a full isolated live drill against synthetic
                        source and target PostgreSQL clusters (never touches
                        any real/production database or credentials).
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime as dt
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
import unittest

try:
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError as exc:  # pragma: no cover - environment dependency check
    raise SystemExit(
        "Python 'cryptography' package is required (AES-256-GCM + Ed25519): "
        f"{exc}"
    ) from exc


SCHEMA_VERSION = 1
MANIFEST_DOMAIN = b"bitop-cells/offsite-backup/v1\x00"
ENVELOPE_MAGIC = b"BCBK01\x00\x00"
PGDMP_MAGIC = b"PGDMP"
KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16
MIN_ENVELOPE_LEN = len(ENVELOPE_MAGIC) + NONCE_LEN + TAG_LEN
DEFAULT_MAX_AGE_SECONDS = 7 * 24 * 3600
MAX_FUTURE_SKEW_SECONDS = 300

LEDGER_TABLES = ("operations", "ownership", "assignments", "activity")
PG_REQUIRED_TOOLS = ("initdb", "pg_ctl", "psql", "pg_dump", "pg_restore", "postgres")

BACKUP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{7,63}$")
PREFIX_SEGMENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")

MANIFEST_FIELDS = frozenset({
    "version",
    "backup_id",
    "prefix",
    "created_at",
    "created_epoch",
    "sequence",
    "format",
    "pg_version",
    "database",
    "owner",
    "plaintext_bytes",
    "plaintext_sha256",
    "ciphertext_bytes",
    "ciphertext_sha256",
    "ciphertext_object",
    "aead",
    "key_id",
    "schema_digest",
    "row_counts",
    "table_digests",
    "ledger_digest",
})

# Matches cells-docs/site/content/docs/operators/backup.mdx checkpoint query.
LEDGER_SUMMARY_SQL = """
SELECT
  (SELECT count(*) FROM assignments) AS assignments,
  (SELECT count(*) FROM ownership WHERE released_at IS NULL) AS reserved,
  (SELECT count(*) FROM operations) AS operations,
  (SELECT count(*) FROM activity) AS transitions,
  (SELECT coalesce(max(cursor), 0) FROM activity) AS last_cursor,
  (SELECT count(*) FROM projects WHERE retired_at IS NULL) AS projects,
  (SELECT count(*) FROM tasks) AS tasks,
  (SELECT count(*) FROM tasks WHERE cleanup IN ('pending', 'unconfirmed')) AS unsettled;
""".strip()

SCHEMA_DIGEST_SQL = """
SELECT 'col|' || table_name || '|' || ordinal_position || '|' || column_name
       || '|' || data_type || '|' || is_nullable
  FROM information_schema.columns
 WHERE table_schema = 'public'
 ORDER BY table_name, ordinal_position;
""".strip()

TRIGGERS_DIGEST_SQL = """
SELECT 'trg|' || c.relname || '|' || t.tgname || '|' || t.tgenabled::text
  FROM pg_trigger t
  JOIN pg_class c ON c.oid = t.tgrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND NOT t.tgisinternal
 ORDER BY c.relname, t.tgname;
""".strip()

# Deterministic row-level canonical JSON queries in primary-key order.
TABLE_ROW_QUERIES: dict[str, str] = {
    "operations": """
        SELECT json_build_array(
            seq,
            request_id,
            verb,
            host,
            cell_id,
            state,
            to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
            CASE WHEN finished_at IS NULL THEN NULL
                 ELSE to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
            END,
            actor,
            CASE WHEN put_digest IS NULL THEN NULL ELSE encode(put_digest, 'hex') END,
            network,
            launch_name
        )::text
          FROM operations
         ORDER BY seq;
    """.strip(),
    "ownership": """
        SELECT json_build_array(
            request_id,
            actor,
            cell_id,
            host,
            CASE WHEN released_at IS NULL THEN NULL
                 ELSE to_char(released_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
            END
        )::text
          FROM ownership
         ORDER BY request_id;
    """.strip(),
    "assignments": """
        SELECT json_build_array(
            name,
            host,
            id,
            to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
        )::text
          FROM assignments
         ORDER BY name;
    """.strip(),
    "activity": """
        SELECT json_build_array(
            cursor,
            to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
            request_id,
            actor,
            verb,
            host,
            cell_id,
            state
        )::text
          FROM activity
         ORDER BY cursor;
    """.strip(),
}

SYNTHETIC_SEED_SQL = """
BEGIN;

-- 1. Active Cell on worker-east launched by dev-agent (exercises audit trigger + ownership)
INSERT INTO operations(request_id, verb, host, cell_id, state, started_at, actor, network, launch_name)
VALUES ('11111111111111111111111111111111', 'run', NULL, NULL, 'dispatched',
        '2026-12-15T12:00:00Z', 'dev-agent', 'none', 'cell-alpha');
INSERT INTO ownership(request_id, actor)
VALUES ('11111111111111111111111111111111', 'dev-agent');
UPDATE operations
   SET host = 'worker-east',
       cell_id = 'c-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
       state = 'ok',
       finished_at = '2026-12-15T12:00:04Z'
 WHERE request_id = '11111111111111111111111111111111';
INSERT INTO assignments(name, host, id, updated_at)
VALUES ('cell-alpha', 'worker-east', 'c-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '2026-12-15T12:00:04Z');

-- 2. Verified chunk upload with bytea put_digest
INSERT INTO operations(request_id, verb, host, cell_id, state, started_at, actor)
VALUES ('22222222222222222222222222222222', 'put', 'worker-east',
        'c-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'dispatched',
        '2026-12-15T12:01:00Z', 'dev-agent');
UPDATE operations
   SET state = 'ok',
       finished_at = '2026-12-15T12:01:01Z',
       put_digest = decode('deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef', 'hex')
 WHERE request_id = '22222222222222222222222222222222';

-- 3. Active project-network Cell on worker-west launched by build-agent
INSERT INTO operations(request_id, verb, host, cell_id, state, started_at, actor, network, launch_name)
VALUES ('33333333333333333333333333333333', 'create', NULL, NULL, 'dispatched',
        '2026-12-15T12:02:00Z', 'build-agent', 'project', 'cell-beta');
INSERT INTO ownership(request_id, actor)
VALUES ('33333333333333333333333333333333', 'build-agent');
UPDATE operations
   SET host = 'worker-west',
       cell_id = 'c-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
       state = 'ok',
       finished_at = '2026-12-15T12:02:05Z'
 WHERE request_id = '33333333333333333333333333333333';
INSERT INTO assignments(name, host, id, updated_at)
VALUES ('cell-beta', 'worker-west', 'c-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', '2026-12-15T12:02:05Z');

-- 4. Created then deleted Cell on worker-east (exercises ownership.released_at via trigger)
INSERT INTO operations(request_id, verb, host, cell_id, state, started_at, actor, network, launch_name)
VALUES ('44444444444444444444444444444444', 'run', NULL, NULL, 'dispatched',
        '2026-12-15T12:03:00Z', 'build-agent', 'none', 'cell-gamma');
INSERT INTO ownership(request_id, actor)
VALUES ('44444444444444444444444444444444', 'build-agent');
UPDATE operations
   SET host = 'worker-east',
       cell_id = 'c-cccccccccccccccccccccccccccccccc',
       state = 'ok',
       finished_at = '2026-12-15T12:03:03Z'
 WHERE request_id = '44444444444444444444444444444444';
INSERT INTO operations(request_id, verb, host, cell_id, state, started_at, actor)
VALUES ('55555555555555555555555555555555', 'delete', 'worker-east',
        'c-cccccccccccccccccccccccccccccccc', 'dispatched',
        '2026-12-15T12:04:00Z', 'build-agent');
UPDATE operations
   SET state = 'ok',
       finished_at = '2026-12-15T12:04:02Z'
 WHERE request_id = '55555555555555555555555555555555';

-- 5. Unconfirmed launch retaining pending ownership charge (no cell_id)
INSERT INTO operations(request_id, verb, host, cell_id, state, started_at, actor, network, launch_name)
VALUES ('66666666666666666666666666666666', 'run', NULL, NULL, 'dispatched',
        '2026-12-15T12:05:00Z', 'ci-agent', 'none', 'cell-delta');
INSERT INTO ownership(request_id, actor)
VALUES ('66666666666666666666666666666666', 'ci-agent');
UPDATE operations
   SET host = 'worker-west',
       state = 'unconfirmed',
       finished_at = '2026-12-15T12:05:10Z'
 WHERE request_id = '66666666666666666666666666666666';

COMMIT;
""".strip()


class DrillError(RuntimeError):
    """Typed failure during backup, verification, or restore."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


class VerificationError(DrillError):
    """Fail-closed integrity, authenticity, key, or freshness error."""


def canonical_json(obj: Any) -> bytes:
    """Serialize to canonical ASCII JSON for signing and hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_backup_id(backup_id: str) -> str:
    if not isinstance(backup_id, str) or not BACKUP_ID_RE.fullmatch(backup_id):
        raise VerificationError("INVALID_BACKUP_ID", f"invalid backup_id: {backup_id!r}")
    return backup_id


def validate_prefix(prefix: str) -> str:
    if not isinstance(prefix, str) or not prefix:
        raise VerificationError("INVALID_PREFIX", f"invalid prefix: {prefix!r}")
    parts = prefix.split("/")
    if not (1 <= len(parts) <= 4) or not all(PREFIX_SEGMENT_RE.fullmatch(p) for p in parts):
        raise VerificationError("INVALID_PREFIX", f"invalid prefix: {prefix!r}")
    return prefix


def generate_backup_id(now: dt.datetime | None = None) -> str:
    stamp = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y%m%dt%H%M%Sz").lower()
    return f"{stamp}-{secrets.token_hex(8)}"


def ed25519_fingerprint(public_key: Ed25519PublicKey) -> str:
    if not isinstance(public_key, Ed25519PublicKey):
        raise VerificationError("INVALID_KEY", "expected Ed25519PublicKey")
    spki = public_key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
    return sha256_hex(spki)


def hash_canonical_lines(lines: list[str]) -> str:
    payload = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
    return sha256_hex(payload)


def compute_ledger_digest(
    schema_digest: str,
    row_counts: dict[str, int],
    table_digests: dict[str, str],
) -> str:
    body = {
        "schema_digest": schema_digest,
        "row_counts": {t: row_counts[t] for t in LEDGER_TABLES},
        "table_digests": {t: table_digests[t] for t in LEDGER_TABLES},
    }
    return sha256_hex(canonical_json(body))


def build_aead_aad(
    *,
    backup_id: str,
    prefix: str,
    dump_format: str,
    version: int = SCHEMA_VERSION,
) -> bytes:
    return MANIFEST_DOMAIN + canonical_json({
        "backup_id": backup_id,
        "format": dump_format,
        "prefix": prefix,
        "version": version,
    })


def encrypt_backup(
    plaintext: bytes,
    *,
    backup_id: str,
    prefix: str,
    dump_format: str,
    key: bytes | None = None,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:
    """Encrypt backup bytes with a fresh per-backup AES-256-GCM key and nonce."""
    validate_backup_id(backup_id)
    validate_prefix(prefix)
    raw_key = os.urandom(KEY_LEN) if key is None else key
    raw_nonce = os.urandom(NONCE_LEN) if nonce is None else nonce
    if len(raw_key) != KEY_LEN:
        raise VerificationError("INVALID_KEY", f"AES-256-GCM key must be {KEY_LEN} bytes")
    if len(raw_nonce) != NONCE_LEN:
        raise VerificationError("INVALID_NONCE", f"AES-256-GCM nonce must be {NONCE_LEN} bytes")
    aad = build_aead_aad(backup_id=backup_id, prefix=prefix, dump_format=dump_format)
    ct_and_tag = AESGCM(raw_key).encrypt(raw_nonce, plaintext, aad)
    envelope = ENVELOPE_MAGIC + raw_nonce + ct_and_tag
    return envelope, raw_key, raw_nonce


def decrypt_backup(
    envelope: bytes,
    *,
    key: bytes,
    backup_id: str,
    prefix: str,
    dump_format: str,
    version: int = SCHEMA_VERSION,
) -> bytes:
    """Authenticate and decrypt an AES-256-GCM backup envelope."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN:
        raise VerificationError("INVALID_KEY", f"AES-256-GCM key must be {KEY_LEN} bytes")
    if len(envelope) < len(ENVELOPE_MAGIC):
        raise VerificationError("ARCHIVE_TRUNCATED", "ciphertext envelope shorter than header")
    if not hmac.compare_digest(envelope[: len(ENVELOPE_MAGIC)], ENVELOPE_MAGIC):
        raise VerificationError("ARCHIVE_CORRUPTED", "unexpected ciphertext envelope magic")
    if len(envelope) < MIN_ENVELOPE_LEN:
        raise VerificationError("ARCHIVE_TRUNCATED", "ciphertext envelope truncated before GCM tag")
    nonce_end = len(ENVELOPE_MAGIC) + NONCE_LEN
    nonce = envelope[len(ENVELOPE_MAGIC) : nonce_end]
    ct_and_tag = envelope[nonce_end:]
    aad = build_aead_aad(
        backup_id=backup_id,
        prefix=prefix,
        dump_format=dump_format,
        version=version,
    )
    try:
        return AESGCM(bytes(key)).decrypt(nonce, ct_and_tag, aad)
    except InvalidTag as exc:
        raise VerificationError(
            "AEAD_DECRYPT_FAILED",
            "AES-256-GCM authentication failed (wrong key, tampered ciphertext, or AAD mismatch)",
        ) from exc


def build_manifest(
    *,
    backup_id: str,
    prefix: str,
    created_at: dt.datetime,
    sequence: int,
    dump_format: str,
    pg_version: str,
    database: str,
    owner: str,
    plaintext: bytes,
    ciphertext: bytes,
    schema_digest: str,
    row_counts: dict[str, int],
    table_digests: dict[str, str],
    key_id: str | None = None,
) -> dict[str, Any]:
    validate_backup_id(backup_id)
    validate_prefix(prefix)
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=dt.timezone.utc)
    utc_time = created_at.astimezone(dt.timezone.utc).replace(microsecond=0)
    ct_sha = sha256_hex(ciphertext)
    pt_sha = sha256_hex(plaintext)
    ledger_digest = compute_ledger_digest(schema_digest, row_counts, table_digests)
    return {
        "version": SCHEMA_VERSION,
        "backup_id": backup_id,
        "prefix": prefix,
        "created_at": utc_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "created_epoch": int(utc_time.timestamp()),
        "sequence": sequence,
        "format": dump_format,
        "pg_version": pg_version,
        "database": database,
        "owner": owner,
        "plaintext_bytes": len(plaintext),
        "plaintext_sha256": pt_sha,
        "ciphertext_bytes": len(ciphertext),
        "ciphertext_sha256": ct_sha,
        "ciphertext_object": f"objects/sha256/{ct_sha}.enc",
        "aead": "AES-256-GCM",
        "key_id": key_id or secrets.token_hex(8),
        "schema_digest": schema_digest,
        "row_counts": {t: int(row_counts[t]) for t in LEDGER_TABLES},
        "table_digests": {t: table_digests[t] for t in LEDGER_TABLES},
        "ledger_digest": ledger_digest,
    }


def sign_manifest(manifest: dict[str, Any], signing_key: Ed25519PrivateKey) -> dict[str, Any]:
    if not isinstance(signing_key, Ed25519PrivateKey):
        raise VerificationError("INVALID_KEY", "expected Ed25519PrivateKey")
    payload = MANIFEST_DOMAIN + canonical_json(manifest)
    sig = signing_key.sign(payload)
    return {
        "manifest": manifest,
        "signature": {
            "algorithm": "ed25519",
            "key_fingerprint": ed25519_fingerprint(signing_key.public_key()),
            "value": base64.b64encode(sig).decode("ascii"),
        },
    }


def _validate_manifest_fields(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        raise VerificationError("MANIFEST_INVALID", "manifest missing or unexpected fields")
    if manifest["version"] != SCHEMA_VERSION:
        raise VerificationError("MANIFEST_INVALID", f"unsupported version: {manifest['version']!r}")
    validate_backup_id(manifest["backup_id"])
    validate_prefix(manifest["prefix"])
    if manifest["aead"] != "AES-256-GCM":
        raise VerificationError("MANIFEST_INVALID", f"unsupported aead: {manifest['aead']!r}")
    if manifest["format"] not in ("pg_dump_custom", "pg_dump_plain"):
        raise VerificationError("MANIFEST_INVALID", f"unsupported format: {manifest['format']!r}")
    if not isinstance(manifest["pg_version"], str) or not manifest["pg_version"]:
        raise VerificationError("MANIFEST_INVALID", "missing pg_version")
    if not isinstance(manifest["database"], str) or not manifest["database"]:
        raise VerificationError("MANIFEST_INVALID", "missing database")
    if not isinstance(manifest["owner"], str) or not manifest["owner"]:
        raise VerificationError("MANIFEST_INVALID", "missing owner")
    if not isinstance(manifest["created_at"], str) or not manifest["created_at"].endswith("Z"):
        raise VerificationError("MANIFEST_INVALID", "invalid created_at")
    for int_field in ("created_epoch", "sequence", "plaintext_bytes", "ciphertext_bytes"):
        val = manifest[int_field]
        if type(val) is not int or val < 0:
            raise VerificationError("MANIFEST_INVALID", f"invalid {int_field}")
    if manifest["sequence"] < 1:
        raise VerificationError("MANIFEST_INVALID", "sequence must be >= 1")
    if manifest["ciphertext_bytes"] < MIN_ENVELOPE_LEN:
        raise VerificationError("ARCHIVE_TRUNCATED", "manifest ciphertext_bytes below minimum envelope")
    for hex_field in ("plaintext_sha256", "ciphertext_sha256", "schema_digest", "ledger_digest"):
        if not isinstance(manifest[hex_field], str) or not HEX64_RE.fullmatch(manifest[hex_field]):
            raise VerificationError("MANIFEST_INVALID", f"invalid {hex_field}")
    if not isinstance(manifest["key_id"], str) or not KEY_ID_RE.fullmatch(manifest["key_id"]):
        raise VerificationError("MANIFEST_INVALID", "invalid key_id")
    expected_obj = f"objects/sha256/{manifest['ciphertext_sha256']}.enc"
    if manifest["ciphertext_object"] != expected_obj:
        raise VerificationError(
            "MANIFEST_INVALID",
            "ciphertext_object is not content-addressed to ciphertext_sha256",
        )
    row_counts = manifest["row_counts"]
    table_digests = manifest["table_digests"]
    if not isinstance(row_counts, dict) or set(row_counts) != set(LEDGER_TABLES):
        raise VerificationError("MANIFEST_INVALID", "invalid row_counts keys")
    if not isinstance(table_digests, dict) or set(table_digests) != set(LEDGER_TABLES):
        raise VerificationError("MANIFEST_INVALID", "invalid table_digests keys")
    for table in LEDGER_TABLES:
        if type(row_counts[table]) is not int or row_counts[table] < 0:
            raise VerificationError("MANIFEST_INVALID", f"invalid row_count for {table}")
        if not isinstance(table_digests[table], str) or not HEX64_RE.fullmatch(table_digests[table]):
            raise VerificationError("MANIFEST_INVALID", f"invalid table_digest for {table}")
    expected_ledger = compute_ledger_digest(
        manifest["schema_digest"], row_counts, table_digests
    )
    if not hmac.compare_digest(manifest["ledger_digest"], expected_ledger):
        raise VerificationError("MANIFEST_INVALID", "ledger_digest inconsistent with table digests")
    return manifest


def verify_signed_manifest(
    bundle: Any,
    public_key: Ed25519PublicKey,
) -> dict[str, Any]:
    """Verify Ed25519 signature, pinned public-key fingerprint, and manifest schema."""
    if not isinstance(bundle, dict) or set(bundle) != {"manifest", "signature"}:
        raise VerificationError("MANIFEST_INVALID", "signed bundle must contain manifest and signature")
    sig_block = bundle["signature"]
    if not isinstance(sig_block, dict) or set(sig_block) != {
        "algorithm",
        "key_fingerprint",
        "value",
    }:
        raise VerificationError("SIGNATURE_INVALID", "malformed signature block")
    if sig_block["algorithm"] != "ed25519":
        raise VerificationError("SIGNATURE_INVALID", f"unsupported algorithm: {sig_block['algorithm']!r}")
    expected_fp = ed25519_fingerprint(public_key)
    got_fp = sig_block["key_fingerprint"]
    if not isinstance(got_fp, str) or not hmac.compare_digest(got_fp, expected_fp):
        raise VerificationError(
            "SIGNING_KEY_MISMATCH",
            "manifest key_fingerprint does not match pinned Ed25519 public key",
        )
    if not isinstance(sig_block["value"], str):
        raise VerificationError("SIGNATURE_INVALID", "signature value must be base64 string")
    try:
        sig_bytes = base64.b64decode(sig_block["value"], validate=True)
    except Exception as exc:
        raise VerificationError("SIGNATURE_INVALID", "invalid base64 signature") from exc
    if len(sig_bytes) != 64:
        raise VerificationError("SIGNATURE_INVALID", "Ed25519 signature must be 64 bytes")
    manifest = bundle["manifest"]
    if not isinstance(manifest, dict):
        raise VerificationError("MANIFEST_INVALID", "manifest must be a JSON object")
    payload = MANIFEST_DOMAIN + canonical_json(manifest)
    try:
        public_key.verify(sig_bytes, payload)
    except InvalidSignature as exc:
        raise VerificationError("SIGNATURE_INVALID", "Ed25519 manifest signature invalid") from exc
    return _validate_manifest_fields(manifest)


@dataclasses.dataclass
class RestoreGuard:
    """Anti-replay and freshness policy enforced before touching a target database."""

    consumed_backup_ids: set[str] = dataclasses.field(default_factory=set)
    min_sequence: int = 1
    min_created_epoch: int | None = None
    max_age_seconds: int | None = DEFAULT_MAX_AGE_SECONDS

    def check(self, manifest: dict[str, Any], *, now_epoch: int | None = None) -> None:
        backup_id = manifest["backup_id"]
        if backup_id in self.consumed_backup_ids:
            raise VerificationError(
                "REPLAYED_BACKUP_ID",
                f"backup_id {backup_id!r} was already consumed/restored",
            )
        seq = manifest["sequence"]
        if seq < self.min_sequence:
            raise VerificationError(
                "STALE_BACKUP",
                f"backup sequence {seq} is below watermark {self.min_sequence}",
            )
        created_epoch = manifest["created_epoch"]
        if self.min_created_epoch is not None and created_epoch < self.min_created_epoch:
            raise VerificationError(
                "STALE_BACKUP",
                f"backup timestamp {created_epoch} predates watermark {self.min_created_epoch}",
            )
        now = int(time.time()) if now_epoch is None else now_epoch
        if created_epoch > now + MAX_FUTURE_SKEW_SECONDS:
            raise VerificationError(
                "STALE_BACKUP",
                f"backup timestamp {created_epoch} exceeds allowed future skew",
            )
        if self.max_age_seconds is not None and (now - created_epoch) > self.max_age_seconds:
            raise VerificationError(
                "STALE_BACKUP",
                f"backup age {now - created_epoch}s exceeds max_age_seconds={self.max_age_seconds}s",
            )

    def record_restored(self, manifest: dict[str, Any]) -> None:
        self.consumed_backup_ids.add(manifest["backup_id"])
        self.min_sequence = max(self.min_sequence, manifest["sequence"] + 1)
        prev = 0 if self.min_created_epoch is None else self.min_created_epoch
        self.min_created_epoch = max(prev, manifest["created_epoch"])


@dataclasses.dataclass(frozen=True)
class VerifiedBackup:
    manifest: dict[str, Any]
    plaintext: bytes
    backup_dir: Path
    ciphertext_path: Path


def _write_exclusive(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _read_regular_file(path: Path, *, root: Path, code: str) -> bytes:
    if not path.exists() or path.is_symlink() or not path.is_file():
        raise VerificationError(code, f"missing or non-regular file: {path.name}")
    resolved_root = root.resolve()
    resolved_file = path.resolve()
    try:
        resolved_file.relative_to(resolved_root)
    except ValueError as exc:
        raise VerificationError(code, f"path escapes offsite backup directory: {path.name}") from exc
    return path.read_bytes()


class OffsiteStore:
    """Content-addressed local offsite object-store simulation.

    Layout:
      <root>/<prefix>/<backup_id>/manifest.json
      <root>/<prefix>/<backup_id>/objects/sha256/<ciphertext_sha256>.enc
    """

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def backup_dir(self, prefix: str, backup_id: str) -> Path:
        safe_prefix = validate_prefix(prefix)
        safe_id = validate_backup_id(backup_id)
        return self.root.joinpath(*safe_prefix.split("/"), safe_id)

    def put(
        self,
        *,
        prefix: str,
        backup_id: str,
        signed_bundle: dict[str, Any],
        ciphertext: bytes,
    ) -> Path:
        dest = self.backup_dir(prefix, backup_id)
        if dest.exists():
            raise VerificationError(
                "BACKUP_EXISTS",
                f"refusing to overwrite existing backup_id {backup_id!r}",
            )
        manifest = signed_bundle.get("manifest", {})
        if manifest.get("backup_id") != backup_id or manifest.get("prefix") != prefix:
            raise VerificationError("MANIFEST_INVALID", "manifest backup_id/prefix mismatch on upload")
        actual_ct_sha = sha256_hex(ciphertext)
        if not hmac.compare_digest(actual_ct_sha, str(manifest.get("ciphertext_sha256", ""))):
            raise VerificationError("CIPHERTEXT_HASH_MISMATCH", "ciphertext hash mismatch on upload")
        if len(ciphertext) != manifest.get("ciphertext_bytes"):
            raise VerificationError("CIPHERTEXT_HASH_MISMATCH", "ciphertext size mismatch on upload")
        if manifest.get("ciphertext_object") != f"objects/sha256/{actual_ct_sha}.enc":
            raise VerificationError(
                "MANIFEST_INVALID",
                "manifest ciphertext_object is not content-addressed on upload",
            )

        parent = dest.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f".staging-{backup_id}-", dir=parent))
        os.chmod(staging, 0o700)
        try:
            obj_dir = staging / "objects" / "sha256"
            obj_dir.mkdir(mode=0o700, parents=True)
            ct_path = obj_dir / f"{actual_ct_sha}.enc"
            _write_exclusive(ct_path, ciphertext)
            manifest_bytes = (json.dumps(signed_bundle, indent=2, sort_keys=True) + "\n").encode("utf-8")
            _write_exclusive(staging / "manifest.json", manifest_bytes)
            if dest.exists():
                raise VerificationError(
                    "BACKUP_EXISTS",
                    f"refusing to overwrite existing backup_id {backup_id!r}",
                )
            staging.rename(dest)
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        return dest

    def fetch_and_verify(
        self,
        *,
        prefix: str,
        backup_id: str,
        signing_public_key: Ed25519PublicKey,
        decryption_key: bytes,
        guard: RestoreGuard | None = None,
        now_epoch: int | None = None,
        require_pgdmp: bool = False,
    ) -> VerifiedBackup:
        """Fetch strictly from offsite store and verify every layer fail-closed."""
        bdir = self.backup_dir(prefix, backup_id)
        if not bdir.is_dir() or bdir.is_symlink():
            raise VerificationError("BACKUP_NOT_FOUND", f"offsite backup not found: {prefix}/{backup_id}")

        # 1. Read & verify Ed25519-signed manifest first.
        manifest_raw = _read_regular_file(
            bdir / "manifest.json", root=bdir, code="MANIFEST_INVALID"
        )
        try:
            bundle = json.loads(manifest_raw.decode("utf-8"))
        except Exception as exc:
            raise VerificationError("MANIFEST_INVALID", "manifest.json is not valid UTF-8 JSON") from exc

        manifest = verify_signed_manifest(bundle, signing_public_key)
        if manifest["backup_id"] != backup_id or manifest["prefix"] != prefix:
            raise VerificationError(
                "MANIFEST_INVALID",
                "signed manifest backup_id/prefix does not match requested offsite path",
            )

        # 2. Enforce anti-replay and staleness policy.
        if guard is not None:
            guard.check(manifest, now_epoch=now_epoch)

        # 3. Verify content-addressed ciphertext SHA-256 and byte length.
        ct_rel = manifest["ciphertext_object"]
        ct_path = bdir.joinpath(*ct_rel.split("/"))
        ciphertext = _read_regular_file(ct_path, root=bdir, code="ARCHIVE_MISSING")
        if len(ciphertext) < MIN_ENVELOPE_LEN:
            raise VerificationError("ARCHIVE_TRUNCATED", "stored ciphertext shorter than minimum envelope")
        actual_ct_sha = sha256_hex(ciphertext)
        if len(ciphertext) != manifest["ciphertext_bytes"] or not hmac.compare_digest(
            actual_ct_sha, manifest["ciphertext_sha256"]
        ):
            raise VerificationError(
                "CIPHERTEXT_HASH_MISMATCH",
                "offsite ciphertext SHA-256 or size does not match signed manifest",
            )

        # 4. Authenticate and decrypt AES-256-GCM envelope.
        plaintext = decrypt_backup(
            ciphertext,
            key=decryption_key,
            backup_id=manifest["backup_id"],
            prefix=manifest["prefix"],
            dump_format=manifest["format"],
            version=manifest["version"],
        )

        # 5. Verify plaintext SHA-256 and archive magic header.
        actual_pt_sha = sha256_hex(plaintext)
        if len(plaintext) != manifest["plaintext_bytes"] or not hmac.compare_digest(
            actual_pt_sha, manifest["plaintext_sha256"]
        ):
            raise VerificationError(
                "PLAINTEXT_HASH_MISMATCH",
                "decrypted plaintext SHA-256 or size does not match signed manifest",
            )
        if (require_pgdmp or manifest["format"] == "pg_dump_custom") and not plaintext.startswith(
            PGDMP_MAGIC
        ):
            raise VerificationError(
                "ARCHIVE_CORRUPTED",
                "decrypted custom backup archive does not start with PGDMP header",
            )

        return VerifiedBackup(
            manifest=manifest,
            plaintext=plaintext,
            backup_dir=bdir,
            ciphertext_path=ct_path,
        )


def resolve_pg_bin(spec: str) -> Path:
    """Resolve and verify a directory containing PostgreSQL client/server binaries."""
    candidates: list[Path] = []
    if spec == "auto":
        found = shutil.which("initdb")
        if found:
            candidates.append(Path(found).resolve().parent)
        pg_config = shutil.which("pg_config")
        if pg_config:
            proc = subprocess.run(
                [pg_config, "--bindir"], capture_output=True, text=True, check=False
            )
            if proc.returncode == 0 and proc.stdout.strip():
                candidates.append(Path(proc.stdout.strip()))
    else:
        candidates.append(Path(spec).expanduser().resolve())

    for directory in candidates:
        if directory.is_dir() and all(
            (directory / tool).is_file() and os.access(directory / tool, os.X_OK)
            for tool in PG_REQUIRED_TOOLS
        ):
            return directory
    missing = (
        [t for t in PG_REQUIRED_TOOLS if not (candidates[0] / t).is_file()]
        if candidates
        else list(PG_REQUIRED_TOOLS)
    )
    raise DrillError(
        "PG_BIN_INVALID",
        f"PostgreSQL binaries unavailable in {spec!r}; missing {missing}",
    )


def sanitized_pg_env(
    sock_dir: Path,
    home_dir: Path,
    *,
    user: str,
    dbname: str,
    pg_bin: Path,
) -> dict[str, str]:
    """Construct an isolated environment with zero ambient PG* credentials."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("PG") and k not in ("HOME", "TMPDIR", "LC_ALL", "TZ")
    }
    env.update({
        "HOME": str(home_dir),
        "TMPDIR": str(home_dir),
        "PATH": f"{pg_bin}{os.pathsep}{env.get('PATH', '/usr/bin:/bin')}",
        "PGHOST": str(sock_dir),
        "PGPORT": "5432",
        "PGUSER": user,
        "PGDATABASE": dbname,
        "PGSSLMODE": "disable",
        "TZ": "UTC",
        "LC_ALL": "C",
    })
    return env


@dataclasses.dataclass(frozen=True)
class LedgerSnapshot:
    schema_digest: str
    row_counts: dict[str, int]
    table_digests: dict[str, str]
    ledger_digest: str
    summary_line: str


class EphemeralCluster:
    """Disposable Unix-socket-only PostgreSQL cluster (zero TCP, zero live state)."""

    def __init__(self, pg_bin: Path, root: Path, name: str) -> None:
        self.pg_bin = pg_bin
        self.root = root
        self.name = name
        self.data_dir = root / "data"
        self.sock_dir = root / "sock"
        self.home_dir = root / "home"
        self.log_file = root / "postgres.log"
        self._started = False

    def _run(
        self,
        args: list[str],
        *,
        user: str = "cells",
        dbname: str = "cells",
        stdin_bytes: bytes | None = None,
        text: bool = True,
        timeout: int = 60,
    ) -> subprocess.CompletedProcess[Any]:
        env = sanitized_pg_env(
            self.sock_dir,
            self.home_dir,
            user=user,
            dbname=dbname,
            pg_bin=self.pg_bin,
        )
        proc = subprocess.run(
            args,
            input=stdin_bytes,
            capture_output=True,
            text=text,
            env=env,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            stderr = proc.stderr if isinstance(proc.stderr, str) else proc.stderr.decode("utf-8", "replace")
            raise DrillError(
                "PG_COMMAND_FAILED",
                f"{self.name}: {' '.join(args[:3])} exited {proc.returncode}: {stderr.strip()}",
            )
        return proc

    def start(self) -> str:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            raise DrillError("PG_ROOT_UNSUPPORTED", "PostgreSQL initdb cannot run as root")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.sock_dir.mkdir(mode=0o700, exist_ok=True)
        self.home_dir.mkdir(mode=0o700, exist_ok=True)
        # Verify Unix socket path length fits macOS (104-byte) and Linux (108-byte) limits.
        sock_probe = str(self.sock_dir / ".s.PGSQL.5432")
        if len(sock_probe.encode("utf-8")) >= 103:
            raise DrillError("PG_SOCKET_PATH_TOO_LONG", f"Unix socket path too long: {sock_probe}")

        version_out = self._run(
            [str(self.pg_bin / "postgres"), "--version"], user="pgadmin", dbname="postgres"
        ).stdout.strip()
        self._run(
            [
                str(self.pg_bin / "initdb"),
                "-A",
                "trust",
                "-U",
                "pgadmin",
                "--no-locale",
                "--encoding=UTF8",
                "-D",
                str(self.data_dir),
            ],
            user="pgadmin",
            dbname="postgres",
        )
        opts = f"-h '' -k {self.sock_dir} -c fsync=off -c synchronous_commit=off"
        self._run(
            [
                str(self.pg_bin / "pg_ctl"),
                "-D",
                str(self.data_dir),
                "-l",
                str(self.log_file),
                "-o",
                opts,
                "-w",
                "start",
            ],
            user="pgadmin",
            dbname="postgres",
        )
        self._started = True
        return version_out

    def psql(
        self,
        sql: str | None = None,
        *,
        file: Path | None = None,
        user: str = "cells",
        dbname: str = "cells",
        tuples_only: bool = True,
    ) -> str:
        cmd = [str(self.pg_bin / "psql"), "-X", "-v", "ON_ERROR_STOP=1"]
        if tuples_only:
            cmd.extend(["-A", "-t"])
        if file is not None:
            cmd.extend(["-f", str(file)])
        elif sql is not None:
            cmd.extend(["-c", sql])
        else:
            raise ValueError("either sql or file is required")
        return self._run(cmd, user=user, dbname=dbname).stdout

    def bootstrap_cells_db(self) -> None:
        """Create non-superuser 'cells' role and 'cells' database owned by 'cells'."""
        self.psql(
            "CREATE ROLE cells LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;",
            user="pgadmin",
            dbname="postgres",
        )
        self.psql(
            "CREATE DATABASE cells OWNER cells TEMPLATE template0 ENCODING 'UTF8';",
            user="pgadmin",
            dbname="postgres",
        )
        self.psql("ALTER SCHEMA public OWNER TO cells;", user="pgadmin", dbname="cells")
        identity = self.psql(
            "SELECT current_database(), current_user, pg_is_in_recovery(), "
            "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user);",
            user="cells",
            dbname="cells",
        ).strip()
        if identity != "cells|cells|f|f":
            raise DrillError(
                "PG_BOOTSTRAP_INVALID",
                f"expected non-superuser primary cells|cells|f|f, got {identity!r}",
            )

    def pg_dump_custom(self) -> bytes:
        proc = self._run(
            [
                str(self.pg_bin / "pg_dump"),
                "--format=custom",
                "--no-owner",
                "--no-privileges",
                "--dbname=cells",
            ],
            user="cells",
            dbname="cells",
            text=False,
        )
        return bytes(proc.stdout)

    def pg_restore_custom(self, archive: bytes) -> None:
        self._run(
            [
                str(self.pg_bin / "pg_restore"),
                "--dbname=cells",
                "--exit-on-error",
                "--single-transaction",
                "--no-owner",
                "--no-privileges",
            ],
            user="cells",
            dbname="cells",
            stdin_bytes=archive,
            text=False,
        )

    def stop_and_destroy(self) -> None:
        if self._started and self.data_dir.is_dir():
            env = sanitized_pg_env(
                self.sock_dir,
                self.home_dir,
                user="pgadmin",
                dbname="postgres",
                pg_bin=self.pg_bin,
            )
            subprocess.run(
                [
                    str(self.pg_bin / "pg_ctl"),
                    "-D",
                    str(self.data_dir),
                    "-m",
                    "fast",
                    "-w",
                    "stop",
                ],
                capture_output=True,
                env=env,
                timeout=30,
                check=False,
            )
            self._started = False
        if self.root.exists():
            shutil.rmtree(self.root)


def capture_ledger_snapshot(cluster: EphemeralCluster) -> LedgerSnapshot:
    col_lines = [line for line in cluster.psql(SCHEMA_DIGEST_SQL).splitlines() if line]
    trg_lines = [line for line in cluster.psql(TRIGGERS_DIGEST_SQL).splitlines() if line]
    schema_digest = hash_canonical_lines(col_lines + trg_lines)

    row_counts: dict[str, int] = {}
    table_digests: dict[str, str] = {}
    for table in LEDGER_TABLES:
        raw_out = cluster.psql(TABLE_ROW_QUERIES[table])
        rows = [line for line in raw_out.splitlines() if line]
        row_counts[table] = len(rows)
        table_digests[table] = hash_canonical_lines(rows)

    ledger_digest = compute_ledger_digest(schema_digest, row_counts, table_digests)
    summary_line = cluster.psql(LEDGER_SUMMARY_SQL).strip()
    return LedgerSnapshot(
        schema_digest=schema_digest,
        row_counts=row_counts,
        table_digests=table_digests,
        ledger_digest=ledger_digest,
        summary_line=summary_line,
    )


def verify_controller_readiness(
    cluster: EphemeralCluster,
    schema_path: Path,
) -> dict[str, Any]:
    """Run cells-controller readiness, lock, activity, and schema-idempotency checks."""
    role_check = cluster.psql(
        "SELECT current_database(), current_user, pg_is_in_recovery(), "
        "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user);"
    ).strip()
    if role_check != "cells|cells|f|f":
        raise DrillError("READINESS_FAILED", f"unexpected target role/state: {role_check!r}")

    # src/pg.rs:770 ready()
    ready_row = cluster.psql("SELECT 1 FROM assignments LIMIT 1;").strip()
    if ready_row != "1":
        raise DrillError("READINESS_FAILED", f"assignments readiness query returned {ready_row!r}")

    # src/pg.rs:164,308 Writer::acquire() advisory lock + primary check
    lock_row = cluster.psql(
        "SELECT NOT pg_is_in_recovery(), pg_try_advisory_lock(438496305002);"
    ).strip()
    if lock_row != "t|t":
        raise DrillError("READINESS_FAILED", f"controller writer lock check failed: {lock_row!r}")

    # src/pg.rs:605 COUNT_ACTIVE admission query
    active_row = cluster.psql(
        "SELECT count(*), NOT pg_is_in_recovery() FROM ownership WHERE released_at IS NULL;"
    ).strip()
    active_parts = active_row.split("|")
    if len(active_parts) != 2 or active_parts[1] != "t" or int(active_parts[0]) < 1:
        raise DrillError("READINESS_FAILED", f"unexpected active ownership reading: {active_row!r}")

    # src/pg.rs:566 activity() cursor query
    activity_lines = [
        line
        for line in cluster.psql(
            "SELECT cursor, extract(epoch from recorded_at)::bigint, request_id, "
            "actor, verb, host, cell_id, state "
            "FROM activity WHERE cursor > 0 ORDER BY cursor LIMIT 100;"
        ).splitlines()
        if line
    ]

    # src/pg.rs:170,401 Ledger::initialize() idempotency check
    cluster.psql(file=schema_path)

    # Verify triggers exist and are active
    triggers = {
        line
        for line in cluster.psql(TRIGGERS_DIGEST_SQL).splitlines()
        if line
    }
    expected_triggers = {
        "trg|operations|audit_transition|O",
        "trg|operations|launch_record|O",
        "trg|tasks|clear_task_sample|O",
    }
    if not expected_triggers.issubset(triggers):
        raise DrillError(
            "READINESS_FAILED",
            f"missing expected triggers after restore: {sorted(expected_triggers - triggers)}",
        )

    # Verify identity sequences restored at or past current max IDs
    seq_check = cluster.psql(
        "SELECT "
        "(SELECT coalesce(last_value, 0) >= coalesce((SELECT max(seq) FROM operations), 0) "
        "   FROM pg_sequences WHERE schemaname='public' AND sequencename='operations_seq_seq'), "
        "(SELECT coalesce(last_value, 0) >= coalesce((SELECT max(cursor) FROM activity), 0) "
        "   FROM pg_sequences WHERE schemaname='public' AND sequencename='activity_cursor_seq');"
    ).strip()
    if seq_check != "t|t":
        raise DrillError("READINESS_FAILED", f"identity sequence continuity check failed: {seq_check!r}")

    return {
        "non_superuser_owner": True,
        "assignments_ready": True,
        "writer_lock_acquired": True,
        "active_reservations": int(active_parts[0]),
        "activity_rows_readable": len(activity_lines),
        "schema_reinit_idempotent": True,
        "triggers_enabled": sorted(expected_triggers),
        "identity_sequences_preserved": True,
    }


def _default_schema_path() -> Path:
    return Path(__file__).resolve().parents[1] / "src" / "ledger.sql"


def _make_short_tempdir(prefix: str) -> Path:
    base = "/tmp" if os.path.isdir("/tmp") else None
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=base))
    os.chmod(path, 0o700)
    return path


def _exercise_live_negative_cases(
    *,
    offsite_root: Path,
    prefix: str,
    backup_id: str,
    signing_pub: Ed25519PublicKey,
    decryption_key: bytes,
    work_dir: Path,
) -> dict[str, dict[str, Any]]:
    """Run all fail-closed negative verifications on isolated copies BEFORE target restore."""
    results: dict[str, dict[str, Any]] = {}

    def expect_refusal(name: str, expected_codes: set[str], fn: Callable[[], Any]) -> None:
        try:
            fn()
        except VerificationError as exc:
            if exc.code not in expected_codes:
                raise DrillError(
                    "NEGATIVE_TEST_UNEXPECTED_CODE",
                    f"{name}: expected {sorted(expected_codes)}, got {exc.code}",
                ) from exc
            results[name] = {"refused": True, "error_code": exc.code}
            return
        raise DrillError("NEGATIVE_TEST_ACCEPTED", f"{name}: unexpectedly succeeded")

    # 1. Tampered ciphertext byte (offsite store rejects via SHA-256)
    tamper_ct_root = work_dir / "neg-tampered-ct"
    shutil.copytree(offsite_root, tamper_ct_root)
    tamper_store = OffsiteStore(tamper_ct_root)
    bdir = tamper_store.backup_dir(prefix, backup_id)
    ct_files = list((bdir / "objects" / "sha256").glob("*.enc"))
    assert len(ct_files) == 1
    orig_ct = bytearray(ct_files[0].read_bytes())
    orig_ct[-1] ^= 0x01
    ct_files[0].write_bytes(bytes(orig_ct))
    expect_refusal(
        "tampered_ciphertext_byte",
        {"CIPHERTEXT_HASH_MISMATCH"},
        lambda: tamper_store.fetch_and_verify(
            prefix=prefix,
            backup_id=backup_id,
            signing_public_key=signing_pub,
            decryption_key=decryption_key,
            require_pgdmp=True,
        ),
    )

    # 2. Tampered manifest field (Ed25519 signature rejects)
    tamper_mf_root = work_dir / "neg-tampered-manifest"
    shutil.copytree(offsite_root, tamper_mf_root)
    mf_store = OffsiteStore(tamper_mf_root)
    mf_path = mf_store.backup_dir(prefix, backup_id) / "manifest.json"
    mf_data = json.loads(mf_path.read_text(encoding="utf-8"))
    mf_data["manifest"]["row_counts"]["operations"] += 1
    mf_path.write_text(json.dumps(mf_data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    expect_refusal(
        "tampered_manifest",
        {"SIGNATURE_INVALID"},
        lambda: mf_store.fetch_and_verify(
            prefix=prefix,
            backup_id=backup_id,
            signing_public_key=signing_pub,
            decryption_key=decryption_key,
            require_pgdmp=True,
        ),
    )

    # 3. Wrong decryption key (AES-256-GCM rejects)
    auth_store = OffsiteStore(offsite_root)
    wrong_key = os.urandom(KEY_LEN)
    while hmac.compare_digest(wrong_key, decryption_key):
        wrong_key = os.urandom(KEY_LEN)
    expect_refusal(
        "wrong_decryption_key",
        {"AEAD_DECRYPT_FAILED"},
        lambda: auth_store.fetch_and_verify(
            prefix=prefix,
            backup_id=backup_id,
            signing_public_key=signing_pub,
            decryption_key=wrong_key,
            require_pgdmp=True,
        ),
    )

    # 4. Wrong signing public key (fingerprint/signature rejects)
    wrong_pub = Ed25519PrivateKey.generate().public_key()
    expect_refusal(
        "wrong_signing_public_key",
        {"SIGNING_KEY_MISMATCH", "SIGNATURE_INVALID"},
        lambda: auth_store.fetch_and_verify(
            prefix=prefix,
            backup_id=backup_id,
            signing_public_key=wrong_pub,
            decryption_key=decryption_key,
            require_pgdmp=True,
        ),
    )

    return results


def run_live_drill(
    pg_bin_spec: str,
    *,
    prefix: str = "cells-ledger",
    schema_path: Path | None = None,
    report_path: Path | None = None,
) -> dict[str, Any]:
    """Execute the complete isolated offsite backup & restore drill against PostgreSQL."""
    started = time.monotonic()
    pg_bin = resolve_pg_bin(pg_bin_spec)
    schema = (schema_path or _default_schema_path()).resolve()
    if not schema.is_file():
        raise DrillError("SCHEMA_MISSING", f"ledger schema file not found: {schema}")
    validate_prefix(prefix)

    work_dir = _make_short_tempdir("cells-rc58-")
    source = EphemeralCluster(pg_bin, work_dir / "src", "source")
    target = EphemeralCluster(pg_bin, work_dir / "dst", "target")
    offsite_root = work_dir / "offsite"
    keys_dir = work_dir / "recovery-keys"
    neg_dir = work_dir / "negative-checks"
    offsite_root.mkdir(mode=0o700)
    keys_dir.mkdir(mode=0o700)
    neg_dir.mkdir(mode=0o700)

    try:
        # Phase 1: Initialize temporary synthetic source cluster & seed ledger.
        pg_version = source.start()
        source.bootstrap_cells_db()
        source.psql(file=schema)
        source.psql(SYNTHETIC_SEED_SQL)
        before_snap = capture_ledger_snapshot(source)

        # Phase 2: Logical dump, per-backup AEAD encryption, Ed25519 signing, offsite upload.
        dump_bytes = source.pg_dump_custom()
        after_snap = capture_ledger_snapshot(source)
        if before_snap != after_snap:
            raise DrillError("SOURCE_DRIFT", "source ledger changed during pg_dump checkpoint")

        backup_id = generate_backup_id()
        now = dt.datetime.now(dt.timezone.utc)
        ciphertext, backup_key, _nonce = encrypt_backup(
            dump_bytes,
            backup_id=backup_id,
            prefix=prefix,
            dump_format="pg_dump_custom",
        )
        signing_key = Ed25519PrivateKey.generate()
        signing_pub = signing_key.public_key()
        manifest = build_manifest(
            backup_id=backup_id,
            prefix=prefix,
            created_at=now,
            sequence=1,
            dump_format="pg_dump_custom",
            pg_version=pg_version,
            database="cells",
            owner="cells",
            plaintext=dump_bytes,
            ciphertext=ciphertext,
            schema_digest=before_snap.schema_digest,
            row_counts=before_snap.row_counts,
            table_digests=before_snap.table_digests,
        )
        signed_bundle = sign_manifest(manifest, signing_key)
        store = OffsiteStore(offsite_root)
        backup_dir = store.put(
            prefix=prefix,
            backup_id=backup_id,
            signed_bundle=signed_bundle,
            ciphertext=ciphertext,
        )
        # Keep recovery material strictly separate from offsite object store.
        _write_exclusive(keys_dir / f"{backup_id}.key", backup_key)
        _write_exclusive(
            keys_dir / "signing.pub",
            signing_pub.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo),
        )

        # Phase 3: Stop and completely destroy source cluster (zero dependency on source storage).
        source.stop_and_destroy()
        source_destroyed = not source.root.exists()
        if not source_destroyed:
            raise DrillError("CLEANUP_FAILED", "source cluster directory still exists after destroy")

        # Phase 4: Prove fail-closed refusal against negative cases BEFORE touching target DB.
        loaded_key = (keys_dir / f"{backup_id}.key").read_bytes()
        loaded_pub = ser.load_der_public_key((keys_dir / "signing.pub").read_bytes())
        if not isinstance(loaded_pub, Ed25519PublicKey):
            raise DrillError("INVALID_KEY", "loaded signing public key is not Ed25519")
        negative_checks = _exercise_live_negative_cases(
            offsite_root=offsite_root,
            prefix=prefix,
            backup_id=backup_id,
            signing_pub=loaded_pub,
            decryption_key=loaded_key,
            work_dir=neg_dir,
        )

        # Phase 5: Fetch & verify authentic backup strictly from offsite store.
        guard = RestoreGuard()
        verified = store.fetch_and_verify(
            prefix=prefix,
            backup_id=backup_id,
            signing_public_key=loaded_pub,
            decryption_key=loaded_key,
            guard=guard,
            require_pgdmp=True,
        )

        # Phase 6: Restore into brand-new isolated target cluster with non-superuser 'cells' owner.
        target_pg_version = target.start()
        target.bootstrap_cells_db()
        target.pg_restore_custom(verified.plaintext)
        guard.record_restored(verified.manifest)

        # Prove replaying the same backup_id is now refused.
        replay_refused = False
        try:
            store.fetch_and_verify(
                prefix=prefix,
                backup_id=backup_id,
                signing_public_key=loaded_pub,
                decryption_key=loaded_key,
                guard=guard,
                require_pgdmp=True,
            )
        except VerificationError as exc:
            replay_refused = exc.code == "REPLAYED_BACKUP_ID"
        if not replay_refused:
            raise DrillError("REPLAY_CHECK_FAILED", "replayed backup_id was not refused")
        negative_checks["replayed_backup_id"] = {
            "refused": True,
            "error_code": "REPLAYED_BACKUP_ID",
        }

        readiness = verify_controller_readiness(target, schema)
        restored_snap = capture_ledger_snapshot(target)

        parity_checks = {
            "schema_digest_match": restored_snap.schema_digest == verified.manifest["schema_digest"],
            "row_counts_match": restored_snap.row_counts == verified.manifest["row_counts"],
            "table_digests_match": restored_snap.table_digests == verified.manifest["table_digests"],
            "ledger_digest_match": restored_snap.ledger_digest == verified.manifest["ledger_digest"],
            "backup_mdx_summary_match": restored_snap.summary_line == before_snap.summary_line,
            "per_table_parity": {
                t: (
                    restored_snap.row_counts[t] == verified.manifest["row_counts"][t]
                    and restored_snap.table_digests[t] == verified.manifest["table_digests"][t]
                )
                for t in LEDGER_TABLES
            },
        }
        if not all([
            parity_checks["schema_digest_match"],
            parity_checks["row_counts_match"],
            parity_checks["table_digests_match"],
            parity_checks["ledger_digest_match"],
            parity_checks["backup_mdx_summary_match"],
        ]):
            raise DrillError(
                "PARITY_MISMATCH",
                f"restored ledger does not match pre-backup source digest: {parity_checks}",
            )

        backup_rel = str(backup_dir.resolve().relative_to(work_dir.resolve()))
        report: dict[str, Any] = {
            "milestone": "RC58",
            "mode": "live-pg-drill",
            "status": "passed",
            "pg_version_source": pg_version,
            "pg_version_target": target_pg_version,
            "backup_id": backup_id,
            "offsite_relative_path": backup_rel,
            "source_cluster_destroyed_before_restore": source_destroyed,
            "plaintext_bytes": verified.manifest["plaintext_bytes"],
            "ciphertext_bytes": verified.manifest["ciphertext_bytes"],
            "plaintext_sha256": verified.manifest["plaintext_sha256"],
            "ciphertext_sha256": verified.manifest["ciphertext_sha256"],
            "signing_key_fingerprint": ed25519_fingerprint(loaded_pub),
            "row_counts": restored_snap.row_counts,
            "ledger_digest": restored_snap.ledger_digest,
            "backup_mdx_summary": restored_snap.summary_line,
            "negative_checks": negative_checks,
            "controller_readiness": readiness,
            "parity_checks": parity_checks,
            "duration_seconds": round(time.monotonic() - started, 3),
        }
    finally:
        # Phase 7: Always stop temporary clusters and clean up temporary files.
        source.stop_and_destroy()
        target.stop_and_destroy()
        shutil.rmtree(work_dir, ignore_errors=True)

    report["cleanup_verified"] = not work_dir.exists()
    if not report["cleanup_verified"]:
        raise DrillError("CLEANUP_FAILED", f"temporary drill directory still exists: {work_dir}")
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


class OffsiteRestoreSelfTests(unittest.TestCase):
    """Offline self-test suite verifying RC58 crypto, layout, replay, and fail-closed checks."""

    def setUp(self) -> None:
        os.umask(0o077)
        self._tmp = tempfile.TemporaryDirectory(prefix="cells-rc58-selftest-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.store = OffsiteStore(self.base / "offsite")
        self.signing_key = Ed25519PrivateKey.generate()
        self.signing_pub = self.signing_key.public_key()
        self.now = dt.datetime(2026, 12, 15, 13, 0, 0, tzinfo=dt.timezone.utc)
        self.now_epoch = int(self.now.timestamp())
        self.sample_plaintext = PGDMP_MAGIC + b"\x01\x0e\x00\x04\x08cells-synthetic-dump-payload" * 32

    def _create_stored_backup(
        self,
        *,
        plaintext: bytes | None = None,
        prefix: str = "cells-ledger/prod-sim",
        backup_id: str | None = None,
        created_at: dt.datetime | None = None,
        sequence: int = 1,
        dump_format: str = "pg_dump_custom",
        signing_key: Ed25519PrivateKey | None = None,
    ) -> tuple[str, str, bytes, dict[str, Any], Path]:
        raw = self.sample_plaintext if plaintext is None else plaintext
        bid = backup_id or generate_backup_id(created_at or self.now)
        ct, key, _ = encrypt_backup(raw, backup_id=bid, prefix=prefix, dump_format=dump_format)
        row_counts = {"operations": 6, "ownership": 4, "assignments": 2, "activity": 12}
        table_digests = {
            t: hash_canonical_lines([f"[{t},1]", f"[{t},2]"]) for t in LEDGER_TABLES
        }
        schema_digest = hash_canonical_lines(["col|operations|1|seq|bigint|NO"])
        manifest = build_manifest(
            backup_id=bid,
            prefix=prefix,
            created_at=created_at or self.now,
            sequence=sequence,
            dump_format=dump_format,
            pg_version="postgres (PostgreSQL) 18.0",
            database="cells",
            owner="cells",
            plaintext=raw,
            ciphertext=ct,
            schema_digest=schema_digest,
            row_counts=row_counts,
            table_digests=table_digests,
        )
        bundle = sign_manifest(manifest, signing_key or self.signing_key)
        bdir = self.store.put(
            prefix=prefix, backup_id=bid, signed_bundle=bundle, ciphertext=ct
        )
        return prefix, bid, key, bundle, bdir

    def test_aead_encrypt_decrypt_round_trip(self) -> None:
        bid = generate_backup_id(self.now)
        prefix = "cells-ledger"
        ct1, key1, nonce1 = encrypt_backup(
            self.sample_plaintext, backup_id=bid, prefix=prefix, dump_format="pg_dump_custom"
        )
        ct2, key2, nonce2 = encrypt_backup(
            self.sample_plaintext, backup_id=bid, prefix=prefix, dump_format="pg_dump_custom"
        )
        self.assertNotEqual(key1, key2)
        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(
            decrypt_backup(
                ct1, key=key1, backup_id=bid, prefix=prefix, dump_format="pg_dump_custom"
            ),
            self.sample_plaintext,
        )
        # Empty plaintext round-trip also succeeds at minimum envelope length.
        empty_ct, empty_key, _ = encrypt_backup(
            b"", backup_id=bid, prefix=prefix, dump_format="pg_dump_plain"
        )
        self.assertEqual(len(empty_ct), MIN_ENVELOPE_LEN)
        self.assertEqual(
            decrypt_backup(
                empty_ct, key=empty_key, backup_id=bid, prefix=prefix, dump_format="pg_dump_plain"
            ),
            b"",
        )

    def test_ed25519_manifest_sign_and_verify(self) -> None:
        _prefix, _bid, _key, bundle, _bdir = self._create_stored_backup()
        verified = verify_signed_manifest(bundle, self.signing_pub)
        self.assertEqual(verified["version"], SCHEMA_VERSION)
        self.assertEqual(verified["aead"], "AES-256-GCM")
        self.assertEqual(
            bundle["signature"]["key_fingerprint"], ed25519_fingerprint(self.signing_pub)
        )

    def test_content_addressed_offsite_store_layout_and_permissions(self) -> None:
        prefix, bid, key, bundle, bdir = self._create_stored_backup()
        ct_sha = bundle["manifest"]["ciphertext_sha256"]
        expected_dir = self.base / "offsite" / "cells-ledger" / "prod-sim" / bid
        expected_ct = expected_dir / "objects" / "sha256" / f"{ct_sha}.enc"
        expected_mf = expected_dir / "manifest.json"

        self.assertEqual(bdir.resolve(), expected_dir.resolve())
        self.assertTrue(expected_ct.is_file())
        self.assertTrue(expected_mf.is_file())
        self.assertEqual(bdir.stat().st_mode & 0o077, 0)
        self.assertEqual(expected_ct.stat().st_mode & 0o077, 0)
        self.assertEqual(expected_mf.stat().st_mode & 0o077, 0)
        self.assertEqual(sha256_hex(expected_ct.read_bytes()), ct_sha)

        # Path traversal in prefix or backup_id must fail closed.
        for bad_prefix in ("../escape", "/leading", "a//b", "a/..", ""):
            with self.assertRaises(VerificationError) as ctx:
                validate_prefix(bad_prefix)
            self.assertEqual(ctx.exception.code, "INVALID_PREFIX")
        for bad_id in ("../escape", "bad/id", "short", "UPPERCASE123"):
            with self.assertRaises(VerificationError) as ctx:
                validate_backup_id(bad_id)
            self.assertEqual(ctx.exception.code, "INVALID_BACKUP_ID")

        # Authentic fetch succeeds and matches exact plaintext and checksum.
        verified = self.store.fetch_and_verify(
            prefix=prefix,
            backup_id=bid,
            signing_public_key=self.signing_pub,
            decryption_key=key,
            now_epoch=self.now_epoch,
            require_pgdmp=True,
        )
        self.assertEqual(verified.plaintext, self.sample_plaintext)
        self.assertEqual(sha256_hex(verified.plaintext), verified.manifest["plaintext_sha256"])

    def test_refuses_tampered_ciphertext(self) -> None:
        prefix, bid, key, bundle, bdir = self._create_stored_backup()
        ct_path = bdir / bundle["manifest"]["ciphertext_object"]
        original = ct_path.read_bytes()

        # Flip 1 bit in stored ciphertext -> caught by ciphertext SHA-256 check.
        mutated = bytearray(original)
        mutated[-5] ^= 0x80
        ct_path.write_bytes(bytes(mutated))
        with self.assertRaises(VerificationError) as ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid,
                signing_public_key=self.signing_pub,
                decryption_key=key,
                now_epoch=self.now_epoch,
            )
        self.assertEqual(ctx.exception.code, "CIPHERTEXT_HASH_MISMATCH")

        # Direct AEAD tamper check (even if hash check bypassed) -> caught by GCM tag.
        with self.assertRaises(VerificationError) as aead_ctx:
            decrypt_backup(
                bytes(mutated),
                key=key,
                backup_id=bid,
                prefix=prefix,
                dump_format="pg_dump_custom",
            )
        self.assertEqual(aead_ctx.exception.code, "AEAD_DECRYPT_FAILED")

        # AAD swap check (ciphertext moved to another backup_id) -> caught by GCM tag.
        with self.assertRaises(VerificationError) as aad_ctx:
            decrypt_backup(
                original,
                key=key,
                backup_id=generate_backup_id(self.now),
                prefix=prefix,
                dump_format="pg_dump_custom",
            )
        self.assertEqual(aad_ctx.exception.code, "AEAD_DECRYPT_FAILED")

    def test_refuses_tampered_manifest_and_wrong_signing_key(self) -> None:
        prefix, bid, key, _bundle, bdir = self._create_stored_backup()
        mf_path = bdir / "manifest.json"
        original_text = mf_path.read_text(encoding="utf-8")

        # Wrong pinned signing public key -> refused.
        other_pub = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(VerificationError) as key_ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid,
                signing_public_key=other_pub,
                decryption_key=key,
                now_epoch=self.now_epoch,
            )
        self.assertEqual(key_ctx.exception.code, "SIGNING_KEY_MISMATCH")

        # Mutate manifest payload -> Ed25519 signature verification fails.
        tampered = json.loads(original_text)
        tampered["manifest"]["row_counts"]["assignments"] = 999
        mf_path.write_text(json.dumps(tampered, indent=2, sort_keys=True), encoding="utf-8")
        with self.assertRaises(VerificationError) as sig_ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid,
                signing_public_key=self.signing_pub,
                decryption_key=key,
                now_epoch=self.now_epoch,
            )
        self.assertEqual(sig_ctx.exception.code, "SIGNATURE_INVALID")

        # Mutate signature byte while keeping valid manifest -> refused.
        tampered_sig = json.loads(original_text)
        sig_raw = bytearray(base64.b64decode(tampered_sig["signature"]["value"]))
        sig_raw[0] ^= 0xFF
        tampered_sig["signature"]["value"] = base64.b64encode(bytes(sig_raw)).decode("ascii")
        mf_path.write_text(json.dumps(tampered_sig, indent=2, sort_keys=True), encoding="utf-8")
        with self.assertRaises(VerificationError) as sig_ctx2:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid,
                signing_public_key=self.signing_pub,
                decryption_key=key,
                now_epoch=self.now_epoch,
            )
        self.assertEqual(sig_ctx2.exception.code, "SIGNATURE_INVALID")

    def test_refuses_wrong_decryption_key(self) -> None:
        prefix, bid, key, _bundle, _bdir = self._create_stored_backup()
        wrong_key = bytes(b ^ 0x55 for b in key)
        with self.assertRaises(VerificationError) as ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid,
                signing_public_key=self.signing_pub,
                decryption_key=wrong_key,
                now_epoch=self.now_epoch,
            )
        self.assertEqual(ctx.exception.code, "AEAD_DECRYPT_FAILED")

        with self.assertRaises(VerificationError) as short_ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid,
                signing_public_key=self.signing_pub,
                decryption_key=b"too-short",
                now_epoch=self.now_epoch,
            )
        self.assertEqual(short_ctx.exception.code, "INVALID_KEY")

    def test_refuses_truncated_and_corrupted_archives(self) -> None:
        prefix, bid, key, bundle, bdir = self._create_stored_backup()
        ct_path = bdir / bundle["manifest"]["ciphertext_object"]
        full_ct = ct_path.read_bytes()

        # Truncated stored ciphertext -> refused before decrypt.
        ct_path.write_bytes(full_ct[:10])
        with self.assertRaises(VerificationError) as trunc_ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid,
                signing_public_key=self.signing_pub,
                decryption_key=key,
                now_epoch=self.now_epoch,
            )
        self.assertEqual(trunc_ctx.exception.code, "ARCHIVE_TRUNCATED")

        # Direct decrypt of truncated envelope (< header, < min len, or mid-body).
        for sample, expected in (
            (full_ct[:4], "ARCHIVE_TRUNCATED"),
            (b"BADMAGIC" + full_ct[8:], "ARCHIVE_CORRUPTED"),
            (full_ct[: MIN_ENVELOPE_LEN - 1], "ARCHIVE_TRUNCATED"),
            (full_ct[:-1], "AEAD_DECRYPT_FAILED"),
        ):
            with self.assertRaises(VerificationError) as ctx:
                decrypt_backup(
                    sample,
                    key=key,
                    backup_id=bid,
                    prefix=prefix,
                    dump_format="pg_dump_custom",
                )
            self.assertEqual(ctx.exception.code, expected)

        # Signed archive whose plaintext lacks PGDMP magic -> refused when pg_dump_custom.
        p2, bid2, key2, _b2, _d2 = self._create_stored_backup(
            plaintext=b"NOT-A-PG-CUSTOM-DUMP",
            dump_format="pg_dump_custom",
        )
        with self.assertRaises(VerificationError) as magic_ctx:
            self.store.fetch_and_verify(
                prefix=p2,
                backup_id=bid2,
                signing_public_key=self.signing_pub,
                decryption_key=key2,
                now_epoch=self.now_epoch,
                require_pgdmp=True,
            )
        self.assertEqual(magic_ctx.exception.code, "ARCHIVE_CORRUPTED")

    def test_refuses_stale_and_replayed_backup_ids(self) -> None:
        prefix, bid1, key1, bundle1, bdir1 = self._create_stored_backup(sequence=2)
        ct1 = (bdir1 / bundle1["manifest"]["ciphertext_object"]).read_bytes()

        # 1. Re-uploading an existing backup_id into offsite store is refused (write-once).
        with self.assertRaises(VerificationError) as dup_ctx:
            self.store.put(
                prefix=prefix, backup_id=bid1, signed_bundle=bundle1, ciphertext=ct1
            )
        self.assertEqual(dup_ctx.exception.code, "BACKUP_EXISTS")

        # 2. First restore succeeds and advances guard watermark; replay is refused.
        guard = RestoreGuard(max_age_seconds=3600)
        verified = self.store.fetch_and_verify(
            prefix=prefix,
            backup_id=bid1,
            signing_public_key=self.signing_pub,
            decryption_key=key1,
            guard=guard,
            now_epoch=self.now_epoch + 60,
        )
        guard.record_restored(verified.manifest)
        with self.assertRaises(VerificationError) as replay_ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid1,
                signing_public_key=self.signing_pub,
                decryption_key=key1,
                guard=guard,
                now_epoch=self.now_epoch + 120,
            )
        self.assertEqual(replay_ctx.exception.code, "REPLAYED_BACKUP_ID")

        # 3. Sequence rollback (older sequence=1 after sequence=2 was restored) is refused.
        _, bid_old_seq, key_old_seq, _, _ = self._create_stored_backup(
            sequence=1, created_at=self.now + dt.timedelta(seconds=30)
        )
        with self.assertRaises(VerificationError) as rollback_ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid_old_seq,
                signing_public_key=self.signing_pub,
                decryption_key=key_old_seq,
                guard=guard,
                now_epoch=self.now_epoch + 120,
            )
        self.assertEqual(rollback_ctx.exception.code, "STALE_BACKUP")

        # 4. Expired/stale backup older than max_age_seconds is refused.
        old_time = self.now - dt.timedelta(hours=5)
        _, bid_stale, key_stale, _, _ = self._create_stored_backup(
            sequence=3, created_at=old_time
        )
        with self.assertRaises(VerificationError) as stale_ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid_stale,
                signing_public_key=self.signing_pub,
                decryption_key=key_stale,
                guard=RestoreGuard(max_age_seconds=3600),
                now_epoch=self.now_epoch,
            )
        self.assertEqual(stale_ctx.exception.code, "STALE_BACKUP")

    def test_checksum_round_trip_and_plaintext_mismatch_refusal(self) -> None:
        # Deterministic ledger digest reacts to any 1-byte table change.
        schema_a = hash_canonical_lines(["col|operations|1|seq|bigint|NO"])
        counts = {"operations": 2, "ownership": 1, "assignments": 1, "activity": 4}
        digests_a = {t: hash_canonical_lines([f"{t}-row-1"]) for t in LEDGER_TABLES}
        digests_b = dict(digests_a)
        digests_b["activity"] = hash_canonical_lines(["activity-row-1-mutated"])
        self.assertEqual(
            compute_ledger_digest(schema_a, counts, digests_a),
            compute_ledger_digest(schema_a, counts, digests_a),
        )
        self.assertNotEqual(
            compute_ledger_digest(schema_a, counts, digests_a),
            compute_ledger_digest(schema_a, counts, digests_b),
        )

        # Signed manifest with mismatched plaintext_sha256 -> refused after AEAD decrypt.
        prefix = "cells-ledger"
        bid = generate_backup_id(self.now)
        ct, key, _ = encrypt_backup(
            self.sample_plaintext, backup_id=bid, prefix=prefix, dump_format="pg_dump_custom"
        )
        manifest = build_manifest(
            backup_id=bid,
            prefix=prefix,
            created_at=self.now,
            sequence=1,
            dump_format="pg_dump_custom",
            pg_version="postgres (PostgreSQL) 18.0",
            database="cells",
            owner="cells",
            plaintext=self.sample_plaintext,
            ciphertext=ct,
            schema_digest=schema_a,
            row_counts=counts,
            table_digests=digests_a,
        )
        manifest["plaintext_sha256"] = sha256_hex(b"wrong-plaintext")
        bundle = sign_manifest(manifest, self.signing_key)
        self.store.put(prefix=prefix, backup_id=bid, signed_bundle=bundle, ciphertext=ct)

        target_touched = False

        def restore_with_fail_closed_gate() -> None:
            nonlocal target_touched
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid,
                signing_public_key=self.signing_pub,
                decryption_key=key,
                now_epoch=self.now_epoch,
            )
            target_touched = True

        with self.assertRaises(VerificationError) as ctx:
            restore_with_fail_closed_gate()
        self.assertEqual(ctx.exception.code, "PLAINTEXT_HASH_MISMATCH")
        self.assertFalse(target_touched)

    def test_sanitized_pg_env_strips_ambient_credentials(self) -> None:
        old = {k: os.environ.get(k) for k in ("PGHOST", "PGPASSWORD", "PGUSER", "PGSERVICE")}
        os.environ.update({
            "PGHOST": "prod-db.internal",
            "PGPASSWORD": "do-not-leak-secret",
            "PGUSER": "prod_admin",
            "PGSERVICE": "production",
        })
        try:
            env = sanitized_pg_env(
                self.base / "sock",
                self.base / "home",
                user="cells",
                dbname="cells",
                pg_bin=self.base / "pgbin",
            )
        finally:
            for k, val in old.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val

        self.assertEqual(env["PGHOST"], str(self.base / "sock"))
        self.assertEqual(env["PGUSER"], "cells")
        self.assertEqual(env["PGDATABASE"], "cells")
        self.assertEqual(env["PGSSLMODE"], "disable")
        self.assertNotIn("PGPASSWORD", env)
        self.assertNotIn("PGSERVICE", env)
        self.assertEqual(env["HOME"], str(self.base / "home"))

    def test_refuses_symlink_substitution_in_offsite_store(self) -> None:
        prefix, bid, key, bundle, bdir = self._create_stored_backup()
        ct_path = bdir / bundle["manifest"]["ciphertext_object"]
        outside = self.base / "outside.enc"
        outside.write_bytes(ct_path.read_bytes())
        ct_path.unlink()
        ct_path.symlink_to(outside)
        with self.assertRaises(VerificationError) as ctx:
            self.store.fetch_and_verify(
                prefix=prefix,
                backup_id=bid,
                signing_public_key=self.signing_pub,
                decryption_key=key,
                now_epoch=self.now_epoch,
            )
        self.assertEqual(ctx.exception.code, "ARCHIVE_MISSING")

    def test_resolve_pg_bin_rejects_missing_directory(self) -> None:
        with self.assertRaises(DrillError) as ctx:
            resolve_pg_bin(str(self.base / "no-such-pg-bin"))
        self.assertEqual(ctx.exception.code, "PG_BIN_INVALID")

    def test_live_drill_pipeline_with_stub_pg_binaries(self) -> None:
        """Exercise full run_live_drill orchestration without requiring live PostgreSQL."""
        fake_bin = self.base / "stub-pg-bin"
        fake_bin.mkdir(mode=0o700)
        events_log = self.base / "pg-events.log"
        py_exec = sys.executable

        shim_src = f"""#!{py_exec}
import os, pathlib, sys
tool = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
log = pathlib.Path({str(events_log)!r})
assert "PGPASSWORD" not in os.environ
assert os.environ.get("PGSSLMODE") == "disable"
with log.open("a", encoding="utf-8") as fh:
    fh.write(f"{{tool}}|{{os.environ.get('PGUSER')}}|{{os.environ.get('PGDATABASE')}}\\n")
if tool == "postgres":
    assert args == ["--version"]
    print("postgres (PostgreSQL) 18.0 (stub)")
elif tool == "initdb":
    assert "-U" in args and args[args.index("-U") + 1] == "pgadmin"
    data = pathlib.Path(args[args.index("-D") + 1])
    data.mkdir(parents=True, exist_ok=True)
elif tool == "pg_ctl":
    data = pathlib.Path(args[args.index("-D") + 1])
    if "start" in args:
        assert "-h ''" in args[args.index("-o") + 1]
        (data / "running").write_text("1", encoding="utf-8")
    elif "stop" in args:
        (data / "running").unlink(missing_ok=True)
elif tool == "pg_dump":
    assert "--format=custom" in args and "--no-owner" in args and "--no-privileges" in args
    assert os.environ.get("PGUSER") == "cells"
    sys.stdout.buffer.write(b"PGDMP\\x01\\x0e\\x00stub-cells-ledger-archive")
elif tool == "pg_restore":
    assert "--exit-on-error" in args and "--single-transaction" in args
    assert "--no-owner" in args and "--no-privileges" in args
    assert os.environ.get("PGUSER") == "cells"
    payload = sys.stdin.buffer.read()
    assert payload.startswith(b"PGDMP")
elif tool == "psql":
    assert "-X" in args and "ON_ERROR_STOP=1" in args
    if "-f" in args:
        assert pathlib.Path(args[args.index("-f") + 1]).is_file()
    else:
        sql = args[args.index("-c") + 1]
        if "rolsuper" in sql:
            print("cells|cells|f|f")
        elif "information_schema.columns" in sql:
            print("col|operations|1|seq|bigint|NO")
            print("col|ownership|1|request_id|text|NO")
        elif "pg_trigger" in sql:
            print("trg|operations|audit_transition|O")
            print("trg|operations|launch_record|O")
            print("trg|tasks|clear_task_sample|O")
        elif "FROM operations" in sql and "ORDER BY seq" in sql:
            print('[1,"11111111111111111111111111111111","run","worker-east","c-aaa","ok"]')
        elif "FROM ownership" in sql and "ORDER BY request_id" in sql:
            print('["11111111111111111111111111111111","dev-agent","c-aaa","worker-east",null]')
        elif "FROM assignments" in sql and "ORDER BY name" in sql:
            print('["cell-alpha","worker-east","c-aaa","2026-12-15T12:00:04.000000Z"]')
        elif "FROM activity" in sql and "ORDER BY cursor" in sql and "json_build_array" in sql:
            print('[1,"2026-12-15T12:00:00.000000Z","11111111111111111111111111111111"]')
        elif "AS unsettled" in sql:
            print("1|1|1|1|1|0|0|0")
        elif "SELECT 1 FROM assignments LIMIT 1" in sql:
            print("1")
        elif "pg_try_advisory_lock" in sql:
            print("t|t")
        elif "SELECT count(*), NOT pg_is_in_recovery()" in sql:
            print("1|t")
        elif "extract(epoch from recorded_at)" in sql:
            print("1|1797336000|11111111111111111111111111111111|dev-agent|run|worker-east|c-aaa|ok")
        elif "pg_sequences" in sql:
            print("t|t")
"""
        for tool in PG_REQUIRED_TOOLS:
            path = fake_bin / tool
            path.write_text(shim_src, encoding="utf-8")
            os.chmod(path, 0o700)

        report_file = self.base / "live-stub-report.json"
        report = run_live_drill(str(fake_bin), report_path=report_file)
        self.assertEqual(report["status"], "passed")
        self.assertTrue(report["source_cluster_destroyed_before_restore"])
        self.assertTrue(report["cleanup_verified"])
        self.assertEqual(
            set(report["negative_checks"]),
            {
                "tampered_ciphertext_byte",
                "tampered_manifest",
                "wrong_decryption_key",
                "wrong_signing_public_key",
                "replayed_backup_id",
            },
        )
        self.assertTrue(all(v["refused"] for v in report["negative_checks"].values()))
        self.assertTrue(all(report["parity_checks"]["per_table_parity"].values()))
        self.assertTrue(report["controller_readiness"]["non_superuser_owner"])
        self.assertTrue(report["controller_readiness"]["identity_sequences_preserved"])
        self.assertEqual(json.loads(report_file.read_text(encoding="utf-8")), report)


def run_self_test(*, report_path: Path | None = None) -> tuple[int, dict[str, Any]]:
    started = time.monotonic()
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(OffsiteRestoreSelfTests)

    test_records: list[dict[str, Any]] = []

    class RecordingResult(unittest.TestResult):
        def addSuccess(self, test: unittest.TestCase) -> None:
            super().addSuccess(test)
            test_records.append({"name": test._testMethodName, "status": "passed"})

        def addFailure(self, test: unittest.TestCase, err: Any) -> None:
            super().addFailure(test, err)
            test_records.append({
                "name": test._testMethodName,
                "status": "failed",
                "detail": self._exc_info_to_string(err, test),
            })

        def addError(self, test: unittest.TestCase, err: Any) -> None:
            super().addError(test, err)
            test_records.append({
                "name": test._testMethodName,
                "status": "error",
                "detail": self._exc_info_to_string(err, test),
            })

    result = RecordingResult()
    suite.run(result)
    passed = result.wasSuccessful()
    report = {
        "milestone": "RC58",
        "mode": "self-test",
        "status": "passed" if passed else "failed",
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "tests": test_records,
        "duration_seconds": round(time.monotonic() - started, 3),
    }
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return (0 if passed else 1), report


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="RC58 offsite encrypted backup & restore drill and offline self-test."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--self-test",
        action="store_true",
        help="run offline cryptographic, layout, replay, and fail-closed self-tests (no PostgreSQL)",
    )
    mode.add_argument(
        "--pg-bin",
        metavar="DIR",
        help="run full isolated PostgreSQL 18 backup & restore drill using binaries in DIR (or 'auto')",
    )
    parser.add_argument(
        "--prefix",
        default="cells-ledger",
        help="offsite store prefix for --pg-bin drill (default: cells-ledger)",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        help="path to controller ledger.sql (default: ../src/ledger.sql)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        help="optional path to write the JSON summary report",
    )
    args = parser.parse_args(argv)

    try:
        if args.self_test:
            code, report = run_self_test(report_path=args.report)
            print(json.dumps(report, indent=2, sort_keys=True))
            return code
        report = run_live_drill(
            args.pg_bin,
            prefix=args.prefix,
            schema_path=args.schema,
            report_path=args.report,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except DrillError as exc:
        err_report = {
            "milestone": "RC58",
            "mode": "self-test" if args.self_test else "live-pg-drill",
            "status": "failed",
            "error_code": exc.code,
            "error": exc.detail,
        }
        if args.report is not None:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(
                json.dumps(err_report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        print(json.dumps(err_report, indent=2, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
