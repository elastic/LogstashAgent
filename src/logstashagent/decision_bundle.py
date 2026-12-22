#Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
#or more contributor license agreements. Licensed under the Elastic License;
#you may not use this file except in compliance with the Elastic License.

"""Signed decision-layer release verification, atomic activation, and status follow-up."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import logging
import os
import re
import shutil
import tarfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import agent_state

logger = logging.getLogger(__name__)

MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_UNPACKED_BYTES = 128 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 16

REQUIRED_JSON_MEMBERS = frozenset(
    {
        "schema_profiles.json",
        "masks.json",
        "tree.json",
        "templates.json",
        "decisions.json",
        "conformance.json",
    }
)
REQUIRED_ENGINE_MEMBERS = frozenset(
    {
        "engine/snapshot_route.rb",
        "engine/actions.rb",
    }
)
PAYLOAD_MEMBERS = REQUIRED_JSON_MEMBERS | REQUIRED_ENGINE_MEMBERS
REQUIRED_ARCHIVE_MEMBERS = PAYLOAD_MEMBERS | frozenset({"manifest.json", "manifest.sig"})

_ENGINE_ID_RE = re.compile(r"^[0-9a-f]{12}$")
_DIGEST8_RE = re.compile(r"^[0-9a-f]{8}$")
_RELEASE_DIR_RE = re.compile(r"^release_(\d+)_([0-9a-f]{8})$")
_LSCL_ENGINE_REF_RE = re.compile(r"/engine/([0-9a-f]{12})/(?:snapshot_route|actions)\.rb")
_LSCL_PIPELINE_ID_RE = re.compile(r'"pipeline_id"\s*=>\s*"([^"]+)"')

# status/ is written by Logstash and read by the agent: owner + group only, setgid.
STATUS_DIR_MODE = 0o2770
_STATUS_STATES = frozenset({"live", "pending", "failed", "no_release"})
_MAX_STATUS_FILE_BYTES = 64 * 1024
_MAX_STATUS_INT = 2**53 - 1
_MAX_STATUS_ERROR_CHARS = 500

_IN_PROC_SYNC_LOCK = threading.Lock()
_POKE_STATE_LOCK = threading.Lock()
_POKE_TARGET_SEQ: int | None = None
_POKE_WORKER_RUNNING = False


class BundleVerificationError(ValueError):
    """Raised when a release bundle fails cryptographic, structural, or safety checks."""


class BundleReplayError(BundleVerificationError):
    """Raised when a release_seq is at or below the highest accepted sequence."""


def signing_key_fingerprint(public_key_pem: str) -> str:
    """Return canonical lowercase SHA-256 hex digest of an Ed25519 public key PEM."""
    return hashlib.sha256(public_key_pem.encode("utf-8")).hexdigest()


def _validate_ed25519_public_pem(public_key_pem: str) -> Ed25519PublicKey:
    if not isinstance(public_key_pem, str) or not public_key_pem.strip():
        raise BundleVerificationError("Empty Ed25519 public key")
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except Exception as exc:
        raise BundleVerificationError(f"Invalid Ed25519 public key PEM: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise BundleVerificationError("Signing key is not an Ed25519 public key")
    return key


def verify_ed25519_signature(
    public_key_pem: str,
    manifest_bytes: bytes,
    signature_bytes: bytes,
) -> bool:
    """Verify Ed25519 signature over raw manifest.json bytes."""
    try:
        if not public_key_pem or not isinstance(signature_bytes, (bytes, bytearray)):
            return False
        if len(signature_bytes) != 64:
            return False
        pub = _validate_ed25519_public_pem(public_key_pem)
        pub.verify(bytes(signature_bytes), bytes(manifest_bytes))
        return True
    except (InvalidSignature, BundleVerificationError, ValueError, TypeError):
        return False


def compute_engine_id(snapshot_route_bytes: bytes, actions_bytes: bytes) -> str:
    """Return canonical 12-hex engine_id = sha256(snapshot_route.rb + 0x00 + actions.rb)[:12]."""
    return hashlib.sha256(snapshot_route_bytes + b"\x00" + actions_bytes).hexdigest()[:12]


def resolve_bundles_root(settings_path: str | Path | None = None) -> Path:
    """Resolve the per-instance decision bundles root directory."""
    env_override = (os.environ.get("LOGSTASH_AGENT_DECISION_BUNDLES_ROOT") or "").strip()
    if env_override:
        return Path(env_override)
    state = agent_state.get_state() or {}
    state_override = state.get("decision_bundles_root")
    if state_override:
        return Path(str(state_override))
    resolved_settings = settings_path or state.get("settings_path")
    if resolved_settings:
        return Path(str(resolved_settings)) / "decision_bundles"
    return agent_state.get_state_dir().parent / "settings" / "decision_bundles"


def get_pinned_signing_key() -> str | None:
    state = agent_state.get_state() or {}
    key = state.get("decision_signing_key")
    return str(key) if key else None


def get_pinned_key_sha256() -> str | None:
    key = get_pinned_signing_key()
    return signing_key_fingerprint(key) if key else None


def pin_signing_key_from_enrollment(public_key_pem: str | None) -> None:
    """Reset replay watermarks on valid enrollment and pin the new signing key.

    Leaves existing ``current`` symlink and ``release_*`` directories on disk
    undisturbed so a running Logstash continues routing until the new UI
    publishes and activates a replacement release.
    """
    agent_state.update_state("decision_highest_accepted_seq", 0)
    agent_state.update_state("decision_signing_key", None)
    agent_state.update_state("decision_signing_key_mismatch", False)
    agent_state.update_state("decision_signing_key_mismatch_error", "")
    agent_state.update_state("decision_last_live_target", None)
    agent_state.update_state("decision_last_live_seq", None)
    agent_state.update_state("decision_last_failed_target", None)
    agent_state.update_state("decision_installed_releases", [])
    if public_key_pem:
        _validate_ed25519_public_pem(public_key_pem)
        agent_state.update_state("decision_signing_key", public_key_pem)
        logger.info(
            "Pinned decision release signing key at enrollment (sha256=%s...)",
            signing_key_fingerprint(public_key_pem)[:16],
        )


def _decrypt_from_server(raw_api_key: str, encrypted: str) -> str:
    key = base64.urlsafe_b64encode(hashlib.sha256(raw_api_key.encode("utf-8")).digest())
    return Fernet(key).decrypt(encrypted.encode("utf-8")).decode("utf-8")


def maybe_pin_signing_key_from_checkin(raw_api_key: str, checkin_reply: dict[str, Any]) -> dict[str, Any]:
    """Pin the first signing key delivered via check-in; refuse and flag later key changes."""
    encrypted = checkin_reply.get("decision_signing_key_encrypted")
    existing = get_pinned_signing_key()
    if not encrypted:
        return {"mismatch": bool((agent_state.get_state() or {}).get("decision_signing_key_mismatch")), "pinned": bool(existing)}

    try:
        candidate = _decrypt_from_server(raw_api_key, str(encrypted))
        _validate_ed25519_public_pem(candidate)
    except Exception as exc:
        logger.error("Failed to unwrap decision signing key from check-in: %s", exc)
        return {"mismatch": True, "pinned": bool(existing), "error": str(exc)}

    candidate_fp = signing_key_fingerprint(candidate)
    if existing is None:
        agent_state.update_state("decision_signing_key", candidate)
        agent_state.update_state("decision_signing_key_mismatch", False)
        agent_state.update_state("decision_signing_key_mismatch_error", "")
        logger.info("Pinned first decision release signing key (sha256=%s...)", candidate_fp[:16])
        return {"mismatch": False, "pinned": True}

    existing_fp = signing_key_fingerprint(existing)
    if candidate_fp != existing_fp:
        msg = (
            "signing_key_mismatch: check-in offered a different decision signing key "
            f"(pinned={existing_fp[:16]} offered={candidate_fp[:16]}); re-enrollment required"
        )
        logger.error(msg)
        agent_state.update_state("decision_signing_key_mismatch", True)
        agent_state.update_state("decision_signing_key_mismatch_error", msg)
        return {"mismatch": True, "pinned": True, "error": msg}

    return {"mismatch": False, "pinned": True}


def _fsync_dir(dir_path: Path) -> None:
    try:
        fd = os.open(dir_path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _secure_status_dir(status_dir: Path) -> None:
    """Make ``status/`` writable by owner + group only (setgid so files keep the group).

    The agent unit and Logstash both run as ``logstash:logstash``, so owner/group access is
    enough. When the agent runs as root, hand the directory's group to ``logstash`` so the
    Logstash user can still write its status files.
    """
    from .encryption import _logstash_uid_gid  # lazy: encryption imports agent_state

    ids = _logstash_uid_gid()
    if ids is not None:
        try:
            os.chown(status_dir, -1, ids[1])
        except OSError as exc:
            logger.warning("Could not set group of %s to logstash: %s", status_dir, exc)
    try:
        os.chmod(status_dir, STATUS_DIR_MODE)
    except OSError as exc:
        logger.warning("Could not chmod %s to %o: %s", status_dir, STATUS_DIR_MODE, exc)


def _ensure_bundles_layout(bundles_root: Path) -> None:
    bundles_root.mkdir(parents=True, exist_ok=True)
    os.chmod(bundles_root, 0o755)
    (bundles_root / "engine").mkdir(parents=True, exist_ok=True)
    os.chmod(bundles_root / "engine", 0o755)
    status_dir = bundles_root / "status"
    status_dir.mkdir(parents=True, exist_ok=True)
    _secure_status_dir(status_dir)


@contextmanager
def _bundles_file_lock(bundles_root: Path):
    _ensure_bundles_layout(bundles_root)
    lock_path = bundles_root / ".release.lock"
    with _IN_PROC_SYNC_LOCK:
        with open(lock_path, "a+b") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def _validate_member_name(name: str) -> str:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise BundleVerificationError(f"Invalid archive member name: {name!r}")
    if name.startswith("/") or chr(92) in name:
        raise BundleVerificationError(f"Unsafe archive member path: {name!r}")
    if name.startswith("./"):
        raise BundleVerificationError(f"Non-canonical archive member path: {name!r}")
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise BundleVerificationError(f"Path traversal in archive member: {name!r}")
    if name not in REQUIRED_ARCHIVE_MEMBERS:
        raise BundleVerificationError(f"Unexpected archive member: {name!r}")
    return name


def _read_current_target_name(bundles_root: Path) -> str | None:
    link = bundles_root / "current"
    if link.is_symlink():
        raw = os.readlink(link)
        return Path(raw).name
    if link.is_dir():
        return link.resolve().name
    return None


def _current_signed_seq_if_valid(bundles_root: Path, pinned_public_key: str) -> int | None:
    """Return current's release_seq ONLY if current's signature verifies under pinned_public_key."""
    target_name = _read_current_target_name(bundles_root)
    if not target_name:
        return None
    cur_dir = (bundles_root / target_name).resolve()
    try:
        if cur_dir.parent != bundles_root.resolve():
            return None
    except OSError:
        return None
    m_path = cur_dir / "manifest.json"
    s_path = cur_dir / "manifest.sig"
    if not m_path.is_file() or not s_path.is_file():
        return None
    try:
        m_bytes = m_path.read_bytes()
        s_bytes = s_path.read_bytes()
        if not verify_ed25519_signature(pinned_public_key, m_bytes, s_bytes):
            return None
        manifest = json.loads(m_bytes.decode("utf-8"))
        seq = manifest.get("release_seq")
        if isinstance(seq, int) and not isinstance(seq, bool) and seq > 0:
            return seq
    except Exception:
        return None
    return None


def verify_bundle_archive(
    archive_path: Path,
    bundles_root: Path,
    *,
    pinned_public_key: str | None = None,
) -> dict[str, Any]:
    """Verify archive limits, paths, Ed25519 signature, seq monotonicity, hashes, and JSON.

    Performs every check BEFORE unpacking or altering ``bundles_root``.
    """
    key_pem = pinned_public_key or get_pinned_signing_key()
    if not key_pem:
        raise BundleVerificationError("No decision release signing key is pinned")
    _validate_ed25519_public_pem(key_pem)

    archive_path = Path(archive_path)
    if not archive_path.is_file():
        raise BundleVerificationError(f"Bundle archive missing: {archive_path}")
    archive_size = archive_path.stat().st_size
    if archive_size <= 0 or archive_size > MAX_ARCHIVE_BYTES:
        raise BundleVerificationError(
            f"Archive size {archive_size} outside allowed bounds (1..{MAX_ARCHIVE_BYTES})"
        )

    members_bytes: dict[str, bytes] = {}
    total_unpacked = 0
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            members = tf.getmembers()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise BundleVerificationError(
                    f"Too many archive members: {len(members)} > {MAX_ARCHIVE_MEMBERS}"
                )
            for member in members:
                if not member.isfile():
                    raise BundleVerificationError(
                        f"Non-regular archive member rejected: {member.name!r} (type={member.type!r})"
                    )
                clean_name = _validate_member_name(member.name)
                if clean_name in members_bytes:
                    raise BundleVerificationError(f"Duplicate archive member: {clean_name!r}")
                if member.size < 0 or member.size > MAX_MEMBER_BYTES:
                    raise BundleVerificationError(
                        f"Member {clean_name!r} size {member.size} exceeds {MAX_MEMBER_BYTES}"
                    )
                fh = tf.extractfile(member)
                if fh is None:
                    raise BundleVerificationError(f"Unreadable archive member: {clean_name!r}")
                data = fh.read(MAX_MEMBER_BYTES + 1)
                if len(data) > MAX_MEMBER_BYTES:
                    raise BundleVerificationError(
                        f"Member {clean_name!r} decompressed stream exceeds {MAX_MEMBER_BYTES}"
                    )
                total_unpacked += len(data)
                if total_unpacked > MAX_UNPACKED_BYTES:
                    raise BundleVerificationError(
                        f"Total unpacked size exceeds {MAX_UNPACKED_BYTES}"
                    )
                members_bytes[clean_name] = data
    except BundleVerificationError:
        raise
    except Exception as exc:
        raise BundleVerificationError(f"Invalid .tar.gz archive: {exc}") from exc

    if set(members_bytes.keys()) != REQUIRED_ARCHIVE_MEMBERS:
        missing = sorted(REQUIRED_ARCHIVE_MEMBERS - set(members_bytes.keys()))
        extra = sorted(set(members_bytes.keys()) - REQUIRED_ARCHIVE_MEMBERS)
        raise BundleVerificationError(
            f"Archive member set mismatch (missing={missing}, extra={extra})"
        )

    raw_manifest = members_bytes["manifest.json"]
    raw_sig = members_bytes["manifest.sig"]
    if not verify_ed25519_signature(key_pem, raw_manifest, raw_sig):
        raise BundleVerificationError("Manifest Ed25519 signature verification failed")

    try:
        manifest = json.loads(raw_manifest.decode("utf-8"))
    except Exception as exc:
        raise BundleVerificationError(f"manifest.json is not valid UTF-8 JSON: {exc}") from exc

    if not isinstance(manifest, dict):
        raise BundleVerificationError("manifest.json must be a JSON object")
    if manifest.get("format") != 1:
        raise BundleVerificationError(f"Unsupported manifest format: {manifest.get('format')!r}")

    release_seq = manifest.get("release_seq")
    if not isinstance(release_seq, int) or isinstance(release_seq, bool) or release_seq <= 0:
        raise BundleVerificationError(f"Invalid release_seq in manifest: {release_seq!r}")

    engine_id = manifest.get("engine_id")
    if not isinstance(engine_id, str) or not _ENGINE_ID_RE.match(engine_id):
        raise BundleVerificationError(f"Invalid engine_id in manifest: {engine_id!r}")

    sink_ids = manifest.get("sink_ids")
    if not isinstance(sink_ids, list) or not all(isinstance(s, str) and s for s in sink_ids):
        raise BundleVerificationError("manifest.json sink_ids must be a list of non-empty strings")

    manifest_files = manifest.get("files")
    if not isinstance(manifest_files, dict) or set(manifest_files.keys()) != PAYLOAD_MEMBERS:
        raise BundleVerificationError("manifest.json files map does not match expected payload set")

    # Anti-replay check (both state watermark and currently-linked release if signed by same key)
    recorded_highest = int((agent_state.get_state() or {}).get("decision_highest_accepted_seq") or 0)
    if release_seq <= recorded_highest:
        raise BundleReplayError(
            f"Replay refused: release_seq {release_seq} <= highest accepted {recorded_highest}"
        )
    current_signed_seq = _current_signed_seq_if_valid(bundles_root, key_pem)
    if current_signed_seq is not None and release_seq <= current_signed_seq:
        raise BundleReplayError(
            f"Replay refused: release_seq {release_seq} <= current signed release {current_signed_seq}"
        )

    # Verify every file SHA-256 against manifest
    for member_name in sorted(PAYLOAD_MEMBERS):
        expected_sha = manifest_files[member_name]
        actual_sha = hashlib.sha256(members_bytes[member_name]).hexdigest()
        if not isinstance(expected_sha, str) or actual_sha != expected_sha.lower():
            raise BundleVerificationError(f"SHA-256 digest mismatch for {member_name}")

    # Verify engine_id matches snapshot_route.rb + 0x00 + actions.rb
    actual_engine_id = compute_engine_id(
        members_bytes["engine/snapshot_route.rb"],
        members_bytes["engine/actions.rb"],
    )
    if actual_engine_id != engine_id:
        raise BundleVerificationError(
            f"engine_id mismatch: manifest={engine_id} computed={actual_engine_id}"
        )

    # Validate required JSON payload schemas before touching disk
    try:
        profiles = json.loads(members_bytes["schema_profiles.json"].decode("utf-8"))
        masks = json.loads(members_bytes["masks.json"].decode("utf-8"))
        tree = json.loads(members_bytes["tree.json"].decode("utf-8"))
        templates = json.loads(members_bytes["templates.json"].decode("utf-8"))
        decisions = json.loads(members_bytes["decisions.json"].decode("utf-8"))
        conformance = json.loads(members_bytes["conformance.json"].decode("utf-8"))
    except Exception as exc:
        raise BundleVerificationError(f"Invalid JSON payload member: {exc}") from exc

    if not isinstance(profiles, dict) or not profiles:
        raise BundleVerificationError("schema_profiles.json must be a non-empty object")
    if not isinstance(masks, dict) or "whitespace" not in masks or "rules" not in masks:
        raise BundleVerificationError("masks.json missing whitespace/rules")
    if not isinstance(tree, dict):
        raise BundleVerificationError("tree.json must be an object")
    if not isinstance(templates, list):
        raise BundleVerificationError("templates.json must be a list")
    if not isinstance(decisions, dict) or not isinstance(decisions.get("flows"), dict) or not isinstance(decisions.get("bindings"), dict):
        raise BundleVerificationError("decisions.json missing flows/bindings")
    if not isinstance(conformance, dict) or not isinstance(conformance.get("vectors"), list):
        raise BundleVerificationError("conformance.json missing vectors list")

    digest8 = hashlib.sha256(raw_manifest).hexdigest()[:8]
    rel_dir_name = f"release_{release_seq}_{digest8}"
    return {
        "manifest": manifest,
        "manifest_bytes": raw_manifest,
        "sig_bytes": raw_sig,
        "members": members_bytes,
        "digest8": digest8,
        "release_seq": release_seq,
        "engine_id": engine_id,
        "release_dir_name": rel_dir_name,
    }


def _write_file_fsync(path: Path, data: bytes, mode: int = 0o644) -> None:
    with open(path, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(path, mode)


def _install_engine_atomically(
    bundles_root: Path,
    engine_id: str,
    snap_bytes: bytes,
    actions_bytes: bytes,
) -> Path:
    eng_root = bundles_root / "engine"
    eng_root.mkdir(parents=True, exist_ok=True)
    os.chmod(eng_root, 0o755)
    target_dir = eng_root / engine_id
    if target_dir.is_dir():
        snap_p = target_dir / "snapshot_route.rb"
        act_p = target_dir / "actions.rb"
        if snap_p.is_file() and act_p.is_file():
            if compute_engine_id(snap_p.read_bytes(), act_p.read_bytes()) == engine_id:
                os.chmod(target_dir, 0o755)
                os.chmod(snap_p, 0o644)
                os.chmod(act_p, 0o644)
                return target_dir

    staging_dir = eng_root / f"{engine_id}.staging"
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(staging_dir, 0o755)
    _write_file_fsync(staging_dir / "snapshot_route.rb", snap_bytes, 0o644)
    _write_file_fsync(staging_dir / "actions.rb", actions_bytes, 0o644)
    _fsync_dir(staging_dir)

    if target_dir.exists():
        shutil.rmtree(target_dir)
    os.replace(staging_dir, target_dir)
    os.chmod(target_dir, 0o755)
    _fsync_dir(eng_root)
    return target_dir


def _swap_current_symlink(bundles_root: Path, rel_name: str | None) -> None:
    link = bundles_root / "current"
    if rel_name is None:
        if link.is_symlink() or link.exists():
            link.unlink()
        _fsync_dir(bundles_root)
        return
    tmp_link = bundles_root / f"current.tmp.{os.getpid()}.{time.time_ns()}"
    try:
        os.symlink(rel_name, tmp_link)
        os.replace(tmp_link, link)
        _fsync_dir(bundles_root)
    except BaseException:
        try:
            if tmp_link.is_symlink() or tmp_link.exists():
                tmp_link.unlink()
        except OSError:
            pass
        raise


def _record_installed_release(rel_name: str) -> None:
    history = list((agent_state.get_state() or {}).get("decision_installed_releases") or [])
    history = [h for h in history if h != rel_name]
    history.append(rel_name)
    agent_state.update_state("decision_installed_releases", history)


def prune_old_releases(
    bundles_root: Path,
    *,
    managed_live_targets: Iterable[str] = (),
) -> None:
    """Keep current + 2 prior releases by install order (R-45) plus live releases and their engines."""
    # Clean leftover staging / .part files (never leave partial artifacts)
    for stale in bundles_root.glob("*.staging"):
        if stale.is_dir():
            shutil.rmtree(stale, ignore_errors=True)
    for stale in bundles_root.glob("*.part"):
        if stale.is_file():
            stale.unlink(missing_ok=True)
    eng_root = bundles_root / "engine"
    if eng_root.is_dir():
        for stale in eng_root.glob("*.staging"):
            if stale.is_dir():
                shutil.rmtree(stale, ignore_errors=True)

    current_target = _read_current_target_name(bundles_root)
    existing_dirs = [
        p.name
        for p in bundles_root.iterdir()
        if p.is_dir() and _RELEASE_DIR_RE.match(p.name)
    ]
    if not existing_dirs:
        return

    existing_set = set(existing_dirs)
    history = [
        h
        for h in ((agent_state.get_state() or {}).get("decision_installed_releases") or [])
        if h in existing_set
    ]
    # Include any directory missing from history ordered by mtime ascending
    remaining = [d for d in existing_dirs if d not in history]
    remaining.sort(key=lambda d: (bundles_root / d).stat().st_mtime_ns)
    ordered = remaining + history  # oldest -> newest

    prior_candidates = [d for d in ordered if d != current_target]
    keep_prior = prior_candidates[-2:]  # last 2 installed before current
    keep: set[str] = set(keep_prior)
    if current_target and current_target in existing_set:
        keep.add(current_target)
    for lt in managed_live_targets:
        if lt and lt in existing_set:
            keep.add(lt)

    last_live = (agent_state.get_state() or {}).get("decision_last_live_target")
    if last_live and last_live in existing_set:
        keep.add(last_live)

    for rel_name in existing_dirs:
        if rel_name not in keep:
            shutil.rmtree(bundles_root / rel_name, ignore_errors=True)

    agent_state.update_state(
        "decision_installed_releases",
        [d for d in ordered if d in keep],
    )

    # Prune engine/<eid> dirs only when NO kept release references them
    kept_engines: set[str] = set()
    for rel_name in keep:
        m_path = bundles_root / rel_name / "manifest.json"
        if m_path.is_file():
            try:
                eid = json.loads(m_path.read_text(encoding="utf-8")).get("engine_id")
                if eid:
                    kept_engines.add(str(eid))
            except Exception:
                # Conservative: if manifest unreadable, avoid pruning
                return
    if eng_root.is_dir():
        for eng_dir in list(eng_root.iterdir()):
            if eng_dir.is_dir() and _ENGINE_ID_RE.match(eng_dir.name):
                if eng_dir.name not in kept_engines:
                    shutil.rmtree(eng_dir, ignore_errors=True)


def activate_verified_bundle(
    verified: dict[str, Any],
    bundles_root: Path,
    *,
    on_step: Callable[[str], None] | None = None,
) -> str:
    """Atomically install engine and release files, swap ``current``, then record seq."""
    _ensure_bundles_layout(bundles_root)
    rel_name = verified["release_dir_name"]
    release_seq = int(verified["release_seq"])
    engine_id = verified["engine_id"]
    members: dict[str, bytes] = verified["members"]

    _install_engine_atomically(
        bundles_root,
        engine_id,
        members["engine/snapshot_route.rb"],
        members["engine/actions.rb"],
    )
    if on_step:
        on_step("engine_installed")

    staging_dir = bundles_root / f"{rel_name}.staging"
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(staging_dir, 0o755)

    for json_name in sorted(REQUIRED_JSON_MEMBERS):
        _write_file_fsync(staging_dir / json_name, members[json_name], 0o644)
    _write_file_fsync(staging_dir / "manifest.json", verified["manifest_bytes"], 0o644)
    _write_file_fsync(staging_dir / "manifest.sig", verified["sig_bytes"], 0o644)
    _fsync_dir(staging_dir)
    if on_step:
        on_step("staging_written")

    rel_dir = bundles_root / rel_name
    current_target = _read_current_target_name(bundles_root)
    if rel_dir.exists() and current_target != rel_name:
        shutil.rmtree(rel_dir)
    if not rel_dir.exists():
        os.replace(staging_dir, rel_dir)
        os.chmod(rel_dir, 0o755)
        _fsync_dir(bundles_root)
    else:
        shutil.rmtree(staging_dir, ignore_errors=True)
    if on_step:
        on_step("dir_renamed")

    _swap_current_symlink(bundles_root, rel_name)
    if on_step:
        on_step("symlink_swapped")

    recorded = int((agent_state.get_state() or {}).get("decision_highest_accepted_seq") or 0)
    if release_seq > recorded:
        agent_state.update_state("decision_highest_accepted_seq", release_seq)
    _record_installed_release(rel_name)
    prune_old_releases(bundles_root)
    if on_step:
        on_step("recorded")
    return rel_name


def verify_and_install_bundle(
    archive_path: Path,
    bundles_root: Path | None = None,
    *,
    pinned_public_key: str | None = None,
    on_step: Callable[[str], None] | None = None,
) -> str:
    root = bundles_root or resolve_bundles_root()
    with _bundles_file_lock(root):
        verified = verify_bundle_archive(
            archive_path, root, pinned_public_key=pinned_public_key
        )
        return activate_verified_bundle(verified, root, on_step=on_step)


def check_pipeline_engines_installed(
    lscl_content: str,
    bundles_root: Path | None = None,
) -> tuple[bool, list[str]]:
    """Return ``(True, [])`` or ``(False, missing_engine_ids)`` for a pipeline's LSCL."""
    if not lscl_content:
        return True, []
    referenced = sorted(set(_LSCL_ENGINE_REF_RE.findall(lscl_content)))
    if not referenced:
        return True, []
    root = bundles_root or resolve_bundles_root()
    missing: list[str] = []
    for eid in referenced:
        eng_dir = root / "engine" / eid
        snap_p = eng_dir / "snapshot_route.rb"
        act_p = eng_dir / "actions.rb"
        if not (snap_p.is_file() and act_p.is_file()):
            missing.append(eid)
            continue
        try:
            if compute_engine_id(snap_p.read_bytes(), act_p.read_bytes()) != eid:
                missing.append(eid)
        except OSError:
            missing.append(eid)
    return (len(missing) == 0), missing


def discover_managed_decision_pipelines(settings_path: str | Path | None = None) -> dict[str, dict[str, str]]:
    """Return ``{pipeline_id: {'name': ..., 'engine_id': ...}}`` for active decision pipelines."""
    state = agent_state.get_state() or {}
    spath = Path(str(settings_path or state.get("settings_path") or "")).expanduser()
    if not str(spath) or not spath.is_dir():
        return {}

    conf_d = spath / "conf.d"
    yml_path = spath / "pipelines.yml"
    managed: dict[str, dict[str, str]] = {}

    if yml_path.is_file():
        try:
            import yaml

            entries = yaml.safe_load(yml_path.read_text(encoding="utf-8")) or []
        except Exception:
            entries = []
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                continue
            yml_pid = str(entry.get("pipeline.id") or "").strip()
            cfg_raw = str(entry.get("path.config") or "").strip()
            if not cfg_raw:
                continue
            cfg_path = Path(cfg_raw)
            if not cfg_path.is_file():
                continue
            try:
                text = cfg_path.read_text(encoding="utf-8")
            except OSError:
                continue
            eids = _LSCL_ENGINE_REF_RE.findall(text)
            if not eids:
                continue
            m = _LSCL_PIPELINE_ID_RE.search(text)
            pid = (m.group(1) if m else yml_pid or cfg_path.stem).strip()
            if pid:
                managed[pid] = {"name": cfg_path.stem, "engine_id": eids[0]}
        return managed

    if conf_d.is_dir():
        for cfg_path in sorted(conf_d.glob("*.conf")):
            try:
                text = cfg_path.read_text(encoding="utf-8")
            except OSError:
                continue
            eids = _LSCL_ENGINE_REF_RE.findall(text)
            if not eids:
                continue
            m = _LSCL_PIPELINE_ID_RE.search(text)
            pid = (m.group(1) if m else cfg_path.stem).strip()
            if pid:
                managed[pid] = {"name": cfg_path.stem, "engine_id": eids[0]}
    return managed


def _manifest_seq_for_target(bundles_root: Path, target_name: str | None) -> int | None:
    if not target_name:
        return None
    m_path = bundles_root / target_name / "manifest.json"
    if not m_path.is_file():
        return None
    try:
        seq = json.loads(m_path.read_text(encoding="utf-8")).get("release_seq")
        if isinstance(seq, int) and not isinstance(seq, bool):
            return seq
    except Exception:
        return None
    return None


def _build_status_payload(
    *,
    state_name: str,
    target: str | None = None,
    live_seq: int | None = None,
    pending_seq: int | None = None,
    failed_seq: int | None = None,
    accepted_seq: int | None = None,
    live_since_ms: int | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    st = agent_state.get_state() or {}
    pinned_fp = get_pinned_key_sha256()
    mismatch = bool(st.get("decision_signing_key_mismatch"))
    mismatch_err = str(st.get("decision_signing_key_mismatch_error") or "")
    effective_err = error or (mismatch_err if mismatch else None)
    payload: dict[str, Any] = {
        "state": state_name,
        "target": target,
        "live_seq": live_seq,
        "pending_seq": pending_seq,
        "failed_seq": failed_seq,
        "accepted_seq": accepted_seq,
        "live_since_ms": live_since_ms,
        "error": effective_err,
        "signing_key_sha256": pinned_fp,
        "signing_key_mismatch": mismatch,
        "highest_accepted_seq": int(st.get("decision_highest_accepted_seq") or 0),
    }
    agent_state.update_state("decision_last_status", payload)
    return payload


def _status_int(data: dict[str, Any], key: str, *, minimum: int) -> int | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not (minimum <= value <= _MAX_STATUS_INT):
        raise ValueError(f"{key}={value!r} is not an integer in [{minimum}, 2^53)")
    return value


def _read_status_file(root: Path, pipeline_id: str) -> tuple[dict[str, Any] | None, str | None]:
    """Return ``(status, None)``, ``(None, None)`` when absent, or ``(None, reason)`` when invalid.

    Status files are written by the Logstash user, so nothing in them is trusted: every field
    is type- and range-checked and ``target`` must name an existing ``release_*`` directory.
    Numbers read here are informational only and never move the anti-replay watermark.
    """
    if not pipeline_id or "/" in pipeline_id or "\x00" in pipeline_id or pipeline_id.startswith("."):
        return None, f"unsafe pipeline id {pipeline_id!r}"
    st_path = root / "status" / f"{pipeline_id}.json"
    if not (st_path.is_symlink() or st_path.exists()):
        return None, None
    try:
        if st_path.is_symlink() or not st_path.is_file():
            raise ValueError("not a regular file")
        with open(st_path, "rb") as fh:
            raw = fh.read(_MAX_STATUS_FILE_BYTES + 1)
        if len(raw) > _MAX_STATUS_FILE_BYTES:
            raise ValueError(f"larger than {_MAX_STATUS_FILE_BYTES} bytes")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
        pid = data.get("pipeline_id")
        if pid is not None and pid != pipeline_id:
            raise ValueError(f"pipeline_id {pid!r} does not match file name")
        state_name = data.get("state")
        if state_name not in _STATUS_STATES:
            raise ValueError(f"unknown state {state_name!r}")
        target = data.get("target")
        if target is not None or state_name != "no_release":
            if not isinstance(target, str) or not _RELEASE_DIR_RE.match(target):
                raise ValueError(f"target {target!r} is not a release directory name")
            target_dir = root / target
            if target_dir.is_symlink() or not target_dir.is_dir():
                raise ValueError(f"target {target!r} does not exist under bundles root")
        error = data.get("error")
        if error is not None and not isinstance(error, str):
            raise ValueError("error is not a string")
        return {
            "pipeline_id": pipeline_id,
            "state": state_name,
            "target": target,
            "live_seq": _status_int(data, "live_seq", minimum=1),
            "pending_seq": _status_int(data, "pending_seq", minimum=1),
            "failed_seq": _status_int(data, "failed_seq", minimum=1),
            "live_since_ms": _status_int(data, "live_since_ms", minimum=0),
            "error": error[:_MAX_STATUS_ERROR_CHARS] if error else None,
        }, None
    except (OSError, ValueError) as exc:  # JSONDecodeError and UnicodeDecodeError are ValueErrors
        return None, str(exc)[:_MAX_STATUS_ERROR_CHARS]


def reconcile_decision_status(
    bundles_root: Path | None = None,
    *,
    settings_path: str | Path | None = None,
) -> dict[str, Any]:
    """Read Logstash status files for managed decision pipelines and handle fallback.

    A status file applies only to the release it names: its ``target`` must be the
    directory ``current`` points to now. Anything else is stale (written before the latest
    install or revert) and is reported as ``pending`` without acting on it. Invalid status
    files are reported and ignored. Status numbers never move the anti-replay watermark;
    only seqs the agent verified and installed (signed manifests) do.

    - ``live`` on ``current`` from every managed pipeline: record ``decision_last_live_target``.
    - ``failed`` on ``current``: restore ``current`` to ``decision_last_live_target`` (or remove
      ``current`` if no release was ever live) and report ``failed``. The failed seq is already
      at or below the watermark, so the next higher seq is still accepted.
    - No ``current``: report the agent's own record of the last failed release, else ``no_release``.
    - No running decision pipeline: report ``accepted`` (never ``live`` from symlink alone)
      if ``current`` is set, else ``no_release``.
    """
    root = bundles_root or resolve_bundles_root(settings_path)
    with _bundles_file_lock(root):
        return _reconcile_decision_status_locked(root, settings_path=settings_path)


def _reconcile_decision_status_locked(
    root: Path,
    *,
    settings_path: str | Path | None = None,
) -> dict[str, Any]:
    current_target = _read_current_target_name(root)
    current_seq = _manifest_seq_for_target(root, current_target)
    pinned = get_pinned_signing_key()
    if pinned and current_target:
        # Covers a crash between the symlink swap and the watermark write in activation.
        signed_cur_seq = _current_signed_seq_if_valid(root, pinned)
        if signed_cur_seq is not None:
            recorded = int((agent_state.get_state() or {}).get("decision_highest_accepted_seq") or 0)
            if signed_cur_seq > recorded:
                agent_state.update_state("decision_highest_accepted_seq", signed_cur_seq)

    def _accepted_or_none() -> dict[str, Any]:
        if current_target:
            return _build_status_payload(
                state_name="accepted",
                target=current_target,
                live_seq=None,
                accepted_seq=current_seq,
            )
        return _build_status_payload(state_name="no_release")

    managed = discover_managed_decision_pipelines(settings_path)
    if not managed:
        return _accepted_or_none()

    applies: list[dict[str, Any]] = []   # status names the release current points to
    stale: list[dict[str, Any]] = []     # status names some other (older/reverted) release
    invalid: list[str] = []
    missing: list[str] = []
    for pid in sorted(managed.keys()):
        st, reason = _read_status_file(root, pid)
        if reason is not None:
            logger.warning("Ignoring invalid decision status file for pipeline %s: %s", pid, reason)
            invalid.append(f"invalid status file for pipeline {pid}: {reason}")
        elif st is None:
            missing.append(pid)
        elif current_target is not None and st["target"] == current_target:
            applies.append(st)
        else:
            stale.append(st)

    if not applies and not stale and not invalid:
        return _accepted_or_none()

    state_snap = agent_state.get_state() or {}
    last_live_target = state_snap.get("decision_last_live_target")
    last_live_seq = state_snap.get("decision_last_live_seq")
    last_failed_target = state_snap.get("decision_last_failed_target")

    # No release linked: nothing to apply a report to. Report the agent's own record.
    if current_target is None:
        if last_failed_target:
            err = next(
                (st["error"] for st in stale if st["target"] == last_failed_target and st["state"] == "failed" and st["error"]),
                None,
            )
            return _build_status_payload(
                state_name="failed",
                target=str(last_failed_target),
                live_seq=last_live_seq,
                failed_seq=_manifest_seq_for_target(root, str(last_failed_target)),
                error=err or "decision release rejected by Logstash",
            )
        return _build_status_payload(state_name="no_release", error=invalid[0] if invalid else None)

    # 1. Any failure reported for the release current points to: revert current.
    # Logstash refusing `current` while starting up (no earlier release to fall back to) reports
    # no_release with failed_seq set and target == current. That is a failure of current too.
    failed_reports = [
        st for st in applies
        if st["state"] == "failed" or (st["state"] == "no_release" and st.get("failed_seq") is not None)
    ]
    if failed_reports:
        err_msg = failed_reports[0]["error"] or "decision release rejected by Logstash"
        # current_seq is already <= decision_highest_accepted_seq (recorded at install, or
        # above from the signed manifest), so reverting cannot block the next higher seq.
        agent_state.update_state("decision_last_failed_target", current_target)
        if (
            last_live_target
            and last_live_target != current_target
            and (root / str(last_live_target)).is_dir()
        ):
            _swap_current_symlink(root, str(last_live_target))
        elif last_live_target is None or not (root / str(last_live_target)).is_dir():
            _swap_current_symlink(root, None)

        return _build_status_payload(
            state_name="failed",
            target=current_target,
            live_seq=last_live_seq,
            failed_seq=current_seq,
            error=str(err_msg),
        )

    # 2. All managed decision pipelines live on current_target
    if len(applies) == len(managed) and all(st["state"] == "live" for st in applies):
        since_values = [st["live_since_ms"] for st in applies if st["live_since_ms"] is not None]
        agent_state.update_state("decision_last_live_target", current_target)
        agent_state.update_state("decision_last_live_seq", current_seq)
        agent_state.update_state("decision_last_failed_target", None)
        prune_old_releases(root, managed_live_targets=[current_target])
        return _build_status_payload(
            state_name="live",
            target=current_target,
            live_seq=current_seq,
            live_since_ms=min(since_values) if since_values else None,
        )

    # 3. Pending (leave current alone!): some pipeline has not confirmed current yet.
    pending_err = next((st["error"] for st in applies if st["state"] != "live" and st["error"]), None)
    stale_err = (
        f"awaiting Logstash status for {current_target} (status for pipeline {stale[0]['pipeline_id']} "
        f"still names {stale[0]['target']})"
        if stale
        else None
    )
    missing_err = f"waiting for pipeline status ({','.join(missing)})" if missing else None
    p_err = pending_err or (invalid[0] if invalid else None) or stale_err or missing_err
    reported_live = next(
        (st["live_seq"] for st in applies + stale if st["live_seq"] is not None),
        last_live_seq,
    )
    failed_seq = None
    if last_failed_target and last_failed_target != current_target:
        failed_seq = _manifest_seq_for_target(root, str(last_failed_target))
    return _build_status_payload(
        state_name="pending",
        target=current_target,
        live_seq=reported_live,
        pending_seq=current_seq,
        failed_seq=failed_seq,
        error=p_err,
    )


def _download_release_archive(
    *,
    ui_url: str,
    connection_id: int,
    api_key: str,
    release_seq: int,
    digest8: str | None,
    dest_path: Path,
    timeout: float = 30.0,
) -> Path:
    from .tls_trust import ssl_verify_argument

    base = ui_url.rstrip("/")
    if digest8 and _DIGEST8_RE.match(digest8):
        url = f"{base}/ConnectionManager/DecisionRelease/{int(connection_id)}/{int(release_seq)}/{digest8}/"
    else:
        url = f"{base}/ConnectionManager/DecisionRelease/{int(connection_id)}/{int(release_seq)}/"

    headers = {"Authorization": f"ApiKey {api_key}"}
    verify = ssl_verify_argument(ui_url)
    part_path = Path(f"{dest_path}.part")
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    try:
        resp = requests.get(
            url,
            headers=headers,
            stream=True,
            timeout=timeout,
            verify=verify,
        )
        resp.raise_for_status()
        with open(part_path, "wb") as fh:
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES:
                    raise BundleVerificationError(
                        f"Downloaded release archive exceeds {MAX_ARCHIVE_BYTES} bytes"
                    )
                fh.write(chunk)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(part_path, dest_path)
        return dest_path
    except BaseException:
        try:
            if part_path.exists():
                part_path.unlink()
        except OSError:
            pass
        raise


def sync_decision_release(
    target_seq: int | None = None,
    *,
    digest8: str | None = None,
    bundles_root: Path | None = None,
    settings_path: str | Path | None = None,
) -> dict[str, Any]:
    """Single-flight, file-locked fetch + verify + activate + status follow-up."""
    root = bundles_root or resolve_bundles_root(settings_path)
    with _bundles_file_lock(root):
        status = _reconcile_decision_status_locked(root, settings_path=settings_path)
        state = agent_state.get_state() or {}
        highest = int(state.get("decision_highest_accepted_seq") or 0)

        if target_seq is None or int(target_seq) <= highest:
            return status

        pinned_key = get_pinned_signing_key()
        if not pinned_key:
            logger.debug("Skipping decision release sync for seq=%s: signing key not yet pinned", target_seq)
            return status

        current_signed = _current_signed_seq_if_valid(root, pinned_key)
        if current_signed is not None and int(target_seq) <= current_signed:
            return status

        ui_url = state.get("logstash_ui_url")
        connection_id = state.get("connection_id")
        api_key = state.get("api_key")
        if not (ui_url and connection_id and api_key):
            logger.warning("Cannot pull decision release seq=%s: missing enrollment credentials", target_seq)
            return status

        dl_path = root / f"download_{int(target_seq)}.tar.gz"
        try:
            _download_release_archive(
                ui_url=str(ui_url),
                connection_id=int(connection_id),
                api_key=str(api_key),
                release_seq=int(target_seq),
                digest8=digest8,
                dest_path=dl_path,
            )
            verified = verify_bundle_archive(dl_path, root, pinned_public_key=pinned_key)
            activate_verified_bundle(verified, root)
        except Exception as exc:
            logger.error("Failed to fetch/verify decision release seq=%s: %s", target_seq, exc)
            return _build_status_payload(
                state_name=status.get("state") or "no_release",
                target=status.get("target"),
                live_seq=status.get("live_seq"),
                pending_seq=status.get("pending_seq"),
                failed_seq=status.get("failed_seq"),
                accepted_seq=status.get("accepted_seq"),
                error=str(exc),
            )
        finally:
            try:
                if dl_path.exists():
                    dl_path.unlink()
            except OSError:
                pass

        return _reconcile_decision_status_locked(root, settings_path=settings_path)


def _poke_worker_loop() -> None:
    global _POKE_TARGET_SEQ, _POKE_WORKER_RUNNING
    try:
        while True:
            with _POKE_STATE_LOCK:
                seq = _POKE_TARGET_SEQ
                _POKE_TARGET_SEQ = None
                if seq is None:
                    _POKE_WORKER_RUNNING = False
                    return
            try:
                sync_decision_release(seq)
            except Exception as exc:
                logger.warning("Decision release poke sync seq=%s failed: %s", seq, exc)
    except BaseException:
        with _POKE_STATE_LOCK:
            _POKE_WORKER_RUNNING = False


def trigger_decision_release_sync(release_seq: int) -> None:
    """Wake the single-flight background release worker for ``release_seq``."""
    global _POKE_TARGET_SEQ, _POKE_WORKER_RUNNING
    seq_int = int(release_seq)
    with _POKE_STATE_LOCK:
        if _POKE_TARGET_SEQ is None or seq_int > _POKE_TARGET_SEQ:
            _POKE_TARGET_SEQ = seq_int
        if _POKE_WORKER_RUNNING:
            return
        _POKE_WORKER_RUNNING = True
        t = threading.Thread(
            target=_poke_worker_loop,
            name="decision-release-sync",
            daemon=True,
        )
        t.start()
