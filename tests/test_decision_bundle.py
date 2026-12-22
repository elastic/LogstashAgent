#Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
#or more contributor license agreements. Licensed under the Elastic License;
#you may not use this file except in compliance with the Elastic License.

"""Unit tests for Task 2: decision_bundle verification, activation, pinning, status, and ordering."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from conftest import AUTH_HEADERS
from logstashagent import agent_state, controller, decision_bundle, enrollment, main


def _make_keypair():
    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv, pub_pem


def _encrypt_for_agent(raw_api_key: str, plaintext: str) -> str:
    key = base64.urlsafe_b64encode(hashlib.sha256(raw_api_key.encode("utf-8")).digest())
    return Fernet(key).encrypt(plaintext.encode("utf-8")).decode("utf-8")


def _build_signed_tarball(
    dest: Path,
    priv: Ed25519PrivateKey,
    *,
    seq: int = 1,
    sink_ids: list[str] | None = None,
    snap_bytes: bytes = b"# snapshot_route v1",
    actions_bytes: bytes = b"# actions v1",
    tamper_member: tuple[str, bytes] | None = None,
    tamper_sig: bool = False,
    extra_member: tuple[str, bytes] | None = None,
    omit_member: str | None = None,
    override_engine_id: str | None = None,
    override_member_name: tuple[str, str] | None = None,
    symlink_member: tuple[str, str] | None = None,
) -> tuple[Path, str, str]:
    engine_id = override_engine_id or decision_bundle.compute_engine_id(snap_bytes, actions_bytes)
    payloads: dict[str, bytes] = {
        "schema_profiles.json": json.dumps({"otel_native": {"detect_paths": ["body.text"]}}).encode(),
        "masks.json": json.dumps({"whitespace": r"\s+", "rules": []}).encode(),
        "tree.json": json.dumps({"1": {"ids": ["t1"], "children": {}}}).encode(),
        "templates.json": json.dumps([{"key": "t1", "tokens": ["hello"], "version": 1}]).encode(),
        "decisions.json": json.dumps(
            {
                "flows": {
                    "route_main": {
                        "flow": "route_main",
                        "out": {"es_main": "logs"},
                    }
                },
                "bindings": {},
            }
        ).encode(),
        "conformance.json": json.dumps({"format": 1, "vectors": []}).encode(),
        "engine/snapshot_route.rb": snap_bytes,
        "engine/actions.rb": actions_bytes,
    }
    if omit_member and omit_member in payloads:
        del payloads[omit_member]

    file_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(payloads.items())}
    manifest = {
        "format": 1,
        "release_seq": seq,
        "engine_id": engine_id,
        "sink_ids": sink_ids if sink_ids is not None else ["es_main"],
        "files": file_hashes,
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest8 = hashlib.sha256(manifest_bytes).hexdigest()[:8]
    sig_bytes = priv.sign(manifest_bytes)
    if tamper_sig:
        sig_bytes = bytes([sig_bytes[0] ^ 0xFF]) + sig_bytes[1:]

    members: dict[str, bytes] = {
        **payloads,
        "manifest.json": manifest_bytes,
        "manifest.sig": sig_bytes,
    }
    if tamper_member is not None:
        m_name, m_data = tamper_member
        members[m_name] = m_data
    if extra_member is not None:
        e_name, e_data = extra_member
        members[e_name] = e_data

    with open(dest, "wb") as raw_fh:
        with gzip.GzipFile(fileobj=raw_fh, mode="wb", mtime=0) as gz_fh:
            with tarfile.open(fileobj=gz_fh, mode="w") as tf:
                for name, data in sorted(members.items()):
                    tar_name = override_member_name[1] if (override_member_name and name == override_member_name[0]) else name
                    ti = tarfile.TarInfo(name=tar_name)
                    ti.size = len(data)
                    ti.mode = 0o644
                    tf.addfile(ti, io.BytesIO(data))
                if symlink_member is not None:
                    s_name, s_target = symlink_member
                    ti = tarfile.TarInfo(name=s_name)
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = s_target
                    tf.addfile(ti)
    return dest, digest8, engine_id


@pytest.fixture
def isolated_agent(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    settings_dir = tmp_path / "settings"
    (settings_dir / "conf.d").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(agent_state, "_state_dir_override", state_dir)
    monkeypatch.delenv("LOGSTASH_AGENT_DECISION_BUNDLES_ROOT", raising=False)
    agent_state.update_state("settings_path", str(settings_dir))
    agent_state.update_state("logs_path", str(tmp_path / "logs"))
    agent_state.update_state("binary_path", "/usr/share/logstash/bin")
    bundles_root = decision_bundle.resolve_bundles_root(settings_dir)
    return tmp_path, state_dir, settings_dir, bundles_root


def _register_decision_pipeline(settings_dir: Path, bundles_root: Path, pipeline_id: str, engine_id: str) -> None:
    import yaml

    conf_d = settings_dir / "conf.d"
    conf_d.mkdir(parents=True, exist_ok=True)
    conf_path = conf_d / f"{pipeline_id}.conf"
    conf_path.write_text(
        f'filter {{ ruby {{ path => "{bundles_root}/engine/{engine_id}/snapshot_route.rb" '
        f'script_params => {{ "pipeline_id" => "{pipeline_id}" "engine_id" => "{engine_id}" }} }} }}' + "\n",
        encoding="utf-8",
    )
    yml_path = settings_dir / "pipelines.yml"
    existing = yaml.safe_load(yml_path.read_text(encoding="utf-8")) if yml_path.is_file() else []
    entries = [e for e in (existing or []) if e.get("pipeline.id") != pipeline_id]
    entries.append({"pipeline.id": pipeline_id, "path.config": str(conf_path)})
    yml_path.write_text(yaml.dump(entries), encoding="utf-8")


def test_key_pinning_refuses_later_rotation_and_reenroll_resets_watermark(isolated_agent):
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv1, pub1 = _make_keypair()
    priv2, pub2 = _make_keypair()
    raw_api_key = "agent-secret-1"

    # First key delivered encrypted on check-in gets pinned
    r1 = decision_bundle.maybe_pin_signing_key_from_checkin(
        raw_api_key,
        {"decision_signing_key_encrypted": _encrypt_for_agent(raw_api_key, pub1)},
    )
    assert r1["pinned"] is True and r1["mismatch"] is False
    assert decision_bundle.get_pinned_signing_key() == pub1

    # Different key delivered on a later check-in is refused and flagged, never adopted
    r2 = decision_bundle.maybe_pin_signing_key_from_checkin(
        raw_api_key,
        {"decision_signing_key_encrypted": _encrypt_for_agent(raw_api_key, pub2)},
    )
    assert r2["mismatch"] is True
    assert decision_bundle.get_pinned_signing_key() == pub1
    assert agent_state.get_state()["decision_signing_key_mismatch"] is True

    # Install release 57 under key1
    tb57, d57, _ = _build_signed_tarball(tmp_path / "r57.tar.gz", priv1, seq=57)
    rel57 = decision_bundle.verify_and_install_bundle(tb57, bundles_root)
    assert rel57 == f"release_57_{d57}"
    assert os.readlink(bundles_root / "current") == rel57

    # Completed re-enrollment to new UI (key2) clears watermark & key, preserves old dir on disk
    enrollment.save_enrollment_config(
        api_key="agent-secret-2",
        logstash_ui_url="http://127.0.0.1:8000",
        policy_id=1,
        connection_id=2,
        policy_config={"settings_path": str(settings_dir), "logs_path": "/tmp/l", "binary_path": "/tmp/b"},
        decision_signing_key=pub2,
    )
    assert decision_bundle.get_pinned_signing_key() == pub2
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 0
    assert os.readlink(bundles_root / "current") == rel57
    assert (bundles_root / rel57).is_dir()

    # Now new UI's release 1 (signed by key2) succeeds even though current -> release 57 (old key)
    tb1_new, d1_new, _ = _build_signed_tarball(tmp_path / "r1_new.tar.gz", priv2, seq=1)
    rel1_new = decision_bundle.verify_and_install_bundle(tb1_new, bundles_root)
    assert rel1_new == f"release_1_{d1_new}"
    assert os.readlink(bundles_root / "current") == rel1_new
    assert (bundles_root / rel57).is_dir()

    # Re-enroll AGAIN while current points at old release 1 (signed by key2) to key3 -> new release 1
    priv3, pub3 = _make_keypair()
    enrollment.save_enrollment_config(
        api_key="agent-secret-3",
        logstash_ui_url="http://127.0.0.1:8000",
        policy_id=1,
        connection_id=3,
        policy_config={"settings_path": str(settings_dir), "logs_path": "/tmp/l", "binary_path": "/tmp/b"},
        decision_signing_key=pub3,
    )
    tb1_k3, d1_k3, _ = _build_signed_tarball(
        tmp_path / "r1_k3.tar.gz", priv3, seq=1, snap_bytes=b"# snap k3"
    )
    assert d1_k3 != d1_new
    rel1_k3 = decision_bundle.verify_and_install_bundle(tb1_k3, bundles_root)
    assert rel1_k3 == f"release_1_{d1_k3}"
    assert os.readlink(bundles_root / "current") == rel1_k3
    assert (bundles_root / rel1_new).is_dir()


@pytest.mark.parametrize(
    ("label", "expected_match"),
    [
        ("bad_sig", "signature verification failed"),
        ("wrong_key", "signature verification failed"),
        ("tampered_manifest", "not valid UTF-8 JSON"),
        ("tampered_file", "SHA-256 digest mismatch"),
        ("extra_file", "Unexpected archive member"),
        ("missing_file", "Archive member set mismatch"),
        ("engine_id_mismatch", "engine_id mismatch"),
        ("path_traversal", "Path traversal"),
        ("abs_path", "Unsafe archive member path"),
        ("symlink_member", "Non-regular archive member rejected"),
        ("replay_same_seq", "Replay refused"),
        ("replay_lower_seq", "Replay refused"),
    ],
)
def test_verification_rejects_attack_and_leaves_current_unchanged(isolated_agent, label, expected_match):
    tmp_path, _state_dir, _settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    other_priv, _other_pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)

    # Install seq=2 first
    tb2, _d2, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2)
    rel2 = decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    assert os.readlink(bundles_root / "current") == rel2
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 2

    def _bad_json_signed_manifest(p: Path) -> Path:
        dest, _d, _e = _build_signed_tarball(p, priv, seq=3)
        raw_bad = b"{not valid"
        bad_sig = priv.sign(raw_bad)
        buf = io.BytesIO()
        with tarfile.open(dest, "r:gz") as src_tf:
            with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz_fh:
                with tarfile.open(fileobj=gz_fh, mode="w") as dst_tf:
                    for m in src_tf.getmembers():
                        data = (
                            raw_bad
                            if m.name == "manifest.json"
                            else bad_sig
                            if m.name == "manifest.sig"
                            else src_tf.extractfile(m).read()
                        )
                        ti = tarfile.TarInfo(name=m.name)
                        ti.size = len(data)
                        ti.mode = 0o644
                        dst_tf.addfile(ti, io.BytesIO(data))
        dest.write_bytes(buf.getvalue())
        return dest

    builders = {
        "bad_sig": lambda p: _build_signed_tarball(p, priv, seq=3, tamper_sig=True)[0],
        "wrong_key": lambda p: _build_signed_tarball(p, other_priv, seq=3)[0],
        "tampered_manifest": _bad_json_signed_manifest,
        "tampered_file": lambda p: _build_signed_tarball(p, priv, seq=3, tamper_member=("decisions.json", b'{"flows":{},"bindings":{}}'))[0],
        "extra_file": lambda p: _build_signed_tarball(p, priv, seq=3, extra_member=("evil.txt", b"x"))[0],
        "missing_file": lambda p: _build_signed_tarball(p, priv, seq=3, omit_member="tree.json")[0],
        "engine_id_mismatch": lambda p: _build_signed_tarball(p, priv, seq=3, override_engine_id="0" * 12)[0],
        "path_traversal": lambda p: _build_signed_tarball(p, priv, seq=3, override_member_name=("decisions.json", "../decisions.json"))[0],
        "abs_path": lambda p: _build_signed_tarball(p, priv, seq=3, override_member_name=("decisions.json", "/tmp/decisions.json"))[0],
        "symlink_member": lambda p: _build_signed_tarball(p, priv, seq=3, omit_member="decisions.json", symlink_member=("decisions.json", "/etc/passwd"))[0],
        "replay_same_seq": lambda p: _build_signed_tarball(p, priv, seq=2)[0],
        "replay_lower_seq": lambda p: _build_signed_tarball(p, priv, seq=1)[0],
    }

    archive = builders[label](tmp_path / f"attack_{label}.tar.gz")
    with pytest.raises(decision_bundle.BundleVerificationError, match=expected_match):
        decision_bundle.verify_and_install_bundle(archive, bundles_root)
    assert os.readlink(bundles_root / "current") == rel2, f"current changed on {label}"
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 2


@pytest.mark.parametrize(
    ("attr", "limit", "expected_msg"),
    [
        ("MAX_ARCHIVE_BYTES", 64, "Archive size"),
        ("MAX_ARCHIVE_MEMBERS", 3, "Too many archive members"),
        ("MAX_UNPACKED_BYTES", 100, "Total unpacked size"),
    ],
)
def test_verification_rejects_archive_limit(isolated_agent, monkeypatch, attr, limit, expected_msg):
    tmp_path, _state_dir, _settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)

    tb1, _d1, _ = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)

    tb2, _d2, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2)
    monkeypatch.setattr(decision_bundle, attr, limit)
    with pytest.raises(decision_bundle.BundleVerificationError, match=expected_msg):
        decision_bundle.verify_and_install_bundle(tb2, bundles_root)

    assert os.readlink(bundles_root / "current") == rel1
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 1


def test_replay_refused_after_fallback_to_older_release(isolated_agent):
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)

    tb1, _d1, eid1 = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    _register_decision_pipeline(settings_dir, bundles_root, "main", eid1)
    (bundles_root / "status").mkdir(parents=True, exist_ok=True)
    (bundles_root / "status" / "main.json").write_text(
        json.dumps({"pipeline_id": "main", "state": "live", "target": rel1, "live_seq": 1}),
        encoding="utf-8",
    )
    assert decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)["state"] == "live"

    tb2, _d2, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2)
    rel2 = decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    (bundles_root / "status" / "main.json").write_text(
        json.dumps({"pipeline_id": "main", "state": "failed", "target": rel2, "failed_seq": 2, "error": "conformance failed"}),
        encoding="utf-8",
    )
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st["state"] == "failed"
    assert os.readlink(bundles_root / "current") == rel1
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 2

    # Replay of failed seq=2 (and seq=1) must still be refused while current is rel1 (seq=1)
    with pytest.raises(decision_bundle.BundleReplayError):
        decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    with pytest.raises(decision_bundle.BundleReplayError):
        decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    assert os.readlink(bundles_root / "current") == rel1


def test_crash_recovery_at_every_activation_step(isolated_agent):
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)

    tb1, _, _ = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)

    tb2, d2, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2)
    rel2 = f"release_2_{d2}"

    # Crash at engine_installed, staging_written, and dir_renamed leaves current at rel1 and recovers cleanly
    for step in ("engine_installed", "staging_written", "dir_renamed"):
        def _crash(cur_step, fail_on=step):
            if cur_step == fail_on:
                raise RuntimeError(f"simulated crash at {cur_step}")

        with pytest.raises(RuntimeError, match=f"simulated crash at {step}"):
            decision_bundle.verify_and_install_bundle(tb2, bundles_root, on_step=_crash)
        assert os.readlink(bundles_root / "current") == rel1
        assert agent_state.get_state()["decision_highest_accepted_seq"] == 1

    # Full retry after crashes succeeds and cleans leftover staging
    installed = decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    assert installed == rel2
    assert os.readlink(bundles_root / "current") == rel2
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 2
    assert not (bundles_root / f"{rel2}.staging").exists()

    # Crash right after symlink_swapped (before recorded): replay check via current blocks re-installing seq 3,
    # and reconcile_decision_status records seq 3 if live (or blocks & reverts if failed)
    tb3, d3, eid3 = _build_signed_tarball(tmp_path / "r3.tar.gz", priv, seq=3)
    rel3 = f"release_3_{d3}"
    _register_decision_pipeline(settings_dir, bundles_root, "main", eid3)

    def _crash_after_swap(cur_step):
        if cur_step == "symlink_swapped":
            raise RuntimeError("simulated crash after symlink_swapped")

    with pytest.raises(RuntimeError, match="symlink_swapped"):
        decision_bundle.verify_and_install_bundle(tb3, bundles_root, on_step=_crash_after_swap)

    assert os.readlink(bundles_root / "current") == rel3
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 2
    # Replay check sees current points at valid signed seq=3 and blocks seq=3
    with pytest.raises(decision_bundle.BundleReplayError):
        decision_bundle.verify_and_install_bundle(tb3, bundles_root)

    # Now Logstash rejects seq=3 -> reconcile records highest=3 BEFORE reverting current back to rel1
    agent_state.update_state("decision_last_live_target", rel1)
    agent_state.update_state("decision_last_live_seq", 1)
    (bundles_root / "status").mkdir(parents=True, exist_ok=True)
    (bundles_root / "status" / "main.json").write_text(
        json.dumps({"pipeline_id": "main", "state": "failed", "target": rel3, "failed_seq": 3, "error": "conformance failed"}),
        encoding="utf-8",
    )
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st["state"] == "failed"
    assert st["failed_seq"] == 3
    assert os.readlink(bundles_root / "current") == rel1
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 3


def test_status_followup_live_pending_failed_and_multipipeline(isolated_agent):
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)

    # 1. No running pipeline -> accepted (never live from symlink alone)
    tb1, _, eid1 = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    st_acc = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st_acc["state"] == "accepted"
    assert st_acc["live_seq"] is None

    # 2. First release ever fails -> removes current symlink
    _register_decision_pipeline(settings_dir, bundles_root, "p1", eid1)
    (bundles_root / "status").mkdir(parents=True, exist_ok=True)
    (bundles_root / "status" / "p1.json").write_text(
        json.dumps({"pipeline_id": "p1", "state": "failed", "target": rel1, "failed_seq": 1, "error": "bad"}),
        encoding="utf-8",
    )
    st_fail1 = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st_fail1["state"] == "failed"
    assert not (bundles_root / "current").exists()
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 1

    # 3. Release 2 goes live on p1 + p2; orphan old_pipe.json failing is ignored
    tb2, _, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2)
    rel2 = decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    _register_decision_pipeline(settings_dir, bundles_root, "p2", eid1)
    (bundles_root / "status" / "orphan.json").write_text(
        json.dumps({"pipeline_id": "orphan", "state": "failed", "target": rel2, "failed_seq": 2, "error": "ignored"}),
        encoding="utf-8",
    )
    (bundles_root / "status" / "p1.json").write_text(
        json.dumps({"pipeline_id": "p1", "state": "live", "target": rel2, "live_seq": 2, "live_since_ms": 100}),
        encoding="utf-8",
    )
    # p2 not yet live -> pending (does not report live yet)
    st_partial = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st_partial["state"] == "pending"
    assert os.readlink(bundles_root / "current") == rel2

    (bundles_root / "status" / "p2.json").write_text(
        json.dumps({"pipeline_id": "p2", "state": "live", "target": rel2, "live_seq": 2, "live_since_ms": 200}),
        encoding="utf-8",
    )
    st_live = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st_live["state"] == "live"
    assert st_live["live_seq"] == 2

    # 4. Release 3 pending (missing sink) -> leaves current at rel3
    tb3, _, _ = _build_signed_tarball(tmp_path / "r3.tar.gz", priv, seq=3)
    rel3 = decision_bundle.verify_and_install_bundle(tb3, bundles_root)
    (bundles_root / "status" / "p1.json").write_text(
        json.dumps({"pipeline_id": "p1", "state": "pending", "target": rel3, "pending_seq": 3, "live_seq": 2, "error": "missing_sinks: s3"}),
        encoding="utf-8",
    )
    (bundles_root / "status" / "p2.json").write_text(
        json.dumps({"pipeline_id": "p2", "state": "live", "target": rel3, "live_seq": 3, "live_since_ms": 300}),
        encoding="utf-8",
    )
    st_pend = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st_pend["state"] == "pending"
    assert os.readlink(bundles_root / "current") == rel3


def test_pruning_keeps_current_plus_two_prior_and_used_engines_across_reenroll(isolated_agent):
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv1, pub1 = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub1)

    installed = []
    eids = []
    for seq in (1, 2, 3):
        tb, _, eid = _build_signed_tarball(
            tmp_path / f"r{seq}.tar.gz", priv1, seq=seq, snap_bytes=f"# snap {seq}".encode()
        )
        installed.append(decision_bundle.verify_and_install_bundle(tb, bundles_root))
        eids.append(eid)

    # Re-enroll and install seq=1 and seq=2 under new key (5 total installs)
    priv2, pub2 = _make_keypair()
    enrollment.save_enrollment_config(
        api_key="k2",
        logstash_ui_url="http://127.0.0.1:8000",
        policy_id=1,
        connection_id=9,
        policy_config={"settings_path": str(settings_dir), "logs_path": "/tmp/l", "binary_path": "/tmp/b"},
        decision_signing_key=pub2,
    )
    for seq in (1, 2):
        tb, _, eid = _build_signed_tarball(
            tmp_path / f"r2_{seq}.tar.gz", priv2, seq=seq, snap_bytes=f"# snap new {seq}".encode()
        )
        installed.append(decision_bundle.verify_and_install_bundle(tb, bundles_root))
        eids.append(eid)

    # Kept releases: last 3 installed (installed[2], installed[3], installed[4])
    for gone in installed[:2]:
        assert not (bundles_root / gone).exists()
    for kept in installed[2:]:
        assert (bundles_root / kept).is_dir()

    # Engines of pruned releases are removed; engines of kept releases remain
    for eid in eids[:2]:
        assert not (bundles_root / "engine" / eid).exists()
    for eid in eids[2:]:
        assert (bundles_root / "engine" / eid).is_dir()


def test_update_pipelines_defers_missing_engine_without_bumping_revision(isolated_agent):
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)
    agent_state.update_state("revision_number", 4)

    missing_eid = "abcdef012345"
    plan = {
        "keystore": {"set": {}, "delete": []},
        "pipelines": {
            "set": {
                "normal_pipe": {
                    "lscl": "input { stdin {} } output { stdout {} }",
                    "pipeline_hash": "h1",
                    "settings": {},
                },
                "decision_pipe": {
                    "lscl": f'filter {{ ruby {{ path => "{bundles_root}/engine/{missing_eid}/snapshot_route.rb" }} }}',
                    "pipeline_hash": "h2",
                    "settings": {},
                },
            },
            "delete": [],
        },
    }
    policy_res = {"ran": True, "current_revision": 5, "files_updated": True, "requires_restart": False, "failed_operations": [], "aborted": False}

    with patch.object(controller, "restart_logstash", return_value=True):
        controller._apply_merged_plan(str(settings_dir), plan, policy_res, None)

    assert (settings_dir / "conf.d" / "normal_pipe.conf").is_file()
    assert not (settings_dir / "conf.d" / "decision_pipe.conf").exists()
    assert agent_state.get_state()["revision_number"] == 4  # held back!

    # Now install bundle providing that engine_id and re-apply
    tb, _, real_eid = _build_signed_tarball(tmp_path / "eng.tar.gz", priv, seq=1)
    decision_bundle.verify_and_install_bundle(tb, bundles_root)
    plan["pipelines"]["set"]["decision_pipe"]["lscl"] = (
        f'filter {{ ruby {{ path => "{bundles_root}/engine/{real_eid}/snapshot_route.rb" }} }}'
    )
    with patch.object(controller, "restart_logstash", return_value=True):
        controller._apply_merged_plan(str(settings_dir), plan, policy_res, None)

    assert (settings_dir / "conf.d" / "decision_pipe.conf").is_file()
    assert agent_state.get_state()["revision_number"] == 5


def test_poke_endpoint_auth_validation_and_wakes_worker():
    client = TestClient(main.app)
    assert client.post("/_logstash/decision-release/poke", json={"release_seq": 1}).status_code == 401
    assert client.post("/_logstash/decision-release/poke", headers=AUTH_HEADERS, json={"release_seq": 0}).status_code == 400
    assert client.post("/_logstash/decision-release/poke", headers=AUTH_HEADERS, json={"release_seq": "1"}).status_code == 400

    with patch.object(decision_bundle, "trigger_decision_release_sync") as mock_trigger:
        resp = client.post(
            "/_logstash/decision-release/poke",
            headers=AUTH_HEADERS,
            json={"release_seq": 7},
        )
    assert resp.status_code == 202
    assert resp.json() == {"accepted": True, "release_seq": 7}
    mock_trigger.assert_called_once_with(7)


# ---------------------------------------------------------------------------
# Review fixes: C1 (stale status), I1 (status trust + dir perms), I7 (deferral)
# ---------------------------------------------------------------------------


def _write_status(bundles_root: Path, pipeline_id: str, payload) -> None:
    (bundles_root / "status").mkdir(parents=True, exist_ok=True)
    body = payload if isinstance(payload, str) else json.dumps(payload)
    (bundles_root / "status" / f"{pipeline_id}.json").write_text(body, encoding="utf-8")


def test_stale_failed_status_after_first_release_fails_does_not_revert_fix(isolated_agent):
    """C1: first release fails, fix arrives; the old failed report must not revert the fix."""
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)

    tb1, _, eid = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    _register_decision_pipeline(settings_dir, bundles_root, "p1", eid)
    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "failed", "target": rel1, "failed_seq": 1, "error": "bad"})
    assert decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)["state"] == "failed"
    assert not (bundles_root / "current").exists()

    # Logstash has not rewritten status yet: it still names rel1, current is gone.
    idle = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert idle["state"] == "failed"
    assert idle["target"] == rel1
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 1

    tb2, _, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2, snap_bytes=b"# fixed")
    rel2 = decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert os.path.islink(bundles_root / "current") and os.readlink(bundles_root / "current") == rel2
    assert st["state"] == "pending"
    assert st["target"] == rel2
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 2

    # Poller catches up -> live on rel2; the next higher seq is still acceptable.
    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "live", "target": rel2, "live_seq": 2, "live_since_ms": 5})
    assert decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)["state"] == "live"
    tb3, _, _ = _build_signed_tarball(tmp_path / "r3.tar.gz", priv, seq=3, snap_bytes=b"# fixed")
    assert decision_bundle.verify_and_install_bundle(tb3, bundles_root).startswith("release_3_")


def test_startup_refusal_of_current_is_failed_not_pending(isolated_agent):
    """Fix review 2026-12-21: Logstash refusing current at startup reports no_release + failed_seq.

    That names current, so it is a failure of current: the agent must record and act on it,
    not report pending forever."""
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)

    tb1, _, eid = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    _register_decision_pipeline(settings_dir, bundles_root, "p1", eid)
    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "no_release", "target": rel1,
                                       "failed_seq": 1, "error": "conformance_mismatch v3: ast"})
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st["state"] == "failed", st
    assert agent_state.get_state()["decision_last_failed_target"] == rel1
    assert not (bundles_root / "current").exists()

    # A plain no_release (nothing refused) is still not a failure.
    tb2, _, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2, snap_bytes=b"# fixed")
    rel2 = decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "no_release", "target": rel2})
    assert decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)["state"] != "failed"
    assert os.readlink(bundles_root / "current") == rel2


def test_stale_failed_status_for_n_plus_1_does_not_revert_n_plus_2(isolated_agent):
    """C1: N live, N+1 fails, N+2 arrives before the poller rewrites status (with and without a reconcile between)."""
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)

    tb1, _, eid = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    _register_decision_pipeline(settings_dir, bundles_root, "p1", eid)
    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "live", "target": rel1, "live_seq": 1, "live_since_ms": 1})
    assert decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)["state"] == "live"

    # (a) agent reverts N+1 first, then N+2 lands while status still says failed N+1
    tb2, _, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2)
    rel2 = decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "failed", "target": rel2, "live_seq": 1, "failed_seq": 2, "error": "conformance"})
    assert decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)["state"] == "failed"
    assert os.readlink(bundles_root / "current") == rel1
    tb3, _, _ = _build_signed_tarball(tmp_path / "r3.tar.gz", priv, seq=3)
    rel3 = decision_bundle.verify_and_install_bundle(tb3, bundles_root)
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert os.readlink(bundles_root / "current") == rel3
    assert st["state"] == "pending"
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 3

    # (b) N+1 fails but the agent never reconciled before N+2 was installed
    tb4, _, _ = _build_signed_tarball(tmp_path / "r4.tar.gz", priv, seq=4)
    rel4 = decision_bundle.verify_and_install_bundle(tb4, bundles_root)
    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "failed", "target": rel4, "live_seq": 1, "failed_seq": 4, "error": "conformance"})
    tb5, _, _ = _build_signed_tarball(tmp_path / "r5.tar.gz", priv, seq=5)
    rel5 = decision_bundle.verify_and_install_bundle(tb5, bundles_root)
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert os.readlink(bundles_root / "current") == rel5
    assert st["state"] == "pending"
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 5


def test_status_for_release_superseded_within_one_interval_is_stale(isolated_agent):
    """C1: N and N+1 published within one check-in interval; reports about N never act on N+1."""
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)

    tb1, _, eid = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    tb2, _, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2)
    rel2 = decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    _register_decision_pipeline(settings_dir, bundles_root, "p1", eid)

    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "failed", "target": rel1, "failed_seq": 1, "error": "x"})
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert os.readlink(bundles_root / "current") == rel2
    assert st["state"] == "pending"

    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "live", "target": rel1, "live_seq": 1, "live_since_ms": 1})
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st["state"] == "pending"
    assert agent_state.get_state().get("decision_last_live_target") is None
    assert os.readlink(bundles_root / "current") == rel2
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 2


def test_status_dir_is_not_world_writable(isolated_agent):
    """I1: status/ must not be 0o777; owner + group (Logstash) only."""
    tmp_path, _state_dir, _settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)
    # A pre-existing world-writable dir from an older agent must be tightened.
    (bundles_root / "status").mkdir(parents=True, exist_ok=True)
    os.chmod(bundles_root / "status", 0o777)
    tb1, _, _ = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    mode = (bundles_root / "status").stat().st_mode
    assert mode & 0o007 == 0, oct(mode)
    assert mode & 0o770 == 0o770, oct(mode)


def test_watermark_never_raised_from_status_file_numbers(isolated_agent):
    """I1: failed_seq/live_seq written into status files never move the anti-replay watermark."""
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)
    tb1, _, eid = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    _register_decision_pipeline(settings_dir, bundles_root, "p1", eid)

    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "live", "target": rel1, "live_seq": 1000, "live_since_ms": 1})
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st["state"] == "live"
    assert st["live_seq"] == 1
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 1

    tb2, _, _ = _build_signed_tarball(tmp_path / "r2.tar.gz", priv, seq=2)
    rel2 = decision_bundle.verify_and_install_bundle(tb2, bundles_root)
    _write_status(bundles_root, "p1", {"pipeline_id": "p1", "state": "failed", "target": rel2, "live_seq": 1, "failed_seq": 500, "error": "x"})
    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st["state"] == "failed"
    assert st["failed_seq"] == 2
    assert os.readlink(bundles_root / "current") == rel1
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 2
    tb3, _, _ = _build_signed_tarball(tmp_path / "r3.tar.gz", priv, seq=3)
    assert decision_bundle.verify_and_install_bundle(tb3, bundles_root).startswith("release_3_")


@pytest.mark.parametrize(
    "label,payload",
    [
        ("failed_seq_not_int", {"state": "failed", "failed_seq": "abc"}),
        ("failed_seq_huge", {"state": "failed", "failed_seq": 2**63 - 1}),
        ("failed_seq_bool", {"state": "failed", "failed_seq": True}),
        ("live_seq_negative", {"state": "live", "live_seq": -1}),
        ("live_since_not_int", {"state": "live", "live_seq": 1, "live_since_ms": "soon"}),
        ("unknown_state", {"state": "exploded"}),
        ("target_traversal", {"state": "failed", "target": "../../etc", "failed_seq": 1}),
        ("target_missing_dir", {"state": "failed", "target": "release_1_deadbeef", "failed_seq": 1}),
        ("pipeline_id_mismatch", {"state": "failed", "pipeline_id": "other", "failed_seq": 1}),
        ("error_not_string", {"state": "failed", "failed_seq": 1, "error": {"x": 1}}),
        ("not_an_object", "[1, 2, 3]"),
        ("not_json", "{not json"),
    ],
)
def test_invalid_status_file_is_reported_and_ignored(isolated_agent, label, payload):
    """I1: a malformed status file is reported as invalid and never raises or reverts."""
    tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    priv, pub = _make_keypair()
    decision_bundle.pin_signing_key_from_enrollment(pub)
    tb1, _, eid = _build_signed_tarball(tmp_path / "r1.tar.gz", priv, seq=1)
    rel1 = decision_bundle.verify_and_install_bundle(tb1, bundles_root)
    _register_decision_pipeline(settings_dir, bundles_root, "p1", eid)
    if isinstance(payload, dict):
        payload = {"pipeline_id": "p1", "target": rel1, **payload}
    _write_status(bundles_root, "p1", payload)

    st = decision_bundle.reconcile_decision_status(bundles_root, settings_path=settings_dir)
    assert st["state"] == "pending", st
    assert "invalid status" in (st["error"] or ""), st
    assert os.readlink(bundles_root / "current") == rel1
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 1

    agent_state.update_state("api_key", "k")
    agent_state.update_state("connection_id", 1)
    agent_state.update_state("logstash_ui_url", "http://127.0.0.1:9")
    with patch.object(decision_bundle, "_download_release_archive", side_effect=OSError("offline")):
        synced = decision_bundle.sync_decision_release(5, bundles_root=bundles_root, settings_path=settings_dir)
    assert os.readlink(bundles_root / "current") == rel1
    assert agent_state.get_state()["decision_highest_accepted_seq"] == 1
    assert synced["error"] == "offline"


def _decision_only_plan(bundles_root: Path) -> dict:
    return {
        "keystore": {"set": {}, "delete": []},
        "pipelines": {
            "set": {
                "decision_pipe": {
                    "lscl": f'filter {{ ruby {{ path => "{bundles_root}/engine/abcdef012345/snapshot_route.rb" }} }}',
                    "pipeline_hash": "h2",
                    "settings": {},
                },
            },
            "delete": [],
        },
    }


def test_update_pipelines_all_deferred_is_not_failure(isolated_agent):
    """I7: every pipeline deferred -> not a failure; deferred names are reported separately."""
    _tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    plan = _decision_only_plan(bundles_root)
    assert controller.update_pipelines(str(settings_dir), plan["pipelines"]) is True
    assert controller.pop_deferred_pipelines() == ["decision_pipe"]
    assert not (settings_dir / "conf.d" / "decision_pipe.conf").exists()


def test_merged_plan_all_deferred_does_not_roll_back_runtime_upgrade(isolated_agent):
    """I7: an in-progress runtime upgrade is not rolled back when the only pipeline is deferred."""
    _tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    agent_state.update_state("revision_number", 4)
    plan = _decision_only_plan(bundles_root)
    prep = {"ok": True, "changed": True, "desired_binary": "/opt/ls-new/bin", "previous": {}, "source": "VERSION", "version": "9.5.0"}
    policy_res = {"ran": True, "current_revision": 5, "files_updated": True, "requires_restart": False, "failed_operations": [], "aborted": False, "runtime_prep": prep}

    with patch.object(controller, "rollback_runtime_upgrade", return_value=True) as rb, patch.object(
        controller, "flip_runtime_env", return_value=True
    ) as flip, patch.object(controller, "restart_logstash", return_value=True) as rst, patch.object(
        controller, "finalize_runtime_upgrade", return_value=True
    ):
        controller._apply_merged_plan(str(settings_dir), plan, policy_res, None)

    rb.assert_not_called()
    flip.assert_called_once()
    rst.assert_called_once()
    last = agent_state.get_state()["last_policy_apply"]
    assert "pipelines update failed" not in last["failed_operations"]
    assert any("deferred: decision_pipe" in f for f in last["failed_operations"])
    assert agent_state.get_state()["revision_number"] == 4  # still held back until the engine lands


def test_merged_plan_real_pipeline_failure_still_rolls_back(isolated_agent):
    """I7 guard: a genuine update_pipelines failure must still roll back the runtime upgrade."""
    _tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    plan = _decision_only_plan(bundles_root)
    prep = {"ok": True, "changed": True, "desired_binary": "/opt/ls-new/bin", "previous": {}, "source": "VERSION", "version": "9.5.0"}
    policy_res = {"ran": True, "current_revision": 5, "files_updated": True, "requires_restart": False, "failed_operations": [], "aborted": False, "runtime_prep": prep}
    with patch.object(controller, "update_pipelines", return_value=False), patch.object(
        controller, "rollback_runtime_upgrade", return_value=True
    ) as rb, patch.object(controller, "restart_logstash", return_value=True) as rst:
        controller._apply_merged_plan(str(settings_dir), plan, policy_res, None)
    rb.assert_called_once()
    rst.assert_not_called()
    assert "pipelines update failed" in agent_state.get_state()["last_policy_apply"]["failed_operations"]


def test_merged_plan_does_not_record_deferred_snmp_pipeline_as_applied(isolated_agent):
    """I7: a deferred SNMP pipeline must stay unrecorded so the next check-in re-sends it."""
    _tmp_path, _state_dir, settings_dir, bundles_root = isolated_agent
    plan = _decision_only_plan(bundles_root)
    snmp_res = {
        "ran": True,
        "keystore_set_names": [],
        "keystore_delete_names": [],
        "keystore_skipped": False,
        "pipeline_set": {"decision_pipe": "h2"},
        "pipeline_delete_names": [],
    }
    with patch.object(controller, "restart_logstash", return_value=True):
        controller._apply_merged_plan(str(settings_dir), plan, None, snmp_res)
    assert "decision_pipe" not in (agent_state.get_state().get("snmp_pipelines") or {})
