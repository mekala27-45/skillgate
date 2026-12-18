from __future__ import annotations

import pytest

from skillgate.revocation import RevocationEntry, RevocationRegistry

HASH_A = "a" * 64
HASH_B = "b" * 64


def attestation(name="deploy-helper", version="1.2.0", content=HASH_A):
    return {"skill_name": name, "version": version, "content_sha256": content}


def test_name_only_entry_revokes_every_version():
    registry = RevocationRegistry([RevocationEntry("deploy-helper", "compromised")])
    assert registry.check(attestation(version="9.9.9")).revoked
    assert not registry.check(attestation(name="other")).revoked


def test_version_entry_revokes_only_that_version():
    registry = RevocationRegistry(
        [RevocationEntry("deploy-helper", "bad release", version="1.2.0")]
    )
    assert registry.check(attestation()).revoked
    assert not registry.check(attestation(version="1.2.1")).revoked
    assert not registry.check(attestation(version=None)).revoked


def test_content_entry_revokes_exact_content_under_any_version():
    registry = RevocationRegistry(
        [RevocationEntry("deploy-helper", "bad pack", content_sha256=HASH_A)]
    )
    assert registry.check(attestation(version="2.0.0")).revoked
    assert not registry.check(attestation(content=HASH_B)).revoked
    assert not registry.check(attestation(content=None)).revoked


def test_reasons_and_scope_are_reported():
    entry = RevocationEntry("deploy-helper", "bad pack", content_sha256=HASH_A)
    result = RevocationRegistry([entry]).check(attestation())
    assert result.reasons == ("bad pack",)
    assert entry.scope == "content"
    assert result.to_dict()["revoked"] is True


def test_duplicate_entries_rejected():
    entry = RevocationEntry("deploy-helper", "bad")
    with pytest.raises(ValueError, match="duplicate"):
        RevocationRegistry([entry, entry])


def test_malformed_hash_fails_closed():
    with pytest.raises(ValueError, match="64"):
        RevocationEntry("deploy-helper", "bad", content_sha256="xyz")
    registry = RevocationRegistry()
    with pytest.raises(ValueError, match="64"):
        registry.check(attestation(content="not-a-hash"))


def test_empty_reason_rejected():
    with pytest.raises(ValueError, match="reason"):
        RevocationEntry("deploy-helper", "  ")


def test_registry_round_trip_and_digest():
    registry = RevocationRegistry([
        RevocationEntry("b-skill", "bad", version="1.0.0"),
        RevocationEntry("a-skill", "worse", content_sha256=HASH_B),
    ])
    restored = RevocationRegistry.from_dict(registry.to_dict())
    assert restored.digest() == registry.digest()
    assert [e.skill_name for e in restored.entries] == ["a-skill", "b-skill"]


def test_tampered_registry_digest_rejected():
    registry = RevocationRegistry([RevocationEntry("a-skill", "bad")])
    payload = registry.to_dict()
    payload["entries"][0]["reason"] = "edited"
    with pytest.raises(ValueError, match="digest"):
        RevocationRegistry.from_dict(payload)


def test_unknown_fields_and_wrong_kind_rejected():
    with pytest.raises(ValueError, match="unknown"):
        RevocationEntry.from_dict({"skill_name": "x", "reason": "y", "extra": 1})
    with pytest.raises(ValueError, match="kind"):
        RevocationRegistry.from_dict({"kind": "other", "schema_version": 1, "entries": []})


def test_object_attestation_accepted():
    class Fake:
        skill_name = "deploy-helper"
        version = "1.2.0"
        content_sha256 = HASH_A

    registry = RevocationRegistry([RevocationEntry("deploy-helper", "bad")])
    assert registry.check(Fake()).revoked
