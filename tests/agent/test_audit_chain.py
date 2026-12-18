"""The audit chain: linked verifier outcomes that show tampering, reordering, and truncation."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest
from unscheduled_agent.audit_chain import (
    GENESIS_HASH,
    REDACTED,
    AuditChain,
    AuditRecord,
    make_record,
    redact_text,
    redact_value,
    verify_chain,
)

DRAFT_A = "a" * 64
DRAFT_B = "b" * 64
DRAFT_C = "c" * 64
T0 = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


def chain_of_three() -> AuditChain:
    chain = AuditChain()
    chain.append(draft_hash=DRAFT_A, claim_count=4, timestamp=T0)
    chain.append(
        draft_hash=DRAFT_B,
        claim_count=2,
        timestamp=T0 + timedelta(minutes=5),
        failure_reasons=["not_in_source for fixed_version"],
    )
    chain.append(draft_hash=DRAFT_C, claim_count=7, timestamp=T0 + timedelta(minutes=9))
    return chain


def test_first_record_links_to_genesis_and_derives_outcome() -> None:
    chain = AuditChain()
    record = chain.append(draft_hash=DRAFT_A.upper(), claim_count=3, timestamp=T0)
    assert record.sequence == 0
    assert record.previous_hash == GENESIS_HASH
    assert record.draft_hash == DRAFT_A
    assert record.outcome == "verified"
    assert record.timestamp == "2026-12-18T12:00:00Z"
    assert chain.head == record.record_hash
    assert chain.verify().ok


def test_blocked_outcome_derived_from_failure_reasons() -> None:
    record = make_record(
        None, draft_hash=DRAFT_A, claim_count=1, timestamp=T0, failure_reasons=["missing_source"]
    )
    assert record.outcome == "blocked"


def test_same_inputs_produce_the_same_hash() -> None:
    first = chain_of_three()
    second = chain_of_three()
    assert [r.record_hash for r in first.records] == [r.record_hash for r in second.records]
    assert first.head == second.head


def test_timestamp_is_normalized_to_utc() -> None:
    eastern = datetime(2026, 12, 18, 7, 0, tzinfo=timezone(timedelta(hours=-5)))
    record = make_record(None, draft_hash=DRAFT_A, claim_count=0, timestamp=eastern)
    assert record.timestamp == "2026-12-18T12:00:00Z"


def test_edited_field_breaks_verification() -> None:
    records = list(chain_of_three().records)
    records[1] = replace(records[1], claim_count=99)
    check = verify_chain(records)
    assert not check.ok
    assert any("hash does not match" in error for error in check.errors)


def test_edited_failure_reason_breaks_verification() -> None:
    records = list(chain_of_three().records)
    records[1] = replace(records[1], failure_reasons=())
    assert not verify_chain(records).ok


def test_reordering_breaks_verification() -> None:
    records = list(chain_of_three().records)
    records[1], records[2] = records[2], records[1]
    check = verify_chain(records)
    assert not check.ok
    assert any("sequence" in error or "link" in error for error in check.errors)


def test_truncation_is_caught_against_expected_head() -> None:
    chain = chain_of_three()
    shortened = chain.records[:2]
    assert verify_chain(shortened).ok
    check = verify_chain(shortened, expected_head=chain.head)
    assert not check.ok
    assert any("expected head" in error for error in check.errors)


def test_extension_is_caught_against_expected_head() -> None:
    chain = chain_of_three()
    head_before = chain.head
    chain.append(draft_hash=DRAFT_A, claim_count=1, timestamp=T0 + timedelta(minutes=20))
    assert not chain.verify(expected_head=head_before).ok
    assert chain.verify(expected_head=chain.head).ok


def test_empty_chain_head_is_genesis() -> None:
    check = verify_chain([], expected_head=GENESIS_HASH)
    assert check.ok
    assert check.head == GENESIS_HASH
    assert check.length == 0
    assert not verify_chain([], expected_head=DRAFT_A).ok


def test_secret_shaped_values_are_redacted_before_storage() -> None:
    secret = "sk-" + "x" * 24
    record = make_record(
        None,
        draft_hash=DRAFT_A,
        claim_count=1,
        timestamp=T0,
        failure_reasons=[f"provider rejected key {secret} for this draft"],
    )
    assert secret not in record.failure_reasons[0]
    assert REDACTED in record.failure_reasons[0]
    assert secret not in str(record.to_dict())
    assert verify_chain([record]).ok


def test_redaction_covers_assignments_bearer_and_nested_values() -> None:
    token = "ghp_" + "y" * 24
    assert token not in redact_text(f"token={token}")
    assert "abc123456789" not in redact_text("Authorization: Bearer abc123456789")
    nested = redact_value({"api_key": "plainvalue", "note": f"used {token}", "count": 2})
    assert nested == {"api_key": REDACTED, "note": f"used {REDACTED}", "count": 2}


def test_unredacted_secret_in_a_stored_record_fails_verification() -> None:
    secret = "sk-" + "z" * 24
    record = make_record(None, draft_hash=DRAFT_A, claim_count=1, timestamp=T0)
    forged = replace(record, failure_reasons=(f"leaked {secret}",))
    forged = replace(forged, record_hash=forged.compute_hash())
    check = verify_chain([forged])
    assert not check.ok
    assert any("unredacted" in error for error in check.errors)


def test_dict_round_trip_preserves_the_chain() -> None:
    chain = chain_of_three()
    restored = [AuditRecord.from_dict(record.to_dict()) for record in chain.records]
    assert restored == list(chain.records)
    assert verify_chain(restored, expected_head=chain.head).ok
    assert AuditChain(restored).head == chain.head


def test_starting_from_a_broken_chain_is_rejected() -> None:
    records = list(chain_of_three().records)
    records[0] = replace(records[0], claim_count=5)
    with pytest.raises(ValueError, match="broken chain"):
        AuditChain(records)


def test_invalid_inputs_are_rejected() -> None:
    with pytest.raises(ValueError, match="draft_hash"):
        make_record(None, draft_hash="not-a-hash", claim_count=1, timestamp=T0)
    with pytest.raises(ValueError, match="claim_count"):
        make_record(None, draft_hash=DRAFT_A, claim_count=-1, timestamp=T0)
    with pytest.raises(ValueError, match="timezone"):
        make_record(None, draft_hash=DRAFT_A, claim_count=1, timestamp=datetime(2026, 12, 18))
    with pytest.raises(ValueError, match="verified outcome"):
        make_record(
            None,
            draft_hash=DRAFT_A,
            claim_count=1,
            timestamp=T0,
            failure_reasons=["missing_source"],
            outcome="verified",
        )
