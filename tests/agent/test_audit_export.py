"""Audit chain export: a file form that shows truncation and editing on import."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from unscheduled_agent.audit_chain import GENESIS_HASH, AuditChain
from unscheduled_agent.audit_export import (
    FORMAT_NAME,
    FORMAT_VERSION,
    AuditExportError,
    export_chain,
    import_chain,
    parse_chain_export,
    summarize_chain,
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


def test_round_trip_preserves_records_and_head() -> None:
    chain = chain_of_three()
    restored = parse_chain_export(export_chain(chain))
    assert restored.records == chain.records
    assert restored.head == chain.head
    assert import_chain(export_chain(chain.records)).records == chain.records


def test_header_carries_count_and_head() -> None:
    chain = chain_of_three()
    lines = export_chain(chain).splitlines()
    header = json.loads(lines[0])
    assert header == {
        "type": "header",
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "record_count": 3,
        "head_hash": chain.head,
    }
    assert len(lines) == 4
    assert all(json.loads(line)["type"] == "record" for line in lines[1:])


def test_empty_chain_round_trips_with_genesis_head() -> None:
    text = export_chain(AuditChain())
    header = json.loads(text.splitlines()[0])
    assert header["record_count"] == 0
    assert header["head_hash"] == GENESIS_HASH
    restored = parse_chain_export(text)
    assert restored.records == ()
    assert restored.head == GENESIS_HASH


def test_header_count_mismatch_is_rejected() -> None:
    lines = export_chain(chain_of_three()).splitlines()
    header = json.loads(lines[0])
    header["record_count"] = 2
    lines[0] = json.dumps(header)
    with pytest.raises(AuditExportError, match="record_count is 2"):
        parse_chain_export("\n".join(lines) + "\n")


def test_truncated_export_is_rejected() -> None:
    lines = export_chain(chain_of_three()).splitlines()
    with pytest.raises(AuditExportError, match="record_count"):
        parse_chain_export("\n".join(lines[:-1]) + "\n")


def test_header_head_mismatch_is_rejected() -> None:
    lines = export_chain(chain_of_three()).splitlines()
    header = json.loads(lines[0])
    header["head_hash"] = DRAFT_A
    lines[0] = json.dumps(header)
    with pytest.raises(AuditExportError, match="head_hash does not match"):
        parse_chain_export("\n".join(lines) + "\n")


def test_blank_lines_are_rejected() -> None:
    text = export_chain(chain_of_three())
    lines = text.splitlines()
    with pytest.raises(AuditExportError, match="line 2 is blank"):
        parse_chain_export("\n".join([lines[0], "", *lines[1:]]) + "\n")
    with pytest.raises(AuditExportError, match="blank"):
        parse_chain_export(text + "\n")
    with pytest.raises(AuditExportError, match="empty"):
        parse_chain_export("   \n")


def test_invalid_json_is_rejected_with_line_number() -> None:
    lines = export_chain(chain_of_three()).splitlines()
    lines[2] = lines[2][:20]
    with pytest.raises(AuditExportError, match="line 3 is not valid JSON"):
        parse_chain_export("\n".join(lines) + "\n")
    with pytest.raises(AuditExportError, match="JSON object"):
        parse_chain_export('["not", "an", "object"]\n')


def test_edited_record_fails_chain_verification() -> None:
    lines = export_chain(chain_of_three()).splitlines()
    row = json.loads(lines[1])
    row["claim_count"] = 99
    lines[1] = json.dumps(row)
    with pytest.raises(AuditExportError, match="chain verification failed"):
        parse_chain_export("\n".join(lines) + "\n")


def test_wrong_format_version_and_fields_are_rejected() -> None:
    lines = export_chain(chain_of_three()).splitlines()
    header = json.loads(lines[0])
    header["format"] = "something-else"
    with pytest.raises(AuditExportError, match="format must be"):
        parse_chain_export("\n".join([json.dumps(header), *lines[1:]]) + "\n")
    header = json.loads(lines[0])
    header["version"] = FORMAT_VERSION + 1
    with pytest.raises(AuditExportError, match="version must be"):
        parse_chain_export("\n".join([json.dumps(header), *lines[1:]]) + "\n")
    row = json.loads(lines[1])
    row["note"] = "extra"
    with pytest.raises(AuditExportError, match="unexpected note"):
        parse_chain_export("\n".join([lines[0], json.dumps(row), *lines[2:]]) + "\n")
    row = json.loads(lines[1])
    del row["outcome"]
    with pytest.raises(AuditExportError, match="missing outcome"):
        parse_chain_export("\n".join([lines[0], json.dumps(row), *lines[2:]]) + "\n")


def test_wrong_field_types_are_rejected() -> None:
    lines = export_chain(chain_of_three()).splitlines()
    row = json.loads(lines[1])
    row["sequence"] = "0"
    with pytest.raises(AuditExportError, match="sequence must be an integer"):
        parse_chain_export("\n".join([lines[0], json.dumps(row), *lines[2:]]) + "\n")
    row = json.loads(lines[1])
    row["failure_reasons"] = "missing_source"
    with pytest.raises(AuditExportError, match="failure_reasons must be a list"):
        parse_chain_export("\n".join([lines[0], json.dumps(row), *lines[2:]]) + "\n")


def test_export_refuses_a_broken_chain() -> None:
    records = list(chain_of_three().records)
    records[1] = replace(records[1], claim_count=99)
    with pytest.raises(AuditExportError, match="cannot export a broken chain"):
        export_chain(records)


def test_summary_counts_outcomes_and_claims() -> None:
    chain = chain_of_three()
    summary = summarize_chain(chain)
    assert summary.record_count == 3
    assert summary.head_hash == chain.head
    assert summary.verified_count == 2
    assert summary.blocked_count == 1
    assert summary.total_claims == 13
    assert summary.first_timestamp == "2026-12-18T12:00:00Z"
    assert summary.last_timestamp == "2026-12-18T12:09:00Z"
    assert summary.ok
    assert summary.errors == ()
    assert summary.to_dict()["record_count"] == 3


def test_summary_of_empty_and_broken_chains() -> None:
    empty = summarize_chain(AuditChain())
    assert empty.record_count == 0
    assert empty.head_hash == GENESIS_HASH
    assert empty.first_timestamp is None
    assert empty.ok
    records = list(chain_of_three().records)
    records[0] = replace(records[0], claim_count=5)
    broken = summarize_chain(records)
    assert not broken.ok
    assert broken.errors
