"""Export and import for the hash chained audit record.

The chain in audit_chain proves tampering only while a reviewer holds the
records and the head hash. Moving a chain between machines needs a file form
that carries both, and that fails loudly when the file was cut short, edited,
or assembled from pieces of two chains.

The export is JSON lines. The first line is a header carrying the format
name, a version, the record count, and the head hash. Each following line is
one record, in chain order. Import is strict on purpose: a blank line, a
line that is not JSON, a header that disagrees with the lines after it, a
record with missing or extra fields, or a chain that fails verification all
raise instead of returning a partial chain a reviewer might trust by
mistake. A single trailing newline ends the last line and is fine; an extra
blank line after it is not.

Export refuses a broken chain for the same reason. Writing out records that
do not verify would hand the next reader a file that import then rejects,
and the failure would surface far from the cause.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from unscheduled_agent.audit_chain import (
    GENESIS_HASH,
    AuditChain,
    AuditRecord,
    verify_chain,
)

FORMAT_NAME = "unscheduled-audit-chain"
FORMAT_VERSION = 1

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEADER_KEYS = frozenset({"type", "format", "version", "record_count", "head_hash"})
_RECORD_KEYS = frozenset(
    {
        "type",
        "sequence",
        "timestamp",
        "draft_hash",
        "claim_count",
        "outcome",
        "failure_reasons",
        "previous_hash",
        "record_hash",
    }
)


class AuditExportError(ValueError):
    """An export could not be written, or an import failed validation."""


@dataclass(frozen=True)
class AuditChainSummary:
    """Headline counts for a chain, for a report or a review note."""

    record_count: int
    head_hash: str
    verified_count: int
    blocked_count: int
    total_claims: int
    first_timestamp: str | None
    last_timestamp: str | None
    ok: bool
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_count": self.record_count,
            "head_hash": self.head_hash,
            "verified_count": self.verified_count,
            "blocked_count": self.blocked_count,
            "total_claims": self.total_claims,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "ok": self.ok,
            "errors": list(self.errors),
        }


def _records_of(chain: AuditChain | Sequence[AuditRecord]) -> tuple[AuditRecord, ...]:
    if isinstance(chain, AuditChain):
        return chain.records
    return tuple(chain)


def summarize_chain(chain: AuditChain | Sequence[AuditRecord]) -> AuditChainSummary:
    """Count outcomes and claims, and report whether the chain verifies.

    Unlike export, this accepts a broken chain and says so in the summary,
    so a reviewer can describe what arrived before deciding what to do.
    """
    records = _records_of(chain)
    check = verify_chain(records)
    return AuditChainSummary(
        record_count=len(records),
        head_hash=check.head,
        verified_count=sum(1 for record in records if record.outcome == "verified"),
        blocked_count=sum(1 for record in records if record.outcome == "blocked"),
        total_claims=sum(record.claim_count for record in records),
        first_timestamp=records[0].timestamp if records else None,
        last_timestamp=records[-1].timestamp if records else None,
        ok=check.ok,
        errors=check.errors,
    )


def export_chain(chain: AuditChain | Sequence[AuditRecord]) -> str:
    """Serialize a verified chain to JSON lines with a header line first."""
    records = _records_of(chain)
    check = verify_chain(records)
    if not check.ok:
        raise AuditExportError("cannot export a broken chain: " + "; ".join(check.errors))
    header = {
        "type": "header",
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "record_count": len(records),
        "head_hash": check.head,
    }
    lines = [json.dumps(header, sort_keys=True, separators=(",", ":"))]
    for record in records:
        row = {"type": "record", **record.to_dict()}
        lines.append(json.dumps(row, sort_keys=True, separators=(",", ":")))
    return "\n".join(lines) + "\n"


def _parse_line(line: str, number: int) -> dict[str, Any]:
    try:
        parsed = json.loads(line)
    except json.JSONDecodeError as error:
        raise AuditExportError(f"line {number} is not valid JSON: {error.msg}") from error
    if not isinstance(parsed, dict):
        raise AuditExportError(f"line {number} must hold a JSON object")
    return parsed


def _check_keys(row: dict[str, Any], expected: frozenset[str], number: int, kind: str) -> None:
    keys = frozenset(row)
    if keys != expected:
        missing = sorted(expected - keys)
        extra = sorted(keys - expected)
        detail = []
        if missing:
            detail.append("missing " + ", ".join(missing))
        if extra:
            detail.append("unexpected " + ", ".join(extra))
        raise AuditExportError(f"line {number} {kind} has wrong fields: {'; '.join(detail)}")


def _parse_header(row: dict[str, Any]) -> tuple[int, str]:
    _check_keys(row, _HEADER_KEYS, 1, "header")
    if row["type"] != "header":
        raise AuditExportError("line 1 must be the header")
    if row["format"] != FORMAT_NAME:
        raise AuditExportError(f"header format must be {FORMAT_NAME}")
    if row["version"] != FORMAT_VERSION or isinstance(row["version"], bool):
        raise AuditExportError(f"header version must be {FORMAT_VERSION}")
    count = row["record_count"]
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise AuditExportError("header record_count must be a non negative integer")
    head = row["head_hash"]
    if not isinstance(head, str) or not _HEX64.match(head):
        raise AuditExportError("header head_hash must be a 64 character lowercase hex digest")
    return count, head


def _parse_record(row: dict[str, Any], number: int) -> AuditRecord:
    _check_keys(row, _RECORD_KEYS, number, "record")
    if row["type"] != "record":
        raise AuditExportError(f"line {number} must be a record")
    for field in ("sequence", "claim_count"):
        value = row[field]
        if isinstance(value, bool) or not isinstance(value, int):
            raise AuditExportError(f"line {number} {field} must be an integer")
    for field in ("timestamp", "draft_hash", "outcome", "previous_hash", "record_hash"):
        if not isinstance(row[field], str):
            raise AuditExportError(f"line {number} {field} must be a string")
    reasons = row["failure_reasons"]
    if not isinstance(reasons, list) or not all(isinstance(reason, str) for reason in reasons):
        raise AuditExportError(f"line {number} failure_reasons must be a list of strings")
    return AuditRecord.from_dict(row)


def parse_chain_export(text: str) -> AuditChain:
    """Parse an export back into a chain, rejecting anything that does not line up."""
    if not isinstance(text, str) or not text.strip():
        raise AuditExportError("export is empty")
    lines = text.splitlines()
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            raise AuditExportError(f"line {number} is blank")
    expected_count, expected_head = _parse_header(_parse_line(lines[0], 1))
    record_lines = lines[1:]
    if len(record_lines) != expected_count:
        raise AuditExportError(
            f"header record_count is {expected_count} but the export holds {len(record_lines)} record lines"
        )
    records = [
        _parse_record(_parse_line(line, number), number) for number, line in enumerate(record_lines, start=2)
    ]
    head = records[-1].record_hash if records else GENESIS_HASH
    if head != expected_head:
        raise AuditExportError("header head_hash does not match the last record")
    check = verify_chain(records, expected_head=expected_head)
    if not check.ok:
        raise AuditExportError("chain verification failed: " + "; ".join(check.errors))
    return AuditChain(records)


def import_chain(text: str) -> AuditChain:
    """Parse an export back into a chain. Alias of parse_chain_export."""
    return parse_chain_export(text)


__all__ = [
    "FORMAT_NAME",
    "FORMAT_VERSION",
    "AuditChainSummary",
    "AuditExportError",
    "export_chain",
    "import_chain",
    "parse_chain_export",
    "summarize_chain",
]
