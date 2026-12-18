"""A hash chained audit record for verifier outcomes.

The verifier decides whether a draft may go on to a person. That decision needs a record a
reviewer can trust later: which draft was checked, how many claims it carried, why it failed
when it failed, and when the check ran. A plain log line can be edited, reordered, or quietly
shortened after the fact, and none of that shows.

Each record here carries the hash of the record before it, and its own hash is taken over a
canonical JSON form of every field, so the same outcome always hashes the same way on any
machine. Verifying a chain recomputes every hash and every link, which catches an edited
field and a reordered pair. Truncation is only visible against a head hash held somewhere
else, so verification accepts an expected head and fails when the chain ends anywhere else,
whether records were dropped from the end or added after the head was taken.

Failure reasons are free text from the verifier, and free text is where a credential ends up
by accident. Values that look like tokens or keys are redacted before hashing and before
storage, so the chain never becomes a place secrets collect. A stored record that still
holds an unredacted secret shaped value fails verification rather than passing quietly.

The timestamp comes from the caller. This module never reads a clock, so a replay of the
same outcomes produces the same chain, hash for hash.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from unscheduled_core.hashing import canonical_json, sha256_text

GENESIS_HASH = "0" * 64
REDACTED = "[redacted]"
OUTCOMES = ("verified", "blocked")

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")

# Secret shaped values. Each pattern keeps its label where there is one, so a redacted
# reason still says what kind of value was removed without keeping the value.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + REDACTED),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|"
            r"passwd|credential|private[_-]?key)\b(\s*[:=]\s*)\S+"
        ),
        r"\1\2" + REDACTED,
    ),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), REDACTED),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"), REDACTED),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), REDACTED),
)
_SECRET_KEY = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|auth|token|secret|password|passwd|credential|private[_-]?key)"
)


def redact_text(text: str) -> str:
    """Replace secret shaped values in free text, keeping the surrounding words."""
    out = text
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_value(value: Any) -> Any:
    """Redact a nested value before hashing or storage.

    A mapping entry whose key names a secret has its whole value replaced, whatever shape
    it has. Strings elsewhere go through redact_text. Lists and tuples keep their order.
    """
    if isinstance(value, Mapping):
        return {
            str(key): REDACTED if _SECRET_KEY.search(str(key)) else redact_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def _holds_secret(text: str) -> bool:
    return redact_text(text) != text


def _timestamp_text(timestamp: datetime | str) -> str:
    if isinstance(timestamp, datetime):
        if timestamp.tzinfo is None:
            raise ValueError("timestamp must carry a timezone")
        return timestamp.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if isinstance(timestamp, str) and timestamp.strip():
        return timestamp.strip()
    raise ValueError("timestamp must be a timezone aware datetime or a non empty string")


@dataclass(frozen=True)
class AuditRecord:
    """One verifier outcome, linked to the record before it."""

    sequence: int
    timestamp: str
    draft_hash: str
    claim_count: int
    outcome: str
    failure_reasons: tuple[str, ...]
    previous_hash: str
    record_hash: str

    def payload(self) -> dict[str, Any]:
        """The fields the record hash covers, in the form that is hashed."""
        return {
            "sequence": self.sequence,
            "timestamp": self.timestamp,
            "draft_hash": self.draft_hash,
            "claim_count": self.claim_count,
            "outcome": self.outcome,
            "failure_reasons": list(self.failure_reasons),
            "previous_hash": self.previous_hash,
        }

    def compute_hash(self) -> str:
        return sha256_text(canonical_json(self.payload()))

    def to_dict(self) -> dict[str, Any]:
        return {**self.payload(), "record_hash": self.record_hash}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> AuditRecord:
        try:
            reasons = raw["failure_reasons"]
            if not isinstance(reasons, (list, tuple)) or not all(
                isinstance(reason, str) for reason in reasons
            ):
                raise ValueError("failure_reasons must be a list of strings")
            record = cls(
                sequence=int(raw["sequence"]),
                timestamp=str(raw["timestamp"]),
                draft_hash=str(raw["draft_hash"]),
                claim_count=int(raw["claim_count"]),
                outcome=str(raw["outcome"]),
                failure_reasons=tuple(reasons),
                previous_hash=str(raw["previous_hash"]),
                record_hash=str(raw["record_hash"]),
            )
        except KeyError as error:
            raise ValueError(f"audit record is missing {error.args[0]}") from error
        return record


def make_record(
    previous: AuditRecord | None,
    *,
    draft_hash: str,
    claim_count: int,
    timestamp: datetime | str,
    failure_reasons: Iterable[str] = (),
    outcome: str | None = None,
) -> AuditRecord:
    """Build the next record after previous, or the first record when previous is None."""
    if not isinstance(draft_hash, str) or not _HEX64.match(draft_hash.strip()):
        raise ValueError("draft_hash must be a 64 character hex digest")
    if isinstance(claim_count, bool) or not isinstance(claim_count, int) or claim_count < 0:
        raise ValueError("claim_count must be a non negative integer")
    reasons = tuple(
        dict.fromkeys(
            redact_text(reason.strip()) for reason in failure_reasons if reason and reason.strip()
        )
    )
    resolved = outcome if outcome is not None else ("blocked" if reasons else "verified")
    if resolved not in OUTCOMES:
        raise ValueError(f"outcome must be one of {', '.join(OUTCOMES)}")
    if resolved == "verified" and reasons:
        raise ValueError("a verified outcome cannot carry failure reasons")
    draft = AuditRecord(
        sequence=0 if previous is None else previous.sequence + 1,
        timestamp=_timestamp_text(timestamp),
        draft_hash=draft_hash.strip().lower(),
        claim_count=claim_count,
        outcome=resolved,
        failure_reasons=reasons,
        previous_hash=GENESIS_HASH if previous is None else previous.record_hash,
        record_hash="",
    )
    return AuditRecord(**{**draft.payload(), "failure_reasons": reasons,
                          "record_hash": draft.compute_hash()})


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    errors: tuple[str, ...]
    head: str
    length: int


def verify_chain(
    records: Sequence[AuditRecord], *, expected_head: str | None = None
) -> ChainVerification:
    """Check sequence, links, hashes, and redaction. Name the expected head to catch truncation."""
    errors: list[str] = []
    previous_hash = GENESIS_HASH
    for position, record in enumerate(records):
        label = f"record {position}"
        if record.sequence != position:
            errors.append(f"{label} has sequence {record.sequence}, expected {position}")
        if record.previous_hash != previous_hash:
            errors.append(f"{label} does not link to the record before it")
        if record.record_hash != record.compute_hash():
            errors.append(f"{label} hash does not match its fields")
        if record.outcome not in OUTCOMES:
            errors.append(f"{label} has unknown outcome {record.outcome}")
        if any(_holds_secret(reason) for reason in record.failure_reasons):
            errors.append(f"{label} holds an unredacted secret shaped value")
        previous_hash = record.record_hash
    head = records[-1].record_hash if records else GENESIS_HASH
    if expected_head is not None and head != expected_head:
        errors.append("chain head does not match the expected head")
    return ChainVerification(ok=not errors, errors=tuple(errors), head=head, length=len(records))


class AuditChain:
    """An append only chain of verifier outcomes, held in memory by the caller."""

    def __init__(self, records: Iterable[AuditRecord] = ()) -> None:
        self._records = list(records)
        check = verify_chain(self._records)
        if not check.ok:
            raise ValueError("cannot start from a broken chain: " + "; ".join(check.errors))

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        return tuple(self._records)

    @property
    def head(self) -> str:
        return self._records[-1].record_hash if self._records else GENESIS_HASH

    def append(
        self,
        *,
        draft_hash: str,
        claim_count: int,
        timestamp: datetime | str,
        failure_reasons: Iterable[str] = (),
        outcome: str | None = None,
    ) -> AuditRecord:
        record = make_record(
            self._records[-1] if self._records else None,
            draft_hash=draft_hash,
            claim_count=claim_count,
            timestamp=timestamp,
            failure_reasons=failure_reasons,
            outcome=outcome,
        )
        self._records.append(record)
        return record

    def verify(self, *, expected_head: str | None = None) -> ChainVerification:
        return verify_chain(self._records, expected_head=expected_head)
