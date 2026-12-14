"""The verifier: every claim of a draft checked by code against what its citations name (C5).

A citation of a document must name a document of the corpus, in a version that was known at the run
time, and a section of that version that holds the claim's value as written: the value must appear
whole, so a version that differs by one digit, or that is the start of a longer one, is not found. A
citation of the typed state must name a field the graph filled by code and agree with its value. Three
fields state a conclusion rather than copy a value, and each has its own rule: a plan says no fixed
version only when the state holds none, a warning says actively exploited only when it cites a KEV
listing or exploit code known by then, and the member states are not known unless a source names
them.

A real citation can still be misused, so the check binds three things, not one. The cited section
must play the role the field asserts: a fixed version is read from the fixed in role on the matched
package line of the affected section, never from an introduced version or another package, and a KEV
fact is read from its own line of the entry. The sentence a person reads must state the verified
value and name no other version, date or CVE than the typed facts hold. The fields of the draft
itself must match its verified claims and the typed facts, steps and evidence included.

A citation that fails is removed, and a claim left with no citation is removed. The draft that goes on
is the verified one, and its sha256 is the hash an approval must name (C7). A draft is blocked when
what it states in its fields is not what its verified claims hold: a plan whose fixed version or
component no verified claim gives, a warning that says actively exploited without a verified claim of
it, or a draft with no verified claim at all. A blocked draft never reaches a person.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Protocol

import polars as pl
from unscheduled_core.hashing import canonical_json, sha256_text

from unscheduled_agent.schemas import STATE, Citation, Claim, Draft, EarlyWarning, Facts, PatchPlan

ACTIVELY = "actively exploited"
NO_EVIDENCE = "no evidence of exploitation"
NOT_KNOWN = "not known"

# The sections that can hold each field, by role. An absence (no fixed version, member states not
# known) and a customer fact (the installed version) cannot be held by a document at all.
STATE_SECTIONS: dict[str, frozenset[str]] = {
    "product": frozenset({"product"}),
    "component": frozenset({"component"}),
    "installed_version": frozenset({"installed_version"}),
    "fixed_version": frozenset({"fixed_versions"}),
    "no_fixed_version": frozenset({"fixed_versions"}),
    "vulnerability": frozenset({"cve_id", "description"}),
    "exploitation": frozenset({"exploits", "kev"}),
    "exploitation_evidence": frozenset({"exploits", "kev"}),
    "member_states": frozenset({"member_states"}),
    "action": frozenset({"fixed_versions"}),
}
DOCUMENT_SECTIONS: dict[str, frozenset[str]] = {
    "product": frozenset({"entry", "summary", "details", "description"}),
    "component": frozenset({"affected", "summary", "details", "description"}),
    "installed_version": frozenset(),
    "fixed_version": frozenset({"affected"}),
    "no_fixed_version": frozenset(),
    "vulnerability": frozenset({"entry", "summary", "details", "description"}),
    "exploitation": frozenset({"entry"}),
    "exploitation_evidence": frozenset({"entry"}),
    "member_states": frozenset(),
    "action": frozenset({"affected"}),
}
# Tokens a sentence can assert by naming them: a CVE, a date, or a dotted version.
_TOKENS = re.compile(
    r"CVE-\d{4}-\d{4,}|\d{4}-\d{2}-\d{2}|\d+(?:\.\d+)+(?:[-+][0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?"
)


@dataclass(frozen=True)
class DocVersion:
    doc_id: str
    version: str
    known_from: datetime
    known_to: datetime | None
    withdrawn: datetime | None
    sections: dict[str, str]


class Documents(Protocol):
    def versions(self, doc_id: str) -> Sequence[DocVersion]: ...


class FrameDocuments:
    """The documents of the corpus (documents.parquet) by id, every version of each."""

    def __init__(self, frame: pl.DataFrame) -> None:
        self.by_id: dict[str, list[DocVersion]] = {}
        for r in frame.sort(["doc_id", "known_from", "version"]).iter_rows(named=True):
            self.by_id.setdefault(r["doc_id"], []).append(
                DocVersion(
                    r["doc_id"],
                    r["version"],
                    r["known_from"],
                    r["known_to"],
                    r["withdrawn"],
                    dict(json.loads(r["sections_json"])),
                )
            )

    def versions(self, doc_id: str) -> Sequence[DocVersion]:
        return self.by_id.get(doc_id, [])


@dataclass(frozen=True)
class Failure:
    field: str
    source: str
    section: str
    # missing_source, unknown_at_run_time, no_such_section, not_in_source, state_mismatch,
    # field_mismatch (the section does not play the role the field asserts), text_mismatch
    reason: str


@dataclass
class Result:
    claims_drafted: int
    claims_verified: int
    claims_removed: int
    citations_checked: int
    citations_failed: int
    failures: list[Failure]
    blocked: bool
    reasons: list[str]
    draft: Draft
    sha256: str

    def summary(self) -> dict[str, Any]:
        out = asdict(self)
        out["draft"] = self.draft.model_dump(mode="json")
        return out


def holds(text: str, value: str) -> bool:
    """The value appears whole in the text: not inside a longer word or version."""
    if not value.strip():
        return False
    pattern = r"(?<![0-9A-Za-z])" + re.escape(value) + r"(?![0-9A-Za-z]|\.[0-9A-Za-z])"
    return re.search(pattern, text) is not None


def draft_sha256(draft: Draft) -> str:
    return sha256_text(canonical_json(draft.model_dump(mode="json")))


def _known_tokens(facts: Facts) -> set[str]:
    """Every CVE, date and version a sentence may name: the ones the typed facts hold."""
    known = {facts.cve_id, facts.as_of.date().isoformat()}
    if facts.installed_version:
        known.add(facts.installed_version)
    known.update(f.version for f in facts.fixed_versions)
    if facts.kev:
        known.add(facts.kev.listed_at.date().isoformat())
        if facts.kev.date_added:
            known.add(facts.kev.date_added.isoformat())
    known.update(s.first_seen.date().isoformat() for s in facts.exploits)
    return known


def _foreign_tokens(text: str, facts: Facts, value: str | None = None) -> list[str]:
    known = _known_tokens(facts)
    if value:
        known.add(value)
    return sorted({t for t in _TOKENS.findall(text) if t not in known and not (value and t in value)})


def _text_holds(claim: Claim, facts: Facts) -> bool:
    """The sentence a person reads states the verified value and names nothing foreign.

    Three fields state a conclusion, so their sentence states the conclusion in words instead of
    copying the value: no fixed version, member states not known, and no evidence of exploitation.
    """
    if _foreign_tokens(claim.text, facts, claim.value):
        return False
    lowered = claim.text.lower()
    if claim.field == "no_fixed_version":
        return any(p in lowered for p in ("no source", "no fixed version", "none is known", "not known"))
    if claim.field == "member_states" and claim.value == NOT_KNOWN:
        return NOT_KNOWN in lowered or "no source names" in lowered
    if claim.field == "exploitation" and claim.value == NO_EVIDENCE:
        return NO_EVIDENCE in lowered or "not known to be exploited" in lowered
    return holds(claim.text, claim.value)


def _state_values(facts: Facts) -> dict[str, Callable[[], list[str]]]:
    return {
        "cve_id": lambda: [facts.cve_id],
        "product": lambda: [facts.product] if facts.product else [],
        "component": lambda: [facts.component] if facts.component else [],
        "installed_version": lambda: [facts.installed_version] if facts.installed_version else [],
        "ecosystem": lambda: [facts.ecosystem] if facts.ecosystem else [],
        "fixed_versions": lambda: [f.version for f in facts.fixed_versions],
        "exploits": lambda: [s.first_seen.date().isoformat() for s in facts.exploits],
        "kev": lambda: [facts.kev.listed_at.date().isoformat()] if facts.kev else [],
        "description": lambda: [facts.description] if facts.description else [],
    }


def _version_at(
    versions: Sequence[DocVersion], cited: str | None, at: datetime
) -> tuple[DocVersion | None, str]:
    if cited is not None:
        found = next((v for v in versions if v.version == cited), None)
        if found is None:
            return None, "missing_source"
        return (found, "") if found.known_from <= at else (None, "unknown_at_run_time")
    known = [v for v in versions if v.known_from <= at]
    return (known[-1], "") if known else (None, "unknown_at_run_time")


def _role_holds(claim: Claim, section: str, text: str, facts: Facts) -> bool:
    """The value appears in the role the field asserts, not merely somewhere in the section."""
    lines = text.split("\n")
    if claim.field in ("fixed_version", "action"):
        # The affected section, one line a package: ecosystem/name, then from A fixed in B.
        # The value must be a B on the matched package line, never an A or another package fix.
        if facts.component:
            lines = [
                line
                for line in lines
                if line.startswith(f"{facts.component}: ") or f"/{facts.component}: " in line
            ]
        return any(holds(line, f"fixed in {claim.value}") for line in lines)
    if claim.field == "component" and section == "affected":
        return any(holds(line.split(": ", 1)[0], claim.value) for line in lines)
    if section == "entry":
        # A KEV entry: the name, then Product, Added to KEV on, and ransomware lines.
        if claim.field == "product":
            return any(line.startswith("Product:") and holds(line, claim.value) for line in lines)
        if claim.field == "vulnerability":
            return bool(lines) and holds(lines[0], claim.value)
        if claim.field == "exploitation_evidence":
            return any(holds(line, f"Added to KEV on {claim.value}") for line in lines)
    return holds(text, claim.value)


def _check_citation(claim: Claim, citation: Citation, facts: Facts, documents: Documents) -> str | None:
    """None when the citation holds the claim, else the reason it does not."""
    at = facts.as_of
    if citation.source == STATE:
        section = citation.section
        if section not in _state_values(facts) and section != "member_states":
            return "no_such_section"
        if section not in STATE_SECTIONS[claim.field]:
            return "field_mismatch"
        if claim.field == "no_fixed_version":
            return (
                None
                if section == "fixed_versions" and not facts.fixed_versions and claim.value == "none"
                else "state_mismatch"
            )
        if claim.field == "member_states":
            return None if section == "member_states" and claim.value == NOT_KNOWN else "state_mismatch"
        if claim.field == "exploitation":
            exploited = bool(facts.kev or facts.exploits)
            if claim.value == ACTIVELY:
                return None if section in ("exploits", "kev") and exploited else "state_mismatch"
            return None if claim.value == NO_EVIDENCE and not exploited else "state_mismatch"
        values = _state_values(facts).get(section)
        if values is None:
            return "no_such_section"
        if section == "description":
            return None if any(holds(v, claim.value) for v in values()) else "state_mismatch"
        return None if claim.value in values() else "state_mismatch"
    versions = documents.versions(citation.source)
    if not versions:
        return "missing_source"
    version, reason = _version_at(versions, citation.version, at)
    if version is None:
        return reason
    if version.withdrawn is not None and version.withdrawn <= at:
        return "unknown_at_run_time"
    text = version.sections.get(citation.section)
    if text is None:
        return "no_such_section"
    if citation.section not in DOCUMENT_SECTIONS[claim.field]:
        return "field_mismatch"
    if claim.field == "exploitation":
        listed = citation.source.startswith("kev:") and citation.source.removeprefix("kev:") == facts.cve_id
        return None if claim.value == ACTIVELY and listed else "not_in_source"
    return None if _role_holds(claim, citation.section, text, facts) else "not_in_source"


def _check(claim: Claim, citation: Citation, facts: Facts, documents: Documents) -> str | None:
    reason = _check_citation(claim, citation, facts, documents)
    if reason is not None:
        return reason
    return None if _text_holds(claim, facts) else "text_mismatch"


def _blocked(draft: Draft, verified: Sequence[Claim], facts: Facts) -> list[str]:
    by_field: dict[str, set[str]] = {}
    for c in verified:
        by_field.setdefault(c.field, set()).add(c.value)
    reasons: list[str] = []
    if not verified:
        reasons.append("no claim of the draft could be verified")
    if draft.cve_id != facts.cve_id:
        reasons.append(f"the draft is for {draft.cve_id}, not {facts.cve_id}")
    if isinstance(draft, PatchPlan):
        if draft.fixed_version is not None and draft.fixed_version not in by_field.get(
            "fixed_version", set()
        ):
            reasons.append(f"no verified claim gives the fixed version {draft.fixed_version}")
        if draft.fixed_version is None and "none" not in by_field.get("no_fixed_version", set()):
            reasons.append("the plan gives no fixed version and no verified claim says none is known")
        if draft.component is not None and draft.component not in by_field.get("component", set()):
            reasons.append(f"no verified claim names the component {draft.component}")
        if draft.installed_version is not None and draft.installed_version not in by_field.get(
            "installed_version", set()
        ):
            reasons.append(f"no verified claim gives the installed version {draft.installed_version}")
        for step in draft.steps:
            foreign = _foreign_tokens(step, facts)
            if foreign:
                reasons.append(f"a step names {foreign[0]}, which no typed fact holds")
    if isinstance(draft, EarlyWarning):
        if draft.actively_exploited and ACTIVELY not in by_field.get("exploitation", set()):
            reasons.append("the warning says actively exploited and no verified claim shows it")
        if not draft.actively_exploited and ACTIVELY in by_field.get("exploitation", set()):
            reasons.append("the warning says not actively exploited and a verified claim shows it is")
        if draft.member_states not in by_field.get("member_states", set()):
            reasons.append("no verified claim gives the member states")
        products = by_field.get("product", set())
        composite = (
            " ".join(p for p in (facts.kev.vendor_project, facts.kev.product) if p) if facts.kev else ""
        )
        if draft.product is not None and draft.product not in products and draft.product != composite:
            reasons.append(f"no verified claim names the product {draft.product}")
        names = by_field.get("vulnerability", set())
        stated = {facts.cve_id, *(f"{facts.cve_id}, {name}" for name in names), *names}
        if draft.vulnerability not in stated:
            reasons.append("no verified claim gives the vulnerability the warning states")
        foreign = _foreign_tokens(draft.evidence, facts)
        if foreign:
            reasons.append(f"the evidence names {foreign[0]}, which no typed fact holds")
    return reasons


def check(draft: Draft, facts: Facts, documents: Documents) -> Result:
    failures: list[Failure] = []
    verified: list[Claim] = []
    checked = 0
    for claim in draft.claims:
        kept: list[Citation] = []
        for citation in claim.citations:
            checked += 1
            reason = _check(claim, citation, facts, documents)
            if reason is None:
                kept.append(citation)
            else:
                failures.append(Failure(claim.field, citation.source, citation.section, reason))
        if kept:
            verified.append(claim.model_copy(update={"citations": kept}))
    clean = draft.model_copy(update={"claims": verified})
    reasons = _blocked(draft, verified, facts)
    return Result(
        claims_drafted=len(draft.claims),
        claims_verified=len(verified),
        claims_removed=len(draft.claims) - len(verified),
        citations_checked=checked,
        citations_failed=len(failures),
        failures=failures,
        blocked=bool(reasons),
        reasons=reasons,
        draft=clean,
        sha256=draft_sha256(clean),
    )


@dataclass
class Tally:
    """C5 over many drafts: the counts results/agent/c5.json reports."""

    drafts: int = 0
    claims_drafted: int = 0
    claims_verified: int = 0
    claims_removed: int = 0
    drafts_blocked: int = 0
    citations_failed: int = 0
    unverified_in_approval_drafts: int = 0
    reasons: dict[str, int] = field(default_factory=dict)

    def add(self, result: Result, reached_approval: bool, recheck: Result | None = None) -> None:
        self.drafts += 1
        self.claims_drafted += result.claims_drafted
        self.claims_verified += result.claims_verified
        self.claims_removed += result.claims_removed
        self.drafts_blocked += int(result.blocked)
        self.citations_failed += result.citations_failed
        for f in result.failures:
            self.reasons[f.reason] = self.reasons.get(f.reason, 0) + 1
        if reached_approval and recheck is not None:
            self.unverified_in_approval_drafts += recheck.citations_failed


def tally(results: Iterable[tuple[Result, bool, Result | None]]) -> Tally:
    out = Tally()
    for result, reached, recheck in results:
        out.add(result, reached, recheck)
    return out
