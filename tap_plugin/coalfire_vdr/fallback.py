"""The CVSS 3.x fallback (`req-coalfire-vdr-cvss-fallback`; George, Q209a, 2026-12-17).

The method scores a CVSS 3.0 or 3.1 vector only. When a vulnerability's own vector is another version (CVSS 4.0 or 2.0,
`unsupported_version`), the run configuration's `cvss_fallback_sources` names, in order, the rating issuers whose own
CVSS 3.x rating of the same CVE may stand in for it. The first listed source with a current 3.x rating of the CVE is
used, 3.1 before 3.0 within a source. Nothing is inferred: the list is required, may be empty, and has no default, and
no other plugin's configuration ranks it (atc2's call under "explicit over silent", Q85c).

A source is named the way the rating node's `source_key` names its issuer's container (compliance_core
`compliance_vulnerability_rating`, written by vuln_mosaic): `CSAF:<namespace>` matches `csaf:<namespace>:<CVE>`, and
`CNA:<orgId>` matches `cna:<orgId>:<CVE>` (with any `#<scale>`). Any other entry is refused. Reads go through
`read_scope` with the caller's `db_alias`; nothing here writes.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from tap_grid.gryphon import read_scope

from .cvss import declared_version

CVSS_FALLBACK_SOURCES = "cvss_fallback_sources"
#: Why a fallback rating was used: the vulnerability's own vector is not CVSS 3.0 or 3.1.
OWN_VECTOR_NOT_3X = "own_vector_not_3x"
RATES_EDGE = "RATES_COMPLIANCE_VULNERABILITY__compliance_core"
CURRENT = "current"
#: Within one source, the version preferred first.
VERSION_ORDER = ("3.1", "3.0")
SOURCE_PATTERN = r"^(CSAF|CNA):\S+$"
_SOURCE = re.compile(SOURCE_PATTERN)


class FallbackSettingError(ValueError):
    """`cvss_fallback_sources` is missing or is not a list of unique, well-formed sources."""


@dataclass(frozen=True)
class Fallback:
    """The rating used in place of the vulnerability's own vector, and why."""

    rating_id: str
    source_key: str
    issuer: str
    version: str
    vector: str
    source: str  # the configured entry that matched
    reason: str = OWN_VECTOR_NOT_3X

    def as_dict(self) -> dict[str, str]:
        return {
            "rating_id": self.rating_id,
            "source_key": self.source_key,
            "issuer": self.issuer,
            "version": self.version,
            "vector": self.vector,
            "source": self.source,
            "reason": self.reason,
        }


def sources_of(settings: Mapping[str, object]) -> list[str]:
    """The configured sources, in order; refused when missing (it has no default) or malformed."""
    if CVSS_FALLBACK_SOURCES not in settings:
        raise FallbackSettingError(f"the configuration does not state {CVSS_FALLBACK_SOURCES} (it has no default; [] means none)")
    value = settings[CVSS_FALLBACK_SOURCES]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise FallbackSettingError(f"{CVSS_FALLBACK_SOURCES} must be a list of strings")
    bad = [v for v in value if not _SOURCE.match(v)]
    if bad:
        raise FallbackSettingError(f"{CVSS_FALLBACK_SOURCES} names {', '.join(map(repr, bad))}; each must be CSAF:<namespace> or CNA:<orgId>")
    if len(set(value)) != len(value):
        raise FallbackSettingError(f"{CVSS_FALLBACK_SOURCES} names a source twice")
    return list(value)


def _matches(source: str, source_key: str, cve: str) -> bool:
    kind, _, name = source.partition(":")
    if kind == "CSAF":
        return source_key == f"csaf:{name}:{cve}"
    return source_key == f"cna:{name}:{cve}" or source_key.startswith(f"cna:{name}:{cve}#")


def fallbacks(
    vulnerabilities: Mapping[str, Any], wanted: Iterable[str], sources: list[str], *, db_alias: str
) -> dict[str, Fallback]:
    """`{vulnerability id: Fallback}` for each wanted vulnerability a configured source rates in CVSS 3.x."""
    from tap_plugin.compliance_core.models.compliance_vulnerability_rating import (
        ComplianceVulnerabilityRating,
    )

    ids = sorted({str(v) for v in wanted if str(v) in vulnerabilities})
    if not ids or not sources:
        return {}
    scope = read_scope.DEFAULT_SCOPE
    rated: dict[str, set[str]] = defaultdict(set)  # rating -> vulnerabilities
    for rating, vuln in (
        read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type=RATES_EDGE, to_entity_id__in=ids)
        .values_list("from_entity_id", "to_entity_id")
    ):
        rated[str(rating)].add(str(vuln))
    if not rated:
        return {}
    candidates: dict[str, list[tuple[str, str, str, str, str]]] = defaultdict(list)
    for entity, source_key, issuer, version, vector in (
        read_scope.node_relation(scope, ComplianceVulnerabilityRating, db_alias=db_alias)
        .filter(entity_id__in=sorted(rated), state=CURRENT, cvss_version__in=list(VERSION_ORDER))
        .values_list("entity_id", "source_key", "issuer", "cvss_version", "cvss_vector")
    ):
        if not vector or not str(vector).strip():
            continue
        if declared_version(str(vector), version) != version:
            continue  # the vector declares another version than the rating states: never scored under the wrong one
        for vuln in rated[str(entity)]:
            candidates[vuln].append((str(entity), source_key or "", issuer or "", version, str(vector).strip()))
    out: dict[str, Fallback] = {}
    for vuln in ids:
        cve = str(getattr(vulnerabilities[vuln], "vuln_id", "") or "")
        for source in sources:
            found = sorted(
                (c for c in candidates.get(vuln, ()) if _matches(source, c[1], cve)),
                key=lambda c: (VERSION_ORDER.index(c[3]), c[1], c[0]),
            )
            if found:
                rating_id, source_key, issuer, version, vector = found[0]
                out[vuln] = Fallback(rating_id, source_key, issuer, version, vector, source)
                break
    return out
