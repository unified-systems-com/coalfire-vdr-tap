"""The method applied to rows of the grid: one computation the action and every Search share
(`req-coalfire-vdr-eval`, `req-coalfire-vdr-search`).

`rate_rows` takes rows of the base (`open_exposure_rows` or `reach_rows`) and a run configuration's settings, reads
the vulnerability facts, the stamps and the two tables once, and returns one `Rated` per row: the record of `rate`,
the stamps that decided it and the records the level was computed from. It writes nothing.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from tap_plugin.compliance_core.models.compliance_vulnerability import ComplianceVulnerability

from tap_grid.gryphon import read_scope

from .cvss import SUPPORTED_VERSIONS, Score, Unscorable, base_score, declared_version, environmental_score
from .fallback import Fallback, FallbackSettingError, fallbacks, sources_of
from .models.calibration_cell import SEVERITY_BANDS, CalibrationCell
from .models.effect_level import EffectLevel
from .rating import CRITICALITIES, EFFECTS, Rating, RatingError, rate
from .resolution import Resolved, StampIndex, load_stamps, resolve, row_programs


@dataclass(frozen=True)
class Tables:
    """The two tables as the grid holds them, with the id of each row so a result can cite the ones it read."""

    calibration: dict[tuple[str, str], str]
    cell_ids: dict[tuple[str, str], str]
    effect_levels: dict[str, dict[str, str]]
    effect_ids: dict[str, str]


@dataclass(frozen=True)
class Rated:
    """One row, rated: the record, the deciding stamps and what the level was computed from."""

    row: Mapping[str, Any]
    rating: Rating
    resolved: Resolved
    vulnerability: Any | None
    cell_id: str | None
    effect_id: str | None
    #: The CVSS 3.x rating used in place of the vulnerability's own vector, when one was (`req-coalfire-vdr-cvss-fallback`).
    cvss_fallback: Fallback | None = None

    @property
    def cited(self) -> tuple[str, ...]:
        """The ids of the records the level was computed from, each once: the deciding stamps, the vulnerability,
        and, for a rated row, the calibration cell and the effect row (`req-coalfire-vdr-eval-3`)."""
        ids = [d.stamp_id for d in (self.resolved.criticality, self.resolved.environmental_metrics) if d is not None]
        if self.resolved.agency_scope is not None and self.rating.effect is not None:
            # The scope picks a level only when there is an effect to pick it for.
            ids.append(self.resolved.agency_scope.stamp_id)
        if self.vulnerability is not None:
            ids.append(str(self.vulnerability.entity_id))
        if self.cvss_fallback is not None:
            ids.append(self.cvss_fallback.rating_id)  # the rating the score was computed from
        ids.extend(i for i in (self.cell_id, self.effect_id) if i is not None)
        return tuple(sorted(set(ids)))


def load_tables(*, db_alias: str = "default") -> Tables:
    """Read the calibration cells and the effect rows from the grid, and refuse an incomplete table by naming what
    is missing (`req-coalfire-vdr-calibration-3`)."""
    scope = read_scope.DEFAULT_SCOPE
    calibration: dict[tuple[str, str], str] = {}
    cell_ids: dict[tuple[str, str], str] = {}
    for cell in read_scope.node_relation(scope, CalibrationCell, db_alias=db_alias):
        key = (cell.criticality, cell.severity_band)
        calibration[key] = cell.effect
        cell_ids[key] = str(cell.entity_id)
    effect_levels: dict[str, dict[str, str]] = {}
    effect_ids: dict[str, str] = {}
    for row in read_scope.node_relation(scope, EffectLevel, db_alias=db_alias):
        effect_levels[row.effect] = {"one": row.level_one_agency, "more_than_one": row.level_more_than_one}
        effect_ids[row.effect] = str(row.entity_id)
    # Both tables are checked whole, before anything is rated: a missing row fails the run and is named, whether or
    # not an exposure on the grid today would have needed it (`req-coalfire-vdr-calibration-3`).
    absent = [
        f"the calibration cell for criticality {criticality}, band {band}"
        for criticality in CRITICALITIES
        for band in SEVERITY_BANDS
        if (criticality, band) not in calibration
    ]
    absent += [f"the effect level row for effect {effect}" for effect in EFFECTS if effect not in effect_levels]
    if absent:
        raise RatingError(f"the tables on the grid are incomplete: {'; '.join(absent)} is missing")
    return Tables(calibration=calibration, cell_ids=cell_ids, effect_levels=effect_levels, effect_ids=effect_ids)


def _vulnerabilities(vuln_ids: set[str], *, db_alias: str) -> dict[str, Any]:
    if not vuln_ids:
        return {}
    return {
        str(row.entity_id): row
        for row in read_scope.node_relation(
            read_scope.DEFAULT_SCOPE, ComplianceVulnerability, db_alias=db_alias
        ).filter(entity_id__in=sorted(vuln_ids))
    }


def rate_row(
    row: Mapping[str, Any],
    vulnerability: Any | None,
    index: StampIndex,
    tables: Tables,
    settings: Mapping[str, object],
    fallback: Fallback | None = None,
) -> Rated:
    """Rate one row from what was already read. Raises `RatingError` for a setting or a table the rating cannot use.

    ``fallback`` is the CVSS 3.x rating that stands in for the vulnerability's own vector when that is another version.
    """
    vector = getattr(vulnerability, "cvss_vector", None)
    version = getattr(vulnerability, "cvss_version", None)
    if fallback is not None:
        vector, version = fallback.vector, fallback.version
    resolved = resolve(row, index, vector=vector, version=version)

    score: Score | None = None
    unscorable: str | None = None
    metrics = resolved.environmental_metrics
    try:
        if metrics is not None:
            score = environmental_score(vector, version, metrics.stamp.metrics)
        else:
            # No fragment: the Base score is shown and never rates (`req-coalfire-vdr-rating-4`).
            score = Score(
                version=str(version or ""),
                base_score=base_score(vector, version),
                environmental_score=0.0,
                environmental_vector="",
                band="",
            )
    except Unscorable as exc:
        unscorable = exc.reason

    criticality = resolved.criticality.stamp.level if resolved.criticality is not None else None
    agency_scope = resolved.agency_scope.stamp.scope if resolved.agency_scope is not None else None
    rating = rate(
        criticality=criticality,
        score=score,
        has_environmental_metrics=metrics is not None,
        unscorable_reason=unscorable,
        agency_scope=agency_scope,
        calibration=tables.calibration,
        effect_levels=tables.effect_levels,
        settings=settings,
    )
    rated = rating.effect is not None and rating.criticality is not None and rating.band is not None
    return Rated(
        row=row,
        rating=rating,
        resolved=resolved,
        vulnerability=vulnerability,
        cell_id=tables.cell_ids.get((rating.criticality, rating.band)) if rated else None,  # type: ignore[arg-type]
        effect_id=tables.effect_ids.get(rating.effect) if rated else None,  # type: ignore[arg-type]
        cvss_fallback=fallback,
    )


def rate_rows(
    rows: Sequence[Mapping[str, Any]], settings: Mapping[str, object], *, db_alias: str = "default"
) -> list[Rated]:
    """Rate every row, in order, reading the grid once. An empty table or a bad setting raises `RatingError`."""
    tables = load_tables(db_alias=db_alias)
    try:
        sources = sources_of(settings)  # checked on every call, like the other settings
    except FallbackSettingError as exc:
        raise RatingError(str(exc)) from exc
    if not rows:
        # The settings are still checked, so a configuration that cannot rate fails on an empty grid too.
        rate(
            criticality=None, score=None, has_environmental_metrics=False, unscorable_reason=None, agency_scope=None,
            calibration=tables.calibration, effect_levels=tables.effect_levels, settings=settings,
        )  # fmt: skip
        return []
    vulnerabilities = _vulnerabilities({str(r["vuln_id"]) for r in rows if r.get("vuln_id")}, db_alias=db_alias)
    programs = {p for r in rows for p in row_programs(r)}
    hosts = {str(r["host_id"]) for r in rows if r.get("host_id")}
    index = load_stamps(programs, hosts, db_alias=db_alias)
    # Q209a: a vulnerability whose own vector is another CVSS version may be scored from a configured 3.x rating.
    other_version = [
        v
        for v, row in vulnerabilities.items()
        if declared_version(row.cvss_vector, row.cvss_version) not in (None, *SUPPORTED_VERSIONS)
    ]
    stand_in = fallbacks(vulnerabilities, other_version, sources, db_alias=db_alias)
    return [
        rate_row(
            r,
            vulnerabilities.get(str(r["vuln_id"])) if r.get("vuln_id") else None,
            index,
            tables,
            settings,
            stand_in.get(str(r["vuln_id"])) if r.get("vuln_id") else None,
        )
        for r in rows
    ]


__all__ = ["Rated", "RatingError", "Tables", "load_tables", "rate_row", "rate_rows"]
