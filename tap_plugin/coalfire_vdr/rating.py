"""The Coalfire rating: criticality and Environmental score to a customer effect, effect and agency scope to an
N-level (`req-coalfire-vdr-rating`).

Pure: nothing here imports Django or the grid. The two tables and the two settings are arguments, so the action and
every Search give one answer for the same inputs, and no N-level, effect or table cell is a constant in this module.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from tap_plugin.coalfire_vdr.cvss import Score

CRITICALITIES = ("low", "moderate", "high")
SCOPES = ("one", "more_than_one")
EFFECTS = ("minimal", "narrow", "disruptive", "debilitating")
LEVELS = ("N1", "N2", "N3", "N4", "N5")

#: The names an evaluation may put in `method_defaults`: the two settings a result can rest on.
DEFAULT_N_RATING = "default_n_rating"
UNSTATED_AGENCY_SCOPE = "unstated_agency_scope"

#: The inputs a rating can lack.
MISSING_CRITICALITY = "criticality"
MISSING_ENVIRONMENTAL_METRICS = "environmental_metrics"
MISSING_CVSS_VECTOR = "cvss_vector"


class RatingError(ValueError):
    """The rating cannot be made: a setting is absent or wrong, or a table lacks the cell it needs."""


@dataclass(frozen=True)
class Rating:
    """One rated exposure, with every intermediate a row shows."""

    pain: str
    effect: str | None
    criticality: str | None
    base_score: float | None
    environmental_score: float | None
    environmental_vector: str | None
    band: str | None
    scope: str | None
    scope_unstated: bool
    missing: tuple[str, ...]
    unscorable_reason: str | None
    defaults_used: tuple[str, ...] = field(default=())


def _setting(settings: Mapping[str, object], name: str, allowed: tuple[str, ...]) -> str:
    if name not in settings:
        raise RatingError(f"the run configuration does not declare {name}")
    value = settings[name]
    if value not in allowed:
        raise RatingError(f"{name} is {value!r}; it must be one of {', '.join(allowed)}")
    return str(value)


def rate(
    *,
    criticality: str | None,
    score: Score | None,
    has_environmental_metrics: bool,
    unscorable_reason: str | None,
    agency_scope: str | None,
    calibration: Mapping[tuple[str, str], str],
    effect_levels: Mapping[str, Mapping[str, str]],
    settings: Mapping[str, object],
) -> Rating:
    """Rate one exposure.

    ``criticality`` and ``agency_scope`` are the resolved stamps' values, or ``None`` when no stamp decides.
    ``score`` is the Environmental score, or ``None`` when it was not computed: ``has_environmental_metrics`` False
    says no stamp supplied a fragment, and ``unscorable_reason`` says the vector could not be scored. ``calibration``
    maps (criticality, band) to an effect; ``effect_levels`` maps an effect to its level for each scope. Both
    settings are read and validated on every call, whether or not this exposure needs them, so a configuration that
    lacks one fails at the first exposure and not at the first unclassified one.
    """
    default_level = _setting(settings, DEFAULT_N_RATING, LEVELS)
    unstated_scope = _setting(settings, UNSTATED_AGENCY_SCOPE, SCOPES)
    if criticality is not None and criticality not in CRITICALITIES:
        raise RatingError(f"criticality {criticality!r} is not one of {', '.join(CRITICALITIES)}")
    if agency_scope is not None and agency_scope not in SCOPES:
        raise RatingError(f"agency scope {agency_scope!r} is not one of {', '.join(SCOPES)}")

    missing: list[str] = []
    if criticality is None:
        missing.append(MISSING_CRITICALITY)
    if not has_environmental_metrics:
        missing.append(MISSING_ENVIRONMENTAL_METRICS)
    if unscorable_reason is not None:
        missing.append(MISSING_CVSS_VECTOR)
    if not missing and score is None:
        raise RatingError("no Environmental score was given, and nothing says why")

    scope_unstated = agency_scope is None
    scope = unstated_scope if scope_unstated else agency_scope

    scored = score is not None and has_environmental_metrics and unscorable_reason is None
    if missing:
        # The Base score may be shown; it never picks an effect (the paper's first pitfall).
        return Rating(
            pain=default_level,
            effect=None,
            criticality=criticality,
            base_score=score.base_score if score is not None else None,
            # An Environmental score that was computed is shown even when the criticality is missing.
            environmental_score=score.environmental_score if scored else None,
            environmental_vector=score.environmental_vector if scored else None,
            band=score.band if scored else None,
            scope=scope,
            scope_unstated=scope_unstated,
            missing=tuple(missing),
            unscorable_reason=unscorable_reason,
            defaults_used=(DEFAULT_N_RATING,),
        )

    if score is None or criticality is None:  # unreachable: both are in `missing` when absent
        raise RatingError("a rating with nothing missing needs a criticality and a score")
    cell = (criticality, score.band)
    if cell not in calibration:
        raise RatingError(f"the calibration table has no cell for criticality {criticality}, band {score.band}")
    effect = calibration[cell]
    if effect not in effect_levels or scope not in effect_levels[effect]:
        raise RatingError(f"the effect level table has no level for effect {effect}, scope {scope}")
    pain = effect_levels[effect][scope]
    if pain not in LEVELS:
        raise RatingError(f"the effect level table gives {pain!r} for effect {effect}, scope {scope}")
    return Rating(
        pain=pain,
        effect=effect,
        criticality=criticality,
        base_score=score.base_score,
        environmental_score=score.environmental_score,
        environmental_vector=score.environmental_vector,
        band=score.band,
        scope=scope,
        scope_unstated=scope_unstated,
        missing=(),
        unscorable_reason=None,
        defaults_used=(UNSTATED_AGENCY_SCOPE,) if scope_unstated else (),
    )
