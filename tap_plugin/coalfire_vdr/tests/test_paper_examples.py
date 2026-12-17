"""The whitepaper's four worked examples (`req-coalfire-vdr-examples`). Pure: no database.

The paper prints bands and scores and no CVSS vector, so each vector here is this plugin's choice of inputs that give
the paper's numbers. Each example runs with its own settings, as the owner ruled on 2026-12-11.
"""

from __future__ import annotations

from typing import Any

from tap_plugin.coalfire_vdr.cvss import environmental_score
from tap_plugin.coalfire_vdr.rating import rate
from tap_plugin.coalfire_vdr.tests.paper_tables import CALIBRATION, EFFECT_LEVELS

NETWORK_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # Base 9.8
REFLECTED_XSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"  # Base 6.1

#: Settings that would give the wrong answer if a rated example leaned on them.
UNUSED = {"default_n_rating": "N5", "unstated_agency_scope": "more_than_one", "cvss_fallback_sources": []}


def _rate(criticality: str | None, vector: str, fragment: str | None, scope: str | None, settings: dict[str, Any]) -> Any:
    score = environmental_score(vector, "3.1", fragment if fragment is not None else "CR:M")
    return rate(
        criticality=criticality,
        score=score,
        has_environmental_metrics=fragment is not None,
        unscorable_reason=None,
        agency_scope=scope,
        calibration=CALIBRATION,
        effect_levels=EFFECT_LEVELS,
        settings=settings,
    )


def test_example_a_high_criticality_high_band_several_agencies() -> None:
    # req-coalfire-vdr-examples-1
    result = _rate("high", NETWORK_CRITICAL, "CR:L/IR:L/AR:L", "more_than_one", UNUSED)
    assert result.environmental_score == 8.0
    assert result.band == "high"
    assert result.effect == "disruptive"
    assert result.pain == "N4"
    assert result.missing == ()


def test_example_b_an_unclassified_asset_gets_the_configured_level() -> None:
    # req-coalfire-vdr-examples-2: with the paper's default configured, the paper's N3.
    paper = {"default_n_rating": "N3", "unstated_agency_scope": "one", "cvss_fallback_sources": []}
    result = _rate(None, NETWORK_CRITICAL, "CR:L/IR:L/AR:L", None, paper)
    assert result.pain == "N3"
    assert result.missing == ("criticality",)
    assert result.effect is None
    assert result.defaults_used == ("default_n_rating",)
    # The same asset under a multi-tenant configuration gets that configuration's level.
    assert _rate(None, NETWORK_CRITICAL, "CR:L/IR:L/AR:L", None, {**paper, "default_n_rating": "N4"}).pain == "N4"


def test_example_c_low_criticality_and_a_score_brought_down_to_the_low_band() -> None:
    # req-coalfire-vdr-examples-3: 9.8, then 8.0, then 2.7.
    assert environmental_score(NETWORK_CRITICAL, "3.1", "CR:M").base_score == 9.8
    assert environmental_score(NETWORK_CRITICAL, "3.1", "CR:L/IR:L/AR:L").environmental_score == 8.0
    result = _rate("low", NETWORK_CRITICAL, "CR:L/IR:L/AR:L/MAV:L/MPR:H/MC:L/MI:L/MA:L", "one", UNUSED)
    assert result.environmental_score == 2.7
    assert result.band == "low"
    assert result.effect == "minimal"
    assert result.pain == "N1"


def test_example_d_moderate_then_reclassified_high_with_several_agencies() -> None:
    # req-coalfire-vdr-examples-4
    first = _rate("moderate", REFLECTED_XSS, "CR:M/IR:M", "one", UNUSED)
    assert first.band == "medium"
    assert first.effect == "narrow"
    assert first.pain == "N2"
    second = _rate("high", REFLECTED_XSS, "CR:M/IR:M", "more_than_one", UNUSED)
    assert second.band == "medium"
    assert second.effect == "disruptive"
    assert second.pain == "N4"
