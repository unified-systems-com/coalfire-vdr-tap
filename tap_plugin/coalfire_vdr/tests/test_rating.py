"""The rating (`req-coalfire-vdr-rating`). Pure: no database."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest

from tap_plugin.coalfire_vdr import rating
from tap_plugin.coalfire_vdr.cvss import Score, environmental_score
from tap_plugin.coalfire_vdr.rating import LEVELS, RatingError, rate
from tap_plugin.coalfire_vdr.tests.paper_tables import CALIBRATION, EFFECT_LEVELS

SETTINGS = {"default_n_rating": "N4", "unstated_agency_scope": "more_than_one", "cvss_fallback_sources": []}
SHELLSHOCK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _score(band: str) -> Score:
    value = {"low": 2.0, "medium": 5.0, "high": 8.0, "critical": 9.5}[band]
    return Score(version="3.1", base_score=9.8, environmental_score=value, environmental_vector="v", band=band)


def _rate(**overrides: Any) -> Any:
    arguments: dict[str, Any] = {
        "criticality": "high",
        "score": _score("high"),
        "has_environmental_metrics": True,
        "unscorable_reason": None,
        "agency_scope": "one",
        "calibration": CALIBRATION,
        "effect_levels": EFFECT_LEVELS,
        "settings": SETTINGS,
    }
    arguments.update(overrides)
    return rate(**arguments)


@pytest.mark.parametrize("criticality", ["low", "moderate", "high"])
@pytest.mark.parametrize("band", ["low", "medium", "high", "critical"])
@pytest.mark.parametrize("scope", ["one", "more_than_one"])
def test_every_combination_reads_the_two_tables(criticality: str, band: str, scope: str) -> None:
    # req-coalfire-vdr-rating-1: the twenty-four combinations.
    result = _rate(criticality=criticality, score=_score(band), agency_scope=scope)
    effect = CALIBRATION[(criticality, band)]
    assert result.effect == effect
    assert result.pain == EFFECT_LEVELS[effect][scope]
    assert result.missing == ()
    assert result.defaults_used == ()
    assert result.scope_unstated is False


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize(
    ("overrides", "missing"),
    [
        ({"criticality": None}, ("criticality",)),
        ({"score": None, "has_environmental_metrics": False}, ("environmental_metrics",)),
        ({"score": None, "unscorable_reason": "unsupported_version"}, ("cvss_vector",)),
        (
            {"criticality": None, "score": None, "has_environmental_metrics": False, "unscorable_reason": "no_vector"},
            ("criticality", "environmental_metrics", "cvss_vector"),
        ),
    ],
)
def test_a_missing_input_gets_the_configured_level_and_is_named(
    level: str, overrides: dict[str, Any], missing: tuple[str, ...]
) -> None:
    # req-coalfire-vdr-rating-2
    result = _rate(settings={**SETTINGS, "default_n_rating": level}, **overrides)
    assert result.pain == level
    assert result.missing == missing
    assert result.effect is None
    assert result.defaults_used == ("default_n_rating",)


@pytest.mark.parametrize("name", ["default_n_rating", "unstated_agency_scope"])
def test_a_configuration_without_a_setting_is_refused_even_when_nothing_is_missing(name: str) -> None:
    # req-coalfire-vdr-rating-3: no built-in level and no built-in scope.
    settings = {key: value for key, value in SETTINGS.items() if key != name}
    with pytest.raises(RatingError, match=name):
        _rate(settings=settings)


@pytest.mark.parametrize(
    "settings",
    [{**SETTINGS, "default_n_rating": "N6"}, {**SETTINGS, "default_n_rating": None},
     {**SETTINGS, "unstated_agency_scope": "unstated"}],
)
def test_a_setting_with_a_value_outside_its_list_is_refused(settings: dict[str, Any]) -> None:
    with pytest.raises(RatingError):
        _rate(settings=settings)


def test_the_module_chooses_no_level_of_its_own() -> None:
    # req-coalfire-vdr-rating-3: outside the vocabulary tuple, no N-level literal appears in the module.
    tree = ast.parse(Path(rating.__file__).read_text(encoding="utf-8"))
    literals = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in LEVELS
    ]
    assert sorted(literals) == sorted(LEVELS)


def test_the_base_score_is_shown_and_never_rates() -> None:
    # req-coalfire-vdr-rating-4: a 9.8 Base score with no Environmental metrics stamp gets the configured level.
    base_only = environmental_score(SHELLSHOCK, "3.1", "CR:M")
    result = _rate(criticality="low", score=base_only, has_environmental_metrics=False,
                   settings={**SETTINGS, "default_n_rating": "N2"})
    assert result.base_score == 9.8
    assert result.environmental_score is None
    assert result.band is None
    assert result.effect is None
    assert result.pain == "N2"


@pytest.mark.parametrize(("unstated", "expected"), [("one", "N3"), ("more_than_one", "N4")])
def test_an_unstated_agency_scope_uses_the_setting_and_says_so(unstated: str, expected: str) -> None:
    # req-coalfire-vdr-eval-9, as the rating sees it.
    result = _rate(agency_scope=None, settings={**SETTINGS, "unstated_agency_scope": unstated})
    assert result.effect == "disruptive"
    assert result.pain == expected
    assert result.scope == unstated
    assert result.scope_unstated is True
    assert result.defaults_used == ("unstated_agency_scope",)


def test_a_table_without_the_needed_cell_fails_and_names_it() -> None:
    # req-coalfire-vdr-calibration-3
    short = {key: value for key, value in CALIBRATION.items() if key != ("high", "high")}
    with pytest.raises(RatingError, match="criticality high, band high"):
        _rate(calibration=short)
    with pytest.raises(RatingError, match="effect disruptive"):
        _rate(effect_levels={key: value for key, value in EFFECT_LEVELS.items() if key != "disruptive"})


def test_values_outside_the_lists_are_refused() -> None:
    with pytest.raises(RatingError):
        _rate(criticality="critical")
    with pytest.raises(RatingError):
        _rate(agency_scope="many")
    with pytest.raises(RatingError):
        _rate(score=None)


def test_the_module_imports_nothing_from_django_or_the_grid() -> None:
    # req-coalfire-vdr-rating-5
    tree = ast.parse(Path(rating.__file__).read_text(encoding="utf-8"))
    imported = {
        node.module if isinstance(node, ast.ImportFrom) else alias.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    assert imported <= {"__future__", "collections.abc", "dataclasses", "tap_plugin.coalfire_vdr.cvss"}


@pytest.mark.spec("req-coalfire-vdr-rating-2")
def test_a_computed_environmental_score_is_shown_when_the_criticality_is_missing() -> None:
    record = _rate(criticality=None)
    assert (record.pain, record.effect, record.missing) == (SETTINGS["default_n_rating"], None, ("criticality",))
    assert (record.environmental_score, record.band, record.environmental_vector) == (8.0, "high", "v")


@pytest.mark.spec("req-coalfire-vdr-rating-4")
def test_no_environmental_score_is_shown_when_no_stamp_supplied_metrics() -> None:
    record = _rate(has_environmental_metrics=False)
    assert (record.base_score, record.environmental_score, record.band) == (9.8, None, None)
