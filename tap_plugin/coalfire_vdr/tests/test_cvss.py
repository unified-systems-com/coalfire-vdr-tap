"""The CVSS Environmental score (`req-coalfire-vdr-score`). Pure: no database."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from tap_plugin.coalfire_vdr import cvss
from tap_plugin.coalfire_vdr.cvss import FragmentError, Unscorable, band_of, environmental_score, parse_fragment, roundup

# Base vectors and scores from FIRST's "CVSS v3.1 Examples" document: scope unchanged and changed, and between them
# every value of every Base metric except AV:P and AV:A, which the two vectors after them add.
FIRST_V31 = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),  # phpMyAdmin reflected XSS, CVE-2013-1937
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),  # MySQL stored SQL injection, CVE-2013-0375
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),  # SSLv3 POODLE, CVE-2014-3566
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),  # VMware guest to host escape, CVE-2012-1516
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),  # OpenSSL Heartbleed, CVE-2014-0160
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),  # GNU Bourne-Again Shell (Shellshock), CVE-2014-6271
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8),  # DNS Kaminsky bug, CVE-2008-1447
    ("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 6.7),  # high privileges, local
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),  # physical
    ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),  # adjacent
]

SHELLSHOCK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.mark.parametrize(("vector", "expected"), FIRST_V31)
def test_base_score_matches_the_published_example(vector: str, expected: float) -> None:
    # req-coalfire-vdr-score-1: the Base score beside every Environmental score is the specification's.
    assert environmental_score(vector, "3.1", "CR:M").base_score == expected


@pytest.mark.parametrize(("vector", "expected"), [row for row in FIRST_V31 if "/S:U/" in row[0]])
def test_requirements_at_medium_leave_an_unchanged_scope_score_at_base(vector: str, expected: float) -> None:
    # With every requirement Medium and no modified metric, the unchanged-scope Environmental equation is the Base one.
    assert environmental_score(vector, "3.1", "CR:M/IR:M/AR:M").environmental_score == expected


def test_the_papers_example_c_scores() -> None:
    # The whitepaper's Example C prints 9.8, 8.0 and 2.7 and no vector; these inputs give its three numbers.
    assert environmental_score(SHELLSHOCK, "3.1", "CR:M").environmental_score == 9.8
    assert environmental_score(SHELLSHOCK, "3.1", "CR:L/IR:L/AR:L").environmental_score == 8.0
    lowered = environmental_score(SHELLSHOCK, "3.1", "CR:L/IR:L/AR:L/MAV:L/MPR:H/MC:L/MI:L/MA:L")
    assert lowered.environmental_score == 2.7
    assert lowered.band == "low"
    assert lowered.base_score == 9.8


def test_a_metric_the_fragment_leaves_unset_takes_the_base_value() -> None:
    # req-coalfire-vdr-score-2
    only_cr = environmental_score(SHELLSHOCK, "3.1", "CR:H")
    spelled_out = environmental_score(
        SHELLSHOCK, "3.1", "CR:H/IR:M/AR:M/MAV:N/MAC:L/MPR:N/MUI:N/MS:U/MC:H/MI:H/MA:H"
    )
    assert only_cr.environmental_score == spelled_out.environmental_score
    assert only_cr.environmental_vector == SHELLSHOCK + "/CR:H"


def test_only_the_fragment_supplies_environmental_metrics() -> None:
    # An Environmental metric in the finding's own vector never moves the score, whether the fragment sets that
    # metric (CR, MAV) or not (IR, MPR). Found in review of PR# 7: the first cut let an unset one through.
    carried = SHELLSHOCK + "/CR:H/IR:L/MAV:P/MPR:H"
    for fragment in ("CR:L/MAV:N", "AR:L", "MAC:H"):
        plain = environmental_score(SHELLSHOCK, "3.1", fragment)
        with_carried = environmental_score(carried, "3.1", fragment)
        assert with_carried.environmental_score == plain.environmental_score
        assert with_carried.environmental_vector == plain.environmental_vector
    assert environmental_score(carried, "3.1", "CR:L/MAV:N").environmental_vector == SHELLSHOCK + "/CR:L/MAV:N"


def test_temporal_metrics_are_accepted_and_do_not_move_the_score() -> None:
    plain = environmental_score(SHELLSHOCK, "3.1", "CR:L")
    assert environmental_score(SHELLSHOCK + "/E:P/RL:O/RC:C", "3.1", "CR:L").environmental_score == (
        plain.environmental_score
    )


def test_requirements_cap_the_modified_impact() -> None:
    # High requirements on a High impact exceed the specification's 0.915 cap; the score stays at 10.0 or below.
    assert environmental_score(SHELLSHOCK, "3.1", "CR:H/IR:H/AR:H").environmental_score == 9.8
    changed = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert environmental_score(changed, "3.1", "CR:H/IR:H/AR:H").environmental_score == 10.0


def test_no_modified_impact_scores_zero_and_reads_as_the_low_band() -> None:
    # req-coalfire-vdr-score-4, the local choice for a score below the paper's lowest band.
    nothing = environmental_score(SHELLSHOCK, "3.1", "MC:N/MI:N/MA:N")
    assert nothing.environmental_score == 0.0
    assert nothing.band == "low"


@pytest.mark.parametrize(
    ("vector", "version", "reason"),
    [
        (None, None, "no_vector"),
        ("", "3.1", "no_vector"),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "4.0", "unsupported_version"),
        ("AV:N/AC:L/Au:N/C:P/I:P/A:P", "2.0", "unsupported_version"),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None, "unsupported_version"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "3.1", "malformed_vector"),
        ("CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.1", "malformed_vector"),
        ("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.1", "malformed_vector"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1", "3.1", "malformed_vector"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:BOGUS", "3.1", "malformed_vector"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:Z", "3.1", "malformed_vector"),
    ],
)
def test_a_vector_that_cannot_be_scored_is_refused(vector: str | None, version: str | None, reason: str) -> None:
    # req-coalfire-vdr-score-3
    with pytest.raises(Unscorable) as caught:
        environmental_score(vector, version, "CR:L")
    assert caught.value.reason == reason


def test_a_vector_with_no_prefix_is_scored_under_the_stated_version() -> None:
    assert environmental_score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.1", "CR:M").base_score == 9.8


@pytest.mark.parametrize(
    "fragment",
    ["", "  ", "CR", "CR:", "CR:Z", "CR:L/CR:H", "AV:N", "E:P", "XX:L", "CR:X", "CR:X/MAV:X", "CR:L//IR:L"],
)
def test_a_fragment_that_cannot_be_read_is_refused(fragment: str) -> None:
    # req-coalfire-vdr-environmental-metrics-1: unknown key, repeated key, a Base metric, a bad value, nothing set.
    with pytest.raises(FragmentError):
        parse_fragment(fragment)


def test_a_fragment_is_read_in_any_order() -> None:
    assert parse_fragment("MAV:L/CR:H") == {"MAV": "L", "CR": "H"}


@pytest.mark.parametrize(
    ("score", "band"),
    [(0.0, "low"), (0.1, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"), (7.0, "high"), (8.9, "high"),
     (9.0, "critical"), (10.0, "critical")],
)
def test_bands(score: float, band: str) -> None:
    # req-coalfire-vdr-score-4
    assert band_of(score) == band


def test_roundup_differs_between_the_versions_as_specified() -> None:
    # req-coalfire-vdr-score-6. v3.1's Appendix A gives the integer form so that a value a float holds a hair above a
    # tenth is not pushed to the next tenth; v3.0 takes the plain ceiling.
    assert roundup(4.02, "3.0") == 4.1
    assert roundup(4.02, "3.1") == 4.1
    assert roundup(4.0, "3.0") == 4.0
    assert roundup(4.0, "3.1") == 4.0
    assert roundup(4.000002, "3.0") == 4.1
    assert roundup(4.000002, "3.1") == 4.0


def test_version_3_0_uses_its_own_changed_scope_modified_impact() -> None:
    # req-coalfire-vdr-score-6. The expected values are worked here from each specification's printed equation, not
    # taken from the module: MISS for C, I, A High at Medium requirements, the exploitability of AV:N/AC:L/PR:N/UI:N.
    vector_body = "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    miss = min(1 - (1 - 0.56) ** 3, 0.915)
    exploitability = 8.22 * 0.85 * 0.77 * 0.85 * 0.85
    impact_30 = 7.52 * (miss - 0.029) - 3.25 * (miss - 0.02) ** 15
    impact_31 = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
    assert impact_30 != impact_31
    expected_30 = roundup(min(1.08 * (impact_30 + exploitability), 10), "3.0")
    expected_31 = roundup(min(1.08 * (impact_31 + exploitability), 10), "3.1")
    assert environmental_score("CVSS:3.0/" + vector_body, "3.0", "CR:M").environmental_score == expected_30
    assert environmental_score("CVSS:3.1/" + vector_body, "3.1", "CR:M").environmental_score == expected_31

    # A case where the two equations give different scores: low requirements bring MISS off the cap.
    low_30 = environmental_score("CVSS:3.0/" + vector_body, "3.0", "CR:L/IR:L/AR:L")
    low_31 = environmental_score("CVSS:3.1/" + vector_body, "3.1", "CR:L/IR:L/AR:L")
    miss_low = 1 - (1 - 0.5 * 0.56) ** 3
    assert low_30.environmental_score == roundup(
        min(1.08 * (7.52 * (miss_low - 0.029) - 3.25 * (miss_low - 0.02) ** 15 + exploitability), 10), "3.0"
    )
    assert low_31.environmental_score == roundup(
        min(1.08 * (7.52 * (miss_low - 0.029) - 3.25 * (miss_low * 0.9731 - 0.02) ** 13 + exploitability), 10), "3.1"
    )
    assert low_30.version == "3.0"


def test_the_module_imports_nothing_from_django_or_the_grid() -> None:
    # req-coalfire-vdr-score-5
    tree = ast.parse(Path(cvss.__file__).read_text(encoding="utf-8"))
    imported = {
        node.module if isinstance(node, ast.ImportFrom) else alias.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    assert imported <= {"__future__", "math", "dataclasses"}


@pytest.mark.spec("req-coalfire-vdr-score-1")
def test_the_base_score_alone_is_the_score_beside_the_environmental_one() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss.base_score(vector, None) == environmental_score(vector, None, "CR:L").base_score == 9.8
    with pytest.raises(Unscorable):
        cvss.base_score(None, None)
