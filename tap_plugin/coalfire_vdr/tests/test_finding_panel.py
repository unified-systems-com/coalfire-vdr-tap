"""The coalfire_finding panel type and the walk-through's words (`req-coalfire-vdr-panel-finding`, `req-coalfire-vdr-finding`).

Pure tests: the shaping is Django-free, and the template is rendered with a standalone Django ``Engine`` over the plugin's
own templates directory (autoescape on), so no settings or database are needed.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jsonschema
import pytest
from django.template import Context, Engine
from tap_plugin.coalfire_vdr import walkthrough
from tap_plugin.coalfire_vdr.panels import finding

PACKAGE = Path(finding.__file__).resolve().parents[1]
TEMPLATE = PACKAGE / "templates" / "coalfire_vdr" / "panels" / "finding.html"
CSS = PACKAGE / "static" / "coalfire_vdr" / "css" / "finding.css"
ENGINE = Engine(dirs=[str(PACKAGE / "templates")])
MARKUP = '<script>alert(1)</script><b onmouseover="x">bold</b>'


def pain_row(**changes: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "vulnerability": "CVE-2099-0001", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_version": "3.1",
        "base_score": 9.8, "environmental_metrics": "CR:L/IR:L/AR:L", "environmental_rationale": "holds no federal data",
        "environmental_source": "test/s2", "environmental_found_at": "host", "environmental_score": 8.0,
        "environmental_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L", "band": "high",
        "criticality": "high", "criticality_basis": "customer-facing", "criticality_source": "test/s1", "criticality_found_at": "program",
        "effect": "disruptive", "agency_scope": "more_than_one", "agency_scope_unstated": False, "agency_scope_rationale": "shared",
        "agency_scope_source": "test/s3", "agency_scope_found_at": "group", "missing": [], "unscorable_reason": None,
        "pain": "N4", "stored_pain": "N4", "stored_evaluated_at": "2026-12-11T00:00:00+00:00", "stored_differs": False,
        "configuration_id": "c1", "configuration_version": 3, "default_n_rating": "N4", "unstated_agency_scope": "more_than_one",
        "fedramp_class": "c", "exposure_column": "lev_irv", "deadline_hours": 72,
    }  # fmt: skip
    row.update(changes)
    return row


def rows(**changes: Any) -> list[dict[str, Any]]:
    built = walkthrough.build(pain_row(**changes))
    return [{"kind": "breakdown", **b} for b in built["breakdown"]] + [{"kind": "step", **s} for s in built["steps"]]


def render(part: str, data: list[dict[str, Any]] | None) -> str:
    context = finding.finding_context(part, data)
    template = ENGINE.from_string(TEMPLATE.read_text(encoding="utf-8"))
    return template.render(Context({"panel": SimpleNamespace(config={"hide_header": True}, name="P"), **context}))


@pytest.mark.spec("req-coalfire-vdr-panel-finding-1")
def test_registered_with_a_described_config_of_two_parts() -> None:
    schema = finding.FINDING_PANEL_CONFIG_SCHEMA
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["required"] == ["part"] and schema["additionalProperties"] is False
    assert schema["properties"]["part"]["enum"] == ["breakdown", "walkthrough"]
    assert all(p.get("description") for p in schema["properties"].values())
    assert finding.CoalfireFindingPanelType.slug == "coalfire_finding"
    assert (
        finding.validate_config({"part": "breakdown"}) is None
        and finding.validate_config({"part": "walkthrough"}) is None
    )
    for bad in ({}, {"part": "other"}, {"part": "breakdown", "x": 1}):
        assert finding.validate_config(bad)
    assert "CoalfireFindingPanelType" in (PACKAGE / "apps.py").read_text(encoding="utf-8")


@pytest.mark.spec("req-coalfire-vdr-panel-finding-1")
def test_each_part_draws_its_own_rows() -> None:
    top, walk = render("breakdown", rows()), render("walkthrough", rows())
    assert top.count('class="cf-find-line"') == 11 and "cf-find-step" not in top and "<table" not in top
    assert walk.count('class="cf-find-step__desc"') == 9 and "cf-find-line" not in walk
    assert [int(n) for n in re.findall(r'cf-find-step__n">(\d+)<', walk)] == list(range(1, 10))
    targets = set(re.findall(r'href="#(step-\d+)"', top))
    assert targets and all(walk.count(f'id="{t}"') == 1 for t in targets)
    assert walk.count("<details") == 9


@pytest.mark.spec("req-coalfire-vdr-panel-finding-1")
def test_a_failed_search_and_no_match_say_so() -> None:
    assert "could not be read" in render("breakdown", None)
    assert "No open exposure matches" in render("walkthrough", [])


@pytest.mark.spec("req-coalfire-vdr-panel-finding-2")
@pytest.mark.parametrize("part", ["breakdown", "walkthrough"])
def test_markup_in_a_stamp_is_shown_as_text(part: str) -> None:
    html = render(
        part,
        rows(
            criticality_basis=MARKUP,
            environmental_rationale=MARKUP,
            agency_scope_rationale=MARKUP,
            vulnerability=MARKUP,
            criticality_source=MARKUP,
        ),
    )
    assert "<script" not in html and "<b onmouseover" not in html
    assert "&lt;script&gt;" in html
    assert "|safe" not in TEMPLATE.read_text(encoding="utf-8") and "autoescape off" not in TEMPLATE.read_text(
        encoding="utf-8"
    )


@pytest.mark.spec("req-coalfire-vdr-panel-finding-3")
def test_every_value_shown_is_a_field_of_the_rows() -> None:
    data = rows()
    walk = render("walkthrough", data)
    for row in data:
        if row["kind"] == "step":
            for item in (*row["inputs"], *row["results"]):
                if item["value"]:
                    assert item["value"].replace("&", "&amp;") in walk or item["value"] in walk
    # The panel module imports no model, no Search runner and none of the method's arithmetic.
    tree = ast.parse((PACKAGE / "panels" / "finding.py").read_text(encoding="utf-8"))
    imported = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert not {m for m in imported if m.startswith(("tap_plugin.coalfire_vdr", "..")) or "cvss" in m or "rating" in m}


@pytest.mark.spec("req-coalfire-vdr-panel-finding-3")
def test_the_styles_use_theme_tokens_only() -> None:
    css = CSS.read_text(encoding="utf-8")
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", css)
    assert all("var(--tap-" in line for line in css.splitlines() if "rgb(" in line)
    assert "grid-template-columns" in css and "@container" in css


@pytest.mark.spec("req-coalfire-vdr-finding-2")
def test_the_nine_steps_are_in_the_specs_order() -> None:
    steps = walkthrough.build(pain_row())["steps"]
    assert [s["title"] for s in steps] == list(walkthrough.STEP_TITLES) and len(steps) == 9
    assert "stamp test/s1 on the program" in steps[3]["summary"]
    assert "stamp test/s3 on a host group" in steps[5]["summary"]
    assert "72 hours (3 days)" in steps[8]["summary"]


@pytest.mark.spec("req-coalfire-vdr-finding-3")
def test_a_stale_stored_level_and_an_unscorable_vector_are_said() -> None:
    stale = walkthrough.build(pain_row(stored_pain="N2", stored_differs=True))["steps"][7]
    assert "stored result is N2" in stale["summary"]
    row = pain_row(
        missing=["cvss_vector"],
        unscorable_reason="unsupported_version",
        effect=None,
        environmental_score=None,
        band=None,
        environmental_vector=None,
        base_score=None,
    )
    steps = walkthrough.build(row)["steps"]
    assert steps[0]["missing"] == "cvss_vector" and "not CVSS 3.0 or 3.1" in steps[0]["summary"]
    assert steps[2]["missing"] == "cvss_vector" and steps[4]["missing"] == "cvss_vector"
    assert "default_n_rating (N4)" in steps[7]["summary"]


@pytest.mark.spec("req-coalfire-vdr-finding")
def test_the_walkthrough_is_pure() -> None:
    tree = ast.parse((PACKAGE / "walkthrough.py").read_text(encoding="utf-8"))
    imported = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module} | {
        a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
    }
    assert imported <= {"__future__", "typing"}
