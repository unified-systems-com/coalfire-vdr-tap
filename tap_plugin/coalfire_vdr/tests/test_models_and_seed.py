"""The three stamps, the two tables, their seed bundles and the three edges
(`req-coalfire-vdr-criticality`, `-environmental-metrics`, `-agency-scope`, `-calibration`, `-effect-levels`,
`-resolution-5`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.coalfire_vdr.models as cf
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration

from tap_grid.grift import grift_import
from tap_grid.registry import get_model_class
from tap_grid.services import create_edge, create_node, patch_node

from . import grid
from .grid import CELL, CRITICALITY, EFFECT, METRICS, SCOPE, STAMP_FIELDS, STAMPS_GROUP, STAMPS_HOST, STAMPS_PROGRAM
from .paper_tables import CALIBRATION, EFFECT_LEVELS

PACKAGE = Path(__file__).resolve().parents[1]
STAMP_TYPES = (CRITICALITY, METRICS, SCOPE)

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def _stamp(type_slug: str, **extra: Any) -> dict[str, Any]:
    return {"source": "test", "stamp_key": "s1", **STAMP_FIELDS[type_slug], **extra}


def _bundle(name: str) -> dict[str, Any]:
    return json.loads((PACKAGE / "grift" / f"{name}.grift.json").read_text(encoding="utf-8"))


class TestStamps:
    @pytest.mark.spec("req-coalfire-vdr-criticality-1")
    @pytest.mark.spec("req-coalfire-vdr-environmental-metrics-3")
    @pytest.mark.spec("req-coalfire-vdr-agency-scope-2")
    @pytest.mark.parametrize("type_slug", STAMP_TYPES)
    def test_a_stamp_is_keyed_by_its_source_and_its_key(self, type_slug: str) -> None:
        model = get_model_class(type_slug)
        assert model.NATURAL_KEY == ("source", "stamp_key")
        first = grid.node(type_slug, _stamp(type_slug))
        assert model.find_existing(source="test", stamp_key="s1").entity_id == first.pk
        grid.node(type_slug, _stamp(type_slug, source="another"))
        assert model.objects.live().filter(stamp_key="s1").count() == 2
        for missing in ("source", "stamp_key"):
            payload = _stamp(type_slug)
            del payload[missing]
            assert not create_node(type_slug, payload).success

    @pytest.mark.spec("req-coalfire-vdr-criticality-2")
    @pytest.mark.parametrize(("level", "ok"), [("low", True), ("moderate", True), ("high", True), ("medium", False), ("High", False), ("", False), (None, False)])  # fmt: skip
    def test_a_criticality_is_low_moderate_or_high(self, level: Any, ok: bool) -> None:
        assert create_node(CRITICALITY, _stamp(CRITICALITY, level=level)).success is ok

    @pytest.mark.spec("req-coalfire-vdr-criticality-3")
    @pytest.mark.parametrize("basis", ["", "   ", None])
    def test_a_criticality_without_a_basis_is_refused(self, basis: Any) -> None:
        assert not create_node(CRITICALITY, _stamp(CRITICALITY, basis=basis)).success
        payload = _stamp(CRITICALITY)
        del payload["basis"]
        assert not create_node(CRITICALITY, payload).success

    @pytest.mark.spec("req-coalfire-vdr-criticality")
    def test_who_and_when_are_optional_and_the_name_is_the_level_and_the_key(self) -> None:
        made = grid.node(CRITICALITY, _stamp(CRITICALITY, level="high"))
        row = get_model_class(CRITICALITY).objects.live().get(entity_id=made.pk)
        assert (row.assigned_by, row.assigned_at) == (None, None)
        assert made.name == "high criticality: s1"
        assert patch_node(made.pk, {"assigned_by": "a reviewer", "assigned_at": "2026-12-01T00:00:00Z"}).success

    @pytest.mark.spec("req-coalfire-vdr-environmental-metrics-1")
    @pytest.mark.parametrize(
        "metrics",
        ["", "XX:L", "CR:L/CR:H", "AV:N", "CVSS:3.1/CR:L", "CR:Q", "CR:X", "CR:X/IR:X", "CR", "CR:L/", None],
    )
    def test_a_fragment_the_score_cannot_read_is_refused(self, metrics: Any) -> None:
        assert not create_node(METRICS, _stamp(METRICS, metrics=metrics)).success

    @pytest.mark.spec("req-coalfire-vdr-environmental-metrics-1")
    @pytest.mark.parametrize("metrics", ["CR:L", "CR:L/IR:L/AR:L/MAV:L/MPR:H/MC:L/MI:L/MA:L", "MS:C/CR:X"])
    def test_a_valid_fragment_is_kept_as_written(self, metrics: str) -> None:
        made = grid.node(METRICS, _stamp(METRICS, metrics=metrics))
        assert get_model_class(METRICS).objects.live().get(entity_id=made.pk).metrics == metrics
        assert made.name == "Environmental metrics: s1"

    @pytest.mark.spec("req-coalfire-vdr-environmental-metrics-1")
    def test_an_edit_to_a_bad_fragment_is_refused(self) -> None:
        made = grid.node(METRICS, _stamp(METRICS))
        assert not patch_node(made.pk, {"metrics": "AV:N"}).success

    @pytest.mark.spec("req-coalfire-vdr-environmental-metrics-2")
    @pytest.mark.spec("req-coalfire-vdr-agency-scope-1")
    @pytest.mark.parametrize("type_slug", [METRICS, SCOPE])
    @pytest.mark.parametrize("rationale", ["", " \n", None])
    def test_a_stamp_without_a_rationale_is_refused(self, type_slug: str, rationale: Any) -> None:
        assert not create_node(type_slug, _stamp(type_slug, rationale=rationale)).success

    @pytest.mark.spec("req-coalfire-vdr-agency-scope-1")
    @pytest.mark.parametrize(("scope", "ok"), [("one", True), ("more_than_one", True), ("unstated", False), ("many", False), ("", False), (None, False)])  # fmt: skip
    def test_a_scope_is_one_or_more_than_one(self, scope: Any, ok: bool) -> None:
        assert create_node(SCOPE, _stamp(SCOPE, scope=scope)).success is ok

    @pytest.mark.spec("req-coalfire-vdr-criticality")
    @pytest.mark.parametrize("model", [cf.CoalfireCriticality, cf.EnvironmentalMetrics, cf.AgencyScope, cf.CalibrationCell, cf.EffectLevel])  # fmt: skip
    def test_every_type_carries_the_rule_dimension_and_an_icon(self, model: Any) -> None:
        assert model.DEFAULT_DIMENSIONS == {"fedramp.rule": "vdr"}
        assert (PACKAGE / "static" / "coalfire_vdr" / "icons" / f"{model.ENTITY_ICON}.svg").is_file()
        assert model.CONTAINMENT_EDGES == ()


class TestEdges:
    @pytest.mark.spec("req-coalfire-vdr-resolution-5")
    @pytest.mark.parametrize("type_slug", STAMP_TYPES)
    def test_each_edge_takes_any_stamp_and_names_one_target_type(self, type_slug: str) -> None:
        stamp = grid.node(type_slug, _stamp(type_slug))
        targets = {STAMPS_HOST: grid.host("h"), STAMPS_PROGRAM: grid.program("h", "p"), STAMPS_GROUP: grid.group("g")}
        for edge, target in targets.items():
            definition = json.loads((PACKAGE / "edges" / f"{edge}.edge.json").read_text(encoding="utf-8"))
            assert definition["targets"] == [target.entity_type]
            create_edge(stamp, target, edge)
        # A host and a host group declare the edges they receive, so the grid refuses a stamp edge of another type.
        for edge, wrong in ((STAMPS_PROGRAM, targets[STAMPS_HOST]), (STAMPS_GROUP, targets[STAMPS_HOST]),
                            (STAMPS_PROGRAM, targets[STAMPS_GROUP]), (STAMPS_HOST, targets[STAMPS_GROUP])):  # fmt: skip
            with pytest.raises(Exception):  # noqa: B017, PT011 - the grid's refusal type is not public
                create_edge(stamp, wrong, edge)

    @pytest.mark.spec("req-coalfire-vdr-resolution-5")
    def test_a_stamp_edge_of_the_wrong_type_on_a_program_decides_nothing(self) -> None:
        """computing_core's program declares no inbound edges, so the grid admits any edge type an allowed source
        draws to it (core's permission union). Resolution reads each edge type only at its own target type."""
        from tap_plugin.coalfire_vdr.resolution import load_stamps, resolve

        stamp = grid.node(CRITICALITY, _stamp(CRITICALITY, level="high"))
        program = grid.program("h", "p")
        try:
            create_edge(stamp, program, STAMPS_HOST)
        except Exception:  # noqa: BLE001 - a core that refuses it makes the rest moot
            return
        row = {"owner_kind": "program", "owner_id": str(program.pk), "host_id": None, "programs": []}
        assert resolve(row, load_stamps([str(program.pk)], [str(program.pk)])).criticality is None

    @pytest.mark.spec("req-coalfire-vdr-resolution-5")
    @pytest.mark.parametrize("edge", [STAMPS_PROGRAM, STAMPS_HOST, STAMPS_GROUP])
    def test_a_source_that_is_not_a_stamp_is_refused(self, edge: str) -> None:
        cell = grid.node(CELL, {"criticality": "low", "severity_band": "low", "effect": "minimal"})
        targets = {STAMPS_HOST: grid.host("h"), STAMPS_PROGRAM: grid.program("h", "p"), STAMPS_GROUP: grid.group("g")}
        for source in (cell, grid.host("other")):
            with pytest.raises(Exception):  # noqa: B017, PT011 - the grid's refusal type is not public
                create_edge(source, targets[edge], edge)

    @pytest.mark.spec("req-coalfire-vdr-resolution-5")
    @pytest.mark.parametrize("edge", [STAMPS_PROGRAM, STAMPS_HOST, STAMPS_GROUP])
    def test_the_edges_are_plain_references(self, edge: str) -> None:
        definition = json.loads((PACKAGE / "edges" / f"{edge}.edge.json").read_text(encoding="utf-8"))
        assert definition["identity"] == {"discriminators": []}
        assert "property_schema" not in definition
        assert definition["default_dimensions"] == {"fedramp.rule": "vdr"}
        assert sorted(definition["sources"]) == sorted(STAMP_TYPES)


class TestCalibration:
    @pytest.mark.spec("req-coalfire-vdr-calibration-1")
    def test_the_bundle_holds_the_papers_twelve_cells_and_a_reseed_adds_none(self) -> None:
        for _ in range(2):
            result = grift_import(_bundle("calibration"))
            assert result.success, result.errors
        rows = get_model_class(CELL).objects.live()
        assert {(r.criticality, r.severity_band): r.effect for r in rows} == CALIBRATION
        assert rows.count() == 12

    @pytest.mark.spec("req-coalfire-vdr-calibration-1")
    def test_a_reseed_leaves_an_edited_cell_as_the_provider_has_it(self) -> None:
        grift_import(_bundle("calibration"))
        model = get_model_class(CELL)
        cell = model.objects.live().get(criticality="low", severity_band="critical")
        assert patch_node(cell.entity_id, {"effect": "disruptive"}).success
        grift_import(_bundle("calibration"))
        assert model.objects.live().get(criticality="low", severity_band="critical").effect == "disruptive"

    @pytest.mark.spec("req-coalfire-vdr-calibration-2")
    @pytest.mark.parametrize("bad", [{"criticality": "medium"}, {"severity_band": "none"}, {"severity_band": "moderate"}, {"effect": "severe"}, {"effect": ""}])  # fmt: skip
    def test_a_value_outside_the_lists_is_refused(self, bad: dict[str, str]) -> None:
        payload = {"criticality": "low", "severity_band": "low", "effect": "minimal", **bad}
        assert not create_node(CELL, payload).success

    @pytest.mark.spec("req-coalfire-vdr-calibration-2")
    def test_a_cell_is_keyed_by_its_criticality_and_band(self) -> None:
        assert get_model_class(CELL).NATURAL_KEY == ("criticality", "severity_band")


class TestEffectLevels:
    @pytest.mark.spec("req-coalfire-vdr-effect-levels-1")
    def test_the_bundle_holds_the_four_rows_and_a_reseed_adds_none(self) -> None:
        for _ in range(2):
            result = grift_import(_bundle("effect-levels"))
            assert result.success, result.errors
        rows = get_model_class(EFFECT).objects.live()
        assert {
            r.effect: {"one": r.level_one_agency, "more_than_one": r.level_more_than_one} for r in rows
        } == EFFECT_LEVELS
        assert rows.count() == 4

    @pytest.mark.spec("req-coalfire-vdr-effect-levels-2")
    @pytest.mark.parametrize("bad", [{"level_one_agency": "N0"}, {"level_more_than_one": "N6"}, {"level_one_agency": "3"}, {"effect": "none"}])  # fmt: skip
    def test_a_level_outside_the_bases_levels_is_refused(self, bad: dict[str, str]) -> None:
        from tap_plugin.fedramp_20x_vdr.levels import LEVELS

        assert LEVELS == ("N1", "N2", "N3", "N4", "N5")
        payload = {"effect": "minimal", "level_one_agency": "N1", "level_more_than_one": "N1", **bad}
        assert not create_node(EFFECT, payload).success

    @pytest.mark.spec("req-coalfire-vdr-effect-levels-1")
    def test_the_manifest_seeds_both_bundles(self) -> None:
        manifest = (PACKAGE / "tap-plugin.toml").read_text(encoding="utf-8")
        assert 'calibration = "grift/calibration.grift.json"' in manifest
        assert 'effect_levels = "grift/effect-levels.grift.json"' in manifest
