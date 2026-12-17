"""The Searches and the walk-through (`req-coalfire-vdr-search`, `req-coalfire-vdr-finding`), on the grid."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.fedramp_20x_vdr as base_package
from tap_plugin.coalfire_vdr.searches import finding, pain

from tap_grid.grift import grift_import
from tap_grid.models import Entity, Search
from tap_grid.search import execute_search
from tap_grid.services import create_edge, patch_node

from . import grid
from .grid import CRITICALITY, METRICS, STAMPS_GROUP
from .test_coalfire_eval import CRITICAL_VECTOR, FINDING, Estate, evaluations, only

PACKAGE = Path(pain.__file__).resolve().parents[1]
SEEDS = (
    PACKAGE / "grift" / "calibration.grift.json",
    PACKAGE / "grift" / "effect-levels.grift.json",
    Path(base_package.__file__).parent / "grift" / "timeframes.grift.json",
)

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture(autouse=True)
def seeded() -> None:
    for path in SEEDS:
        result = grift_import(json.loads(path.read_text(encoding="utf-8")))
        assert result.success, result.errors


def run(runs: Any, runner: Any = pain.coalfire_pain, **inputs: Any) -> dict[str, Any]:
    given = {"configuration_id": str(runs.configuration.entity_id), "fedramp_class": "c", **inputs}
    return runner(None, {k: v for k, v in given.items() if v is not None}, db_alias="default")


def rows(runs: Any, **inputs: Any) -> list[dict[str, Any]]:
    return run(runs, **inputs)["rows"]


def two_hosts() -> Estate:
    """One classified host (the paper's Example A) and one unclassified one."""
    estate = Estate()
    estate.classify()
    estate.add_finding(estate.add_host("h2"), "F-2")
    return estate


class TestPain:
    @pytest.mark.spec("req-coalfire-vdr-search-1")
    def test_straight_after_a_run_every_row_equals_what_the_action_wrote(self, runs: Any) -> None:
        two_hosts()
        runs.expose()
        runs.evaluate()
        stored = {str(e.entity_id): e.pain for e in evaluations()}
        got = rows(runs)
        assert len(got) == len(stored) == 2
        for row in got:
            assert row["pain"] == row["stored_pain"]
            assert row["stored_differs"] is False
            assert row["stored_evaluated_at"]
        assert sorted(r["pain"] for r in got) == sorted(stored.values())

    @pytest.mark.spec("req-coalfire-vdr-search-7")
    def test_an_exposure_with_no_stored_result_shows_null_and_differs(self, runs: Any) -> None:
        two_hosts()
        runs.expose()
        for row in rows(runs):
            assert (row["stored_pain"], row["stored_evaluated_at"], row["stored_differs"]) == (None, None, True)

    @pytest.mark.spec("req-coalfire-vdr-search-7")
    def test_a_changed_stamp_shows_the_new_level_beside_the_stored_one(self, runs: Any) -> None:
        estate = Estate()
        made = estate.classify()
        runs.expose()
        runs.evaluate()
        assert patch_node(made["criticality"].pk, {"level": "low"}).success
        (row,) = rows(runs)
        assert (row["pain"], row["stored_pain"], row["stored_differs"]) == ("N2", "N4", True)
        runs.evaluate()
        (row,) = rows(runs)
        assert (row["pain"], row["stored_pain"], row["stored_differs"]) == ("N2", "N2", False)

    @pytest.mark.spec("req-coalfire-vdr-search-7")
    def test_another_configuration_shows_what_it_would_compute(self, runs: Any) -> None:
        two_hosts()
        runs.expose()
        runs.evaluate()
        other = runs.configure({"default_n_rating": "N2", "unstated_agency_scope": "one", "cvss_fallback_sources": []})
        got = {r["host"]: r for r in rows(runs, configuration_id=str(other.entity_id))}
        unclassified = next(r for r in got.values() if r["missing"])
        assert (unclassified["pain"], unclassified["stored_pain"], unclassified["stored_differs"]) == ("N2", "N4", True)
        assert unclassified["configuration_id"] == str(other.entity_id)
        assert unclassified["default_n_rating"] == "N2"

    @pytest.mark.spec("req-coalfire-vdr-search-7")
    def test_a_change_that_leaves_the_level_the_same_still_differs(self, runs: Any) -> None:
        from tap_grid.services import delete_node

        estate = Estate()
        made = estate.classify()
        runs.expose()
        runs.evaluate()
        assert rows(runs)[0]["stored_differs"] is False
        # Another stamp of the same criticality: the level is unchanged, the stored rationale is not what a run would write.
        estate.stamp(CRITICALITY, level="high", basis="a second reviewer agrees")
        assert delete_node(made["criticality"].pk).success
        (row,) = rows(runs)
        assert (row["pain"], row["stored_pain"], row["stored_differs"]) == ("N4", "N4", True)
        assert row["criticality_basis"] == "a second reviewer agrees"
        runs.evaluate()
        assert rows(runs)[0]["stored_differs"] is False
        # Another configuration with the same settings: the same level, written by a different configuration.
        twin = runs.configure(dict(runs.configuration.settings))
        (row,) = rows(runs, configuration_id=str(twin.entity_id))
        assert (row["pain"], row["stored_pain"], row["stored_differs"]) == ("N4", "N4", True)
        assert row["stored_configuration_id"] == str(runs.configuration.entity_id) != row["configuration_id"]
        runs.evaluate(configuration=twin)
        (row,) = rows(runs, configuration_id=str(twin.entity_id))
        assert row["stored_differs"] is False and row["stored_configuration_id"] == str(twin.entity_id)

    @pytest.mark.spec("req-coalfire-vdr-search-2")
    @pytest.mark.spec("req-coalfire-vdr-search-3")
    def test_a_row_carries_both_scores_and_names_what_is_missing(self, runs: Any) -> None:
        estate = two_hosts()
        estate.stamp(CRITICALITY, Entity.objects.get(name="h2"), level="high")  # criticality only: metrics missing
        runs.expose()
        by_missing = {tuple(r["missing"]): r for r in rows(runs)}
        rated = by_missing[()]
        assert (rated["base_score"], rated["environmental_score"], rated["band"], rated["effect"]) == (
            9.8,
            8.0,
            "high",
            "disruptive",
        )
        assert rated["environmental_vector"] == CRITICAL_VECTOR + "/CR:L/IR:L/AR:L"
        assert (rated["criticality"], rated["criticality_found_at"], rated["criticality_source"]) == (
            "high",
            "host",
            "test/s001",
        )
        assert rated["agency_scope"] == "more_than_one" and rated["agency_scope_unstated"] is False
        assert rated["defaults_used"] == []
        configured = by_missing[("environmental_metrics",)]
        assert (configured["base_score"], configured["environmental_score"], configured["effect"]) == (9.8, None, None)
        assert configured["pain"] == configured["default_n_rating"] == "N4"
        assert configured["defaults_used"] == ["default_n_rating"]
        assert configured["criticality"] == "high"

    @pytest.mark.spec("req-coalfire-vdr-search")
    def test_the_deadline_is_the_bases_for_the_class_and_the_level(self, runs: Any) -> None:
        from tap_plugin.fedramp_20x_vdr.deadlines import deadline_hours

        estate = Estate()
        estate.classify(level="low", metrics="CR:L/IR:L/AR:L/MAV:L/MPR:H/MC:L/MI:L/MA:L")
        runs.expose()
        (row,) = rows(runs)
        assert (row["pain"], row["deadline_hours"]) == ("N1", None)  # FedRAMP publishes no timeframe for N1
        estate.stamp(CRITICALITY, level="high")
        estate.stamp(METRICS, metrics="CR:H")
        (row,) = rows(runs, fedramp_class="b")
        assert row["exposure_column"] == "lev_irv"
        assert row["deadline_hours"] == deadline_hours("b", row["pain"], "lev_irv")
        assert row["fedramp_class"] == "b"

    @pytest.mark.spec("req-coalfire-vdr-search")
    def test_entity_id_limits_the_rows_to_one_finding(self, runs: Any) -> None:
        estate = two_hosts()
        runs.expose()
        (row,) = rows(runs, entity_id=str(estate.finding.pk))
        assert row["finding_id"] == str(estate.finding.pk)
        envelope = run(runs, max_results=1)
        assert len(envelope["rows"]) == 1 and envelope["info"]["total_rows"] == 2
        assert "1 of 2 rows were left out" in envelope["warnings"]["rows_omitted"][0]

    @pytest.mark.spec("req-coalfire-vdr-search")
    def test_finding_source_limits_the_rows_and_the_counts_to_one_source(self, runs: Any) -> None:
        estate = two_hosts()
        other = grid.node(FINDING, {"source": "paper", "source_key": "P-1", "name": "P-1", "status": "open"})
        create_edge(other, estate.vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(estate.package, other, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        create_edge(other, estate.host, "FOUND_ON_COMPLIANCE_TARGET__compliance_core")
        runs.expose()
        assert len(rows(runs)) == 3
        (row,) = rows(runs, finding_source="paper")
        assert row["finding_id"] == str(other.pk)
        assert len(rows(runs, finding_source="t")) == 2
        assert rows(runs, finding_source="nobody") == []
        summary = run(runs, pain.coalfire_summary, view="by_pain", finding_source="paper")
        assert sum(r["rows"] for r in summary["rows"]) == summary["info"]["pain_rows"] == 1
        with pytest.raises(ValueError, match="finding_source"):
            run(runs, finding_source=3)

    @pytest.mark.spec("req-coalfire-vdr-search-4")
    @pytest.mark.parametrize(
        ("runner", "drop", "named"),
        [
            (pain.coalfire_pain, "configuration_id", "configuration_id"),
            (pain.coalfire_pain, "fedramp_class", "fedramp_class"),
            (pain.coalfire_assets, "configuration_id", "configuration_id"),
            (pain.coalfire_summary, "configuration_id", "configuration_id"),
        ],
    )
    def test_a_missing_required_input_is_refused_by_name(self, runs: Any, runner: Any, drop: str, named: str) -> None:
        inputs = {"configuration_id": str(runs.configuration.entity_id), "fedramp_class": "c", "view": "by_pain"}
        if runner is pain.coalfire_assets:
            del inputs["fedramp_class"], inputs["view"]
        elif runner is pain.coalfire_pain:
            del inputs["view"]
        inputs.pop(drop, None)
        with pytest.raises(ValueError, match=named):
            runner(None, inputs, db_alias="default")

    @pytest.mark.spec("req-coalfire-vdr-search-4")
    def test_a_bad_input_is_refused(self, runs: Any) -> None:
        for bad in (
            {"fedramp_class": "z"},
            {"extra": "1"},
            {"max_results": 0},
            {"configuration_id": "01a00000-0000-7000-8000-000000000009"},
        ):
            with pytest.raises(ValueError):  # noqa: PT011 - the message names the input, checked above
                run(runs, **bad)
        with pytest.raises(ValueError, match="view"):
            run(runs, pain.coalfire_summary)

    @pytest.mark.spec("req-coalfire-vdr-search-5")
    def test_no_runner_writes_anything(self, runs: Any) -> None:
        estate = two_hosts()
        runs.expose()
        before = (Entity.objects.count(), sum(Entity.objects.values_list("version", flat=True)))
        rows(runs)
        run(runs, pain.coalfire_assets, fedramp_class=None)
        run(runs, pain.coalfire_summary, view="by_pain")
        run(
            runs,
            finding.coalfire_finding,
            finding_id=str(estate.finding.pk),
            component_id=str(estate.package.pk),
            owner_id=str(estate.host.pk),
        )
        assert (Entity.objects.count(), sum(Entity.objects.values_list("version", flat=True))) == before

    @pytest.mark.spec("req-coalfire-vdr-search")
    def test_it_runs_as_a_module_search(self, runs: Any) -> None:
        two_hosts()
        runs.expose()
        search = Search(
            search_type="module",
            root="node",
            name="coalfire-pain",
            definition={"runner_key": "tap_plugin.coalfire_vdr.searches.pain:coalfire-pain"},
            input_schema=pain.PAIN_INPUT_SCHEMA,
        )
        envelope = execute_search(search, {"configuration_id": str(runs.configuration.entity_id), "fedramp_class": "c"})
        assert envelope["nodes"] == [] and len(envelope["rows"]) == 2
        manifest = (PACKAGE / "tap-plugin.toml").read_text(encoding="utf-8")
        for name in ("coalfire-pain", "coalfire-assets", "coalfire-summary", "coalfire-finding"):
            assert f"{name} = " in manifest


class TestSummary:
    @pytest.mark.spec("req-coalfire-vdr-search-6")
    @pytest.mark.parametrize("view", pain.SUMMARY_VIEWS)
    def test_each_view_adds_up_to_the_pain_rows(self, runs: Any, view: str) -> None:
        estate = two_hosts()
        third = estate.add_host("h3")
        estate.add_finding(third, "F-3")
        estate.stamp(CRITICALITY, third, level="low")
        runs.expose()
        envelope = run(runs, pain.coalfire_summary, view=view)
        assert sum(r["rows"] for r in envelope["rows"]) == len(rows(runs)) == envelope["info"]["pain_rows"] == 3
        counts = {r["key"]: r["rows"] for r in envelope["rows"]}
        if view == "by_pain":
            assert counts == {"N1": 0, "N2": 0, "N3": 0, "N4": 3, "N5": 0}
        elif view == "by_effect":
            assert counts == {"minimal": 0, "narrow": 0, "disruptive": 1, "debilitating": 0, "none": 2}
        else:
            assert counts == {"none": 1, "criticality+environmental_metrics": 1, "environmental_metrics": 1}

    @pytest.mark.spec("req-coalfire-vdr-search-6")
    def test_an_empty_grid_counts_nothing(self, runs: Any) -> None:
        envelope = run(runs, pain.coalfire_summary, view="by_pain")
        assert [r["rows"] for r in envelope["rows"]] == [0, 0, 0, 0, 0]
        assert all(r["percent"] is None for r in envelope["rows"])


class TestAssets:
    @pytest.mark.spec("req-coalfire-vdr-search")
    def test_one_row_per_stamped_asset_with_what_it_lacks(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        estate.stamp(CRITICALITY, level="low")  # a second criticality on the host: the higher one is shown
        estate.stamp(CRITICALITY, estate.group, STAMPS_GROUP, level="moderate", basis="shared tooling")
        estate.add_host("unstamped")
        got = {r["asset"]: r for r in run(runs, pain.coalfire_assets, fedramp_class=None)["rows"]}
        assert sorted(got) == ["h1", "web"]
        host, group = got["h1"], got["web"]
        assert (host["asset_type"], host["criticality"], host["agency_scope"]) == (
            "computing_core__host",
            "high",
            "more_than_one",
        )
        assert host["environmental_metrics"] == ["CR:L/IR:L/AR:L"] and host["missing"] == [] and host["stamps"] == 4
        assert (group["asset_type"], group["criticality"], group["criticality_basis"]) == (
            "computing_core__host_group",
            "moderate",
            "shared tooling",
        )
        assert group["missing"] == ["environmental_metrics", "agency_scope"]


class TestFinding:
    def walk(self, runs: Any, estate: Estate, **inputs: Any) -> dict[str, Any]:
        given = {
            "finding_id": str(estate.finding.pk),
            "component_id": str(estate.package.pk),
            "owner_id": str(estate.host.pk),
            **inputs,
        }
        return run(runs, finding.coalfire_finding, **given)

    @pytest.mark.spec("req-coalfire-vdr-finding-1")
    def test_the_row_is_the_pain_row_of_the_same_exposure(self, runs: Any) -> None:
        estate = two_hosts()
        runs.expose()
        runs.evaluate()
        envelope = self.walk(runs, estate)
        (expected,) = rows(runs, entity_id=str(estate.finding.pk))
        assert envelope["info"]["row"] == expected

    @pytest.mark.spec("req-coalfire-vdr-finding-1")
    def test_the_exposure_can_be_named_by_its_id(self, runs: Any) -> None:
        """A source exposure (req-fedramp-20x-vdr-exposure-7) has no single component, so its id names it."""
        estate = two_hosts()
        runs.expose()
        runs.evaluate()
        (expected,) = rows(runs, entity_id=str(estate.finding.pk))
        envelope = run(runs, finding.coalfire_finding, finding_id=str(estate.finding.pk), exposure_id=expected["exposure_id"])
        assert envelope["info"]["row"] == expected
        missing = run(runs, finding.coalfire_finding, finding_id=str(estate.finding.pk), exposure_id=str(estate.host.pk))
        assert missing["rows"] == [] and "not_found" in missing["warnings"]
        with pytest.raises(ValueError, match="exposure_id, or component_id and owner_id"):
            run(runs, finding.coalfire_finding, finding_id=str(estate.finding.pk), component_id=str(estate.package.pk))

    @pytest.mark.spec("req-coalfire-vdr-finding-2")
    def test_a_rated_exposure_returns_the_nine_steps_in_order(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        runs.expose()
        runs.evaluate()
        out = self.walk(runs, estate)["rows"]
        steps = [r for r in out if r["kind"] == "step"]
        assert [s["step"] for s in steps] == list(range(1, 10))
        assert [s["title"] for s in steps][0].startswith("The vulnerability") and steps[-1]["title"] == "The deadline"
        assert all(s["inputs"] and s["results"] and s["summary"] and s["detail"] for s in steps)
        assert all(s["missing"] is None for s in steps)
        values = {i["label"]: i["value"] for s in steps for i in (*s["inputs"], *s["results"])}
        assert (values["Base score"], values["Environmental score"], values["Severity band"]) == ("9.8", "8.0", "high")
        assert (values["Customer effect"], values["N-level"], values["Stored level"]) == ("disruptive", "N4", "N4")
        breakdown = [r for r in out if r["kind"] == "breakdown"]
        assert {b["step"] for b in breakdown} <= set(range(1, 10))
        assert only().pain == "N4"

    @pytest.mark.spec("req-coalfire-vdr-finding-3")
    def test_a_configured_level_says_what_is_missing_and_names_the_setting(self, runs: Any) -> None:
        estate = Estate()
        runs.expose()
        steps = [r for r in self.walk(runs, estate)["rows"] if r["kind"] == "step"]
        assert [s["step"] for s in steps] == list(range(1, 10))
        missing = {s["step"]: s["missing"] for s in steps}
        assert (missing[2], missing[4], missing[6]) == ("environmental_metrics", "criticality", "agency_scope")
        assert "default_n_rating (N4)" in steps[1]["summary"] and "default_n_rating (N4)" in steps[3]["summary"]
        assert "unstated_agency_scope" in steps[5]["summary"]
        assert "criticality, environmental_metrics is missing" in steps[7]["summary"]
        assert "stored result is absent" in steps[7]["summary"]

    @pytest.mark.spec("req-coalfire-vdr-finding-1")
    def test_an_exposure_that_does_not_match_returns_no_rows(self, runs: Any) -> None:
        estate = Estate()
        runs.expose()
        envelope = self.walk(runs, estate, owner_id="01a00000-0000-7000-8000-000000000009")
        assert envelope["rows"] == [] and "not_found" in envelope["warnings"]
        for drop in ("finding_id", "component_id", "owner_id"):
            with pytest.raises(ValueError, match=drop):
                self.walk(runs, estate, **{drop: None})
