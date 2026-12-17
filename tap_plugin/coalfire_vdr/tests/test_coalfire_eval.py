"""The evaluation action (`req-coalfire-vdr-eval`): the method's result as `vdr_evaluation` nodes of scheme `coalfire`,
end to end through `run_action`.

Each test builds a small estate through the service layer, runs `fedramp_20x_vdr`'s exposure collector (an instance
schedules it first) and then the action, and reads what landed on the grid.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.coalfire_vdr.models as cf
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr
from tap_plugin.coalfire_vdr.actions import coalfire_eval as action
from tap_plugin.computing_core.package_identity import NO_DISTRO
from tap_plugin.fedramp_20x_vdr.evaluations import backed_factors
from tap_plugin.fedramp_20x_vdr.methods import method_input_problems, registered_method

from tap_grid.grift import grift_import
from tap_grid.gryphon import read_scope
from tap_grid.models import Entity
from tap_grid.services import create_edge, delete_node, patch_node

from . import grid
from .grid import (
    CELL,
    CRITICALITY,
    EFFECT,
    MEMBER_OF,
    METRICS,
    SCOPE,
    STAMPS_GROUP,
    STAMPS_HOST,
    STAMPS_PROGRAM,
    C,
    Stamper,
)

PACKAGE = Path(__file__).resolve().parents[1]
VULN = "compliance_core__compliance_vulnerability"
FINDING = "compliance_core__compliance_finding"
EVALUATES = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
CITES = "CITES_INPUT__fedramp_20x_vdr"
CRITICAL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # Base 9.8

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture(autouse=True)
def seeded() -> None:
    for name in ("calibration", "effect-levels"):
        document = json.loads((PACKAGE / "grift" / f"{name}.grift.json").read_text(encoding="utf-8"))
        result = grift_import(document)
        assert result.success, result.errors


class Estate:
    """Hosts a scanner found findings on. A finding is on one host, which owns it; a group holds the host."""

    def __init__(self, *, vector: str | None = CRITICAL_VECTOR, version: str | None = "3.1") -> None:
        payload: dict[str, Any] = {"vuln_id": "CVE-2099-0001", "title": "t", "kev": False, "epss_score": 0.0}
        if vector:
            payload.update(cvss_vector=vector, cvss_version=version)
        self.vuln = grid.node(VULN, payload)
        self.package = grid.node(C + "package", {"ecosystem": "rpm", "distro": "amzn", "name": "openssl-libs", "version": "3.0.0-1"})
        self.stamper = Stamper()
        self.host = self.add_host("h1")
        self.group = grid.group("web")
        create_edge(self.host, self.group, MEMBER_OF)
        self.finding = self.add_finding(self.host, "F-1")

    def add_host(self, name: str) -> Entity:
        host = grid.host(name)
        create_edge(host, self.package, "INSTALLS_PACKAGE__computing_core")
        return host

    def add_finding(self, host: Entity, key: str) -> Entity:
        finding = grid.node(FINDING, {"source": "t", "source_key": key, "name": key, "status": "open"})
        create_edge(finding, self.vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(self.package, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        create_edge(finding, host, "FOUND_ON_COMPLIANCE_TARGET__compliance_core")
        return finding

    def stamp(self, type_slug: str, target: Entity | None = None, edge: str = STAMPS_HOST, **fields: Any) -> Entity:
        return self.stamper.stamp(type_slug, target or self.host, edge, **fields)

    def classify(
        self, level: str = "high", metrics: str = "CR:L/IR:L/AR:L", scope: str | None = "more_than_one"
    ) -> dict[str, Entity]:
        """Stamp the host with everything the method reads. The defaults are the paper's Example A: High, 8.0, N4."""
        made = {"criticality": self.stamp(CRITICALITY, level=level), "metrics": self.stamp(METRICS, metrics=metrics)}
        if scope is not None:
            made["scope"] = self.stamp(SCOPE, scope=scope)
        return made


def evaluations(scheme: str = "coalfire") -> list[Any]:
    return list(vdr.VdrEvaluation.objects.live().filter(scheme=scheme))


def only() -> Any:
    (evaluation,) = evaluations()
    return evaluation


def cited_types(evaluation: Any) -> list[tuple[str, list[str]]]:
    """`(target entity type, factors)` for every live CITES_INPUT edge of the evaluation."""
    edges = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default").filter(
        edge_type=CITES, from_entity_id=evaluation.entity_id
    )
    return sorted(
        (Entity.objects.get(pk=target).entity_type, sorted(properties["factors"]))
        for target, properties in edges.values_list("to_entity_id", "properties")
    )


def exposure_ids() -> list[str]:
    return [str(x.entity_id) for x in vdr.VdrExposure.objects.live().filter(status="open")]


SIX = sorted((t, ["pain"]) for t in (CRITICALITY, METRICS, SCOPE, VULN, CELL, EFFECT))


class TestOnePerOpenExposure:
    @pytest.mark.spec("req-coalfire-vdr-eval-1")
    @pytest.mark.spec("req-coalfire-vdr-eval-4")
    @pytest.mark.spec("req-coalfire-vdr-examples-1")
    def test_a_rated_exposure_gets_one_evaluation_with_the_papers_level(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        runs.expose()
        job = runs.evaluate()
        evaluation = only()
        (exposure,) = exposure_ids()
        assert (evaluation.pain, evaluation.evaluator, evaluation.scheme) == ("N4", "coalfire_vdr", "coalfire")
        assert evaluation.evaluated_at is not None
        assert (evaluation.likely_exploitable, evaluation.internet_reachable) == (None, None)
        assert evaluation.method_defaults is None
        assert str(evaluation.run_configuration_id) == str(runs.configuration.entity_id)
        assert evaluation.run_configuration_version == job.run_configuration_version
        edges = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default")
        assert (
            edges.filter(edge_type=EVALUATES, from_entity_id=evaluation.entity_id, to_entity_id=exposure).count() == 1
        )
        for text in ("Coalfire N4", "criticality high", "Base 9.8", "Environmental 8.0", "band high", "effect disruptive",
                     "agency scope more_than_one", "stamp test/s001 at host"):  # fmt: skip
            assert text in evaluation.rationale, evaluation.rationale

    @pytest.mark.spec("req-coalfire-vdr-eval-1")
    def test_every_open_exposure_gets_one_and_a_closed_one_keeps_what_it_had(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        second = estate.add_host("h2")
        closing = estate.add_finding(second, "F-2")
        runs.expose()
        runs.evaluate()
        assert len(evaluations()) == 2
        before = {str(e.entity_id): (e.pain, e.entity.version) for e in evaluations()}
        assert patch_node(closing.pk, {"status": "resolved"}).success
        runs.expose()
        assert len(exposure_ids()) == 1
        estate.stamp(CRITICALITY, second, level="high")  # would change the closed exposure's level
        job = runs.evaluate()
        assert job.effects_recorded == 0
        assert {str(e.entity_id): (e.pain, e.entity.version) for e in evaluations()} == before

    @pytest.mark.spec("req-coalfire-vdr-eval-1")
    def test_no_open_exposure_is_a_complete_run_that_writes_nothing(self, runs: Any) -> None:
        job = runs.evaluate()
        assert job.effects_recorded == 0
        assert evaluations() == []


class TestTheLevelCounts:
    @pytest.mark.spec("req-coalfire-vdr-eval-2")
    def test_the_base_reads_a_rated_level_and_a_configured_one(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        unclassified = estate.add_host("h2")
        estate.add_finding(unclassified, "F-2")
        runs.expose()
        runs.evaluate()
        backed = backed_factors(exposure_ids(), scheme="coalfire")
        by_default = {bool(e.method_defaults): e for e in evaluations()}
        assert by_default[True].method_defaults == {"pain": ["default_n_rating"]}
        assert sorted(f["pain"] for f in backed.values()) == ["N4", "N4"]
        assert all(f["likely_exploitable"] is None and f["internet_reachable"] is None for f in backed.values())

    @pytest.mark.spec("req-coalfire-vdr-eval-2")
    @pytest.mark.spec("req-coalfire-vdr-examples-2")
    def test_an_unclassified_asset_takes_the_configured_level_and_names_what_is_missing(self, runs: Any) -> None:
        Estate()
        runs.expose()
        runs.evaluate(configuration=runs.configure({"default_n_rating": "N3", "unstated_agency_scope": "one", "cvss_fallback_sources": []}))
        evaluation = only()
        assert evaluation.pain == "N3"  # the paper's Example B, under the paper's own fallback
        assert evaluation.method_defaults == {"pain": ["default_n_rating"]}
        assert "missing criticality, environmental_metrics" in evaluation.rationale
        assert "Base 9.8 (not used)" in evaluation.rationale
        (exposure,) = exposure_ids()
        assert backed_factors([exposure], scheme="coalfire")[exposure]["pain"] == "N3"


class TestInputsCited:
    @pytest.mark.spec("req-coalfire-vdr-eval-3")
    def test_a_rated_evaluation_cites_the_six_records_and_nothing_else(self, runs: Any) -> None:
        estate = Estate()
        made = estate.classify()
        runs.expose()
        runs.evaluate()
        evaluation = only()
        assert cited_types(evaluation) == SIX
        edges = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default").filter(
            edge_type=CITES, from_entity_id=evaluation.entity_id
        )
        targets = {str(t) for t in edges.values_list("to_entity_id", flat=True)}
        assert {str(made[k].pk) for k in made} | {str(estate.vuln.pk)} <= targets
        cell = cf.CalibrationCell.objects.live().get(criticality="high", severity_band="high")
        row = cf.EffectLevel.objects.live().get(effect="disruptive")
        assert {str(cell.entity_id), str(row.entity_id)} <= targets

    @pytest.mark.spec("req-coalfire-vdr-eval-3")
    def test_a_configured_level_cites_only_the_inputs_it_had(self, runs: Any) -> None:
        estate = Estate()
        estate.stamp(CRITICALITY, level="high")
        estate.stamp(SCOPE, scope="one")  # decides nothing: there is no effect to pick a level for
        runs.expose()
        runs.evaluate()
        assert cited_types(only()) == sorted([(CRITICALITY, ["pain"]), (VULN, ["pain"])])

    @pytest.mark.spec("req-coalfire-vdr-eval-9")
    def test_an_unstated_scope_uses_the_setting_and_says_so(self, runs: Any) -> None:
        estate = Estate()
        estate.classify(scope=None)
        runs.expose()
        runs.evaluate()
        evaluation = only()
        assert evaluation.pain == "N4"  # disruptive, more than one agency by the setting
        assert evaluation.method_defaults == {"pain": ["unstated_agency_scope"]}
        assert "from the setting unstated_agency_scope" in evaluation.rationale
        assert SCOPE not in [t for t, _ in cited_types(evaluation)]
        runs.evaluate(configuration=runs.configure({"default_n_rating": "N4", "unstated_agency_scope": "one", "cvss_fallback_sources": []}))
        assert only().pain == "N3"

    @pytest.mark.spec("req-coalfire-vdr-eval-2")
    @pytest.mark.parametrize(("vector", "version", "reason"), [(None, None, "no_vector"), ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "4.0", "unsupported_version")])  # fmt: skip
    def test_a_vector_the_method_cannot_score_takes_the_configured_level(
        self, runs: Any, vector: Any, version: Any, reason: str
    ) -> None:
        estate = Estate(vector=vector, version=version)
        estate.classify()
        runs.expose()
        runs.evaluate()
        evaluation = only()
        assert evaluation.pain == "N4"
        assert evaluation.method_defaults == {"pain": ["default_n_rating"]}
        assert "missing cvss_vector" in evaluation.rationale
        assert reason in evaluation.rationale


class TestSafeToRunAgain:
    @pytest.mark.spec("req-coalfire-vdr-eval-5")
    def test_a_second_run_over_an_unchanged_grid_submits_nothing(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        runs.expose()
        first = runs.evaluate()
        assert first.effects_recorded == 1
        before = (only().entity.version, only().evaluated_at)
        second = runs.evaluate()
        assert second.effects_recorded == 0
        assert (only().entity.version, only().evaluated_at) == before

    @pytest.mark.spec("req-coalfire-vdr-eval-5")
    def test_a_changed_stamp_resends_only_the_evaluations_it_decides(self, runs: Any) -> None:
        estate = Estate()
        made = estate.classify()
        other = estate.add_host("h2")
        estate.add_finding(other, "F-2")
        estate.stamp(CRITICALITY, other, level="low")
        estate.stamp(METRICS, other)
        runs.expose()
        runs.evaluate()
        versions = {e.finding_source_key: e.entity.version for e in evaluations()}
        assert patch_node(made["criticality"].pk, {"level": "low"}).success
        runs.evaluate()
        after = {e.finding_source_key: (e.entity.version, e.pain) for e in evaluations()}
        assert after["F-2"][0] == versions["F-2"]
        assert after["F-1"][0] > versions["F-1"]
        assert after["F-1"][1] == "N2"  # low criticality, high band: narrow

    @pytest.mark.spec("req-coalfire-vdr-eval-5")
    def test_a_citation_that_no_longer_holds_is_removed(self, runs: Any) -> None:
        estate = Estate()
        made = estate.classify()
        runs.expose()
        runs.evaluate()
        assert delete_node(made["scope"].pk).success
        runs.evaluate()
        assert SCOPE not in [t for t, _ in cited_types(only())]
        assert len(cited_types(only())) == 5

    @pytest.mark.spec("req-coalfire-vdr-eval-5")
    def test_a_missing_edge_is_put_back(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        runs.expose()
        runs.evaluate()
        evaluation = only()
        edge = (
            read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default")
            .filter(edge_type=CITES, from_entity_id=evaluation.entity_id, to_entity_id=estate.vuln.pk)
            .values_list("entity_id", flat=True)
            .get()
        )
        from tap_grid.services import delete_edge_by_entity

        assert delete_edge_by_entity(edge).success
        assert len(cited_types(only())) == 5
        runs.evaluate()
        assert cited_types(only()) == SIX

    @pytest.mark.spec("req-coalfire-vdr-eval-5")
    def test_a_large_run_is_written_in_several_batches(self, runs: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        estate = Estate()
        estate.classify()
        for n in range(2, 5):
            estate.add_finding(estate.add_host(f"h{n}"), f"F-{n}")
        monkeypatch.setattr(action, "CHUNK_ROWS", 8)  # a rated evaluation is 8 rows, an unclassified one 3
        runs.expose()
        job = runs.evaluate()
        assert len(evaluations()) == 4
        assert job.effects_recorded == 3  # 8 rows, then 3 + 3, then 3
        assert runs.evaluate().effects_recorded == 0


class TestRepairs:
    @pytest.mark.spec("req-coalfire-vdr-eval-4")
    def test_a_factor_another_writer_set_is_cleared(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        runs.expose()
        runs.evaluate()
        evaluation = only()
        # Written at model level: the base refuses a service-layer patch of an evaluation that carries a run
        # configuration id (its stored UUID fails the field's own string schema), which is the base's to fix.
        vdr.VdrEvaluation.objects.filter(pk=evaluation.pk).update(likely_exploitable=False, internet_reachable=False)
        assert only().likely_exploitable is False
        job = runs.evaluate()
        assert job.effects_recorded == 1
        assert (only().likely_exploitable, only().internet_reachable) == (None, None)
        assert runs.evaluate().effects_recorded == 0
        (exposure,) = exposure_ids()
        backed = backed_factors([exposure], scheme="coalfire")[exposure]
        assert (backed["likely_exploitable"], backed["internet_reachable"]) == (None, None)

    @pytest.mark.spec("req-coalfire-vdr-eval-1")
    def test_an_edge_to_an_exposure_that_is_not_its_own_is_removed(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        estate.add_finding(estate.add_host("h2"), "F-2")
        runs.expose()
        runs.evaluate()
        by_key = {e.finding_source_key: e for e in evaluations()}
        edges = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default").filter(edge_type=EVALUATES)
        own = {str(e): str(x) for e, x in edges.values_list("from_entity_id", "to_entity_id")}
        stray_target = Entity.objects.get(pk=own[str(by_key["F-2"].entity_id)])
        create_edge(Entity.objects.get(pk=by_key["F-1"].entity_id), stray_target, EVALUATES)
        assert edges.count() == 3
        runs.evaluate()
        assert {str(e): str(x) for e, x in edges.values_list("from_entity_id", "to_entity_id")} == own
        assert edges.count() == 2
        assert runs.evaluate().effects_recorded == 0


class TestOtherSchemes:
    @pytest.mark.spec("req-coalfire-vdr-eval-6")
    def test_an_evaluation_of_another_scheme_is_left_as_it_is(self, runs: Any) -> None:
        from tap_plugin.fedramp_20x_vdr.exposures import evaluation_key, open_exposure_rows

        estate = Estate()
        estate.classify()
        runs.expose()
        (row,) = open_exposure_rows()
        other = grid.node(
            "fedramp_20x_vdr__vdr_evaluation",
            {**evaluation_key(row, "max"), "pain": "N5", "evaluator": "a person", "rationale": "by hand"},
            dimensions={"fedramp.rule": "vdr", "vdr.scheme": "max"},
        )
        version = Entity.objects.get(pk=other.pk).version
        runs.evaluate()
        assert Entity.objects.get(pk=other.pk).version == version
        assert [e.pain for e in evaluations("max")] == ["N5"]
        assert [e.pain for e in evaluations()] == ["N4"]


class TestRegistration:
    @pytest.mark.spec("req-coalfire-vdr-eval-7")
    def test_the_scheme_is_registered_to_the_action_and_takes_no_evidence(self, runs: Any) -> None:
        method = registered_method("coalfire")
        assert method is not None
        assert (method.evaluator, method.accepts_evidence) == ("coalfire_vdr", False)
        assert tuple(method.collector) == ("coalfire_vdr", "coalfire_eval")
        assert sorted(method.documented_defaults) == ["default_n_rating", "unstated_agency_scope"]
        estate = Estate()
        estate.classify()
        estate.add_finding(estate.add_host("h2"), "F-2")
        runs.expose()
        runs.evaluate()
        assert method_input_problems() == []

    @pytest.mark.spec("req-coalfire-vdr-eval-7")
    def test_an_unregistered_scheme_writes_nothing(self, runs: Any, method_registry: Any) -> None:
        Estate()
        runs.expose()
        method_registry._REGISTRY.pop("coalfire")  # noqa: SLF001
        job = runs.evaluate(ok=False)
        assert job.status == "failed"
        assert evaluations() == []

    @pytest.mark.spec("req-coalfire-vdr-eval")
    def test_every_choice_is_declared(self) -> None:
        from tap_cares.actions import NO_SECRETS, NO_SELF_TEST

        cls = action.CoalfireEvalAction
        assert (cls.SECRETS, cls.SELF_TEST) == (NO_SECRETS, NO_SELF_TEST)
        assert (cls.OVERLAP_WITHIN_CONFIGURATION, cls.OVERLAP_ACROSS_CONFIGURATIONS) == (False, False)
        assert cls.CONFIG_SCHEMA_VERSION == 2


class TestSettings:
    @pytest.mark.spec("req-coalfire-vdr-eval-8")
    @pytest.mark.spec("req-coalfire-vdr-eval-9")
    def test_both_settings_are_required_and_have_no_default(self) -> None:
        schema = action.CONFIG_SCHEMA
        assert sorted(schema["required"]) == ["cvss_fallback_sources", "default_n_rating", "unstated_agency_scope"]
        assert sorted(schema["properties"]) == sorted(schema["required"])
        assert schema["additionalProperties"] is False
        assert all("default" not in prop for prop in schema["properties"].values())
        assert schema["properties"]["default_n_rating"]["enum"] == ["N1", "N2", "N3", "N4", "N5"]
        assert schema["properties"]["unstated_agency_scope"]["enum"] == ["one", "more_than_one"]

    @pytest.mark.spec("req-coalfire-vdr-eval-8")
    @pytest.mark.spec("req-coalfire-vdr-eval-9")
    @pytest.mark.parametrize(
        "settings",
        [
            {},
            {"default_n_rating": "N4"},
            {"unstated_agency_scope": "one", "cvss_fallback_sources": []},
            {"default_n_rating": "N6", "unstated_agency_scope": "one", "cvss_fallback_sources": []},
            {"default_n_rating": "N4", "unstated_agency_scope": "unstated"},
            {"default_n_rating": "N4", "unstated_agency_scope": "one", "extra": 1},
            {"default_n_rating": "N4", "unstated_agency_scope": "one"},
            {"default_n_rating": "N4", "unstated_agency_scope": "one", "cvss_fallback_sources": ["NVD"]},
            {"default_n_rating": "N4", "unstated_agency_scope": "one", "cvss_fallback_sources": ["CNA:x", "CNA:x"]},
        ],
    )
    def test_a_configuration_without_them_is_refused_at_save(self, runs: Any, settings: dict[str, Any]) -> None:
        with pytest.raises(Exception):  # noqa: B017, PT011 - the configuration service's refusal type is not public
            runs.configure(settings)

    @pytest.mark.spec("req-coalfire-vdr-eval-8")
    @pytest.mark.parametrize("level", ["N1", "N2", "N3", "N4", "N5"])
    def test_the_configured_level_is_the_level_written(self, runs: Any, level: str) -> None:
        Estate()
        runs.expose()
        runs.evaluate(configuration=runs.configure({"default_n_rating": level, "unstated_agency_scope": "one", "cvss_fallback_sources": []}))
        assert only().pain == level
        assert f"Coalfire {level} from the setting default_n_rating" in only().rationale


class TestSeveralConfigurations:
    @pytest.mark.spec("req-coalfire-vdr-eval-10")
    def test_the_last_run_wins_and_each_evaluation_records_who_wrote_it(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        estate.add_finding(estate.add_host("h2"), "F-2")  # unclassified: takes the configured level
        runs.expose()
        second = runs.configure({"default_n_rating": "N2", "unstated_agency_scope": "more_than_one", "cvss_fallback_sources": []})
        runs.evaluate()
        assert sorted(e.pain for e in evaluations()) == ["N4", "N4"]
        job = runs.evaluate(configuration=second)  # no run refuses because another configuration exists
        by_key = {e.finding_source_key: e for e in evaluations()}
        assert (by_key["F-1"].pain, by_key["F-2"].pain) == ("N4", "N2")
        # Every evaluation carries the configuration of the last run, so one configuration is authoritative.
        assert {str(e.run_configuration_id) for e in evaluations()} == {str(second.entity_id)}
        assert job.effects_recorded == 1
        runs.evaluate()
        assert {str(e.run_configuration_id) for e in evaluations()} == {str(runs.configuration.entity_id)}
        assert sorted(e.pain for e in evaluations()) == ["N4", "N4"]

    @pytest.mark.spec("req-coalfire-vdr-eval-10")
    def test_a_changed_configuration_resends_what_it_changes(self, runs: Any) -> None:
        Estate()
        runs.expose()
        first = runs.evaluate()
        runs.reconfigure(runs.configuration, {"default_n_rating": "N5", "unstated_agency_scope": "more_than_one", "cvss_fallback_sources": []})
        second = runs.evaluate()
        assert only().pain == "N5"
        assert only().run_configuration_version == second.run_configuration_version > first.run_configuration_version


class TestTables:
    @pytest.mark.spec("req-coalfire-vdr-calibration-3")
    def test_an_edited_cell_changes_the_level(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        runs.expose()
        runs.evaluate()
        cell = cf.CalibrationCell.objects.live().get(criticality="high", severity_band="high")
        assert patch_node(cell.entity_id, {"effect": "debilitating"}).success
        runs.evaluate()
        assert only().pain == "N5"

    @pytest.mark.spec("req-coalfire-vdr-calibration-3")
    def test_a_missing_cell_fails_the_run_and_names_the_cell(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()
        runs.expose()
        cell = cf.CalibrationCell.objects.live().get(criticality="high", severity_band="high")
        assert delete_node(cell.entity_id).success
        job = runs.evaluate(ok=False)
        assert job.status == "failed"
        assert "criticality high, band high" in json.dumps(job.report)
        assert evaluations() == []

    @pytest.mark.spec("req-coalfire-vdr-calibration-3")
    def test_a_missing_cell_no_exposure_needs_still_fails_the_run(self, runs: Any) -> None:
        estate = Estate()
        estate.classify()  # needs the high, high cell only
        runs.expose()
        unused = cf.CalibrationCell.objects.live().get(criticality="low", severity_band="critical")
        assert delete_node(unused.entity_id).success
        job = runs.evaluate(ok=False)
        assert job.status == "failed"
        assert "criticality low, band critical" in json.dumps(job.report)
        assert evaluations() == []

    @pytest.mark.spec("req-coalfire-vdr-calibration-3")
    def test_an_incomplete_table_fails_a_run_over_an_empty_grid(self, runs: Any) -> None:
        row = cf.EffectLevel.objects.live().get(effect="narrow")
        assert delete_node(row.entity_id).success
        job = runs.evaluate(ok=False)
        assert job.status == "failed"
        assert "effect level row for effect narrow" in json.dumps(job.report)


class TestStampLevels:
    @pytest.mark.spec("req-coalfire-vdr-eval-1")
    @pytest.mark.spec("req-coalfire-vdr-examples-4")
    def test_a_group_stamp_rates_a_host_and_a_reclassification_moves_the_level(self, runs: Any) -> None:
        estate = Estate(vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L")  # Base 6.3
        criticality = estate.stamp(CRITICALITY, estate.group, STAMPS_GROUP, level="moderate")
        estate.stamp(METRICS, estate.group, STAMPS_GROUP, metrics="CR:M")
        estate.stamp(SCOPE, estate.group, STAMPS_GROUP, scope="one")
        runs.expose()
        runs.evaluate()
        assert only().pain == "N2"  # the paper's Example D: Moderate, Medium band, Narrow
        assert "at group" in only().rationale
        assert patch_node(criticality.pk, {"level": "high"}).success
        estate.stamp(SCOPE, scope="more_than_one")  # on the host, which is read before the group
        runs.evaluate()
        assert only().pain == "N4"  # reclassified High, more than one agency: Disruptive

    @pytest.mark.spec("req-coalfire-vdr-eval-1")
    def test_a_program_stamp_rates_a_finding_its_program_owns(self, runs: Any) -> None:
        vuln = grid.node(VULN, {"vuln_id": "CVE-2099-0002", "title": "t", "kev": False, "epss_score": 0.0, "cvss_vector": CRITICAL_VECTOR, "cvss_version": "3.1"})  # fmt: skip
        root = grid.node(C + "package", {"ecosystem": "pypi", "distro": NO_DISTRO, "name": "app", "version": "1.0"})
        image = grid.node(
            C + "host", {"stable_id": "image", "kind": "container"}, dimensions={"tap.computing.host_type": "assert"}
        )
        create_edge(image, root, "INSTALLS_PACKAGE__computing_core")
        container = grid.node(
            C + "host",
            {"stable_id": "container", "kind": "container"},
            dimensions={"tap.computing.host_type": "assert"},
        )
        create_edge(container, image, "RUNS_IMAGE__computing_core")
        program = grid.program("container", "app")
        create_edge(program, root, "RUNS_PACKAGE__computing_core")
        create_edge(container, program, "RUNS_PROGRAM__computing_core")
        finding = grid.node(FINDING, {"source": "t", "source_key": "P-1", "name": "P-1", "status": "open"})
        create_edge(finding, vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(root, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        stamper = Stamper()
        stamper.stamp(CRITICALITY, program, STAMPS_PROGRAM, level="low")
        stamper.stamp(METRICS, program, STAMPS_PROGRAM, metrics="CR:L/IR:L/AR:L/MAV:L/MPR:H/MC:L/MI:L/MA:L")
        runs.expose()
        runs.evaluate()
        evaluation = only()
        assert evaluation.owner_kind == "program"
        assert evaluation.pain == "N1"  # the paper's Example C: Low criticality, 2.7, Minimal
        assert "Environmental 2.7" in evaluation.rationale
        assert "at program" in evaluation.rationale


@pytest.mark.spec("req-coalfire-vdr-cvss-fallback")
def test_a_version_1_configuration_is_refused_until_the_fallback_sources_are_declared() -> None:
    """Q209a: version 2 adds a required setting with no default, so the 1->2 step refuses and names it."""
    step = action.CoalfireEvalAction.CONFIG_MIGRATIONS[2]
    with pytest.raises(ValueError, match="cvss_fallback_sources"):
        step({"default_n_rating": "N4", "unstated_agency_scope": "one"})
