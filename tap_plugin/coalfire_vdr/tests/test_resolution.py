"""Which stamp decides each input of an exposure (`req-coalfire-vdr-resolution`)."""

from __future__ import annotations

from typing import Any

import pytest
import tap_plugin.coalfire_vdr.models as cf  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
from tap_plugin.coalfire_vdr.resolution import load_stamps, resolve, row_programs

from tap_grid.models import Entity
from tap_grid.services import create_edge

from . import grid
from .grid import CRITICALITY, MEMBER_OF, METRICS, SCOPE, STAMPS_GROUP, STAMPS_HOST, STAMPS_PROGRAM, Stamper

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

CRITICAL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class Asset:
    """One host in one group, running one program, and the reach row of a finding the program owns."""

    def __init__(self) -> None:
        self.host = grid.host("h1")
        self.group = grid.group("web")
        create_edge(self.host, self.group, MEMBER_OF)
        self.program = grid.program("h1", "api")
        self.stamper = Stamper()

    def row(self, **changes: Any) -> dict[str, Any]:
        return {
            "owner_kind": "program",
            "owner_id": str(self.program.pk),
            "host_id": str(self.host.pk),
            "programs": [{"id": str(self.program.pk), "name": "api"}],
            **changes,
        }

    def stamp(self, type_slug: str, at: str, **fields: Any) -> Entity:
        target, edge = {
            "program": (self.program, STAMPS_PROGRAM),
            "host": (self.host, STAMPS_HOST),
            "group": (self.group, STAMPS_GROUP),
        }[at]
        return self.stamper.stamp(type_slug, target, edge, **fields)

    def resolve(self, row: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        row = row or self.row()
        index = load_stamps(row_programs(row), [row["host_id"]] if row.get("host_id") else [])
        return resolve(row, index, **kwargs)


@pytest.fixture
def asset() -> Asset:
    return Asset()


class TestOrder:
    @pytest.mark.spec("req-coalfire-vdr-resolution-1")
    @pytest.mark.parametrize("type_slug", [CRITICALITY, METRICS, SCOPE])
    def test_the_program_decides_then_the_host_then_the_group(self, asset: Asset, type_slug: str) -> None:
        kind = {CRITICALITY: "criticality", METRICS: "environmental_metrics", SCOPE: "agency_scope"}[type_slug]
        on_group = asset.stamp(type_slug, "group")
        found = getattr(asset.resolve(), kind)
        assert (found.stamp_id, found.found_at) == (str(on_group.pk), "group")
        on_host = asset.stamp(type_slug, "host")
        found = getattr(asset.resolve(), kind)
        assert (found.stamp_id, found.found_at) == (str(on_host.pk), "host")
        on_program = asset.stamp(type_slug, "program")
        found = getattr(asset.resolve(), kind)
        assert (found.stamp_id, found.found_at) == (str(on_program.pk), "program")

    @pytest.mark.spec("req-coalfire-vdr-resolution-1")
    def test_a_low_program_on_a_high_host_resolves_low(self, asset: Asset) -> None:
        asset.stamp(CRITICALITY, "host", level="high")
        asset.stamp(CRITICALITY, "group", level="high")
        low = asset.stamp(CRITICALITY, "program", level="low")
        found = asset.resolve().criticality
        assert (found.stamp.level, found.found_at, found.stamp_id) == ("low", "program", str(low.pk))

    @pytest.mark.spec("req-coalfire-vdr-resolution-1")
    def test_a_row_a_host_owns_reads_no_program_stamp(self, asset: Asset) -> None:
        asset.stamp(CRITICALITY, "program", level="low")
        on_host = asset.stamp(CRITICALITY, "host", level="high")
        found = asset.resolve(asset.row(owner_kind="host", owner_id=str(asset.host.pk), programs=[])).criticality
        assert (found.stamp_id, found.found_at) == (str(on_host.pk), "host")

    @pytest.mark.spec("req-coalfire-vdr-resolution-1")
    def test_a_program_the_rows_container_runs_counts_as_the_rows_program(self, asset: Asset) -> None:
        on_program = asset.stamp(SCOPE, "program", scope="more_than_one")
        row = asset.row(owner_kind="container", owner_id="01a00000-0000-7000-8000-000000000001")
        assert asset.resolve(row).agency_scope.stamp_id == str(on_program.pk)


class TestInputsApart:
    @pytest.mark.spec("req-coalfire-vdr-resolution-2")
    def test_each_input_is_found_at_its_own_level(self, asset: Asset) -> None:
        asset.stamp(CRITICALITY, "program", level="high")
        asset.stamp(METRICS, "host")
        asset.stamp(SCOPE, "group", scope="more_than_one")
        found = asset.resolve()
        assert (found.criticality.found_at, found.environmental_metrics.found_at, found.agency_scope.found_at) == (
            "program",
            "host",
            "group",
        )
        assert found.missing == ()


class TestWithinALevel:
    @pytest.mark.spec("req-coalfire-vdr-resolution-3")
    def test_the_higher_criticality_decides(self, asset: Asset) -> None:
        asset.stamp(CRITICALITY, "host", level="low")
        high = asset.stamp(CRITICALITY, "host", level="high")
        asset.stamp(CRITICALITY, "host", level="moderate")
        assert asset.resolve().criticality.stamp_id == str(high.pk)

    @pytest.mark.spec("req-coalfire-vdr-resolution-3")
    def test_more_than_one_agency_decides(self, asset: Asset) -> None:
        more = asset.stamp(SCOPE, "program", scope="more_than_one")
        asset.stamp(SCOPE, "program", scope="one")
        assert asset.resolve().agency_scope.stamp_id == str(more.pk)

    @pytest.mark.spec("req-coalfire-vdr-resolution-3")
    def test_the_fragment_that_scores_this_finding_higher_decides(self, asset: Asset) -> None:
        asset.stamp(METRICS, "host", metrics="CR:L/IR:L/AR:L/MAV:L/MPR:H/MC:L/MI:L/MA:L")  # 2.7 for this vector
        higher = asset.stamp(METRICS, "host", metrics="CR:L/IR:L/AR:L")  # 8.0
        found = asset.resolve(vector=CRITICAL_VECTOR, version="3.1").environmental_metrics
        assert found.stamp_id == str(higher.pk)

    @pytest.mark.spec("req-coalfire-vdr-resolution-3")
    def test_equal_candidates_resolve_to_the_same_stamp_on_every_read(self, asset: Asset) -> None:
        first = asset.stamp(CRITICALITY, "host", level="high")
        asset.stamp(CRITICALITY, "host", level="high")
        metrics = asset.stamp(METRICS, "host", metrics="CR:L")
        asset.stamp(METRICS, "host", metrics="IR:L")
        for _ in range(2):
            found = asset.resolve()  # no vector: the fragments cannot be compared
            assert found.criticality.stamp_id == str(first.pk)
            assert found.environmental_metrics.stamp_id == str(metrics.pk)

    @pytest.mark.spec("req-coalfire-vdr-resolution-3")
    def test_a_stricter_stamp_at_a_lower_level_does_not_decide(self, asset: Asset) -> None:
        one = asset.stamp(SCOPE, "host", scope="one")
        asset.stamp(SCOPE, "group", scope="more_than_one")
        assert asset.resolve().agency_scope.stamp_id == str(one.pk)

    @pytest.mark.spec("req-coalfire-vdr-resolution-3")
    def test_a_host_in_two_groups_reads_both(self, asset: Asset) -> None:
        second = grid.group("batch")
        create_edge(asset.host, second, MEMBER_OF)
        asset.stamp(CRITICALITY, "group", level="low")
        high = asset.stamper.stamp(CRITICALITY, second, STAMPS_GROUP, level="high")
        assert asset.resolve().criticality.stamp_id == str(high.pk)


class TestMissing:
    @pytest.mark.spec("req-coalfire-vdr-resolution-4")
    def test_an_unstamped_row_returns_every_input_as_missing(self, asset: Asset) -> None:
        found = asset.resolve()
        assert (found.criticality, found.environmental_metrics, found.agency_scope) == (None, None, None)
        assert found.missing == ("criticality", "environmental_metrics", "agency_scope")

    @pytest.mark.spec("req-coalfire-vdr-resolution-4")
    def test_a_row_with_no_host_and_no_program_is_missing_everything(self, asset: Asset) -> None:
        asset.stamp(CRITICALITY, "host")
        row = {"owner_kind": "none", "owner_id": None, "host_id": None, "programs": []}
        assert asset.resolve(row).missing == ("criticality", "environmental_metrics", "agency_scope")

    @pytest.mark.spec("req-coalfire-vdr-resolution-4")
    def test_a_stamp_on_another_asset_is_not_read(self, asset: Asset) -> None:
        other = grid.host("h2")
        asset.stamper.stamp(CRITICALITY, other, STAMPS_HOST, level="high")
        assert asset.resolve().criticality is None

    @pytest.mark.spec("req-coalfire-vdr-resolution-4")
    def test_a_retired_stamp_is_not_read(self, asset: Asset) -> None:
        from tap_grid.services import delete_node

        stamp = asset.stamp(CRITICALITY, "host")
        assert asset.resolve().criticality is not None
        assert delete_node(stamp.pk).success
        assert asset.resolve().criticality is None
