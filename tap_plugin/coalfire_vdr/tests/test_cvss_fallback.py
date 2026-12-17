"""The CVSS 3.x fallback (`req-coalfire-vdr-cvss-fallback`; George, Q209a, 2026-12-17).

An exposure whose vulnerability's own vector is CVSS 4.0 or 2.0 is scored from the first configured rating issuer
(`cvss_fallback_sources`) that rates the CVE in CVSS 3.x, 3.1 before 3.0; with none, it stays `unsupported_version`.
"""

from __future__ import annotations

from typing import Any

import pytest
from tap_grid.models import Entity
from tap_grid.services import create_edge, patch_node

from tap_plugin.coalfire_vdr.fallback import FallbackSettingError, sources_of

from . import grid
from .test_coalfire_eval import CITES, Estate, only
from .test_searches import seeded  # noqa: F401 - the autouse seed (the tables and the timeframe rows), used by name

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

RATING = "compliance_core__compliance_vulnerability_rating"
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
V2 = "AV:N/AC:L/Au:N/C:C/I:C/A:C"
AMAZON = "CSAF:https://alas.aws.amazon.com"
CSAF_31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # Base 9.8, Example A's vector: High, 8.0, N4
CSAF_30 = "CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"  # Base 1.8: a different level, so a wrong pick shows


def rating(estate: Estate, source_key: str, vector: str, version: str, *, issuer: str = "Amazon Linux", state: str = "current") -> Entity:
    node = grid.node(RATING, {"source": "vuln_mosaic", "source_key": source_key, "name": source_key, "state": state,
                              "issuer": issuer, "rating": "x", "cvss_vector": vector, "cvss_version": version})  # fmt: skip
    create_edge(node, estate.vuln, "RATES_COMPLIANCE_VULNERABILITY__compliance_core")
    return node


def settings(*sources: str) -> dict[str, Any]:
    return {"default_n_rating": "N5", "unstated_agency_scope": "one", "cvss_fallback_sources": list(sources)}


def cited(evaluation: Any) -> set[str]:
    from tap_grid.gryphon import read_scope

    return {
        str(t)
        for t in read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default")
        .filter(edge_type=CITES, from_entity_id=evaluation.entity_id)
        .values_list("to_entity_id", flat=True)
    }


class TestTheFallback:
    @pytest.mark.spec("req-coalfire-vdr-cvss-fallback")
    @pytest.mark.parametrize(("vector", "version"), [(V4, "4.0"), (V2, "2.0")])
    def test_a_4_0_or_2_0_vector_is_scored_from_the_first_listed_3x_rating(self, runs: Any, vector: str, version: str) -> None:
        estate = Estate(vector=vector, version=version)
        estate.classify()
        used = rating(estate, "csaf:https://alas.aws.amazon.com:CVE-2099-0001", CSAF_31, "3.1")
        rating(estate, "cna:other:CVE-2099-0001", CSAF_30, "3.0", issuer="Other CNA")
        runs.expose()
        runs.evaluate(configuration=runs.configure(settings(AMAZON, "CNA:other")))
        evaluation = only()
        assert evaluation.pain == "N4"  # Example A, from the 3.1 vector
        assert evaluation.method_defaults is None
        assert "CVSS 3.1 from Amazon Linux rating csaf:https://alas.aws.amazon.com:CVE-2099-0001" in evaluation.rationale
        assert "own_vector_not_3x" in evaluation.rationale
        assert str(used.pk) in cited(evaluation)

    @pytest.mark.spec("req-coalfire-vdr-cvss-fallback")
    def test_the_order_decides_and_3_1_beats_3_0_within_a_source(self, runs: Any) -> None:
        estate = Estate(vector=V4, version="4.0")
        estate.classify()
        rating(estate, "cna:other:CVE-2099-0001#a", CSAF_30, "3.0", issuer="Other CNA")
        rating(estate, "cna:other:CVE-2099-0001#b", CSAF_31, "3.1", issuer="Other CNA")
        rating(estate, "csaf:https://alas.aws.amazon.com:CVE-2099-0001", CSAF_30, "3.0")
        runs.expose()
        runs.evaluate(configuration=runs.configure(settings("CNA:other", AMAZON)))
        assert "rating cna:other:CVE-2099-0001#b" in only().rationale
        runs.evaluate(configuration=runs.configure(settings(AMAZON, "CNA:other")))
        assert "CVSS 3.0 from Amazon Linux rating csaf:https://alas.aws.amazon.com:CVE-2099-0001" in only().rationale

    @pytest.mark.spec("req-coalfire-vdr-cvss-fallback")
    def test_a_rating_whose_vector_declares_another_version_is_skipped(self, runs: Any) -> None:
        """A rating that states 3.1 while its vector declares 4.0 is not a 3.x rating: the next candidate is used."""
        estate = Estate(vector=V4, version="4.0")
        estate.classify()
        rating(estate, "cna:other:CVE-2099-0001#a", V4, "3.1", issuer="Other CNA")
        rating(estate, "csaf:https://alas.aws.amazon.com:CVE-2099-0001", CSAF_31, "3.1")
        runs.expose()
        runs.evaluate(configuration=runs.configure(settings("CNA:other", AMAZON)))
        assert "rating csaf:https://alas.aws.amazon.com:CVE-2099-0001" in only().rationale

    @pytest.mark.spec("req-coalfire-vdr-cvss-fallback")
    def test_with_no_listed_3x_rating_it_stays_unsupported_version(self, runs: Any) -> None:
        estate = Estate(vector=V4, version="4.0")
        estate.classify()
        rating(estate, "csaf:https://alas.aws.amazon.com:CVE-2099-0001", CSAF_31, "3.1", state="withdrawn")
        rating(estate, "csaf:https://other.example:CVE-2099-0001", CSAF_31, "3.1")  # not listed
        rating(estate, "csaf:https://alas.aws.amazon.com:CVE-2099-0002", CSAF_31, "3.1")  # another CVE's key
        runs.expose()
        for listed in ([], [AMAZON]):
            runs.evaluate(configuration=runs.configure(settings(*listed)))
            evaluation = only()
            assert evaluation.pain == "N5" and "unsupported_version" in evaluation.rationale
            assert "own_vector_not_3x" not in evaluation.rationale

    @pytest.mark.spec("req-coalfire-vdr-cvss-fallback")
    def test_an_own_3x_vector_is_never_replaced(self, runs: Any) -> None:
        estate = Estate()  # its own 3.1 vector
        estate.classify()
        rating(estate, "csaf:https://alas.aws.amazon.com:CVE-2099-0001", CSAF_30, "3.0")
        runs.expose()
        runs.evaluate(configuration=runs.configure(settings(AMAZON)))
        assert only().pain == "N4" and "own_vector_not_3x" not in only().rationale

    @pytest.mark.spec("req-coalfire-vdr-cvss-fallback")
    @pytest.mark.spec("req-coalfire-vdr-search-8")
    def test_the_pain_row_names_the_rating_used(self, runs: Any) -> None:
        from tap_plugin.coalfire_vdr.searches import pain

        estate = Estate(vector=V4, version="4.0")
        estate.classify()
        used = rating(estate, "csaf:https://alas.aws.amazon.com:CVE-2099-0001", CSAF_31, "3.1")
        runs.expose()
        configuration = runs.configure(settings(AMAZON))
        (row,) = pain.coalfire_pain(None, {"configuration_id": str(configuration.entity_id), "fedramp_class": "C"}, db_alias="default")["rows"]  # type: ignore[arg-type]
        assert row["cvss_fallback"] == {
            "rating_id": str(used.pk), "source_key": "csaf:https://alas.aws.amazon.com:CVE-2099-0001", "issuer": "Amazon Linux",
            "version": "3.1", "vector": CSAF_31, "source": AMAZON, "reason": "own_vector_not_3x",
        }  # fmt: skip
        assert row["fedramp_class"] == "c", "Q209c: upper case reads as lower"
        assert patch_node(used.pk, {"state": "withdrawn"}).success
        (row,) = pain.coalfire_pain(None, {"configuration_id": str(configuration.entity_id), "fedramp_class": "c"}, db_alias="default")["rows"]  # type: ignore[arg-type]
        assert row["cvss_fallback"] is None and row["unscorable_reason"] == "unsupported_version"


class TestTheSetting:
    @pytest.mark.spec("req-coalfire-vdr-cvss-fallback")
    def test_it_is_required_with_no_default_and_well_formed(self) -> None:
        assert sources_of({"cvss_fallback_sources": []}) == []
        assert sources_of({"cvss_fallback_sources": [AMAZON, "CNA:mitre"]}) == [AMAZON, "CNA:mitre"]
        for bad in ({}, {"cvss_fallback_sources": "CNA:x"}, {"cvss_fallback_sources": ["NVD"]},
                    {"cvss_fallback_sources": ["CNA:x", "CNA:x"]}, {"cvss_fallback_sources": ["CSAF: x"]}):  # fmt: skip
            with pytest.raises(FallbackSettingError):
                sources_of(bad)
