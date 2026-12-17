"""Shared fixtures: the base's exposure collector and this plugin's action, runnable inside a test."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest

TEST_SCOPE = "tap_plugin.coalfire_vdr.tests"
ACTION = "coalfire_vdr:coalfire_eval"
#: The playground's settings (`req-coalfire-vdr-eval-8`, `-9`); a test that needs others configures its own.
SETTINGS = {"default_n_rating": "N4", "unstated_agency_scope": "more_than_one", "cvss_fallback_sources": []}


class Runs:
    """Runs `fedramp_20x_vdr`'s exposure collector and the `coalfire_eval` action."""

    def __init__(self) -> None:
        from tap_cares.models import Action, Collector

        self.exposures = Collector.objects.get(collector_registry=f"{TEST_SCOPE}:vdr_exposures")
        self.action = Action.objects.get(action_registry=ACTION)
        self.configuration = self.configure(dict(SETTINGS))

    @staticmethod
    def configure(settings: dict[str, Any], name: str | None = None) -> Any:
        from tap_cares.services import create_run_configuration

        return create_run_configuration(
            component=ACTION, name=name or f"coalfire {uuid.uuid4().hex[:6]}", settings=settings
        )

    @staticmethod
    def reconfigure(configuration: Any, settings: dict[str, Any]) -> Any:
        from tap_cares.services.run_configuration import update_run_configuration

        return update_run_configuration(configuration.entity_id, settings=settings)

    def expose(self) -> Any:
        """Keep the exposures equal to the reach (the base's collector, which an instance schedules first)."""
        from tap_cares.services import run_collection

        job = run_collection(self.exposures)
        job.refresh_from_db()
        assert (job.status, job.conclusion) == ("complete", "complete"), job.report
        return job

    def evaluate(self, *, ok: bool = True, configuration: Any = None) -> Any:
        from tap_cares.services import run_action

        job = run_action(
            self.action,
            run_configuration=configuration or self.configuration,
            manual_run=True,
            manual_run_source="test",
        )
        job.refresh_from_db()
        if ok:
            assert (job.status, job.conclusion) == ("complete", "complete"), job.report
        return job


@pytest.fixture
def runs(transactional_db: Any) -> Iterator[Runs]:
    """The exposure collector registered under the test scope, and the action's node materialized as boot does it."""
    from tap_plugin.fedramp_20x_vdr.collectors.vdr_exposures.collector import VdrExposuresCollector

    from tap.pytest_harness import isolated_registry
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.registry import (
        collector_registry,
        reconcile_action_nodes,
        reconcile_collector_nodes,
        register_collector,
    )
    from tap_cares.tests.fakes import seed_test_configurations

    with isolated_registry(collector_registry):
        register_collector(
            key="vdr_exposures",
            cls=VdrExposuresCollector,
            scope=TEST_SCOPE,
            name="exposures fixture",
            description="fixture",
        )
        reconcile_collector_nodes()
        with acting_as(get_builtin_actor(BOOTLOADER)):
            reconcile_action_nodes()
        seed_test_configurations()
        yield Runs()


@pytest.fixture
def method_registry() -> Iterator[Any]:
    """The base's method registry, restored after the test, so a test may remove or change a registration."""
    from tap_plugin.fedramp_20x_vdr import methods

    saved = dict(methods._REGISTRY)  # noqa: SLF001
    try:
        yield methods
    finally:
        methods._REGISTRY.clear()  # noqa: SLF001
        methods._REGISTRY.update(saved)  # noqa: SLF001
