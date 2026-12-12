"""Small builders the grid tests share: nodes and edges through the service layer."""

from __future__ import annotations

from typing import Any

from tap_grid.models import Entity
from tap_grid.services import create_edge, create_node

C = "computing_core__"
CRITICALITY = "coalfire_vdr__coalfire_criticality"
METRICS = "coalfire_vdr__environmental_metrics"
SCOPE = "coalfire_vdr__agency_scope"
CELL = "coalfire_vdr__calibration_cell"
EFFECT = "coalfire_vdr__effect_level"
STAMPS_PROGRAM = "STAMPS_PROGRAM__coalfire_vdr"
STAMPS_HOST = "STAMPS_HOST__coalfire_vdr"
STAMPS_GROUP = "STAMPS_HOST_GROUP__coalfire_vdr"
MEMBER_OF = "MEMBER_OF_HOST_GROUP__computing_core"

#: A valid payload for each stamp type, less its identity.
STAMP_FIELDS: dict[str, dict[str, Any]] = {
    CRITICALITY: {"level": "moderate", "basis": "customer-facing"},
    METRICS: {"metrics": "CR:L/IR:L/AR:L", "rationale": "holds no federal data"},
    SCOPE: {"scope": "one", "rationale": "a single-agency enclave"},
}


def node(type_slug: str, payload: dict[str, Any], dimensions: dict[str, str] | None = None) -> Entity:
    made = create_node(type_slug, payload, dimensions=dimensions)
    assert made.success, made.errors
    return Entity.objects.get(pk=made.entity_id)


def host(name: str) -> Entity:
    return node(
        C + "host", {"stable_id": name, "kind": "virtual_machine"}, dimensions={"tap.computing.host_type": "assert"}
    )


def group(name: str) -> Entity:
    return node(
        C + "host_group",
        {"stable_id": f"app={name}", "name": name},
        dimensions={"tap.computing.host_group_type": "assert"},
    )


def program(runner: str, name: str) -> Entity:
    from tap_plugin.computing_core.key_dimensions import HOST_TYPE_ENTRY
    from tap_plugin.computing_core.references import runner_ref

    runs_on = runner_ref(C + "host", {HOST_TYPE_ENTRY: "assert", "stable_id": runner})
    return node(C + "program", {"runs_on": runs_on, "program_name": name, "path": "", "entry": ""})


class Stamper:
    """Writes stamps with distinct keys and points each at its target."""

    def __init__(self) -> None:
        self.n = 0

    def stamp(self, type_slug: str, target: Entity | None = None, edge: str | None = None, **fields: Any) -> Entity:
        self.n += 1
        made = node(type_slug, {"source": "test", "stamp_key": f"s{self.n:03d}", **STAMP_FIELDS[type_slug], **fields})
        if target is not None and edge is not None:
            create_edge(made, target, edge)
        return made
