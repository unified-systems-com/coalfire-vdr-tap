"""Calibration cell: one cell of the paper's Figure 3 (`req-coalfire-vdr-calibration`)."""

from typing import Any, ClassVar

from django.db import models

from tap_grid.event_time import NO_EVENT_TIME
from tap_grid.models import BaseModel

from ..cvss import BANDS
from ..rating import CRITICALITIES, EFFECTS

SEVERITY_BANDS: tuple[str, ...] = tuple(name for name, _ in reversed(BANDS))


class CalibrationCell(BaseModel):
    """The customer effect for one criticality and one severity band of the Environmental score.

    The paper asks a provider to publish its calibration, so the table is data a provider can read and change, with
    history, and the method reads it from the grid: no cell is a constant in code.

    Spec: specs/spec-coalfire-vdr-v0.md (req-coalfire-vdr-calibration).
    """

    ENTITY_TYPE: ClassVar[str] = "coalfire_vdr__calibration_cell"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("criticality", "severity_band")
    # A row of a table the provider sets; it records no time.
    EVENT_TIME = NO_EVENT_TIME
    ENTITY_NAME: ClassVar[str] = "Calibration Cell"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "One cell of the Coalfire calibration table: the customer effect (minimal, narrow, disruptive or "
        "debilitating) of a finding in one CVSS Environmental severity band on an asset of one criticality."
    )
    ENTITY_ICON: ClassVar[str] = "calibration-cell"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"fedramp.rule": "vdr"}

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        # An evaluation cites the records its level was computed from (req-coalfire-vdr-eval).
        {"nodes": [{"type": "fedramp_20x_vdr__vdr_evaluation"}], "edges": [{"type": "CITES_INPUT__fedramp_20x_vdr"}]},
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "criticality": {"type": "string", "enum": list(CRITICALITIES)},
        "severity_band": {"type": "string", "enum": list(SEVERITY_BANDS)},
        "effect": {"type": "string", "enum": list(EFFECTS)},
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        name: {"validation": "jsonschema", "schema": schema} for name, schema in FIELD_CRUD_SCHEMA.items()
    }
    CREATE_REQUIRED: ClassVar[list[str]] = ["criticality", "severity_band", "effect"]

    criticality = models.CharField(max_length=8, blank=True, default="", help_text="low, moderate or high.")
    severity_band = models.CharField(
        max_length=8,
        blank=True,
        default="",
        help_text="The band of the Environmental score: low, medium, high or critical.",
    )
    effect = models.CharField(
        max_length=12, blank=True, default="", help_text="minimal, narrow, disruptive or debilitating."
    )

    class Meta(BaseModel.Meta):
        db_table = "coalfire_vdr__calibration_cell"

    def get_name(self) -> str:
        return f"{self.criticality} criticality, {self.severity_band} severity: {self.effect}"

    def __str__(self) -> str:
        return self.get_name()
