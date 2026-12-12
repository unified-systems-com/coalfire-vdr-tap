"""Effect level: one row of FedRAMP's effect-to-level table (`req-coalfire-vdr-effect-levels`)."""

from typing import Any, ClassVar

from django.db import models
from tap_plugin.fedramp_20x_vdr.levels import LEVELS

from tap_grid.event_time import NO_EVENT_TIME
from tap_grid.models import BaseModel

from ..rating import EFFECTS

_LEVEL: dict[str, Any] = {"type": "string", "enum": list(LEVELS)}


class EffectLevel(BaseModel):
    """The N-level of one customer effect, when one agency is affected and when more than one is.

    The table is FedRAMP's rule VER-EVA-EPA, which the paper reproduces as its Figure 2. It is rule text and not
    Coalfire's choice; it is here because this plugin is self-contained.

    Spec: specs/spec-coalfire-vdr-v0.md (req-coalfire-vdr-effect-levels).
    """

    ENTITY_TYPE: ClassVar[str] = "coalfire_vdr__effect_level"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("effect",)
    # A row of a published table; it records no time.
    EVENT_TIME = NO_EVENT_TIME
    ENTITY_NAME: ClassVar[str] = "Effect Level"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "One row of FedRAMP's table from customer effect to Potential Agency Impact level: the N-level when one "
        "agency is affected and when more than one is."
    )
    ENTITY_ICON: ClassVar[str] = "effect-level"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"fedramp.rule": "vdr"}

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        # An evaluation cites the records its level was computed from (req-coalfire-vdr-eval).
        {"nodes": [{"type": "fedramp_20x_vdr__vdr_evaluation"}], "edges": [{"type": "CITES_INPUT__fedramp_20x_vdr"}]},
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "effect": {"type": "string", "enum": list(EFFECTS)},
        "level_one_agency": _LEVEL,
        "level_more_than_one": _LEVEL,
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        name: {"validation": "jsonschema", "schema": schema} for name, schema in FIELD_CRUD_SCHEMA.items()
    }
    CREATE_REQUIRED: ClassVar[list[str]] = ["effect", "level_one_agency", "level_more_than_one"]

    effect = models.CharField(
        max_length=12, blank=True, default="", help_text="minimal, narrow, disruptive or debilitating."
    )
    level_one_agency = models.CharField(
        max_length=2, blank=True, default="", help_text="The N-level when one agency is affected."
    )
    level_more_than_one = models.CharField(
        max_length=2, blank=True, default="", help_text="The N-level when more than one agency is affected."
    )

    class Meta(BaseModel.Meta):
        db_table = "coalfire_vdr__effect_level"

    def get_name(self) -> str:
        return f"{self.effect}: {self.level_one_agency} for one agency, {self.level_more_than_one} for more than one"

    def __str__(self) -> str:
        return self.get_name()
