"""Coalfire criticality: how much the provider's customers depend on an asset (`req-coalfire-vdr-criticality`)."""

from typing import Any, ClassVar

from django.db import models

from tap_grid.event_time import Interval
from tap_grid.models import BaseModel, Entity, clamp_to_fields

from ..rating import CRITICALITIES
from ._stamp import SOURCE_SCHEMA, STAMP_KEY_SCHEMA, STATED_TEXT_SCHEMA


class CoalfireCriticality(BaseModel):
    """A person's judgment that an asset is of Low, Moderate or High criticality, with what the judgment rests on.

    The scale and its meaning are the Coalfire method's, which is why the type carries the method's name: another
    method's criticality would be another type. The stamp points at the program, host or host group it describes.

    Spec: specs/spec-coalfire-vdr-v0.md (req-coalfire-vdr-criticality).
    """

    ENTITY_TYPE: ClassVar[str] = "coalfire_vdr__coalfire_criticality"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("source", "stamp_key")
    # The level holds from when it was assigned; a stamp states no end. Null when the assigner recorded no time.
    EVENT_TIME = Interval("assigned_at", "created")
    ENTITY_NAME: ClassVar[str] = "Coalfire Criticality"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "The Coalfire method's criticality of a program, host or host group (low, moderate or high): how much the "
        "provider's customers depend on it, with the basis of the judgment."
    )
    ENTITY_ICON: ClassVar[str] = "coalfire-criticality"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"fedramp.rule": "vdr"}

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {"nodes": [{"type": "computing_core__program"}], "edges": [{"type": "STAMPS_PROGRAM__coalfire_vdr"}]},
        {"nodes": [{"type": "computing_core__host"}], "edges": [{"type": "STAMPS_HOST__coalfire_vdr"}]},
        {"nodes": [{"type": "computing_core__host_group"}], "edges": [{"type": "STAMPS_HOST_GROUP__coalfire_vdr"}]},
    ]
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        # An evaluation cites the records its level was computed from (req-coalfire-vdr-eval).
        {"nodes": [{"type": "fedramp_20x_vdr__vdr_evaluation"}], "edges": [{"type": "CITES_INPUT__fedramp_20x_vdr"}]},
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "source": SOURCE_SCHEMA,
        "stamp_key": STAMP_KEY_SCHEMA,
        "level": {"type": "string", "enum": list(CRITICALITIES)},
        "basis": STATED_TEXT_SCHEMA,
        "assigned_by": {"type": ["string", "null"], "minLength": 1, "maxLength": 255},
        "assigned_at": {"type": ["string", "null"], "format": "date-time"},
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        name: {"validation": "jsonschema", "schema": schema} for name, schema in FIELD_CRUD_SCHEMA.items()
    }
    CREATE_REQUIRED: ClassVar[list[str]] = ["source", "stamp_key", "level", "basis"]

    source = models.CharField(
        max_length=128, blank=True, default="", help_text="Who made the stamp. Half of the identity."
    )
    stamp_key = models.CharField(
        max_length=512,
        blank=True,
        default="",
        db_index=True,
        help_text="The source's own name for the stamp, unique within the source. Other half.",
    )
    level = models.CharField(max_length=8, blank=True, default="", help_text="low, moderate or high.")
    basis = models.TextField(
        blank=True,
        default="",
        help_text="What the level rests on: mission dependency, customer-facing status or federal data tier.",
    )
    assigned_by = models.CharField(  # noqa: DJ001
        max_length=255, null=True, blank=True, default=None, help_text="Who assigned the level. Null = not recorded."
    )
    assigned_at = models.DateTimeField(
        null=True, blank=True, default=None, help_text="When the level was assigned. Null = not recorded."
    )

    class Meta(BaseModel.Meta):
        db_table = "coalfire_vdr__coalfire_criticality"

    def get_name(self) -> str:
        return clamp_to_fields(f"{self.level} criticality: {self.stamp_key}", (Entity, "name"))

    def __str__(self) -> str:
        return self.get_name()
