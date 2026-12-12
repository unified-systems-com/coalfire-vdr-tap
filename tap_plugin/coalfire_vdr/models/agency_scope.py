"""Agency scope: whether one agency or more than one is affected through an asset (`req-coalfire-vdr-agency-scope`)."""

from typing import Any, ClassVar

from django.db import models

from tap_grid.event_time import NO_EVENT_TIME
from tap_grid.models import BaseModel, Entity, clamp_to_fields

from ..rating import SCOPES
from ._stamp import SOURCE_SCHEMA, STAMP_KEY_SCHEMA, STATED_TEXT_SCHEMA


class AgencyScope(BaseModel):
    """A statement that an effect on an asset reaches one agency, or more than one, with the reason.

    FedRAMP's effect table needs it, and the grid holds no record of which agencies use which part of an offering.
    An asset with no such stamp has an unstated scope; there is no value to write for that.

    Spec: specs/spec-coalfire-vdr-v0.md (req-coalfire-vdr-agency-scope).
    """

    ENTITY_TYPE: ClassVar[str] = "coalfire_vdr__agency_scope"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("source", "stamp_key")
    # A statement about an asset; the stamp records no time at which it began to hold.
    EVENT_TIME = NO_EVENT_TIME
    ENTITY_NAME: ClassVar[str] = "Agency Scope"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "Whether a vulnerability on a program, host or host group affects one agency or more than one, with the "
        "rationale. The Coalfire method reads it to turn a customer effect into an N-level."
    )
    ENTITY_ICON: ClassVar[str] = "agency-scope"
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
        "scope": {"type": "string", "enum": list(SCOPES)},
        "rationale": STATED_TEXT_SCHEMA,
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        name: {"validation": "jsonschema", "schema": schema} for name, schema in FIELD_CRUD_SCHEMA.items()
    }
    CREATE_REQUIRED: ClassVar[list[str]] = ["source", "stamp_key", "scope", "rationale"]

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
    scope = models.CharField(max_length=16, blank=True, default="", help_text="one or more_than_one.")
    rationale = models.TextField(blank=True, default="", help_text="Why this scope holds for this asset.")

    class Meta(BaseModel.Meta):
        db_table = "coalfire_vdr__agency_scope"

    def get_name(self) -> str:
        return clamp_to_fields(f"Agency scope {self.scope}: {self.stamp_key}", (Entity, "name"))

    def __str__(self) -> str:
        return self.get_name()
