"""Environmental metrics: what the provider knows about an asset that CVSS needs (`req-coalfire-vdr-environmental-metrics`)."""

from typing import Any, ClassVar

from django.core.exceptions import ValidationError
from django.db import models

from tap_grid.event_time import NO_EVENT_TIME
from tap_grid.models import BaseModel, Entity, clamp_to_fields

from ..cvss import FragmentError, parse_fragment
from ._stamp import SOURCE_SCHEMA, STAMP_KEY_SCHEMA, STATED_TEXT_SCHEMA


class EnvironmentalMetrics(BaseModel):
    """An asset's CVSS 3.x Environmental metrics, in CVSS's own notation, with why they hold for the asset.

    The score is computed from a finding's vector with this fragment appended, so the stamp holds no score. A
    fragment that sets no metric cannot be written: with nothing set the Environmental score equals the Base score,
    which the paper names as an error.

    Spec: specs/spec-coalfire-vdr-v0.md (req-coalfire-vdr-environmental-metrics).
    """

    ENTITY_TYPE: ClassVar[str] = "coalfire_vdr__environmental_metrics"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("source", "stamp_key")
    # A statement about an asset; the stamp records no time at which it began to hold.
    EVENT_TIME = NO_EVENT_TIME
    ENTITY_NAME: ClassVar[str] = "Environmental Metrics"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "The CVSS 3.x Environmental metrics of a program, host or host group, as a vector fragment (for example "
        "CR:L/IR:L/AR:L/MAV:L), with the rationale. The Coalfire method scores a finding with them."
    )
    ENTITY_ICON: ClassVar[str] = "environmental-metrics"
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
        "metrics": {"type": "string", "minLength": 1, "maxLength": 128},
        "rationale": STATED_TEXT_SCHEMA,
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        "source": {"validation": "jsonschema", "schema": SOURCE_SCHEMA},
        "stamp_key": {"validation": "jsonschema", "schema": STAMP_KEY_SCHEMA},
        # The fragment's grammar is CVSS's, read by the module that scores it (validate_metrics).
        "metrics": {"validation": "function"},
        "rationale": {"validation": "jsonschema", "schema": STATED_TEXT_SCHEMA},
    }
    CREATE_REQUIRED: ClassVar[list[str]] = ["source", "stamp_key", "metrics", "rationale"]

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
    metrics = models.CharField(
        max_length=128,
        blank=True,
        default="",
        help_text="A CVSS 3.x Environmental fragment: KEY:VALUE pairs joined by '/', Environmental metrics only.",
    )
    rationale = models.TextField(blank=True, default="", help_text="Why these values hold for this asset.")

    class Meta(BaseModel.Meta):
        db_table = "coalfire_vdr__environmental_metrics"

    def validate_metrics(self) -> None:
        """Refuse a fragment the score cannot read, or one that sets nothing (`req-coalfire-vdr-environmental-metrics-1`)."""
        try:
            parse_fragment(self.metrics)
        except FragmentError as exc:
            raise ValidationError(f"metrics is not a CVSS 3.x Environmental fragment: {exc}") from exc

    def get_name(self) -> str:
        return clamp_to_fields(f"Environmental metrics: {self.stamp_key}", (Entity, "name"))

    def __str__(self) -> str:
        return self.get_name()
