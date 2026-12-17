"""`coalfire-finding`: one exposure, explained from the finding to its level (`req-coalfire-vdr-finding`).

The row is `coalfire-pain`'s own (`pain_rows`), found by its finding, component and owner, so no number here is computed
a second time. The words and the steps are built by the Django-free `walkthrough`. Rows only; nothing is written.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..walkthrough import build
from . import pain

if TYPE_CHECKING:
    from tap_grid.models import Search

_ID = {"type": "string", "minLength": 1}
INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["finding_id", "configuration_id", "fedramp_class"],
    # The exposure is named by its component and owner, or by its id: a source exposure (one vulnerability on several
    # binaries of one source package, req-fedramp-20x-vdr-exposure-7) has no single component, so only its id names it.
    "anyOf": [{"required": ["component_id", "owner_id"]}, {"required": ["exposure_id"]}],
    "properties": {
        "finding_id": {**_ID, "description": "The finding (required); for a source exposure, any of its findings."},
        "exposure_id": {**_ID, "description": "The exposure, instead of component_id and owner_id."},
        "component_id": {**_ID, "description": "The component the finding is on; with owner_id, instead of exposure_id."},
        "owner_id": {**_ID, "description": "The exposure's owner: a program, a container or a host; with component_id."},
        "container_id": {**_ID, "description": "The container, when one owner is reached through several."},
        "configuration_id": pain.PAIN_INPUT_SCHEMA["properties"]["configuration_id"],
        "fedramp_class": pain.PAIN_INPUT_SCHEMA["properties"]["fedramp_class"],
    },
}


def _matches(row: dict[str, Any], inputs: dict[str, Any]) -> bool:
    if inputs.get("exposure_id"):
        return row["exposure_id"] == inputs["exposure_id"]
    return (
        row["finding_id"] == inputs["finding_id"]
        and row["component_id"] == inputs["component_id"]
        and row["owner_id"] == inputs["owner_id"]
        and (not inputs.get("container_id") or row["container_id"] == inputs["container_id"])
    )


def coalfire_finding(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """The breakdown and the nine steps of one exposure, as rows told apart by `kind`; the row itself is in `info`.

    req-coalfire-vdr-finding
    """
    pain.check_inputs(inputs, INPUT_SCHEMA)
    if not inputs.get("exposure_id") and not (inputs.get("component_id") and inputs.get("owner_id")):
        raise ValueError("exposure_id, or component_id and owner_id, must be given")
    rows, config = pain.pain_rows(
        {
            "configuration_id": inputs["configuration_id"],
            "fedramp_class": inputs["fedramp_class"],
            "entity_id": inputs["finding_id"],
        },
        db_alias=db_alias,
    )
    matched = [r for r in rows if _matches(r, inputs)]
    if not matched:
        return {
            "nodes": [],
            "edges": [],
            "rows": [],
            "info": {"row_count": 0},
            "warnings": {"not_found": ["no open exposure of this finding matches the exposure, or the component and owner, named"]},
        }
    row = matched[0]
    built = build(row)
    out = [{"kind": "breakdown", **b} for b in built["breakdown"]] + [{"kind": "step", **s} for s in built["steps"]]
    info = {
        "row_count": len(out),
        "row": row,
        "configuration": {k: config[k] for k in ("id", "version", "name", "settings")},
    }
    warnings: dict[str, list[str]] = {}
    if len(matched) > 1:
        warnings["several_rows"] = [
            f"{len(matched)} exposures match; pass container_id to choose one. The first is shown."
        ]
    return {"nodes": [], "edges": [], "rows": out, "info": info, "warnings": warnings}
