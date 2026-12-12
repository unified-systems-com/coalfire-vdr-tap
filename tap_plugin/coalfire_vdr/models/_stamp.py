"""What the three stamps share: their identity fields, the edges they may draw and the edge that may cite them.

A stamp is a node of its own that points at what it describes, so adding the method changes no node or edge that
describes the system (`req-coalfire-vdr-resolution`).
"""

from typing import Any

STAMPS_PROGRAM_EDGE = "STAMPS_PROGRAM__coalfire_vdr"
STAMPS_HOST_EDGE = "STAMPS_HOST__coalfire_vdr"
STAMPS_HOST_GROUP_EDGE = "STAMPS_HOST_GROUP__coalfire_vdr"
#: The base's edge from an evaluation to a record its value was computed from (`req-coalfire-vdr-eval`).
CITES_INPUT_EDGE = "CITES_INPUT__fedramp_20x_vdr"

SOURCE_SCHEMA: dict[str, Any] = {"type": "string", "minLength": 1, "maxLength": 128}
STAMP_KEY_SCHEMA: dict[str, Any] = {"type": "string", "minLength": 1, "maxLength": 512}
#: Required text a person writes: at least one character that is not white space.
STATED_TEXT_SCHEMA: dict[str, Any] = {"type": "string", "pattern": "\\S"}

STAMP_OUTBOUND_EDGES: list[dict[str, Any]] = [
    {"nodes": [{"type": "computing_core__program"}], "edges": [{"type": STAMPS_PROGRAM_EDGE}]},
    {"nodes": [{"type": "computing_core__host"}], "edges": [{"type": STAMPS_HOST_EDGE}]},
    {"nodes": [{"type": "computing_core__host_group"}], "edges": [{"type": STAMPS_HOST_GROUP_EDGE}]},
]
CITED_BY_EVALUATION: list[dict[str, Any]] = [
    {"nodes": [{"type": "fedramp_20x_vdr__vdr_evaluation"}], "edges": [{"type": CITES_INPUT_EDGE}]},
]
