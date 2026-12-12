"""Which stamp decides each input of one exposure (`req-coalfire-vdr-resolution`).

A stamp describes a program, a host or a host group, and an exposure can have all three at once. Each of the three
inputs (criticality, Environmental metrics, agency scope) is resolved on its own, taking the first level that holds a
stamp of that kind:

1. **program**: a program involved in the row (its owner, or a program its container runs);
2. **host**: the row's host;
3. **group**: a host group the host is a member of (computing_core's `MEMBER_OF_HOST_GROUP`);
4. none: the input is missing, and is returned as missing, never as a default value.

A lower level never raises or lowers a higher one, so the order can lower a result: a program stamped `low` on a host
stamped `high` resolves to `low`, found at `program`. When one level holds several stamps of a kind, the one that
rates higher decides: the higher criticality, `more_than_one` over `one`, and for Environmental metrics the fragment
that gives the higher Environmental score for this finding. Equal candidates are settled by the lower stamp id, so the
answer is the same on every read.

`load_stamps` reads the grid in bulk through `tap_grid.gryphon.read_scope`; `resolve` is then pure over what it read.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from tap_grid.gryphon import read_scope

from .cvss import Unscorable, environmental_score
from .models._stamp import STAMPS_HOST_EDGE, STAMPS_HOST_GROUP_EDGE, STAMPS_PROGRAM_EDGE
from .models.agency_scope import AgencyScope
from .models.coalfire_criticality import CoalfireCriticality
from .models.environmental_metrics import EnvironmentalMetrics
from .rating import CRITICALITIES, SCOPES

MEMBER_OF_HOST_GROUP_EDGE = "MEMBER_OF_HOST_GROUP__computing_core"

#: The levels a deciding stamp can be found at, in the order they are read.
LEVEL_PROGRAM = "program"
LEVEL_HOST = "host"
LEVEL_GROUP = "group"
LEVELS_IN_ORDER = (LEVEL_PROGRAM, LEVEL_HOST, LEVEL_GROUP)

#: The three kinds of stamp, by the name of the input each resolves.
KIND_CRITICALITY = "criticality"
KIND_ENVIRONMENTAL_METRICS = "environmental_metrics"
KIND_AGENCY_SCOPE = "agency_scope"
KINDS = (KIND_CRITICALITY, KIND_ENVIRONMENTAL_METRICS, KIND_AGENCY_SCOPE)

_MODELS: dict[str, Any] = {
    KIND_CRITICALITY: CoalfireCriticality,
    KIND_ENVIRONMENTAL_METRICS: EnvironmentalMetrics,
    KIND_AGENCY_SCOPE: AgencyScope,
}
_EDGE_OF_LEVEL = {
    LEVEL_PROGRAM: STAMPS_PROGRAM_EDGE,
    LEVEL_HOST: STAMPS_HOST_EDGE,
    LEVEL_GROUP: STAMPS_HOST_GROUP_EDGE,
}


@dataclass(frozen=True)
class Decided:
    """The stamp that decides one input of one exposure, and the level it was found at."""

    stamp: Any
    found_at: str

    @property
    def stamp_id(self) -> str:
        return str(self.stamp.entity_id)


@dataclass(frozen=True)
class Resolved:
    """The deciding stamp of each input of one exposure; `None` where no level holds a stamp of that kind."""

    criticality: Decided | None
    environmental_metrics: Decided | None
    agency_scope: Decided | None

    @property
    def missing(self) -> tuple[str, ...]:
        return tuple(kind for kind in KINDS if getattr(self, kind) is None)


@dataclass
class StampIndex:
    """What `load_stamps` read: per level and kind, the stamps on each target; and each host's groups."""

    #: level -> kind -> target id -> the stamps of that kind that point at it
    stamps: dict[str, dict[str, dict[str, list[Any]]]] = field(default_factory=dict)
    #: host id -> the ids of the host groups it is a member of
    groups_of: dict[str, set[str]] = field(default_factory=dict)

    def on(self, level: str, kind: str, target_ids: Iterable[str]) -> list[Any]:
        """The stamps of one kind on any of the targets, each once, in stamp id order."""
        by_target = self.stamps.get(level, {}).get(kind, {})
        found = {str(s.entity_id): s for target in target_ids for s in by_target.get(str(target), [])}
        return [found[stamp_id] for stamp_id in sorted(found)]


def load_stamps(program_ids: Iterable[str], host_ids: Iterable[str], *, db_alias: str = "default") -> StampIndex:
    """Read every stamp on the given programs, on the given hosts and on the groups those hosts are members of."""
    scope = read_scope.DEFAULT_SCOPE
    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    programs = sorted({str(p) for p in program_ids})
    hosts = sorted({str(h) for h in host_ids})

    groups_of: dict[str, set[str]] = defaultdict(set)
    if hosts:
        for host, group in edges.filter(edge_type=MEMBER_OF_HOST_GROUP_EDGE, from_entity_id__in=hosts).values_list(
            "from_entity_id", "to_entity_id"
        ):
            groups_of[str(host)].add(str(group))
    targets = {
        LEVEL_PROGRAM: programs,
        LEVEL_HOST: hosts,
        LEVEL_GROUP: sorted({g for gs in groups_of.values() for g in gs}),
    }

    index = StampIndex(groups_of=dict(groups_of))
    for level, target_ids in targets.items():
        per_kind: dict[str, dict[str, list[Any]]] = {kind: defaultdict(list) for kind in KINDS}
        index.stamps[level] = per_kind
        if not target_ids:
            continue
        pairs = [
            (str(stamp), str(target))
            for stamp, target in edges.filter(edge_type=_EDGE_OF_LEVEL[level], to_entity_id__in=target_ids).values_list(
                "from_entity_id", "to_entity_id"
            )
        ]
        stamp_ids = sorted({stamp for stamp, _ in pairs})
        for kind, model in _MODELS.items():
            rows = {
                str(row.entity_id): row
                for row in read_scope.node_relation(scope, model, db_alias=db_alias).filter(entity_id__in=stamp_ids)
            }
            for stamp, target in pairs:
                if stamp in rows:
                    per_kind[kind][target].append(rows[stamp])
    return index


def row_programs(row: Mapping[str, Any]) -> list[str]:
    """The programs involved in a reach row: its owner when a program owns it, and the programs the row names."""
    ids = {str(p["id"]) for p in row.get("programs") or []}
    if row.get("owner_kind") == "program" and row.get("owner_id"):
        ids.add(str(row["owner_id"]))
    return sorted(ids)


def _environmental_rank(stamp: Any, vector: str | None, version: str | None) -> float:
    """The Environmental score a fragment gives this finding; -1 when the finding's vector cannot be scored."""
    try:
        return environmental_score(vector, version, stamp.metrics).environmental_score
    except Unscorable:
        return -1.0


def _decide(kind: str, candidates: list[Any], vector: str | None, version: str | None) -> Any:
    """The higher-rating stamp among those one level holds; the lower stamp id among equals."""

    def rank(stamp: Any) -> float:
        if kind == KIND_CRITICALITY:
            return CRITICALITIES.index(stamp.level)
        if kind == KIND_AGENCY_SCOPE:
            return SCOPES.index(stamp.scope)
        return _environmental_rank(stamp, vector, version)

    # `candidates` is in stamp id order and `max` keeps the first of equals.
    return max(candidates, key=rank)


def resolve(
    row: Mapping[str, Any], index: StampIndex, *, vector: str | None = None, version: str | None = None
) -> Resolved:
    """The deciding stamp of each input for one reach row (a row of the base's `reach_rows` or `open_exposure_rows`).

    ``vector`` and ``version`` are the finding's CVSS vector and its version; they are read only to choose between
    several Environmental metrics stamps at one level.
    """
    host = str(row["host_id"]) if row.get("host_id") else None
    targets = {
        LEVEL_PROGRAM: row_programs(row),
        LEVEL_HOST: [host] if host else [],
        LEVEL_GROUP: sorted(index.groups_of.get(host, ())) if host else [],
    }
    decided: dict[str, Decided | None] = {}
    for kind in KINDS:
        decided[kind] = None
        for level in LEVELS_IN_ORDER:
            candidates = index.on(level, kind, targets[level])
            if candidates:
                decided[kind] = Decided(stamp=_decide(kind, candidates, vector, version), found_at=level)
                break
    return Resolved(
        criticality=decided[KIND_CRITICALITY],
        environmental_metrics=decided[KIND_ENVIRONMENTAL_METRICS],
        agency_scope=decided[KIND_AGENCY_SCOPE],
    )
