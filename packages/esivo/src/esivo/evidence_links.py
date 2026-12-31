# SPDX-License-Identifier: Apache-2.0
"""Pure association-layer functions for reverse-reference evidence indexing.

Provides ``build_index(evidence, physical_ids) -> Index`` and
``related(index, target) -> Closure``.

Builds source-traceable forward and reverse edges from a single declaration
set, surfacing related attempts, weak associations, conflict edges, and
explicit gaps:

- **Traceable**: every edge carries the declaration coordinates (source key,
  path, occurrence) that produced it; no edge is invented without provenance.
- **Never guess hosts**: path nodes are scoped by ``(registered env, path)``.
  The same path string in different registered environments produces distinct
  nodes, connected by a weak edge only when both sides carry domain-attributable
  evidence. Remote POSIX paths and local paths stay in separate domains.
- **Association is not authorization**: ``Closure.authorization`` is always
  ``False``. Authorization must come from the intersection of all required
  action-permission rules (union for candidate discovery, intersection for
  authorization). This module never grants permission.
- **Explicit gaps**: when a declaration references a path unsupported by any
  live observation or physical listing (for example, a derived event copy or
  attempted-unknown trace), a ``Gap`` is recorded rather than treating absence
  as unrelated.
- **Acyclic closure**: ``Closure.tree`` is a BFS spanning tree (parent-pointer
  forest) that stays acyclic even when the underlying edge graph has cycles;
  every returned node is reachable from ``target``.

Pure standard library; does not import ``sqlite3``, open databases, read files,
or perform I/O.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .evidence import (  # Dependency direction: association -> declaration
    Declaration,
    Evidence,
    GROUP_DB_IDENTITY,
    GROUP_DB_RESOURCE,
    GROUP_DISPATCH_ID,
    GROUP_DOMAIN,
    GROUP_MARKER,
    GROUP_RUN_ID,
    GROUP_TASK_ID,
    GROUP_TERMINAL_HANDLE,
    POINT_ATTEMPTED_UNKNOWN,
    POINT_DERIVED_COPY,
    PROTOCOL_ARGV,
    PROTOCOL_DB_ROW,
    ROLE_REGISTRY,
    Source,
)

__all__ = [
    "PhysicalId",
    "NodeId",
    "LinkEdge",
    "Gap",
    "ConflictPair",
    "Index",
    "Closure",
    "build_index",
    "related",
]

# -- Nodes and edges (provenance-bearing edges; same-domain vs weak links) ---


@dataclass(frozen=True)
class PhysicalId:
    """Physical object supplied by a trusted Git listing.

    ``env`` is the registered domain; this module never guesses a host from a path.
    """

    env: str
    path: str
    kind: str = "worktree"


@dataclass(frozen=True)
class NodeId:
    kind: str        # physical|path|dispatch|run|task|op|session|pid|attempt|host
    value: str
    env: str = ""    # Domain scope (required for path nodes; optional for identity nodes)


@dataclass(frozen=True)
class LinkEdge:
    src: NodeId
    dst: NodeId
    kind: str                  # declared|related_attempt|weak|conflict
    basis: tuple[tuple, ...]   # Declaration coordinates (source key, path, occurrence)
    note: str = ""


@dataclass(frozen=True)
class Gap:
    referenced: NodeId
    needed_by: tuple[tuple, ...]   # Declaration coordinates referencing this identity
    reason: str


@dataclass(frozen=True)
class ConflictPair:
    node: NodeId
    endpoints: tuple[tuple[Any, tuple], ...]   # (value, declaration coordinates); both retained


@dataclass(frozen=True)
class Index:
    nodes: tuple[NodeId, ...]
    edges: tuple[LinkEdge, ...]
    gaps: tuple[Gap, ...]
    conflicts: tuple[ConflictPair, ...]
    by_kind: Mapping[str, tuple[NodeId, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class Closure:
    target: NodeId
    nodes: tuple[tuple[NodeId, int], ...]          # (node, BFS level)
    tree: tuple[tuple[NodeId, NodeId | None], ...]  # (node, parent) acyclic spanning tree
    edges: tuple[LinkEdge, ...]                     # All edges in closure with witness coords
    weak: tuple[LinkEdge, ...]                      # Weak (unverified cross-domain) links
    conflicts: tuple[ConflictPair, ...]
    gaps: tuple[Gap, ...]
    trace: Mapping[NodeId, tuple[tuple, ...]]       # Traceable declaration coords per node
    authorization: bool = False                     # Always False: links never authorize


#: Mapping from declaration group to node kind for identity declarations.
_GROUP_NODE_KINDS: Mapping[str, str] = {
    GROUP_DISPATCH_ID: "dispatch",
    GROUP_RUN_ID: "run",
    GROUP_TASK_ID: "task",
    GROUP_TERMINAL_HANDLE: "session",
    GROUP_DB_IDENTITY: "identity",
    GROUP_DB_RESOURCE: "resource",
    GROUP_DOMAIN: "host",
    GROUP_MARKER: "session",
}

_DECL_ROLE_NODE_KINDS: Mapping[str, str] = {
    "db.op_id": "op",
    "db.session": "session",
    "db.pid": "pid",
    "db.path_raw": "path",
    "db.path_norm": "path",
    "db.worktree": "path",
    "db.cwd": "path",
    "db.generation": "identity",
    "db.dispatch_id": "dispatch",
    "db.run_id": "run",
    "db.task_id": "task",
    "db.host": "host",
    "marker.session": "session",
    "marker.pid": "pid",
    # Sent/echoed argv --worktree value declares a worktree path (path: prefix normalized).
    "argv.worktree": "path",
}


def _node_for_declaration(d: Declaration, default_env: str) -> NodeId | None:
    kind = _DECL_ROLE_NODE_KINDS.get(d.role)
    if kind is None and d.group in _GROUP_NODE_KINDS and d.role.count(".") <= 1:
        kind = _GROUP_NODE_KINDS[d.group]
    if kind is None:
        return None
    if d.raw_type != "str" or not isinstance(d.raw_value, str) or not d.raw_value:
        return None
    value = d.raw_value
    env = ""
    if kind in ("path", "physical"):
        # Scope path nodes by registered domain; omit node if site is unregistered (never guess).
        env = d.source.site or default_env
        if not env:
            return None
        if value.startswith("path:"):
            # Extract the path surface from a path:<abs> worktree selector.
            value = value[len("path:"):]
        elif value.startswith(("id:", "identity:")):
            # Opaque tree ID/identity selectors are not literal paths; do not build a path node.
            return None
    if kind == "session" and value.startswith("session="):
        value = value[len("session="):]
    if kind == "pid" and value.startswith("pid="):
        value = value[len("pid="):]
    # Domain declarations (environment/host/hostScope.hostId) become host nodes verbatim.
    return NodeId(kind=kind, value=value, env=env)


def build_index(evidence: Evidence, physical_ids: Sequence[PhysicalId]) -> Index:
    """Build forward and reverse association edges from one declaration set.

    Never opens databases, reads files, guesses hosts, or grants authorization.
    """
    nodes: dict[NodeId, None] = {}
    edges: list[LinkEdge] = []
    gaps: list[Gap] = []
    conflicts: list[ConflictPair] = []

    # Unify trusted physical listing paths and declared paths as path nodes
    # (same env and same value map to the same node).
    for pid in physical_ids:
        nodes[NodeId(kind="path", value=pid.path, env=pid.env)] = None
    anchored_paths = {NodeId(kind="path", value=pid.path, env=pid.env) for pid in physical_ids}

    # 1) Map each identity declaration to a node; link co-occurring identities
    #    within the same observation container with traceable declared edges.
    decl_nodes: list[tuple[Declaration, NodeId]] = []
    node_refs: dict[NodeId, list[tuple]] = {}
    for d in evidence.declarations:
        node = _node_for_declaration(d, "")
        if node is not None:
            decl_nodes.append((d, node))
            nodes[node] = None
            node_refs.setdefault(node, []).append(d.ref())

    by_container: dict[tuple, list[tuple[Declaration, NodeId]]] = {}
    for d, node in decl_nodes:
        by_container.setdefault((d.source.key(), d.object_ref), []).append((d, node))
    for (src_key, _obj), members in sorted(by_container.items(), key=str):
        for i in range(len(members)):
            for j in range(i + 1, len(members)):
                (d1, n1), (d2, n2) = members[i], members[j]
                if n1 == n2:
                    continue
                weak = (
                    n1.kind == "path" and n2.kind == "path" and bool(n1.env) != bool(n2.env)
                ) or (
                    n1.kind == n2.kind
                    and n1.kind in ("path", "physical")
                    and n1.env != n2.env
                    and n1.value == n2.value
                )
                edges.append(
                    LinkEdge(
                        src=n1,
                        dst=n2,
                        kind="weak" if weak else "declared",
                        basis=(d1.ref(), d2.ref()),
                        note="cross-env path match" if weak else "co-declared identities",
                    )
                )

    # 2) Link nodes across observations sharing the same attempt/operation ref.
    by_attempt: dict[str, list[tuple[Declaration, NodeId]]] = {}
    for d, node in decl_nodes:
        if d.source.attempt_ref:
            by_attempt.setdefault(d.source.attempt_ref, []).append((d, node))
    for attempt, members in sorted(by_attempt.items()):
        seen: set[tuple[NodeId, NodeId]] = set()
        for i in range(len(members)):
            for j in range(i + 1, len(members)):
                (d1, n1), (d2, n2) = members[i], members[j]
                if (d1.source.key(), d1.object_ref) == (d2.source.key(), d2.object_ref):
                    continue  # Already linked by a same-container declared edge
                if n1.kind == n2.kind and n1.value == n2.value and n1.env == n2.env:
                    continue
                pair = tuple(
                    sorted(((n1.kind, n1.value, n1.env), (n2.kind, n2.value, n2.env)))
                )
                if pair in seen:
                    continue
                seen.add(pair)
                edges.append(
                    LinkEdge(
                        src=n1,
                        dst=n2,
                        kind="related_attempt",
                        basis=(d1.ref(), d2.ref()),
                        note=f"attempt={attempt}",
                    )
                )

    # 3) Distinct values in the same stable identity group -> conflict edges
    #    (both endpoints and their declaration coordinates are retained).
    by_group: dict[str, list[Declaration]] = {}
    for d in evidence.declarations:
        by_group.setdefault(d.group, []).append(d)
    for group, ds in sorted(by_group.items()):
        if group not in (
            GROUP_DISPATCH_ID,
            GROUP_RUN_ID,
            GROUP_TASK_ID,
            GROUP_TERMINAL_HANDLE,
        ):
            continue
        values: dict[Any, Declaration] = {}
        for d in ds:
            if d.raw_type == "str" and d.raw_value:
                values.setdefault(d.raw_value, d)
        if len(values) > 1:
            node_kind = _GROUP_NODE_KINDS[group]
            anchor = NodeId(kind=node_kind, value=f"*{group}*")
            conflicts.append(
                ConflictPair(
                    node=anchor,
                    endpoints=tuple((d.raw_value, d.ref()) for d in values.values()),
                )
            )
            ordered = sorted(values.values(), key=lambda x: x.ref())
            for i in range(len(ordered) - 1):
                edges.append(
                    LinkEdge(
                        src=NodeId(kind=node_kind, value=ordered[i].raw_value),
                        dst=NodeId(kind=node_kind, value=ordered[i + 1].raw_value),
                        kind="conflict",
                        basis=(ordered[i].ref(), ordered[i + 1].ref()),
                        note=f"{group} values differ",
                    )
                )

    # 3b) Same path value across distinct domains -> weak edge (unverified
    #     association; never guesses host, never equates, never authorizes).
    paths_by_value: dict[str, list[NodeId]] = {}
    for n in nodes:
        if n.kind == "path":
            paths_by_value.setdefault(n.value, []).append(n)
    for value, group in sorted(paths_by_value.items()):
        if len({n.env for n in group}) < 2:
            continue
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                a, b = sorted((group[i], group[j]), key=lambda n: (n.env, n.value))
                if any(e.kind == "weak" and {e.src, e.dst} == {a, b} for e in edges):
                    continue
                basis = (
                    node_refs.get(a, ((),))[:1] + node_refs.get(b, ())[:1]
                    if node_refs.get(a) and node_refs.get(b)
                    else ()
                )
                edges.append(
                    LinkEdge(
                        src=a,
                        dst=b,
                        kind="weak",
                        basis=basis,
                        note="cross-env path match",
                    )
                )

    # 4) Referenced paths without supporting observation -> explicit Gap
    #    (absence is never treated as unrelated). Only paths declared solely
    #    at derived-copy or attempted-unknown phases and missing from trusted
    #    physical listings become gaps; plan/constructed/response/live
    #    declarations or physical listings count as anchored.
    for d in evidence.declarations:
        if d.role not in ("db.worktree", "db.path_raw", "db.path_norm"):
            continue
        if d.raw_type != "str" or not d.raw_value:
            continue
        node = NodeId(kind="path", value=str(d.raw_value), env=d.source.site)
        if node in anchored_paths:
            continue
        if d.source.phase not in (POINT_DERIVED_COPY, POINT_ATTEMPTED_UNKNOWN):
            continue
        if any(g.referenced == node for g in gaps):
            continue
        gaps.append(
            Gap(
                referenced=node,
                needed_by=(d.ref(),),
                reason="declared path has no supporting observation or physical listing",
            )
        )

    by_kind: dict[str, list[NodeId]] = {}
    for n in nodes:
        by_kind.setdefault(n.kind, []).append(n)
    return Index(
        nodes=tuple(nodes),
        edges=tuple(edges),
        gaps=tuple(gaps),
        conflicts=tuple(conflicts),
        by_kind={k: tuple(v) for k, v in by_kind.items()},
    )


def related(index: Index, target: NodeId) -> Closure:
    """Expand bidirectionally to fixed point (union for discovery).

    Returns an acyclic spanning-tree closure with traceable coordinates,
    explicit gaps, and ``authorization=False``.
    """
    adjacency: dict[NodeId, list[LinkEdge]] = {}
    for edge in index.edges:
        adjacency.setdefault(edge.src, []).append(edge)
        adjacency.setdefault(edge.dst, []).append(edge)
    for node in index.nodes:
        adjacency.setdefault(node, [])

    levels: dict[NodeId, int] = {target: 0}
    parents: dict[NodeId, NodeId | None] = {target: None}
    frontier = [target]
    while frontier:
        nxt: list[NodeId] = []
        for node in frontier:
            for edge in adjacency.get(node, ()):
                other = edge.dst if edge.src == node else edge.src
                if other not in levels:
                    levels[other] = levels[node] + 1
                    parents[other] = node
                    nxt.append(other)
        frontier = nxt

    closure_nodes = tuple(
        sorted(levels.items(), key=lambda kv: (kv[1], kv[0].kind, kv[0].value))
    )
    tree = tuple((node, parents[node]) for node, _ in closure_nodes)
    in_closure = set(levels)
    closure_edges = tuple(
        e for e in index.edges if e.src in in_closure and e.dst in in_closure
    )
    weak = tuple(e for e in closure_edges if e.kind == "weak")
    trace: dict[NodeId, set[tuple]] = {}
    for edge in closure_edges:
        for basis_ref in edge.basis:
            trace.setdefault(edge.src, set()).add(basis_ref)
            trace.setdefault(edge.dst, set()).add(basis_ref)
    related_gaps = tuple(g for g in index.gaps if g.referenced in in_closure)

    return Closure(
        target=target,
        nodes=closure_nodes,
        tree=tree,
        edges=closure_edges,
        weak=weak,
        conflicts=index.conflicts,
        gaps=related_gaps,
        trace={k: tuple(sorted(v, key=str)) for k, v in trace.items()},
        authorization=False,
    )
