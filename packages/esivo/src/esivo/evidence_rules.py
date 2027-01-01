# SPDX-License-Identifier: Apache-2.0
"""Pure rule and decision layer over governance evidence declarations.

Exposes the three core pure entry points:
``requirements(action, phase, producer) -> Requirements``,
``reconcile(evidence, subject, registry) -> Findings``, and
``decide(action, phase, findings) -> Decision``.

- Action tables are frozen in-code constants (contract IDs L/Q/P/J/G/D/W
  serve as audit indices across 106 contracts and 334 action relations,
  parsed at import time from ``_CONTRACT_TABLE_TEXT`` without reading
  Markdown at runtime).
- Reconciliation invariants: synonymous fields are compared per observation
  timepoint (mutable slots are compared only within the same timepoint,
  while stable identity groups are also checked for cross-timepoint drift);
  the frozen four-combination inner/outer verdict table is encoded directly
  in ``FOUR_COMBINATION_TABLE``.
- Pure-function discipline: performs no I/O, rejects ad-hoc caller field
  projections (``registry`` must be a registered role-registry mapping),
  and never collapses conflicts into booleans (``Findings.conflicts``
  retains all endpoints and their witness coordinates).
- Python standard library and sibling ``.evidence`` only; no ``sqlite3``,
  no Markdown parsing, and no execution side effects (``Decision`` returns
  only the verdict and the allowed write-effect ceiling).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Mapping, Sequence

from .evidence import (  # noqa: F401  (declaration-layer types and constants; rule -> declaration)
    COMPLETENESS_TRUNCATED,
    Declaration,
    Evidence,
    GROUP_COMMAND_CONCLUSION,
    GROUP_DISPATCH_ID,
    GROUP_DOMAIN,
    GROUP_MARKER,
    GROUP_RUN_ID,
    GROUP_TASK_ID,
    GROUP_TERMINAL_HANDLE,
    MARKER_CHECK,
    MARKER_CORRUPT,
    MARKER_LAUNCHED,
    MARKER_PREPARED,
    Observation,
    POINT_CONSTRUCTED,
    POINT_DERIVED_COPY,
    POINT_PLAN,
    POINT_RESPONSE,
    ROLE_REGISTRY,
    Source,
    TIER_UNDETERMINED,
    MUTABILITY_MUTABLE,
    MUTABILITY_STABLE,
)

__all__ = [
    "ACTION_BIND", "ACTION_SYNC", "ACTION_VERIFY_EXIT", "ACTION_HARVEST", "ACTION_RETIRE_ROUND",
    "ACTION_FINISH", "ACTION_RELEASE", "ACTION_REMOVE_TREE", "ACTIONS",
    "Requirements", "WitnessStatus", "Candidate", "Equality", "Conflict", "Missing", "Invalid",
    "UnknownFinding", "CoverageGap", "Findings", "Decision", "Subject", "FourCombination",
    "ContractAction", "CONTRACT_ACTIONS", "FOUR_COMBINATION_TABLE", "PHASE_AUTHORITY",
    "READER_PRODUCERS", "PhaseRule", "requirements", "reconcile", "decide",
    "SUCCESS_STATES", "SUCCESS_DISPOSITIONS", "ALLOWED_UNSENT_STATES", "RC_RECEIPT_LOST",
    "STRUCTURAL_INVALID_CODES",
]

#: Structural defect codes that trigger 2/orca_receipt_invalid in decide
#: (single authority shared with wiring and rebind callers).
STRUCTURAL_INVALID_CODES = frozenset({
    "bad_byte", "truncated", "over_limit", "syntax", "trailing_content",
    "unterminated_tail", "marker_corrupt", "duplicate_key", "bom", "wrong_type",
})

# -- Actions and producers (eight actions x phases x producers) --------------

ACTION_BIND = "bind"                  # Bind / rebind launch receipt
ACTION_SYNC = "sync"                  # Sync dispatches (sync_dispatches)
ACTION_VERIFY_EXIT = "verify_exit"    # Verify exit (op-verify-exit)
ACTION_HARVEST = "harvest"            # Harvest CR line (line-cr-harvest)
ACTION_RETIRE_ROUND = "retire_round"  # Retire abnormal round (retire-abnormal)
ACTION_FINISH = "finish"              # Finish operation (op-finish)
ACTION_RELEASE = "release"            # Release worker (worker-release)
ACTION_REMOVE_TREE = "remove_tree"    # Remove worktree (worktree rm)
ACTIONS = (ACTION_BIND, ACTION_SYNC, ACTION_VERIFY_EXIT, ACTION_HARVEST,
           ACTION_RETIRE_ROUND, ACTION_FINISH, ACTION_RELEASE, ACTION_REMOVE_TREE)

#: Reader branch -> producer family mapping used by the producer gate in
#: requirements().
READER_PRODUCERS: Mapping[str, str] = {
    "R01": "launch_review_stage", "R02": "hold", "R03": "managed", "R03a": "managed",
    "R03b": "remote", "R03c": "managed", "R03d": "managed", "R03e": "remote", "R04": "recover",
    "R05": "query", "R05a": "query",
    "R05b": "query", "R05c": "query", "R05d": "query", "R06a": "ledger", "R06b": "ledger",
    "R06c": "ledger", "R07a": "harvest_gates", "R07b": "finish_gates", "R07c": "capacity",
    "R07d": "gate_outbound", "R07e": "status", "R08": "remote_probe", "R09": "parity",
    "R10a": "janitor", "R10b": "janitor", "R10c": "janitor", "R10": "janitor",
    "R11": "janitor", "R11b": "janitor", "R12a": "janitor", "R12b": "janitor",
    "R13": "auto", "R13a": "auto", "R14": "auto", "R15": "cutover",
}

#: Phase authority across the seven observation points as
#: (may_supply_positive, may_veto); plan and constructed points cannot
#: positively prove execution.
PHASE_AUTHORITY: Mapping[str, tuple[bool, bool]] = {
    "plan": (False, True),
    "constructed": (False, True),
    "confirmed_not_executed": (False, True),
    "attempted_unknown": (False, True),
    "response": (True, True),
    "derived_copy": (False, True),
    "live": (True, True),
}


@dataclass(frozen=True)
class PhaseRule:
    may_supply_positive: bool
    may_veto: bool


@dataclass(frozen=True)
class Requirements:
    """Evidence plan and allowed write-effect ceiling for (action, phase, producer)."""

    action: str
    phase: str
    producer: str | None
    applicable: bool
    # Reader branches (authoritative sources meeting cardinality/type/position).
    required_witnesses: tuple[str, ...]
    authoritative_groups: tuple[str, ...]
    veto_axes: tuple[str, ...]
    # Permitted downstream writers (upper bound on incremental effects).
    allowed_effects: tuple[str, ...]
    optional_and_null: tuple[str, ...]
    failure_by_entry: tuple[tuple[str, tuple[int, str]], ...]
    phase_rule: PhaseRule
    decision_ref: tuple[str, ...]              # Contract IDs (audit index)
    basis: str


# -- Contract action table (106 contracts x 334 relations; parsed at import) -

_CONTRACT_TABLE_TEXT: str = r"""
# -*- coding: utf-8 -*-
L01 182 Y06 | bind=R02/R03c>Y06 | verify_exit=R06a/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20
L02 183 Y06/Y23 | bind=R02/R03c/R13a>Y06/Y23 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21
L03 184 Y10 | bind=R03c/R03d>Y12/Y13/Y14
L04 185 Y07/Y10/Y12 | bind=R03a/R03c/R03d>Y12 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
L05 186 Y06/Y07/Y10 | bind=R03a/R03c/R03d>Y12
L06 187 Y12 | bind=R03a/R03c/R03d>Y12 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
L07 188 Y23/Y24/Y25/Y26/Y31 | bind=R13/R14>Y26 | sync=R05>Y15 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | remove_tree=R11>Y34
L08 189 Y24/Y25/Y26/Y31 | bind=R13/R14>Y26
L09 190 Y10/Y12 | bind=R03c>Y12!\u91cd\u653e\u96f6\u5199
L10 191 Y08/Y09/Y10/Y12 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | remove_tree=R11>Y34
L11 192 Y03/Y08/Y12 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20
L12 193 Y03/Y08/Y12 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20
L13 194 Y08/Y09/Y12 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20
L14 195 Y08/Y09/Y10/Y12 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20
L15 196 Y10/Y13 | bind=R03c/R03d>Y13 | remove_tree=R11>Y34
L16 197 Y10/Y14 | bind=R03c/R03d>Y14 | remove_tree=R11>Y34
L17 198 Y07/Y10/Y12 | bind=R03a/R03c/R03d>Y12 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
L18 199 Y07/Y10/Y14 | bind=R03c/R03d>Y14 | remove_tree=R11>Y34
L19 200 Y07/Y10/Y13/Y14 | bind=R03c/R03d>Y13/Y14 | remove_tree=R11>Y34
L20 201 Y07/Y10/Y13/Y14 | bind=R03c/R03d>Y13/Y14 | remove_tree=R11>Y34
L21 202 Y07/Y10/Y14 | bind=R03c/R03d>Y14 | remove_tree=R11>Y34
L22 203 Y03/Y08/Y10 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20
L23 204 Y03/Y08/Y10 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20
L24 205 Y03/Y08/Y10 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20
L25 206 Y08/Y09/Y10 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | remove_tree=R11>Y34
L26 207 Y09/Y10 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | remove_tree=R11>Y34
L27 208 Y07/Y10 | bind=R03a/R03c/R03d>Y12 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
L28 209 Y03/Y08/Y10 | bind=R03b/R03c/R03e>Y12 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | remove_tree=R11>Y34
L29 210 Y03/Y04 | bind=R01/R03b>Y04 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | remove_tree=R11>Y34
L30 211 Y03/Y08 | bind=R03b>Y09 | verify_exit=R08/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | remove_tree=R11>Y34
L31 212 Y07/Y10 | bind=R03a/R03c/R03d>Y12 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
L32 213 Y07/Y10 | bind=R03a/R03c/R03d>Y12 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
L33 214 Y07/Y10 | bind=R03a/R03c/R03d>Y12 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
Q01 400 \u67e5\u8be2 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
Q02 401 \u7b80\u7248 | sync=R05a>Y15
Q03 402 full | sync=R05b>Y15 | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
Q04 403 full | sync=R05b>Y15
Q05 404 full | sync=R05b>Y15 | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
Q06 405 list | sync=R05c>Y15 | verify_exit=R06a/R06b/R06c>Y17
Q07 406 list | sync=R05c>Y15 | verify_exit=R06a/R06b/R06c>Y17
Q08 407 list | sync=R05c>Y15 | verify_exit=R06a/R06b/R06c>Y17
Q09 408 list | sync=R05c>Y15 | verify_exit=R06a/R06b/R06c>Y17
Q10 409 list | sync=R05c>Y15 | verify_exit=R06a/R06b/R06c>Y17
Q11 410 list | verify_exit=R06a/R06b/R06c>Y17
Q12 411 full | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
Q13 412 list+full | verify_exit=R06a/R06b/R06c>Y17
Q14 413 \u5217\u8868\u5bf9\u7167 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P01 423 full | sync=R05b>Y15 | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P02 424 full | sync=R05b>Y15 | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P03 425 full | sync=R05b>Y15 | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P04 426 full | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P05 427 full | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P06 428 full | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P07 429 full | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P08 430 full | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P09 431 full | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P10 432 list | sync=R05c>Y15 | verify_exit=R06a/R06b/R06c>Y17
P11 433 full/list | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P12 434 full/list | verify_exit=R06a/R06b/R06c>Y17 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
P13 435 Y07/Y09/\u67e5\u8be2 | bind=R03/R13>Y12/Y26 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
J01 443 Y12/Y26/Y31 | bind=R03/R13>Y12/Y26 | sync=R05>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
J02 444 Y12/Y26/Y31 | bind=R03/R13>Y12/Y26 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
J03 445 Y15 | sync=R05d>Y15
J04 446 Y15 | sync=R05d>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
J05 447 Y15 | sync=R05d>Y15 | verify_exit=R06a/R06b/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
J06 448 Y06/Y12/Y16/Y17/Y23 | verify_exit=R06a/R06c>Y17 | harvest=R06a/R07a>Y18 | finish=R06a/R07b>Y19/Y20
J07 449 Y17 | verify_exit=R06a/R06c>Y17 | harvest=R06a/R07a>Y18 | finish=R06a/R07b>Y19/Y20
J08 450 Y22 | harvest=R07a>Y18 | retire_round=R06a/R07a>Y21 | remove_tree=R11>Y34
G01 460 Y12/Y15/Y17/\u67e5\u8be2 | verify_exit=R06a/R06b/R06c>Y17
G02 461 Y08/Y12/SSH | verify_exit=R08/R06c>Y17
G03 462 Y08/Y09/Y12/SSH/\u7ec8\u7aef | verify_exit=R08/R06c>Y17
G04 463 Y12/Y15/Y17/Y26 | verify_exit=R06a/R06c>Y17 | harvest=R06a/R07a>Y18 | retire_round=R06a/R07a>Y21 | finish=R06a/R07b>Y19/Y20
G05 464 Y06/Y12/Y18/Y26/\u539f\u5224 | harvest=R07a>Y18
G06 465 Y12/Y18/Y26 | harvest=R06a/R07a>Y18
G07 466 Y18/Y20 | harvest=R06a/R07a>Y18 | finish=R06a/R07b>Y19/Y20
G08 467 Y21 | retire_round=R06a/R07a>Y21
G09 468 Y19/Y20/Y21 | finish=R06a/R07b>Y19/Y20
G10 469 \u7ec8\u7aef | verify_exit=R08/R06c>Y17
D01 514 Y32 | release=R10b/R12b>Y33 | remove_tree=R11b/R12b>Y34
D02 515 Y15/full | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
D03 516 Y12/Y15/Y16/Y26/full | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
D04 517 full | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
D05 518 Y12/Y16/\u5bbf\u4e3b | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
D06 519 full | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
D07 520 Y32/Y33/Y34 | release=R10b/R12b>Y33 | remove_tree=R11b/R12b>Y34
D08 521 Y33/full | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
D09 522 Y33/Y34 | release=R10b/R12b>Y33 | remove_tree=R11b/R12b>Y34
D10 523 \u7ec8\u7aef | release=R10c>Y33 | remove_tree=R10c/R11>Y34
W01 533 Y12/Y26/Y34 | remove_tree=R11>Y34
W02 534 Y12/Y26 | remove_tree=R11>Y34
W03 535 Y06/Y12/Y23/Y26 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
W04 536 Y23/Y24 | bind=R13/R14>Y26 | remove_tree=R11>Y34
W05 537 Y25/Y26 | bind=R13/R14>Y26 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
W06 538 Y06/Y10/Y12/Y13/Y14 | bind=R03c/R03d/R03e>Y12/Y13/Y14 | release=R10a/R10b>Y33 | remove_tree=R11>Y34
W07 539 \u5386\u53f2\u955c\u50cf | release=R10a/R10b>Y33 | remove_tree=R11>Y34
W08 540 Y12/Y13/Y14/Y15/Y26 | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
W09 541 Y12/Y13/Y14/Y15/Y26/Y32 | remove_tree=R11>Y34
W10 542 Y06/Y12/Y23/Y25/Y26 | bind=R03/R13>Y12/Y26 | remove_tree=R11>Y34
W11 543 \u7ec8\u7aef/\u5bbf\u4e3b | remove_tree=R10c/R11>Y34
W12 544 Git | remove_tree=R11>Y34
W13 545 Y34 | remove_tree=R11b/R12b>Y34
W14 546 Y32/Y34 | remove_tree=R11b/R12b>Y34
W15 547 Y14 | remove_tree=R11>Y34
W16 548 \u8fdb\u7a0b\u5386\u53f2\u8868\u6216\u5bbf\u4e3b | release=R10a/R10b>Y33 | remove_tree=R10/R11>Y34
W17 549 Y07/Y10 | bind=R03c/R03d>Y12/Y13/Y14 | remove_tree=R11>Y34
W18 550 \u7ec8\u7aef | remove_tree=R10c/R11>Y34
""".lstrip("\n")


@dataclass(frozen=True)
class ContractAction:
    contract: str
    v9_line: int
    origin: str
    action: str
    readers: tuple[str, ...]
    writers: tuple[str, ...]
    note: str = ""


def _parse_contract_table(text: str) -> tuple[ContractAction, ...]:
    out: list[ContractAction] = []
    for line in text.strip("\n").splitlines():
        head, *cells = (p.strip() for p in line.split("|"))
        contract, v9_line, origin = head.split()
        for cell in cells:
            note = ""
            if "!" in cell:
                cell, note = cell.split("!", 1)
            action, rest = cell.split("=", 1)
            readers_txt, writers_txt = rest.split(">", 1)
            readers = tuple(readers_txt.split("/")) if readers_txt else ()
            writers = tuple(writers_txt.split("/")) if writers_txt else ()
            out.append(ContractAction(contract=contract, v9_line=int(v9_line), origin=origin,
                                      action=action, readers=readers, writers=writers, note=note))
    return tuple(out)


_CONTRACT_ACTIONS_SRC = _CONTRACT_TABLE_TEXT.encode("ascii").decode("unicode_escape")
CONTRACT_ACTIONS: tuple[ContractAction, ...] = _parse_contract_table(
    "\n".join(
        line
        for line in _CONTRACT_ACTIONS_SRC.splitlines()
        if line and not line.startswith("#")
    )
)

# -- Frozen four-combination inner/outer verdict table (preserves intent & slot)


@dataclass(frozen=True)
class FourCombination:
    key: str
    description: str
    inner: tuple[int, str]
    outer: tuple[int, str]
    delta_u: int
    delta_v: int
    placeholder: tuple[int, int]
    final_events: tuple[str, ...]


FOUR_COMBINATION_TABLE: tuple[FourCombination, ...] = (
    FourCombination(
        key="complete_success_domain_conflict",
        description=(
            "Complete success response with domain conflict (planned/sent domain "
            "differs from any attributable domain slot in root, result, dispatch, "
            "or result.dispatch)"
        ),
        inner=(2, "sync_binding_mismatch"), outer=(2, "sync_binding_mismatch"),
        delta_u=0, delta_v=0, placeholder=(1, 1), final_events=("op_begin_trusted",),
    ),
    FourCombination(
        key="same_domain_missing_group",
        description=(
            "Same-domain missing identity group (only R, D, T, RD, RT, DT, or "
            "none present, without counter-evidence; envelope layers cannot "
            "backfill root)"
        ),
        inner=(0, "outcome_unknown"), outer=(9, "LAUNCH_OUTCOME_UNKNOWN"),
        delta_u=1, delta_v=0, placeholder=(1, 1),
        final_events=("op_begin_trusted", "op_outcome_unknown:launch_receipt"),
    ),
    FourCombination(
        key="foreign_domain_missing_group",
        description=(
            "Foreign-domain missing identity group (any of the seven "
            "missing-group patterns paired with an explicit wrong domain, "
            "including envelope-only domain)"
        ),
        inner=(2, "sync_binding_mismatch"), outer=(2, "sync_binding_mismatch"),
        delta_u=0, delta_v=0, placeholder=(1, 1), final_events=("op_begin_trusted",),
    ),
    FourCombination(
        key="ssh_mutual_exclusion",
        description=(
            "SSH marker-stream mutual exclusion (same launch call reports "
            "conflicting session values or mutually exclusive modes, checked "
            "order-independently)"
        ),
        inner=(2, "sync_binding_mismatch"), outer=(2, "sync_binding_mismatch"),
        delta_u=0, delta_v=0, placeholder=(1, 1), final_events=("op_begin_trusted",),
    ),
)
FOUR_COMBINATION_BY_KEY: Mapping[str, FourCombination] = {r.key: r for r in FOUR_COMBINATION_TABLE}

# -- Closed sets of command conclusion states (mirrored from coordinator) ----

SUCCESS_STATES = frozenset({
    "ready", "launched", "started", "running", "in_progress",
    "ok", "succeeded", "success", "dispatched", "completed",
})
SUCCESS_DISPOSITIONS = frozenset({"sent", "dispatched", "accepted"})
ALLOWED_UNSENT_STATES = frozenset({"failed", "rejected", "error", "confirmed_unsent", "not_sent"})

#: Exit code 49: launch receipt lost; outcome must be unknown (partial IDs
#: cannot prove zero launch).
RC_RECEIPT_LOST = 49

# -- Findings structures (every witness and gap preserves coordinates) -------


@dataclass(frozen=True)
class Subject:
    """External anchor defining comparison scope.

    Includes op, request key, round, attempt, domain, and call links.
    """

    op: str | None = None
    request_key: str | None = None
    round_no: int | None = None
    attempt: int | None = None
    line_id: str | None = None
    environment: str | None = None      # Trusted domain (planned or actually sent)
    tree: str | None = None             # Trusted worktree (path:P or id:)
    dispatch_id: str | None = None
    run_id: str | None = None
    task_id: str | None = None
    session: str | None = None


@dataclass(frozen=True)
class WitnessStatus:
    group: str
    status: str                          # satisfied|missing|invalid|conflict
    refs: tuple[tuple, ...]              # Witness coordinates: (source key, path, occurrence)
    note: str = ""


@dataclass(frozen=True)
class Candidate:
    group: str
    value: Any
    ref: tuple


@dataclass(frozen=True)
class Equality:
    group: str
    value: Any
    refs: tuple[tuple, ...]
    cross_timepoint: bool = False


@dataclass(frozen=True)
class Conflict:
    group: str
    axis: str                            # semantic|subject|domain|command|marker
    # (value, witness coordinates) -- all endpoints preserved
    endpoints: tuple[tuple[Any, tuple], ...]
    cross_timepoint: bool = False
    note: str = ""


@dataclass(frozen=True)
class Missing:
    group: str
    slots: tuple[str, ...]
    # Parent coordinates (missing parent vs corrupted parent tracked separately)
    parent: tuple
    parent_corrupted: bool = False


@dataclass(frozen=True)
class Invalid:
    code: str
    ref: tuple | None
    detail: str = ""


@dataclass(frozen=True)
class UnknownFinding:
    reason: str
    refs: tuple[tuple, ...] = ()


@dataclass(frozen=True)
class CoverageGap:
    kind: str                            # unclassified|zero_hit
    ref: tuple | None
    detail: str = ""


@dataclass(frozen=True)
class Findings:
    subjects: tuple[Subject, ...]
    required_witnesses: tuple[WitnessStatus, ...]
    candidates: tuple[Candidate, ...]
    equalities: tuple[Equality, ...]
    conflicts: tuple[Conflict, ...]
    missing: tuple[Missing, ...]
    invalid: tuple[Invalid, ...]
    unknown: tuple[UnknownFinding, ...]
    coverage_gaps: tuple[CoverageGap, ...]
    related_refs: tuple[tuple, ...]
    classification: str | None = None  # Four-combination classification (used by bind)
    command_vetoes: tuple[tuple[str, tuple], ...] = ()  # (reason, witness coordinates)
    confirmed_unsent: bool = False
    failed_zero_object: bool = False
    response_rc: int | None = None
    triple_present: tuple[str, ...] = ()              # Present identity-triple subset (R/D/T)


# -- requirements (action x phase x producer -> evidence plan) ---------------


def _producer_of_reader(reader: str) -> str:
    base = re.match(r"^R\d+", reader)
    return (
        READER_PRODUCERS.get(reader)
        or (READER_PRODUCERS.get(base.group(0)) if base else "")
        or "unknown"
    )


def requirements(action: str, phase: str, producer: str | None = None) -> Requirements:
    """Return the evidence plan and write ceiling for (action, phase, producer)."""
    if action not in ACTIONS:
        raise ValueError(f"unregistered action: {action!r}")
    if phase not in PHASE_AUTHORITY:
        raise ValueError(f"unregistered phase: {phase!r}")
    cells = tuple(c for c in CONTRACT_ACTIONS if c.action == action)
    filtered = cells
    if producer is not None:
        filtered = tuple(c for c in cells
                         if producer in {_producer_of_reader(r) for r in c.readers}
                         or producer in c.origin.split("/") or producer in c.writers)
    readers = tuple(dict.fromkeys(r for c in filtered for r in c.readers))
    writers = tuple(dict.fromkeys(w for c in filtered for w in c.writers))
    may_pos, may_veto = PHASE_AUTHORITY[phase]
    if action == ACTION_BIND:
        auth_groups = (GROUP_DISPATCH_ID, GROUP_DOMAIN, GROUP_RUN_ID, GROUP_TASK_ID)
    elif action in (ACTION_SYNC, ACTION_VERIFY_EXIT):
        auth_groups = (GROUP_DISPATCH_ID, GROUP_DOMAIN)
    else:
        auth_groups = ()
    veto_axes = ("domain", "identity", "command_conclusion", "marker") if action in (
        ACTION_BIND, ACTION_SYNC, ACTION_VERIFY_EXIT) else ("identity",)
    if action in (ACTION_BIND, ACTION_SYNC):
        failure_by_entry = (
            ("structural", (2, "orca_receipt_invalid")),
            ("identity_or_domain_conflict", (2, "sync_binding_mismatch")),
            ("missing_required", (2, "orca_receipt_invalid")),
            ("legal_unknown", (0, "outcome_unknown")),
        )
    else:
        failure_by_entry = (
            ("structural", (2, "authority_receipt_unverified")),
            ("conflict", (2, "sync_binding_mismatch")),
        )
    return Requirements(
        action=action, phase=phase, producer=producer,
        applicable=bool(filtered) or producer is None,
        required_witnesses=readers,
        authoritative_groups=auth_groups,
        veto_axes=veto_axes,
        allowed_effects=writers,
        optional_and_null=("query.task_id",) if action == ACTION_SYNC else (),
        failure_by_entry=failure_by_entry,
        phase_rule=PhaseRule(may_supply_positive=may_pos, may_veto=may_veto),
        decision_ref=tuple(dict.fromkeys(c.contract for c in filtered)),
        basis=f"v9 contract table: {len(filtered)}/{len(cells)} relations for action={action}"
              + (f", producer={producer}" if producer else " (all producers)"),
    )


# -- reconcile (evidence -> findings; comparisons run here, never at extract)

_TRIPLE_GROUPS = (GROUP_RUN_ID, GROUP_TASK_ID, GROUP_DISPATCH_ID)


def _canon(d: Declaration) -> tuple[str, Any]:
    return (d.raw_type, d.raw_value)


def _decls_by_group(evidence: Evidence) -> dict[str, list[Declaration]]:
    out: dict[str, list[Declaration]] = {}
    for d in evidence.declarations:
        out.setdefault(d.group, []).append(d)
    return out


#: Synonymous alias groups compared across slots within a group (R/D/T
#: snake/camel/short/object forms, domain environment/host/hostScope axis, and
#: the four terminal-handle keys). Other groups (marker/command/argv/db/live)
#: have distinct per-slot semantics and compare only same-slot repeats.
_ALIAS_SYNONYM_GROUPS = frozenset({GROUP_RUN_ID, GROUP_TASK_ID, GROUP_DISPATCH_ID, GROUP_DOMAIN,
                                   GROUP_TERMINAL_HANDLE})


def _handle_value_decls(group: str, decls: Sequence[Declaration]) -> list[Declaration]:
    """Filter value endpoints for the four terminal-handle alias keys.

    An alias key holding a nested object (e.g. ``{"terminal": {"handle": ...}}``)
    is a legal recursive traversal container rather than a handle value itself:
    containers are excluded from value comparison so true value disagreements
    are detected at the leaf endpoints, matching all-leaves-equal handle
    extraction in create and terminal-show responses.
    """
    if group != GROUP_TERMINAL_HANDLE:
        return list(decls)
    return [d for d in decls if d.raw_type != "object"]


def _same_timepoint_conflicts(group: str, decls: Sequence[Declaration]) -> list[Conflict]:
    decls = _handle_value_decls(group, decls)
    by_phase: dict[tuple[str, str], list[Declaration]] = {}
    for d in decls:
        bucket = group if group in _ALIAS_SYNONYM_GROUPS else f"{group}#{d.slot}"
        by_phase.setdefault((d.source.phase, bucket), []).append(d)
    conflicts: list[Conflict] = []
    for (phase, bucket), ds in sorted(by_phase.items()):
        if len({_canon(d) for d in ds}) > 1:
            conflicts.append(Conflict(
                group=group, axis="semantic",
                endpoints=tuple((d.raw_value, d.ref()) for d in ds),
                note=f"same-timepoint values differ at phase={phase}",
            ))
    return conflicts


def _stable_cross_timepoint_conflicts(group: str, decls: Sequence[Declaration]) -> list[Conflict]:
    """Detect cross-timepoint drift on stable identities.

    Triggers when two values never co-occur in the same timepoint.
    """
    decls = _handle_value_decls(group, decls)
    by_bucket: dict[str, dict[str, set[tuple[str, Any]]]] = {}
    first_decl: dict[tuple[str, Any], Declaration] = {}
    for d in decls:
        bucket = group if group in _ALIAS_SYNONYM_GROUPS else f"{group}#{d.slot}"
        by_bucket.setdefault(bucket, {}).setdefault(d.source.phase, set()).add(_canon(d))
        first_decl.setdefault(_canon(d), d)
    drift_pairs: list[tuple[tuple[str, Any], tuple[str, Any]]] = []
    for phases in by_bucket.values():
        phase_list = sorted(phases)
        for i, pa in enumerate(phase_list):
            for pb in phase_list[i + 1:]:
                for va in phases[pa]:
                    for vb in phases[pb]:
                        if va != vb and va not in phases[pb] and vb not in phases[pa]:
                            drift_pairs.append((va, vb))
    # Deduplicate value pairs that may appear across multiple timepoint pairs.
    seen: set[tuple] = set()
    conflicts: list[Conflict] = []
    for va, vb in drift_pairs:
        key = tuple(sorted((va, vb), key=repr))
        if key in seen:
            continue
        seen.add(key)
        ordered = sorted(
            (first_decl[va], first_decl[vb]),
            key=lambda x: (x.source.phase, x.source.ordinal),
        )
        conflicts.append(Conflict(
            group=group, axis="semantic",
            endpoints=tuple((d.raw_value, d.ref()) for d in ordered),
            cross_timepoint=True,
            note="stable identity differs across timepoints",
        ))
    return conflicts


def _command_vetoes(by_group: Mapping[str, Sequence[Declaration]]) -> tuple[
        list[tuple[str, tuple]], bool, bool, int | None, dict[tuple, dict[str, list[Declaration]]]]:
    """Scan command-conclusion declarations for vetoes, unsent proofs, and exit code.

    Any counter-evidence veto blocks a complete-success classification while
    keeping positive unsent proofs separate and preserving per-layer object
    coordinates:
    ``root_ok_false``, ``status_failed``, ``outcome_failed``,
    ``status_failed_effects_empty``, ``disposition_not_sent``,
    ``explicit_error``, ``result_ok_false``, ``state_failed`` (plus
    ``residual_nonempty`` when residual resources are non-empty).

    Positive proof 1 requires a single object at root or direct ``result``
    with ``status`` (preferred) or ``outcome`` equal to ``"failed"``,
    ``effects == ()``, and camelCase ``residualResources == ()`` (an empty
    snake_case ``residual_resources`` alone does not substitute for camelCase).
    Positive proof 2 requires root ``ok is False`` together with root or
    ``error.outcome == "confirmed_unsent"`` or
    ``error.data.disposition == "not_sent"``.
    """
    vetoes: list[tuple[str, tuple]] = []
    cmd = by_group.get(GROUP_COMMAND_CONCLUSION, [])
    by_src: dict[tuple, dict[str, list[Declaration]]] = {}
    rc: int | None = None
    for d in cmd:
        by_src.setdefault(d.source.key(), {}).setdefault(d.slot, []).append(d)
        if d.source.transport_rc is not None:
            rc = d.source.transport_rc
    confirmed_unsent = False
    failed_zero_object = False
    slot_tables: dict[tuple, dict[str, list[Declaration]]] = {}
    for src_key, slots in by_src.items():
        slot_tables[src_key] = slots

        def at(slot: str, obj_ref: tuple | None = None) -> list[Declaration]:
            return [d for d in slots.get(slot, ()) if obj_ref is None or d.object_ref == obj_ref]

        def first_val(slot: str, obj_ref: tuple | None = None) -> Any:
            ds = at(slot, obj_ref)
            return ds[0].raw_value if ds else None

        for d in at("ok", ()):
            if d.raw_value is False:
                vetoes.append(("root_ok_false", d.ref()))
        for d in at("ok", ("result",)):
            if d.raw_value is False:
                vetoes.append(("result_ok_false", d.ref()))
        for d in slots.get("error", ()):
            if not (d.raw_value is None and d.raw_type == "null"):
                vetoes.append(("explicit_error", d.ref()))
        for d in slots.get("status", ()):
            if isinstance(d.raw_value, str) and d.raw_value.strip().lower() == "failed":
                vetoes.append(("status_failed", d.ref()))
                eff = at("effects", d.object_ref)
                if eff and eff[0].raw_value == ():
                    vetoes.append(("status_failed_effects_empty", d.ref()))
        for d in slots.get("outcome", ()):
            if isinstance(d.raw_value, str) and d.raw_value.strip().lower() == "failed":
                vetoes.append(("outcome_failed", d.ref()))
        for d in slots.get("state", ()):
            if isinstance(d.raw_value, str) and d.raw_value.strip().lower() == "failed":
                vetoes.append(("state_failed", d.ref()))
        for d in slots.get("disposition", ()):
            if isinstance(d.raw_value, str) and d.raw_value.strip().lower() == "not_sent":
                vetoes.append(("disposition_not_sent", d.ref()))
        for slot in ("residualResources", "residual_resources"):
            for d in slots.get(slot, ()):
                if d.raw_value not in ((), None):
                    vetoes.append(("residual_nonempty", d.ref()))

        # All-layer gate: within each object, any present effects or residual
        # keys must be empty; bucketing by object_ref prevents stitching empty
        # arrays across layers. Under rc=1, managed failed + effects=[] with
        # omitted residual keys still qualifies as a zero-object failure, while
        # a missing effects field remains unknown via the positive proof's
        # presence requirement.
        def object_refs() -> set[tuple]:
            return {d.object_ref for ds in slots.values() for d in ds}

        unsent_allowed = rc is not None and rc != 0 and rc != RC_RECEIPT_LOST
        if unsent_allowed:
            for obj_ref in object_refs():
                for slot in ("status", "outcome", "state"):
                    for d in at(slot, obj_ref):
                        if d.raw_value is not None and (not isinstance(d.raw_value, str)
                                                        or d.raw_value.strip().lower()
                                                        not in ALLOWED_UNSENT_STATES):
                            unsent_allowed = False
                for d in at("disposition", obj_ref):
                    if d.raw_value is not None and (not isinstance(d.raw_value, str)
                                                    or d.raw_value.strip().lower() != "not_sent"):
                        unsent_allowed = False
                for d in at("ok", obj_ref):
                    if d.raw_value is True:
                        unsent_allowed = False
                eff_ds = at("effects", obj_ref)
                res_ds = at("residualResources", obj_ref) + at("residual_resources", obj_ref)
                if eff_ds and eff_ds[0].raw_value != ():
                    unsent_allowed = False
                for d in res_ds:
                    if d.raw_value not in ((), None):
                        unsent_allowed = False
        if unsent_allowed:
            # Positive proof 1: same object at root or direct result
            # (never stitched across objects).
            for obj_ref in ((), ("result",)):
                status_v = first_val("status", obj_ref)
                outcome_v = first_val("outcome", obj_ref)
                target = status_v if isinstance(status_v, str) and status_v else outcome_v
                camel = at("residualResources", obj_ref)
                snake = at("residual_resources", obj_ref)
                eff = at("effects", obj_ref)
                snake_bad = bool(snake) and snake[0].raw_value not in ((), None)
                pos1 = (isinstance(target, str) and target.strip().lower() == "failed"
                        and eff and eff[0].raw_value == ()
                        and camel and camel[0].raw_value == () and not snake_bad)
                if pos1 and obj_ref == ("result",):
                    root_status = first_val("status", ())
                    root_outcome = first_val("outcome", ())
                    if (root_status is not None and (not isinstance(root_status, str)
                                                     or root_status.strip().lower() != "failed")):
                        pos1 = False
                    if (root_outcome is not None and (not isinstance(root_outcome, str)
                                                      or root_outcome.strip().lower() != "failed")):
                        pos1 = False
                if pos1:
                    confirmed_unsent = True
                # rc=1 managed failed zero-object shape (camelCase residual may be omitted or empty;
                # non-empty snake_case vetoes).
                camel_ok = (not camel) or camel[0].raw_value == ()
                failed_shape = (
                    rc == 1
                    and isinstance(target, str)
                    and target.strip().lower() == "failed"
                    and eff
                    and eff[0].raw_value == ()
                    and camel_ok
                    and not snake_bad
                )
                if failed_shape:
                    failed_zero_object = True
            # Positive proof 2: root ok strictly False plus confirmed_unsent/not_sent
            # at root, error, or error.data.
            root_ok_ds = at("ok", ())
            root_ok_false = bool(root_ok_ds) and root_ok_ds[0].raw_value is False
            if root_ok_false:
                root_outcome = first_val("outcome", ())
                err_outcome = first_val("outcome", ("error",))
                err_data_disp = first_val("disposition", ("error", "data"))
                if (root_outcome == "confirmed_unsent" or err_outcome == "confirmed_unsent"
                        or err_data_disp == "not_sent"):
                    confirmed_unsent = True
    return vetoes, confirmed_unsent, failed_zero_object, rc, slot_tables


def reconcile(evidence: Evidence, subject: Subject, registry: Mapping[str, Any]) -> Findings:
    """Reconcile evidence declarations into structured findings.

    Performs timepoint-aware synonym comparison, external subject-anchor checks,
    marker-stream mutual-exclusion detection, command counter-evidence and
    confirmed-unsent scanning, four-combination classification, and defect/gap
    accounting. ``registry`` must be a registered role-registry mapping (such as
    ``evidence.ROLE_REGISTRY``), never an ad-hoc caller field list.
    """
    if not isinstance(registry, Mapping):
        raise TypeError("registry must be a role registry mapping")
    by_group = _decls_by_group(evidence)
    equalities: list[Equality] = []
    conflicts: list[Conflict] = []
    missing: list[Missing] = []
    candidates: list[Candidate] = []

    # 1) Timepoint-aware comparison by synonym group: mutable slots compare
    #    only within the same timepoint, while stable groups also check
    #    cross-timepoint drift. Undetermined-tier groups are skipped here and
    #    reported as coverage gaps.
    for group in sorted(by_group):
        decls = by_group[group]
        if decls[0].tier == TIER_UNDETERMINED:
            continue
        mutability = decls[0].mutability
        conflicts.extend(_same_timepoint_conflicts(group, decls))
        by_phase: dict[str, list[Declaration]] = {}
        for d in decls:
            by_phase.setdefault(d.source.phase, []).append(d)
        if mutability == MUTABILITY_STABLE:
            conflicts.extend(_stable_cross_timepoint_conflicts(group, decls))
            if len({_canon(d) for d in decls}) == 1:
                equalities.append(Equality(
                    group=group, value=decls[0].raw_value, refs=tuple(d.ref() for d in decls),
                    cross_timepoint=len(by_phase) > 1))
        else:
            for phase, ds in sorted(by_phase.items()):
                if len({_canon(d) for d in ds}) == 1:
                    equalities.append(Equality(group=group, value=ds[0].raw_value,
                                               refs=tuple(d.ref() for d in ds)))
        for d in decls:
            candidates.append(Candidate(group=group, value=d.raw_value, ref=d.ref()))

    # 2) External subject-anchor cross-check (retain conflicting self-reported values).
    anchor_map = {
        GROUP_RUN_ID: subject.run_id, GROUP_TASK_ID: subject.task_id,
        GROUP_DISPATCH_ID: subject.dispatch_id, GROUP_DOMAIN: subject.environment,
        GROUP_TERMINAL_HANDLE: subject.session,
    }
    for group, anchor in anchor_map.items():
        if anchor is None:
            continue
        for d in by_group.get(group, ()):
            if d.raw_type == "str" and d.raw_value != anchor:
                conflicts.append(Conflict(
                    group=group, axis="subject",
                    endpoints=((anchor, ("subject",)), (d.raw_value, d.ref())),
                    note="declaration differs from external anchor",
                ))

    # 3) Marker-stream mutual exclusion: conflicting sessions or modes within
    #    one launch call, or mixed action markers across check/prepare/launch.
    marker_decls = by_group.get(GROUP_MARKER, ())
    launch_calls: dict[tuple, list[Declaration]] = {}
    for d in marker_decls:
        if d.role in (MARKER_LAUNCHED, "marker.session", "marker.mode"):
            launch_calls.setdefault((d.source.attempt_ref, d.source.invocation), []).append(d)
    for ds in launch_calls.values():
        sessions = {d.raw_value for d in ds if d.role == "marker.session"}
        modes = {d.raw_value for d in ds if d.role == "marker.mode"}
        if len(sessions) > 1:
            conflicts.append(Conflict(
                group=GROUP_MARKER, axis="marker",
                endpoints=tuple((d.raw_value, d.ref()) for d in ds if d.role == "marker.session"),
                note=f"same-call mutual exclusion: {sorted(str(s) for s in sessions)}",
            ))
        if len(modes) > 1:
            conflicts.append(Conflict(
                group=GROUP_MARKER, axis="marker",
                endpoints=tuple((d.raw_value, d.ref()) for d in ds if d.role == "marker.mode"),
                note=f"same-call form exclusion: {sorted(str(m) for m in modes)}",
            ))
    mixed_calls: dict[tuple, set[str]] = {}
    for d in marker_decls:
        if d.role in (MARKER_CHECK, MARKER_PREPARED, MARKER_LAUNCHED):
            mixed_calls.setdefault((d.source.attempt_ref, d.source.invocation), set()).add(d.role)
    for roles in mixed_calls.values():
        if len(roles) > 1:
            conflicts.append(Conflict(
                group=GROUP_MARKER, axis="marker", endpoints=(),
                note=f"foreign action marker mixed into one call: {sorted(roles)}",
            ))

    # 4) Command counter-evidence and unsent proofs; read response_rc from
    #    observations directly (independent of command fields being present).
    response_rc: int | None = None
    for o in evidence.observations:
        if (o.source.phase in (POINT_RESPONSE, POINT_DERIVED_COPY)
                and o.source.transport_rc is not None and response_rc is None):
            response_rc = o.source.transport_rc
    vetoes, confirmed_unsent, failed_zero_object, _cmd_rc, _slot_tables = _command_vetoes(by_group)
    # Any D/T launch clue in response/derived_copy vetoes confirmed_unsent and
    # rc=1 zero-object failure (a lone R does not substitute for D/T).
    launch_clue = bool([d for d in (*by_group.get(GROUP_DISPATCH_ID, ()),
                                    *by_group.get(GROUP_TASK_ID, ()))
                        if d.source.phase in (POINT_RESPONSE, POINT_DERIVED_COPY)
                        and d.raw_type == "str" and d.raw_value])
    if launch_clue:
        confirmed_unsent = False
        failed_zero_object = False

    # 5) Identity-triple completeness and domain classification (four-combination
    #    rules). Completeness recognizes only managed root-level declarations
    #    (empty object_ref); envelope declarations such as result.dispatch
    #    participate in synonym and domain conflict checks (mismatched value ->
    #    conflict, foreign domain -> deny) but cannot backfill a missing root
    #    group (missing root group remains unknown).
    response_triple: dict[str, list[Declaration]] = {}
    for group in _TRIPLE_GROUPS:
        for d in by_group.get(group, ()):
            if (
                d.source.phase in (POINT_RESPONSE, POINT_DERIVED_COPY)
                and d.raw_type == "str"
                and d.raw_value
                and not d.object_ref
            ):
                response_triple.setdefault(group, []).append(d)
    triple_letter = {GROUP_DISPATCH_ID: "D", GROUP_RUN_ID: "R", GROUP_TASK_ID: "T"}
    triple_present = tuple(sorted(triple_letter[g] for g in response_triple))
    domain_decls = [d for d in by_group.get(GROUP_DOMAIN, ())
                    if d.source.phase in (POINT_RESPONSE, POINT_DERIVED_COPY)]
    trusted_domains: list[tuple[Any, Declaration | None]] = []
    if subject.environment is not None:
        trusted_domains.append((subject.environment, None))
    for d in by_group.get(GROUP_DOMAIN, ()):
        if d.role.startswith("argv.") and d.source.phase in (POINT_PLAN, POINT_CONSTRUCTED):
            trusted_domains.append((d.raw_value, d))
    trusted_values = {v for v, _ in trusted_domains}
    domain_conflict = False
    if len(trusted_values) > 1:
        domain_conflict = True
        conflicts.append(Conflict(
            group=GROUP_DOMAIN, axis="domain",
            endpoints=tuple(
                (v, d.ref() if d is not None else ("subject",))
                for v, d in trusted_domains
            ),
            note="planned domains differ",
        ))
    elif len(trusted_values) == 1:
        trusted = next(iter(trusted_values))
        for d in domain_decls:
            if d.raw_type == "str" and d.raw_value != trusted:
                domain_conflict = True
                conflicts.append(Conflict(
                    group=GROUP_DOMAIN, axis="domain",
                    endpoints=((trusted, ("subject",)), (d.raw_value, d.ref())),
                    note="response-declared domain differs from trusted/planned domain",
                ))
    complete_success = (response_rc == 0 and len(triple_present) == 3 and not vetoes
                        and not any(c.group in _TRIPLE_GROUPS and c.axis in ("semantic", "subject")
                                    for c in conflicts))
    ssh_exclusion = any(c.axis == "marker" and "exclusion" in c.note for c in conflicts)
    if ssh_exclusion:
        classification: str | None = "ssh_mutual_exclusion"
    elif complete_success:
        classification = (
            "complete_success_domain_conflict"
            if domain_conflict
            else "complete_success_same_domain"
        )
    elif len(triple_present) < 3:
        if domain_conflict:
            classification = "foreign_domain_missing_group"
        elif vetoes:
            classification = "command_counter_evidence"
        else:
            classification = "same_domain_missing_group"
    else:
        classification = "command_counter_evidence" if vetoes else "same_domain_missing_group"

    # 6) Missing groups, invalid declarations/parse issues, legal unknowns,
    #    and coverage gaps (corrupted parents are reported via invalid).
    has_json = any(o.source.protocol == "json" for o in evidence.observations)
    for group in _TRIPLE_GROUPS:
        if has_json and not by_group.get(group):
            missing.append(Missing(group=group, slots=(), parent=()))
    invalid: list[Invalid] = []
    for o in evidence.observations:
        for issue in o.parse_issues:
            invalid.append(
                Invalid(
                    code=issue.code,
                    ref=(o.source.key(), issue.path, issue.position),
                    detail=issue.detail,
                )
            )
    for d in evidence.declarations:
        for code in d.issues:
            if code in ("wrong_type", "missing_option_value"):
                invalid.append(Invalid(code=code, ref=d.ref(), detail=f"role={d.role}"))
    unknowns: list[UnknownFinding] = []
    if classification == "same_domain_missing_group":
        present = "".join(triple_present) or "none"
        unknowns.append(UnknownFinding(
            reason=f"legal_unknown: same-domain missing group ({present})",
            refs=tuple(d.ref() for ds in response_triple.values() for d in ds),
        ))
    if response_rc == RC_RECEIPT_LOST:
        unknowns.append(UnknownFinding(reason="cli_exit_49_receipt_lost", refs=()))
    for o in evidence.observations:
        if o.source.completeness == COMPLETENESS_TRUNCATED:
            unknowns.append(UnknownFinding(reason="truncated_observation", refs=(o.source.key(),)))

    coverage_gaps: list[CoverageGap] = []
    for d in evidence.declarations:
        if d.tier == TIER_UNDETERMINED:
            coverage_gaps.append(CoverageGap(kind="unclassified", ref=d.ref(), detail=d.role))
    for o in evidence.observations:
        for entry in o.coverage:
            if getattr(entry, "kind", None) == "zero_hit":
                coverage_gaps.append(CoverageGap(
                    kind="zero_hit", ref=(o.source.key(),),
                    detail=f"group coverage zero in {o.source.invocation}"))

    # 7) Required witness status summary (satisfied/missing/invalid/conflict).
    witnesses: list[WitnessStatus] = []
    for group in _TRIPLE_GROUPS + (GROUP_DOMAIN,):
        ds = [d for d in by_group.get(group, ()) if d.raw_type == "str" and d.raw_value]
        if not ds:
            witnesses.append(WitnessStatus(group=group, status="missing", refs=()))
        elif any(code == "wrong_type" for d in by_group.get(group, ()) for code in d.issues):
            witnesses.append(
                WitnessStatus(group=group, status="invalid", refs=tuple(d.ref() for d in ds))
            )
        elif any(c.group == group for c in conflicts):
            witnesses.append(
                WitnessStatus(group=group, status="conflict", refs=tuple(d.ref() for d in ds))
            )
        else:
            witnesses.append(
                WitnessStatus(group=group, status="satisfied", refs=tuple(d.ref() for d in ds))
            )

    return Findings(
        subjects=(subject,),
        required_witnesses=tuple(witnesses),
        candidates=tuple(candidates),
        equalities=tuple(equalities),
        conflicts=tuple(conflicts),
        missing=tuple(missing),
        invalid=tuple(invalid),
        unknown=tuple(unknowns),
        coverage_gaps=tuple(coverage_gaps),
        related_refs=tuple(d.ref() for d in evidence.declarations),
        classification=classification,
        command_vetoes=tuple(vetoes),
        confirmed_unsent=confirmed_unsent,
        failed_zero_object=failed_zero_object,
        response_rc=response_rc,
        triple_present=triple_present,
    )


# -- decide (findings -> verdict; four-combination codes + entry mapping) ----


@dataclass(frozen=True)
class Decision:
    action: str
    phase: str
    target: str | None
    snapshot_ref: str | None
    disposition: str                 # allow|deny|unknown|stop
    inner: tuple[int, str] | None
    outer: tuple[int, str] | None
    witnesses: tuple[tuple, ...]
    all_issues: tuple[str, ...]
    first_error: tuple[int, str] | None
    allowed_effects: tuple[str, ...]
    verified_values: Mapping[str, Any] = field(default_factory=dict)
    delta_u: int = 0
    delta_v: int = 0
    placeholder: tuple[int, int] | None = None
    classification: str | None = None


_STRUCTURAL_CODES = frozenset({
    "bad_byte", "truncated", "over_limit", "syntax", "trailing_content",
    "unterminated_tail", "marker_corrupt", "duplicate_key", "bom", "wrong_type",
})


def decide(action: str, phase: str, findings: Findings) -> Decision:
    """Derive an action verdict from reconciled findings.

    Structural defects are rejected before identity or domain conflicts,
    four-combination classifications follow the frozen verdict table, and
    legal unknowns are kept distinct from confirmed failures.
    """
    if action not in ACTIONS:
        raise ValueError(f"unregistered action: {action!r}")
    if phase not in PHASE_AUTHORITY:
        raise ValueError(f"unregistered phase: {phase!r}")
    req = requirements(action, phase)
    structural = [i for i in findings.invalid if i.code in _STRUCTURAL_CODES]
    issues = (tuple(f"invalid:{i.code}:{i.detail}" for i in findings.invalid)
              + tuple(f"conflict:{c.group}:{c.note}" for c in findings.conflicts)
              + tuple(f"veto:{v[0]}" for v in findings.command_vetoes))
    witness_refs = tuple(w for f in findings.required_witnesses for w in f.refs)

    def deny(inner: tuple[int, str], outer: tuple[int, str] | None = None,
             disposition: str = "deny", **kw: Any) -> Decision:
        return Decision(action=action, phase=phase, target=None, snapshot_ref=None,
                        disposition=disposition, inner=inner, outer=outer or inner,
                        witnesses=witness_refs, all_issues=issues, first_error=inner,
                        allowed_effects=(), classification=findings.classification, **kw)

    if action == ACTION_BIND:
        # Reject structural defects (bad bytes, truncation, duplicate keys,
        # corrupt markers, wrong types) before identity or domain conflicts.
        if structural:
            return deny((2, "orca_receipt_invalid"))
        combo = FOUR_COMBINATION_BY_KEY.get(findings.classification or "")
        if combo is not None:
            return Decision(
                action=action, phase=phase, target=None, snapshot_ref=None,
                disposition="deny" if combo.inner[0] != 0 else "unknown",
                inner=combo.inner, outer=combo.outer,
                witnesses=witness_refs, all_issues=issues, first_error=combo.inner,
                allowed_effects=() if combo.inner[0] != 0 else req.allowed_effects,
                delta_u=combo.delta_u, delta_v=combo.delta_v,
                placeholder=combo.placeholder, classification=findings.classification,
            )
        if findings.classification == "complete_success_same_domain":
            verified: dict[str, Any] = {}
            for group in (GROUP_RUN_ID, GROUP_TASK_ID, GROUP_DISPATCH_ID):
                vals = [c.value for c in findings.candidates
                        if c.group == group and isinstance(c.value, str) and c.value]
                if vals:
                    verified[group] = vals[0]
            return Decision(
                action=action, phase=phase, target=None, snapshot_ref=None,
                disposition="allow", inner=(0, "launched"), outer=(0, "launched"),
                witnesses=witness_refs, all_issues=issues, first_error=None,
                allowed_effects=req.allowed_effects, verified_values=verified,
                placeholder=(1, 1), classification=findings.classification,
            )
        if findings.classification == "command_counter_evidence":
            if findings.confirmed_unsent or findings.failed_zero_object:
                # Release slot capacity only on confirmed non-launch
                # (placeholder 1->0, delta_v=1).
                return Decision(
                    action=action, phase=phase, target=None, snapshot_ref=None,
                    disposition="deny", inner=(0, "failed"), outer=(8, "LAUNCH_REJECTED"),
                    witnesses=witness_refs, all_issues=issues, first_error=(0, "failed"),
                    allowed_effects=(), delta_v=1, placeholder=(1, 0),
                    classification=findings.classification,
                )
            return deny(
                (0, "outcome_unknown"), (9, "LAUNCH_OUTCOME_UNKNOWN"),
                disposition="unknown", delta_u=1, placeholder=(1, 1),
            )
        if findings.response_rc == RC_RECEIPT_LOST:
            return deny(
                (0, "outcome_unknown"), (9, "LAUNCH_OUTCOME_UNKNOWN"),
                disposition="unknown", delta_u=1, placeholder=(1, 1),
            )
        return deny((2, "orca_receipt_invalid"))

    conflict_groups = {c.group for c in findings.conflicts}
    if structural:
        code = (
            (2, "authority_receipt_unverified")
            if action == ACTION_VERIFY_EXIT
            else (2, "orca_receipt_invalid")
        )
        return deny(code)
    if action == ACTION_SYNC:
        if conflict_groups & {GROUP_RUN_ID, GROUP_TASK_ID, GROUP_DISPATCH_ID, GROUP_DOMAIN}:
            return deny((2, "sync_binding_mismatch"))
        if any(w.status == "missing" for w in findings.required_witnesses):
            return deny((2, "orca_receipt_invalid"))
        return Decision(action=action, phase=phase, target=None, snapshot_ref=None,
                        disposition="allow", inner=(0, "synced"), outer=(0, "synced"),
                        witnesses=witness_refs, all_issues=issues, first_error=None,
                        allowed_effects=req.allowed_effects, classification=findings.classification)
    if action == ACTION_VERIFY_EXIT:
        if conflict_groups:
            return deny((2, "sync_binding_mismatch"))
        if any(u.reason.startswith("legal_unknown") for u in findings.unknown):
            return deny((2, "authority_receipt_unverified"))
        return Decision(action=action, phase=phase, target=None, snapshot_ref=None,
                        disposition="allow", inner=(0, "verified"), outer=(0, "verified"),
                        witnesses=witness_refs, all_issues=issues, first_error=None,
                        allowed_effects=req.allowed_effects, classification=findings.classification)
    if action == ACTION_HARVEST:
        if {m.group for m in findings.missing}:
            return deny((2, "unattributed_intent"))
        if conflict_groups:
            return deny((2, "sync_binding_mismatch"))
        return Decision(action=action, phase=phase, target=None, snapshot_ref=None,
                        disposition="allow", inner=(0, "harvested"), outer=(0, "harvested"),
                        witnesses=witness_refs, all_issues=issues, first_error=None,
                        allowed_effects=req.allowed_effects)
    if action == ACTION_RETIRE_ROUND:
        if conflict_groups:
            return deny((2, "abnormal_round_still_active"))
        return Decision(action=action, phase=phase, target=None, snapshot_ref=None,
                        disposition="allow", inner=(0, "retired"), outer=(0, "retired"),
                        witnesses=(), all_issues=issues, first_error=None,
                        allowed_effects=req.allowed_effects)
    if action == ACTION_FINISH:
        if conflict_groups or findings.command_vetoes:
            return deny((2, "op_finish_conflict"))
        return Decision(action=action, phase=phase, target=None, snapshot_ref=None,
                        disposition="allow", inner=(0, "finished"), outer=(0, "finished"),
                        witnesses=(), all_issues=issues, first_error=None,
                        allowed_effects=req.allowed_effects)
    if action == ACTION_RELEASE:
        if conflict_groups or findings.command_vetoes or findings.unknown:
            return deny((2, "release_blocked"), disposition="stop")
        return Decision(action=action, phase=phase, target=None, snapshot_ref=None,
                        disposition="allow", inner=(0, "released"), outer=(0, "released"),
                        witnesses=(), all_issues=issues, first_error=None,
                        allowed_effects=req.allowed_effects)
    # ACTION_REMOVE_TREE: stop for investigation on missing/conflicting evidence
    # rather than deleting the worktree.
    if (conflict_groups or findings.unknown
            or any(w.status in ("missing", "conflict") for w in findings.required_witnesses)):
        return Decision(action=action, phase=phase, target=None, snapshot_ref=None,
                        disposition="stop", inner=(1, "needs_investigation"),
                        outer=(1, "needs_investigation"), witnesses=(), all_issues=issues,
                        first_error=(1, "needs_investigation"), allowed_effects=())
    return Decision(action=action, phase=phase, target=None, snapshot_ref=None,
                    disposition="allow", inner=(0, "reclaimable"), outer=(0, "reclaimable"),
                    witnesses=(), all_issues=issues, first_error=None,
                    allowed_effects=req.allowed_effects)
