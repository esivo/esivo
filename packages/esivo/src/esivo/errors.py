# SPDX-License-Identifier: Apache-2.0
"""Deterministic error types, error codes, warning helpers, and exit code table.

This module provides the shared error foundation imported across esivo
coordination and host-binding components. Every ``CoordKitError`` carries a
stable machine-readable ``error_code`` mapped deterministically to a CLI
``exit_code``, structured detail and warning payloads, and consistent JSON and
single-line stderr formatting.
"""

from __future__ import annotations

from typing import Any

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_INTEGRITY = 3
EXIT_FENCED = 4
EXIT_LOCK_BUSY = 5
EXIT_CONFLICT = 6
EXIT_ATOMIC_OR_PARTIAL = 7
EXIT_STAGE_OR_GUARD = 8
EXIT_LAUNCH_UNKNOWN = 9

#: Full deterministic error_code -> exit_code mapping across CLI, integrity,
#: lease fencing, lock, conflict, atomic-write, dispatch-gate, and host-config
#: failures.
ERROR_EXIT_CODE: dict[str, int] = {
    # rc=2: usage / validation / security boundaries / lease observation
    # unavailable / pre-replace OS_ERROR / hosts config
    "USAGE_ERROR": EXIT_USAGE,
    "INVALID_TIMESTAMP": EXIT_USAGE,
    "INVALID_INPUT": EXIT_USAGE,
    "INVALID_HANDLE": EXIT_USAGE,
    "SESSION_ID_AS_HANDLE": EXIT_USAGE,
    "INVALID_TABLE_CELL": EXIT_USAGE,
    "NOOP_REVISION": EXIT_USAGE,
    "DIRECT_REVISION_FORBIDDEN": EXIT_USAGE,
    "BACKUP_INSIDE_REPO": EXIT_USAGE,
    "BACKUP_FAILED": EXIT_USAGE,
    "LINKED_WORKTREE_FORBIDDEN": EXIT_USAGE,
    "MAIN_CHECKOUT_UNVERIFIED": EXIT_USAGE,
    "REPARSE_POINT_IN_PATH": EXIT_USAGE,
    "LOCK_NAMESPACE_INVALID": EXIT_USAGE,
    "SYMLINK_FORBIDDEN": EXIT_USAGE,
    "FILE_NOT_FOUND": EXIT_USAGE,
    "LEASE_STATUS_UNAVAILABLE": EXIT_USAGE,
    "OS_ERROR": EXIT_USAGE,
    "HOSTS_SCHEMA_VERSION_MISSING": EXIT_USAGE,
    "HOSTS_CONFIG_INVALID": EXIT_USAGE,
    "HOSTS_FORBIDDEN_KEY": EXIT_USAGE,
    "HOSTS_SEED_KEY_OVERLAP": EXIT_USAGE,
    "HOSTS_UNKNOWN_HOST": EXIT_USAGE,
    "HOSTS_DUAL_FILE_COEXISTENCE": EXIT_USAGE,
    "HOSTS_FORBIDDEN_EXECUTOR": EXIT_USAGE,
    "CREDENTIAL_ACCESS_FORBIDDEN": EXIT_USAGE,
    "INVALID_GIT_REF": EXIT_USAGE,
    "ATTACHMENT_FORBIDDEN": EXIT_USAGE,
    "STAGE_PROBE_UNAVAILABLE": EXIT_USAGE,
    "LEGACY_RETIRE_REFUSED": EXIT_USAGE,
    # rc=3: markers / encoding / structure / uniqueness / sentinel and
    # launch-review contract violations
    "UNMIGRATED_FILE": EXIT_INTEGRITY,
    "MARKER_MISSING": EXIT_INTEGRITY,
    "MARKER_MALFORMED": EXIT_INTEGRITY,
    "MARKER_NESTED": EXIT_INTEGRITY,
    "MARKER_OVERLAP": EXIT_INTEGRITY,
    "MARKER_UNPAIRED": EXIT_INTEGRITY,
    "MARKER_DUPLICATE": EXIT_INTEGRITY,
    "MARKER_UNKNOWN_ZONE": EXIT_INTEGRITY,
    "ZONE_ORDER_INVALID": EXIT_INTEGRITY,
    "ZONE_SHAPE_INVALID": EXIT_INTEGRITY,
    "ENCODING_INVALID": EXIT_INTEGRITY,
    "SOURCE_CONTROL_CHAR": EXIT_INTEGRITY,
    "OUTSIDE_ZONE_INVARIANT_FAILED": EXIT_INTEGRITY,
    "POINTER_SELFCHECK_FAILED": EXIT_INTEGRITY,
    "SENTINEL_BOUNDARY_REJECTED": EXIT_INTEGRITY,
    "LINE_NOT_FOUND": EXIT_INTEGRITY,
    "LINE_ALREADY_EXISTS": EXIT_INTEGRITY,
    "DUPLICATE_LINE_KEY": EXIT_INTEGRITY,
    "PARTIAL_OR_CORRUPT_MARKERS": EXIT_INTEGRITY,
    "MIGRATE_LOCATOR_FAILED": EXIT_INTEGRITY,
    "MIGRATE_POINTER_CONFLICT": EXIT_INTEGRITY,
    "MIGRATE_ENTRY_BOUNDARY_AMBIGUOUS": EXIT_INTEGRITY,
    "LOCAL_EXECUTOR_FORBIDDEN": EXIT_INTEGRITY,
    "MAIN_BRANCH_FORBIDDEN": EXIT_INTEGRITY,
    "PUSH_FORBIDDEN": EXIT_INTEGRITY,
    "PRIOR_APPROVAL_REQUIRED": EXIT_INTEGRITY,
    "WORKTREE_DIRTY": EXIT_INTEGRITY,
    "PROMPT_PLACEHOLDER_REMAINING": EXIT_INTEGRITY,
    "CHANNEL_MODE_FORBIDDEN": EXIT_INTEGRITY,
    "REMOTE_FALLBACK_CONTRACT_VIOLATION": EXIT_INTEGRITY,
    "UNMANAGED_RECEIPT_APPROVAL_FORBIDDEN": EXIT_INTEGRITY,
    "PRESERVATION_RECEIPT_MISSING": EXIT_INTEGRITY,
    "IDENTITY_NOT_VERIFIED": EXIT_INTEGRITY,
    # rc=4: read-only lease gate fenced (EXCLUSIVELY lease fencing)
    "LEASE_VACANT": EXIT_FENCED,
    "LEASE_INVALID": EXIT_FENCED,
    "LEASE_HELD_BY_OTHER": EXIT_FENCED,
    "LEASE_EXPIRED": EXIT_FENCED,
    "LEASE_EPOCH_MISMATCH": EXIT_FENCED,
    # rc=5: lock busy
    "LOCK_BUSY": EXIT_LOCK_BUSY,
    # rc=6: concurrent modification / external lock / collision / capacity conflict
    "CONCURRENT_MODIFICATION": EXIT_CONFLICT,
    "COLLISION_DETECTED": EXIT_CONFLICT,
    "CAPACITY_EXCEEDED": EXIT_CONFLICT,
    # rc=7: atomic replace exhausted / partial migration failure / post-replace
    # receipt write failure
    "ATOMIC_REPLACE_FAILED": EXIT_ATOMIC_OR_PARTIAL,
    "MIGRATE_PARTIAL_FAILURE": EXIT_ATOMIC_OR_PARTIAL,
    "RECEIPT_WRITE_FAILED": EXIT_ATOMIC_OR_PARTIAL,
    # rc=8: stage gate / quota gate / external dispatch hold or launch refusal
    "STAGE_GATE_REFUSED": EXIT_STAGE_OR_GUARD,
    "STAGE_LAUNCH_CLOSED": EXIT_STAGE_OR_GUARD,
    "STAGE_RETIRED": EXIT_STAGE_OR_GUARD,
    "QUOTA_GATE_REFUSED": EXIT_STAGE_OR_GUARD,
    "LEDGER_HOLD_FAILED": EXIT_STAGE_OR_GUARD,
    "LEDGER_REBIND_FAILED": EXIT_STAGE_OR_GUARD,
    # Receipt binding mismatch and missing-evidence pass-through codes
    # (original dispatch-rebind rc=2 codes, distinct from LEDGER_REBIND_FAILED).
    "sync_binding_mismatch": EXIT_USAGE,
    "orca_receipt_invalid": EXIT_USAGE,
    "REVIEW_VERDICT_CONTRACT_INVALID": EXIT_INTEGRITY,
    "LAUNCH_EXEC_FAILED": EXIT_STAGE_OR_GUARD,
    "REVIEW_CHANNEL_INVALID": EXIT_STAGE_OR_GUARD,
    "EXECUTOR_MISMATCH": EXIT_STAGE_OR_GUARD,
    "EXECUTOR_UNAVAILABLE": EXIT_STAGE_OR_GUARD,
    "LAUNCH_TRANSPORT_FAILED": EXIT_STAGE_OR_GUARD,
    "LAUNCH_REJECTED": EXIT_STAGE_OR_GUARD,
    # rc=9: launch outcome unknown after the ledger hold (exit 49 / SSH
    # disconnect / timeout) -> `--recover` only
    "LAUNCH_OUTCOME_UNKNOWN": EXIT_LAUNCH_UNKNOWN,
    # Dispatch-hold capacity, in-flight, and cutover pass-through codes -> rc=2.
    "inflight_total_cap_exceeded": EXIT_USAGE,
    "capacity_basis_absent": EXIT_USAGE,
    "registration_pending": EXIT_USAGE,
    "inflight_state_unknown": EXIT_USAGE,
    "inflight_db_unreachable": EXIT_USAGE,
    "govcode_cutover_in_progress": EXIT_USAGE,
    # Escalation and freeze-gate pass-through codes (original dispatch-hold
    # rc=2 codes propagated upward together with freeze credentials).
    "line_frozen_pending_user": EXIT_USAGE,
    "escalation_model_missing": EXIT_USAGE,
    "round_no_out_of_order": EXIT_USAGE,
    "cr_count_ledger_drift": EXIT_USAGE,
    "stale_escalation_claim": EXIT_USAGE,
}

#: Mapping from rc=4 error_code to LeaseFenced reason token.
FENCED_REASON_MAP: dict[str, str] = {
    "LEASE_VACANT": "lease_vacant",
    "LEASE_INVALID": "lease_invalid",
    "LEASE_HELD_BY_OTHER": "held_by_other",
    "LEASE_EXPIRED": "lease_expired",
    "LEASE_EPOCH_MISMATCH": "epoch_mismatch",
}

# Standard non-fatal warning codes.
WARN_BACKUP_TRACE_UNVERIFIABLE = "BACKUP_TRACE_UNVERIFIABLE"
WARN_COMMITS_TORN_TAIL_SKIPPED = "COMMITS_TORN_TAIL_SKIPPED"
WARN_COMMITS_TORN_TAIL_REPAIRED = "COMMITS_TORN_TAIL_REPAIRED"
WARN_MANIFEST_OUTCOME_UPDATE_FAILED = "MANIFEST_OUTCOME_UPDATE_FAILED"


def make_warning(code: str, message: str, file: str | None = None) -> dict[str, Any]:
    """Construct a structured non-fatal warning entry."""
    return {"code": code, "file": file, "message": message}


class CoordKitError(Exception):
    """Deterministic coord-kit CLI / library error carrying error_code and exit_code."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        detail: dict[str, Any] | None = None,
        warnings: list[dict[str, Any]] | None = None,
        cause_exit_code: int | None = None,
        fenced_info: dict[str, Any] | None = None,
    ) -> None:
        if error_code not in ERROR_EXIT_CODE:
            raise ValueError(f"unknown coordkit error_code: {error_code!r}")
        super().__init__(message)
        self.error_code = error_code
        self.exit_code = ERROR_EXIT_CODE[error_code]
        self.message = message
        self.detail: dict[str, Any] = dict(detail) if detail is not None else {}
        self.warnings: list[dict[str, Any]] = list(warnings) if warnings is not None else []
        self.cause_exit_code = cause_exit_code
        self.fenced_info = dict(fenced_info) if fenced_info is not None else None

    def to_json_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "ok": False,
            "error_code": self.error_code,
            "exit_code": self.exit_code,
            "message": self.message,
            "warnings": self.warnings,
            "detail": self.detail,
        }
        for key in (
            "freeze_event_id",
            "decision_bundle",
            "changes_requested_rounds",
            "delivery_stage",
            "next_action",
            "escalation_requirements",
            "worktree_cleanup",
            "pending_cleanup_tree",
        ):
            if key in self.detail and key not in doc:
                doc[key] = self.detail[key]
        return doc

    def human_stderr_line(self) -> str:
        """Single-line summary for stderr."""
        if self.exit_code == EXIT_FENCED and self.fenced_info is not None:
            def _show(val: Any) -> str:
                return "-" if val is None else str(val)

            fi = self.fenced_info
            reason = fi.get("reason") or FENCED_REASON_MAP.get(
                self.error_code, self.error_code.lower()
            )
            return (
                f"coord: fenced: reason={reason} holder={_show(fi.get('holder'))} "
                f"epoch={_show(fi.get('epoch'))} expires_at={_show(fi.get('expires_at'))} "
                f"as={_show(fi.get('actor'))} as_epoch={_show(fi.get('as_epoch'))}"
            )
        one_line = " ".join(self.message.splitlines()).strip()
        return f"coordkit: error [{self.error_code}]: {one_line}"


class EsivoError(Exception):
    """Base class for all operational errors raised by the esivo engine.

    ``code`` is a stable ASCII identifier (``E-...``) that acceptance
    harnesses match on; ``message`` is human-facing prose.
    """

    code: str = "E-ESIVO"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"
