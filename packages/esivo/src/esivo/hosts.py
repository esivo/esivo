# SPDX-License-Identifier: Apache-2.0
"""Machine bindings loader (`coord-hosts.toml`), migration helper, and safety gates.

Loads and validates host and executor machine bindings using the Python
standard library ``tomllib`` only (no PyYAML dependency):

- Whitelist fields are strictly limited to ``schema_version``, ``hosts``
  (``python_path`` / ``ssh_alias`` / ``scp_path``), ``executors``
  (``kind`` in ``{orca_agent, remote_ssh, local_cli}``, ``binary_path``), and
  optional ``channels`` (``launch_modes`` / ``fallback_modes`` /
  ``launch_command`` / ``worker_agent``). Omitting a channel or
  ``[hosts.remote]`` disables those launches by default.
- Rejects missing ``schema_version``, legacy policy keys, dual-file
  coexistence with ``coord-models.yaml``, ``t3_fixture`` in production
  executors, two-source key overlap with the in-repo seed field set,
  default or configured forbidden local executors, and any ``push``
  executor (Gate h).
- Credential reads are explicitly stubbed and refused: secret values are
  never read, stored in a database, or logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tomllib
from typing import Any, Iterable, Mapping

from . import checkout
from .errors import CoordKitError

SUPPORTED_SCHEMA_VERSION = 1
DEFAULT_HOSTS_FILENAME = "coord-hosts.toml"
LEGACY_MODELS_YAML_FILENAME = "coord-models.yaml"
DEFAULT_HOSTS_PATH = Path(__file__).resolve().parent.parent / DEFAULT_HOSTS_FILENAME
#: Default out-of-repo legacy `coord-models.yaml` locations checked alongside
#: the sibling file for dual-file coexistence. Empty by default so no
#: machine-specific user path is hardcoded; callers supply explicit paths via
#: `default_paths` or `legacy_yaml_path`.
DEFAULT_LEGACY_MODELS_YAML_PATHS: tuple[str, ...] = ()

# Neutral, portable defaults for split-migration parameters (no host-specific paths).
_DEFAULT_LOCAL_PYTHON: str = "python3"
_DEFAULT_LOCAL_SCP: str = "scp"
_DEFAULT_SSH_BINARY: str = "ssh"
_DEFAULT_LOCAL_CLI_BINARY: str = "agent-cli"
# No hardcoded fallback SSH alias; callers must pass remote_ssh_alias or
# declare ssh_alias / --environment inside the legacy YAML being migrated.
_DEFAULT_REMOTE_SSH_ALIAS: str | None = None

ALLOWED_TOP_LEVEL_KEYS = frozenset(("schema_version", "hosts", "executors", "channels"))
ALLOWED_HOST_LEAF_KEYS = frozenset(("python_path", "ssh_alias", "scp_path"))
ALLOWED_EXECUTOR_LEAF_KEYS = frozenset(("kind", "binary_path"))
ALLOWED_CHANNEL_LEAF_KEYS = frozenset(
    ("launch_modes", "fallback_modes", "launch_command", "worker_agent")
)
ALLOWED_EXECUTOR_KINDS = frozenset(("orca_agent", "remote_ssh", "local_cli"))
FORBIDDEN_EXECUTOR_KINDS = frozenset(("t3_fixture",))

#: Canonical leaf key set of coord-hosts.toml (must be disjoint from D3_SEED_FIELD_NAMES).
HOSTS_LEAF_FIELD_NAMES = (
    frozenset(("schema_version",))
    | ALLOWED_HOST_LEAF_KEYS
    | ALLOWED_EXECUTOR_LEAF_KEYS
    | ALLOWED_CHANNEL_LEAF_KEYS
)

#: Canonical field names owned by the in-repo coord-models seed and registry.
D3_SEED_FIELD_NAMES = frozenset(
    (
        "channel",
        "role",
        "roles",
        "priority",
        "agent",
        "host",
        "probe_kind",
        "model",
        "models",
        "default_model",
        "effort",
        "parallel_cap",
        "enabled",
        "disabled_reason",
        "executor",
        "workers",
        "reviewers",
    )
)

#: Legacy policy / strategy keys explicitly forbidden in coord-hosts.toml.
FORBIDDEN_POLICY_KEYS = frozenset(
    (
        "ladder",
        "override",
        "threshold",
        "thresholds",
        "order",
        "channel_order",
        "workers",
        "reviewers",
        "coordinator_fallback",
        "role",
        "roles",
        "priority",
        "agent",
        "model",
        "models",
        "default_model",
        "effort",
        "parallel_cap",
        "probe_kind",
        "positioning",
        "weekday_window",
        "fallback_policy",
        "quota_probe",
        "profile",
        "patch_file",
        "provider",
        "flags",
        "doc_ref",
    )
)

DEFAULT_SEED_HOST_DOMAIN = frozenset(("local", "remote"))

#: Sensitive credential filenames/markers forbidden in attachments and never read by coord-kit.
CREDENTIAL_BASENAMES = frozenset(
    (
        "coord-credentials.toml",
        "coord-credentials.yaml",
        ".credentials.json",
        "auth.json",
    )
)

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SSH_ALIAS_RE = _SAFE_TOKEN_RE
_STEM_SEGMENT_SPLIT_RE = re.compile(r"[-_.]")
_PUSH_TOKEN_RE = re.compile(r"(?:^|[\s/\\_-])push(?:$|[\s/\\._-])", re.IGNORECASE)
_BINARY_SUFFIXES = (".exe", ".cmd", ".bat", ".sh", ".ps1", ".com")
# Default forbidden local-agent policy fingerprints (128-bit SHA-256 prefix of
# lowercased agent token). Preserves baseline local-executor validation without
# embedding vendor names in public source.
_DEFAULT_FORBIDDEN_LOCAL_AGENT_DIGESTS: frozenset[str] = frozenset(
    ("c857d09db23e6822e3600bc06ad8d58f",)
)


@dataclass(frozen=True)
class HostBinding:
    """Machine-level paths and SSH alias for one host."""

    host_id: str
    python_path: str | None = None
    ssh_alias: str | None = None
    scp_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "python_path": self.python_path,
            "ssh_alias": self.ssh_alias,
            "scp_path": self.scp_path,
        }


@dataclass(frozen=True)
class ExecutorBinding:
    """Production executor binary binding (kind in {orca_agent, remote_ssh, local_cli})."""

    name: str
    kind: str
    binary_path: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "binary_path": self.binary_path,
        }


@dataclass(frozen=True)
class ChannelBinding:
    """Configured launch modes, fallback modes, and launcher bindings for one channel."""

    channel_id: str
    launch_modes: tuple[str, ...] = ()
    fallback_modes: tuple[str, ...] = ()
    launch_command: str | None = None
    worker_agent: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "launch_modes": list(self.launch_modes),
            "fallback_modes": list(self.fallback_modes),
            "launch_command": self.launch_command,
            "worker_agent": self.worker_agent,
        }


@dataclass(frozen=True)
class HostsConfig:
    """Validated coord-hosts.toml configuration."""

    schema_version: int
    hosts: dict[str, HostBinding]
    executors: dict[str, ExecutorBinding]
    source_path: str | None = None
    channels: dict[str, ChannelBinding] = field(default_factory=dict)

    def channel_launch_modes(self, channel_id: str) -> tuple[str, ...]:
        """Return configured launch modes for channel_id, or () if unconfigured."""
        binding = self.channels.get(channel_id)
        return binding.launch_modes if binding is not None else ()

    def channel_fallback_modes(self, channel_id: str) -> tuple[str, ...]:
        """Return configured fallback modes for channel_id, or () if unconfigured."""
        binding = self.channels.get(channel_id)
        return binding.fallback_modes if binding is not None else ()

    def channel_launch_command(self, channel_id: str) -> str | None:
        """Return configured remote launch_command template for channel_id, or None."""
        binding = self.channels.get(channel_id)
        return binding.launch_command if binding is not None else None

    def channel_worker_agent(self, channel_id: str) -> str | None:
        """Return configured worker_agent token for channel_id, or None."""
        binding = self.channels.get(channel_id)
        return binding.worker_agent if binding is not None else None

    def has_remote_host(self) -> bool:
        """Return True iff [hosts.remote] is configured with an ssh_alias."""
        remote = self.hosts.get("remote")
        return remote is not None and bool(remote.ssh_alias)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "source_path": self.source_path,
            "hosts": {k: v.to_dict() for k, v in sorted(self.hosts.items())},
            "executors": {k: v.to_dict() for k, v in sorted(self.executors.items())},
            "channels": {k: v.to_dict() for k, v in sorted(self.channels.items())},
        }


def _call_checkout(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Invoke a checkout helper and map CheckoutError to CoordKitError."""
    checkout_err = getattr(checkout, "CheckoutError", None)
    if checkout_err is None:
        return fn(*args, **kwargs)
    try:
        return fn(*args, **kwargs)
    except checkout_err as exc:
        raise CoordKitError(
            exc.code,
            exc.message,
            detail=exc.detail,
            cause_exit_code=exc.cause_exit_code,
        ) from exc


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _strip_binary_suffix(name: str) -> str:
    low = name.lower()
    for suf in _BINARY_SUFFIXES:
        if low.endswith(suf):
            return name[: -len(suf)]
    return name


def _agent_stem_pattern(agent: str) -> re.Pattern[str]:
    return re.compile(rf"(?:^|[-_.]){re.escape(agent)}(?:$|[-_.])", re.IGNORECASE)


def _default_forbidden_token_match(token: str) -> bool:
    low = token.lower()
    if not low or not low.isascii():
        return False
    digest = hashlib.sha256(low.encode("ascii")).hexdigest()[:32]
    return digest in _DEFAULT_FORBIDDEN_LOCAL_AGENT_DIGESTS


def _normalize_forbidden_agents(
    forbidden_agents: Iterable[str] | None,
) -> tuple[str, ...] | None:
    if forbidden_agents is None:
        return None
    if isinstance(forbidden_agents, (str, bytes)):
        raise CoordKitError(
            "HOSTS_CONFIG_INVALID",
            "forbidden_local_agents must be an iterable of agent names, not a bare string",
        )
    seen: set[str] = set()
    out: list[str] = []
    for raw in forbidden_agents:
        tok = str(raw).strip()
        if not tok:
            continue
        low = tok.lower()
        if low not in seen:
            seen.add(low)
            out.append(tok)
    return tuple(out)


def is_forbidden_local_binary(
    binary_path: str,
    forbidden_agents: Iterable[str] | None = None,
) -> bool:
    """Identify whether binary_path matches a forbidden local agent stem."""
    agents = _normalize_forbidden_agents(forbidden_agents)
    if not isinstance(binary_path, str) or not binary_path.strip():
        return False
    base = os.path.basename(binary_path.strip().replace("\\", "/"))
    stem = _strip_binary_suffix(base)
    if agents is None:
        cand = stem[:-1] if stem.endswith("\n") else stem
        return any(
            _default_forbidden_token_match(seg)
            for seg in _STEM_SEGMENT_SPLIT_RE.split(cand)
            if seg
        )
    for tok in agents:
        if _agent_stem_pattern(tok).search(stem) is not None:
            return True
    return False


def is_push_binary(binary_path: str) -> bool:
    """Gate h: reject any executor binary naming a push operation."""
    if not isinstance(binary_path, str):
        return False
    return _PUSH_TOKEN_RE.search(binary_path.strip()) is not None


def is_credential_path(path: Path | str) -> bool:
    """Identify known credential files/paths forbidden from attachments and coord-kit reads."""
    p = Path(path)
    # Edge whitespace never disguises a credential name ('auth.json ' is 'auth.json').
    name = p.name.strip().lower()
    if name in CREDENTIAL_BASENAMES:
        return True
    if name == ".credentials" or name.startswith(".credentials."):
        return True
    norm = str(p).replace("\\", "/").lower()
    if "/.credentials" in norm or norm.endswith("/auth.json"):
        return True
    if "coord-credentials." in name:
        return True
    return False


def read_credential_stub(key_name: str) -> dict[str, Any]:
    """Credential boundary refusal stub.

    coord-kit NEVER reads credentials, NEVER double-reads, and NEVER persists or logs
    credential values. Credential ownership stays strictly outside this loader
    (`coord-credentials.toml`).
    """
    raise CoordKitError(
        "CREDENTIAL_ACCESS_FORBIDDEN",
        (
            f"credential read stub refused key {key_name!r}: coord-kit never reads, "
            "stores, or logs secret values"
        ),
        detail={
            "key_name": key_name,
            "policy": "stub_only_never_read_never_store_never_log",
        },
    )


def assert_seed_no_forbidden_local_agent(
    seed_channels: Iterable[Mapping[str, Any]],
    forbidden_agents: Iterable[str] | None = None,
) -> None:
    """Reject any D3 seed channel pairing a forbidden agent with host='local'."""
    agents = _normalize_forbidden_agents(forbidden_agents)
    if agents is None:
        for ch in seed_channels:
            agent = str(ch.get("agent", "")).strip().lower()
            host = str(ch.get("host", "")).strip().lower()
            if host == "local" and _default_forbidden_token_match(agent):
                raise CoordKitError(
                    "LOCAL_EXECUTOR_FORBIDDEN",
                    (
                        "local executor policy violation: D3 seed contains forbidden "
                        f"(agent={agent!r}, host='local') entry: {dict(ch)}"
                    ),
                    detail={"agent": agent, "host": host, "channel": ch.get("channel")},
                )
        return
    banned = frozenset(tok.lower() for tok in agents)
    if not banned:
        return
    for ch in seed_channels:
        agent = str(ch.get("agent", "")).strip().lower()
        host = str(ch.get("host", "")).strip().lower()
        if host == "local" and agent in banned:
            raise CoordKitError(
                "LOCAL_EXECUTOR_FORBIDDEN",
                (
                    "local executor policy violation: D3 seed contains forbidden "
                    f"(agent={agent!r}, host='local') entry: {dict(ch)}"
                ),
                detail={"agent": agent, "host": host, "channel": ch.get("channel")},
            )


def collect_hosts_leaf_keys(doc: Mapping[str, Any]) -> set[str]:
    """Collect all leaf field names in a coord-hosts.toml document.

    Host identifiers under `[hosts.<host_id>]`, executor names under
    `[executors.<name>]`, and channel identifiers under `[channels.<id>]`
    are foreign/instance keys and are NOT included as schema leaf field names.
    """
    leaves: set[str] = set()
    for top_key, top_val in doc.items():
        if top_key in ("hosts", "executors", "channels") and isinstance(top_val, Mapping):
            for _inst_id, inst_tbl in top_val.items():
                if isinstance(inst_tbl, Mapping):
                    for k, v in inst_tbl.items():
                        if isinstance(v, Mapping):
                            leaves.add(k)
                            leaves.update(_collect_all_nested_keys(v))
                        else:
                            leaves.add(k)
        elif isinstance(top_val, Mapping):
            leaves.add(top_key)
            leaves.update(_collect_all_nested_keys(top_val))
        else:
            leaves.add(top_key)
    return leaves


def _collect_all_nested_keys(tbl: Mapping[str, Any]) -> set[str]:
    out: set[str] = set()
    for k, v in tbl.items():
        out.add(k)
        if isinstance(v, Mapping):
            out.update(_collect_all_nested_keys(v))
    return out


def assert_two_source_non_overlap(
    doc: Mapping[str, Any],
    *,
    seed_fields: frozenset[str] = D3_SEED_FIELD_NAMES,
    seed_host_domain: frozenset[str] = DEFAULT_SEED_HOST_DOMAIN,
) -> None:
    """Enforce the two-source non-overlap invariant between hosts config and seed schema.

    1. The coord-hosts leaf key set and the seed field name set must be disjoint.
    2. All ``hosts.<host_id>`` keys (foreign keys) must belong to ``seed_host_domain``.
    """
    leaf_keys = collect_hosts_leaf_keys(doc)
    overlap = sorted(leaf_keys & set(seed_fields))
    if overlap:
        raise CoordKitError(
            "HOSTS_SEED_KEY_OVERLAP",
            f"coord-hosts leaf keys overlap D3 seed fields: {overlap}",
            detail={"overlap_keys": overlap, "leaf_keys": sorted(leaf_keys)},
        )
    hosts_tbl = doc.get("hosts")
    if isinstance(hosts_tbl, Mapping):
        unknown_hosts = sorted(set(hosts_tbl.keys()) - set(seed_host_domain))
        if unknown_hosts:
            raise CoordKitError(
                "HOSTS_UNKNOWN_HOST",
                (
                    "coord-hosts contains host IDs outside D3 seed host domain "
                    f"{sorted(seed_host_domain)}: {unknown_hosts}"
                ),
                detail={
                    "unknown_hosts": unknown_hosts,
                    "seed_host_domain": sorted(seed_host_domain),
                },
            )


def _check_forbidden_policy_keys_recursive(doc: Mapping[str, Any], *, prefix: str = "") -> None:
    for key, val in doc.items():
        path_key = f"{prefix}.{key}" if prefix else key
        # Allow host_ids under `hosts`, executor names under `executors`, and
        # channel_ids under `channels` to be validated separately, while still
        # checking every nested table and any direct policy key.
        if prefix == "" and key in FORBIDDEN_POLICY_KEYS:
            raise CoordKitError(
                "HOSTS_FORBIDDEN_KEY",
                f"legacy policy/strategy key {key!r} is forbidden in coord-hosts.toml",
                detail={"forbidden_key": key, "path": path_key},
            )
        if prefix != "" and key in FORBIDDEN_POLICY_KEYS:
            # Do not mistake host_id / executor_name / channel_id unless it is
            # a leaf or nested policy key.
            if prefix not in ("hosts", "executors", "channels"):
                raise CoordKitError(
                    "HOSTS_FORBIDDEN_KEY",
                    (
                        f"legacy policy/strategy key {key!r} at {path_key!r} "
                        "is forbidden in coord-hosts.toml"
                    ),
                    detail={"forbidden_key": key, "path": path_key},
                )
        if isinstance(val, Mapping):
            _check_forbidden_policy_keys_recursive(val, prefix=path_key)


def _validate_channel_mode_list(
    raw_val: Any,
    *,
    channel_id: str,
    field_name: str,
) -> tuple[str, ...]:
    """Validate an optional `[channels.<id>]` mode list (ASCII safe tokens, unique)."""
    if raw_val is None:
        return ()
    if not isinstance(raw_val, list):
        raise CoordKitError(
            "HOSTS_CONFIG_INVALID",
            f"[channels.{channel_id}].{field_name} must be a list of ASCII mode tokens",
            detail={"channel_id": channel_id, "field": field_name},
        )
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_val:
        if (
            not isinstance(item, str)
            or not item.isascii()
            or _has_control_chars(item)
            or not _SAFE_TOKEN_RE.fullmatch(item)
        ):
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                (
                    f"[channels.{channel_id}].{field_name} contains invalid mode token "
                    f"{item!r} (expected ASCII safe token)"
                ),
                detail={"channel_id": channel_id, "field": field_name, "mode": item},
            )
        if item in seen:
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                f"[channels.{channel_id}].{field_name} contains duplicate mode {item!r}",
                detail={"channel_id": channel_id, "field": field_name, "mode": item},
            )
        seen.add(item)
        out.append(item)
    return tuple(out)


def validate_coord_hosts_doc(
    doc: Mapping[str, Any],
    *,
    source_path: str | None = None,
    seed_fields: frozenset[str] = D3_SEED_FIELD_NAMES,
    seed_host_domain: frozenset[str] = DEFAULT_SEED_HOST_DOMAIN,
    seed_channels: Iterable[Mapping[str, Any]] | None = None,
    forbidden_local_agents: Iterable[str] | None = None,
) -> HostsConfig:
    """Validate a parsed TOML mapping against schema whitelist, seed non-overlap, and gates."""
    normalized_forbidden = _normalize_forbidden_agents(forbidden_local_agents)
    if not isinstance(doc, Mapping):
        raise CoordKitError("HOSTS_CONFIG_INVALID", "coord-hosts.toml root must be a TOML table")

    # 1. Missing schema_version check (explicit rejection case)
    if "schema_version" not in doc:
        raise CoordKitError(
            "HOSTS_SCHEMA_VERSION_MISSING",
            "coord-hosts.toml is missing required 'schema_version'",
            detail={"source_path": source_path},
        )
    sv = doc["schema_version"]
    if type(sv) is not int or sv != SUPPORTED_SCHEMA_VERSION:
        raise CoordKitError(
            "HOSTS_CONFIG_INVALID",
            (
                f"unsupported coord-hosts.toml schema_version={sv!r}; "
                f"expected {SUPPORTED_SCHEMA_VERSION}"
            ),
            detail={"schema_version": sv, "expected": SUPPORTED_SCHEMA_VERSION},
        )

    # 2. Legacy policy keys check (before generic unknown key error so diagnostics stay explicit)
    _check_forbidden_policy_keys_recursive(doc)

    # 3. Two-source non-overlap assertion (leaf keys vs D3 seed fields + host domain)
    assert_two_source_non_overlap(
        doc,
        seed_fields=seed_fields,
        seed_host_domain=seed_host_domain,
    )

    # 4. Top-level whitelist
    unknown_top = sorted(set(doc.keys()) - set(ALLOWED_TOP_LEVEL_KEYS))
    if unknown_top:
        raise CoordKitError(
            "HOSTS_CONFIG_INVALID",
            f"coord-hosts.toml has disallowed top-level keys: {unknown_top}",
            detail={"unknown_keys": unknown_top},
        )

    # 5. Validate [hosts]
    raw_hosts = doc.get("hosts")
    if not isinstance(raw_hosts, Mapping) or not raw_hosts:
        raise CoordKitError(
            "HOSTS_CONFIG_INVALID", "coord-hosts.toml requires non-empty [hosts] table"
        )

    hosts_out: dict[str, HostBinding] = {}
    for host_id, h_tbl in raw_hosts.items():
        if not isinstance(h_tbl, Mapping):
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                f"[hosts.{host_id}] must be a table",
                detail={"host_id": host_id},
            )
        bad_h_keys = sorted(set(h_tbl.keys()) - set(ALLOWED_HOST_LEAF_KEYS))
        if bad_h_keys:
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                f"[hosts.{host_id}] contains disallowed keys: {bad_h_keys}",
                detail={"host_id": host_id, "disallowed_keys": bad_h_keys},
            )
        py_path = h_tbl.get("python_path")
        ssh_alias = h_tbl.get("ssh_alias")
        scp_path = h_tbl.get("scp_path")
        for fname, fval in (
            ("python_path", py_path),
            ("ssh_alias", ssh_alias),
            ("scp_path", scp_path),
        ):
            if fval is not None:
                if not isinstance(fval, str) or not fval.strip() or _has_control_chars(fval):
                    raise CoordKitError(
                        "HOSTS_CONFIG_INVALID",
                        f"[hosts.{host_id}].{fname} must be a non-empty clean string",
                        detail={"host_id": host_id, "field": fname},
                    )
        if ssh_alias is not None and not _SSH_ALIAS_RE.fullmatch(ssh_alias):
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                f"[hosts.{host_id}].ssh_alias {ssh_alias!r} contains disallowed characters",
                detail={"host_id": host_id, "ssh_alias": ssh_alias},
            )
        if host_id == "remote" and not ssh_alias:
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                "[hosts.remote] requires 'ssh_alias'",
                detail={"host_id": "remote"},
            )
        hosts_out[host_id] = HostBinding(
            host_id=host_id,
            python_path=py_path,
            ssh_alias=ssh_alias,
            scp_path=scp_path,
        )

    # 6. Validate [executors]
    raw_executors = doc.get("executors")
    if not isinstance(raw_executors, Mapping) or not raw_executors:
        raise CoordKitError(
            "HOSTS_CONFIG_INVALID", "coord-hosts.toml requires non-empty [executors] table"
        )

    executors_out: dict[str, ExecutorBinding] = {}
    for exec_name, e_tbl in raw_executors.items():
        if exec_name in FORBIDDEN_EXECUTOR_KINDS:
            raise CoordKitError(
                "HOSTS_FORBIDDEN_EXECUTOR",
                (
                    f"executor {exec_name!r} is an out-of-repo fixture and forbidden "
                    "as in-repo production executor"
                ),
                detail={"executor": exec_name},
            )
        if not isinstance(e_tbl, Mapping):
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                f"[executors.{exec_name}] must be a table",
                detail={"executor": exec_name},
            )
        bad_e_keys = sorted(set(e_tbl.keys()) - set(ALLOWED_EXECUTOR_LEAF_KEYS))
        if bad_e_keys:
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                f"[executors.{exec_name}] contains disallowed keys: {bad_e_keys}",
                detail={"executor": exec_name, "disallowed_keys": bad_e_keys},
            )
        kind = e_tbl.get("kind")
        binary_path = e_tbl.get("binary_path")
        if kind in FORBIDDEN_EXECUTOR_KINDS:
            raise CoordKitError(
                "HOSTS_FORBIDDEN_EXECUTOR",
                f"executor {exec_name!r} kind={kind!r} is forbidden in production coord-hosts.toml",
                detail={"executor": exec_name, "kind": kind},
            )
        if not isinstance(kind, str) or kind not in ALLOWED_EXECUTOR_KINDS:
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                (
                    f"[executors.{exec_name}].kind must be in {sorted(ALLOWED_EXECUTOR_KINDS)}, "
                    f"got {kind!r}"
                ),
                detail={"executor": exec_name, "kind": kind},
            )
        if (
            not isinstance(binary_path, str)
            or not binary_path.strip()
            or _has_control_chars(binary_path)
        ):
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                f"[executors.{exec_name}].binary_path must be a non-empty clean string",
                detail={"executor": exec_name},
            )
        if is_credential_path(binary_path):
            raise CoordKitError(
                "CREDENTIAL_ACCESS_FORBIDDEN",
                f"[executors.{exec_name}].binary_path points to a credential path: {binary_path!r}",
                detail={"executor": exec_name},
            )
        # Gate h: no push capability in executor binary_path
        if is_push_binary(binary_path):
            raise CoordKitError(
                "PUSH_FORBIDDEN",
                (
                    f"Gate h violation: executor {exec_name!r} binary_path contains "
                    f"forbidden 'push': {binary_path!r}"
                ),
                detail={"executor": exec_name, "binary_path": binary_path},
            )
        # Policy check: default or configured forbidden local agent binaries
        if kind == "local_cli" and is_forbidden_local_binary(
            binary_path, normalized_forbidden
        ):
            raise CoordKitError(
                "LOCAL_EXECUTOR_FORBIDDEN",
                (
                    f"local_cli executor {exec_name!r} matches a forbidden local agent "
                    f"({binary_path!r})"
                ),
                detail={"executor": exec_name, "kind": kind, "binary_path": binary_path},
            )
        if "local" in exec_name.lower() and is_forbidden_local_binary(
            binary_path, normalized_forbidden
        ):
            raise CoordKitError(
                "LOCAL_EXECUTOR_FORBIDDEN",
                (
                    f"local executor {exec_name!r} matches a forbidden local agent "
                    f"({binary_path!r})"
                ),
                detail={"executor": exec_name, "kind": kind, "binary_path": binary_path},
            )
        executors_out[exec_name] = ExecutorBinding(
            name=exec_name,
            kind=kind,
            binary_path=binary_path,
        )

    # 7. Validate optional [channels]
    channels_out: dict[str, ChannelBinding] = {}
    raw_channels = doc.get("channels")
    if raw_channels is not None:
        if not isinstance(raw_channels, Mapping):
            raise CoordKitError(
                "HOSTS_CONFIG_INVALID",
                "coord-hosts.toml [channels] must be a table",
            )
        for channel_id, c_tbl in raw_channels.items():
            if (
                not isinstance(channel_id, str)
                or not channel_id.isascii()
                or _has_control_chars(channel_id)
                or not _SAFE_TOKEN_RE.fullmatch(channel_id)
            ):
                raise CoordKitError(
                    "HOSTS_CONFIG_INVALID",
                    f"[channels.{channel_id}] channel_id is not a valid ASCII safe token",
                    detail={"channel_id": channel_id},
                )
            if not isinstance(c_tbl, Mapping):
                raise CoordKitError(
                    "HOSTS_CONFIG_INVALID",
                    f"[channels.{channel_id}] must be a table",
                    detail={"channel_id": channel_id},
                )
            bad_c_keys = sorted(set(c_tbl.keys()) - set(ALLOWED_CHANNEL_LEAF_KEYS))
            if bad_c_keys:
                raise CoordKitError(
                    "HOSTS_CONFIG_INVALID",
                    f"[channels.{channel_id}] contains disallowed keys: {bad_c_keys}",
                    detail={"channel_id": channel_id, "disallowed_keys": bad_c_keys},
                )
            launch_modes = _validate_channel_mode_list(
                c_tbl.get("launch_modes"),
                channel_id=channel_id,
                field_name="launch_modes",
            )
            fallback_modes = _validate_channel_mode_list(
                c_tbl.get("fallback_modes"),
                channel_id=channel_id,
                field_name="fallback_modes",
            )
            unknown_fallbacks = [m for m in fallback_modes if m not in launch_modes]
            if unknown_fallbacks:
                raise CoordKitError(
                    "HOSTS_CONFIG_INVALID",
                    (
                        f"[channels.{channel_id}].fallback_modes contains mode(s) not "
                        f"declared in launch_modes: {unknown_fallbacks}"
                    ),
                    detail={
                        "channel_id": channel_id,
                        "invalid_fallback_modes": unknown_fallbacks,
                        "launch_modes": list(launch_modes),
                    },
                )
            raw_launch_cmd = c_tbl.get("launch_command")
            launch_command: str | None = None
            if raw_launch_cmd is not None:
                if (
                    not isinstance(raw_launch_cmd, str)
                    or not raw_launch_cmd.strip()
                    or not raw_launch_cmd.isascii()
                    or _has_control_chars(raw_launch_cmd)
                ):
                    raise CoordKitError(
                        "HOSTS_CONFIG_INVALID",
                        (
                            f"[channels.{channel_id}].launch_command must be a non-empty "
                            "single-line ASCII string"
                        ),
                        detail={"channel_id": channel_id, "field": "launch_command"},
                    )
                launch_command = raw_launch_cmd.strip()
            raw_worker_agent = c_tbl.get("worker_agent")
            worker_agent: str | None = None
            if raw_worker_agent is not None:
                if (
                    not isinstance(raw_worker_agent, str)
                    or not raw_worker_agent.isascii()
                    or _has_control_chars(raw_worker_agent)
                    or not _SAFE_TOKEN_RE.fullmatch(raw_worker_agent)
                ):
                    raise CoordKitError(
                        "HOSTS_CONFIG_INVALID",
                        (
                            f"[channels.{channel_id}].worker_agent contains invalid token "
                            f"{raw_worker_agent!r} (expected ASCII safe token)"
                        ),
                        detail={
                            "channel_id": channel_id,
                            "field": "worker_agent",
                            "worker_agent": raw_worker_agent,
                        },
                    )
                worker_agent = raw_worker_agent
            channels_out[channel_id] = ChannelBinding(
                channel_id=channel_id,
                launch_modes=launch_modes,
                fallback_modes=fallback_modes,
                launch_command=launch_command,
                worker_agent=worker_agent,
            )

    # Cross-assertion against D3 seed channels if supplied
    if seed_channels is not None:
        assert_seed_no_forbidden_local_agent(seed_channels, normalized_forbidden)

    return HostsConfig(
        schema_version=sv,
        hosts=hosts_out,
        executors=executors_out,
        source_path=source_path,
        channels=channels_out,
    )


def parse_coord_hosts_toml(
    toml_text: str,
    *,
    source_path: str | None = None,
    seed_fields: frozenset[str] = D3_SEED_FIELD_NAMES,
    seed_host_domain: frozenset[str] = DEFAULT_SEED_HOST_DOMAIN,
    seed_channels: Iterable[Mapping[str, Any]] | None = None,
    forbidden_local_agents: Iterable[str] | None = None,
) -> HostsConfig:
    """Parse TOML text with stdlib tomllib and run all coord-hosts validations."""
    normalized_forbidden = _normalize_forbidden_agents(forbidden_local_agents)
    try:
        doc = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        raise CoordKitError(
            "HOSTS_CONFIG_INVALID",
            f"failed to parse coord-hosts.toml: {exc}",
            detail={"source_path": source_path},
        ) from exc
    return validate_coord_hosts_doc(
        doc,
        source_path=source_path,
        seed_fields=seed_fields,
        seed_host_domain=seed_host_domain,
        seed_channels=seed_channels,
        forbidden_local_agents=normalized_forbidden,
    )


def reject_credential_paths(paths: Mapping[str, Path | str | None]) -> None:
    """Refuse credential paths purely by name/location before any file is opened or read."""
    for label, raw in paths.items():
        if raw is None or not str(raw).strip():
            continue
        if is_credential_path(raw):
            raise CoordKitError(
                "CREDENTIAL_ACCESS_FORBIDDEN",
                f"{label} points to a credential file and is refused before any read: {raw}",
                detail={"label": label, "path": str(raw)},
            )


def legacy_yaml_candidates(
    hosts_path: Path,
    *,
    legacy_yaml_path: Path | str | None = None,
    default_paths: Iterable[Path | str] | None = None,
) -> list[Path]:
    """Build dual-file detection candidates: sibling + configured defaults (+ explicit)."""
    out: list[Path] = [hosts_path.parent / LEGACY_MODELS_YAML_FILENAME]
    for extra in (
        DEFAULT_LEGACY_MODELS_YAML_PATHS if default_paths is None else tuple(default_paths)
    ):
        p = Path(extra)
        if p not in out:
            out.append(p)
    if legacy_yaml_path is not None:
        p_leg = Path(legacy_yaml_path)
        if p_leg not in out:
            out.append(p_leg)
    return out


def check_dual_file_coexistence(
    hosts_path: Path,
    *,
    legacy_yaml_path: Path | str | None = None,
    default_paths: Iterable[Path | str] | None = None,
) -> list[str]:
    """Reject loading if legacy `coord-models.yaml` coexists with `coord-hosts.toml`.

    Presence is detected with `lstat` only (never read). Any lstat failure other than "not found"
    is fail-closed. Returns the candidate list that was checked.
    """
    candidates = legacy_yaml_candidates(
        hosts_path, legacy_yaml_path=legacy_yaml_path, default_paths=default_paths
    )
    for cand in candidates:
        try:
            os.lstat(cand)
        except FileNotFoundError:
            continue
        except NotADirectoryError:
            continue
        except OSError as exc:
            raise CoordKitError(
                "HOSTS_DUAL_FILE_COEXISTENCE",
                f"cannot prove legacy {cand} absent ({exc}); dual-file check fails closed",
                detail={
                    "hosts_path": str(hosts_path),
                    "legacy_yaml_path": str(cand),
                    "reason": "lstat_failed",
                },
            ) from exc
        raise CoordKitError(
            "HOSTS_DUAL_FILE_COEXISTENCE",
            (
                f"dual-file coexistence rejected: legacy {cand} exists alongside {hosts_path}; "
                "complete cutover and retire coord-models.yaml (zero dual-path)"
            ),
            detail={"hosts_path": str(hosts_path), "legacy_yaml_path": str(cand)},
        )
    return [str(c) for c in candidates]


def load_coord_hosts(
    hosts_path: Path | str | None = None,
    *,
    legacy_yaml_path: Path | str | None = None,
    seed_fields: frozenset[str] = D3_SEED_FIELD_NAMES,
    seed_host_domain: frozenset[str] = DEFAULT_SEED_HOST_DOMAIN,
    seed_channels: Iterable[Mapping[str, Any]] | None = None,
    forbidden_local_agents: Iterable[str] | None = None,
) -> HostsConfig:
    """Load and validate `coord-hosts.toml`.

    Enforces credential refusal -> symlink defense -> dual-file rejection -> verified read.
    """
    normalized_forbidden = _normalize_forbidden_agents(forbidden_local_agents)
    p = Path(hosts_path) if hosts_path is not None else DEFAULT_HOSTS_PATH
    reject_credential_paths({"--hosts-file": p, "--legacy-yaml-path": legacy_yaml_path})
    try:
        checked = _call_checkout(checkout.check_no_links_in_path, p, must_exist=True)
    except FileNotFoundError as exc:
        raise CoordKitError(
            "FILE_NOT_FOUND",
            f"coord-hosts.toml not found: {p}",
            detail={"path": str(p)},
        ) from exc

    check_dual_file_coexistence(checked, legacy_yaml_path=legacy_yaml_path)

    try:
        raw = _call_checkout(checkout.read_file_bytes_verified, checked)
    except FileNotFoundError as exc:
        raise CoordKitError("FILE_NOT_FOUND", f"coord-hosts.toml not found: {checked}") from exc
    except OSError as exc:
        raise CoordKitError("OS_ERROR", f"failed to read {checked}: {exc}") from exc

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CoordKitError("ENCODING_INVALID", f"{checked} is not valid UTF-8: {exc}") from exc

    return parse_coord_hosts_toml(
        text,
        source_path=str(checked),
        seed_fields=seed_fields,
        seed_host_domain=seed_host_domain,
        seed_channels=seed_channels,
        forbidden_local_agents=normalized_forbidden,
    )


def _toml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def migrate_legacy_models_yaml_to_hosts_toml(
    legacy_yaml_text: str,
    *,
    local_python: str = _DEFAULT_LOCAL_PYTHON,
    local_scp: str = _DEFAULT_LOCAL_SCP,
    remote_python: str = "/usr/bin/python3",
    remote_ssh_alias: str | None = None,
    orca_binary: str = "orca",
    ssh_binary: str = _DEFAULT_SSH_BINARY,
    local_cli_binary: str = _DEFAULT_LOCAL_CLI_BINARY,
) -> tuple[str, HostsConfig, dict[str, Any]]:
    """Split-migrate legacy `coord-models.yaml` into `coord-hosts.toml`.

    Pure standard library (ZERO PyYAML). Extracts only machine bindings (SSH alias hint if present,
    plus host/executor paths); drops all roles, priorities, models, effort, overrides, and comments
    (which belong to the in-repo `coord-models` seed). Validates output through
    `parse_coord_hosts_toml`.
    """
    if not isinstance(legacy_yaml_text, str):
        raise CoordKitError("INVALID_INPUT", "legacy_yaml_text must be a string")

    # Detect dropped legacy strategy sections & keys for audit summary (never migrated!).
    dropped_sections: list[str] = []
    detected_ssh_alias = remote_ssh_alias
    for raw_line in legacy_yaml_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Top-level YAML section headers
        if not raw_line.startswith((" ", "\t", "-")) and ":" in stripped:
            sec = stripped.split(":", 1)[0].strip()
            if sec in FORBIDDEN_POLICY_KEYS and sec not in dropped_sections:
                dropped_sections.append(sec)
        # Extract explicit `ssh_alias:` or `--environment <alias>` hint ONLY if
        # remote_ssh_alias was not supplied.
        if detected_ssh_alias is None:
            m_alias = re.match(
                r"^\s*ssh_alias\s*:\s*[\"']?([A-Za-z0-9][A-Za-z0-9._-]{0,63})[\"']?",
                raw_line,
            )
            if m_alias:
                detected_ssh_alias = m_alias.group(1)
            else:
                m_env = re.search(
                    r"--environment\s+([A-Za-z0-9][A-Za-z0-9._-]{0,63})", raw_line
                )
                if m_env and m_env.group(1) != "local":
                    detected_ssh_alias = m_env.group(1)

    if detected_ssh_alias is None:
        detected_ssh_alias = _DEFAULT_REMOTE_SSH_ALIAS
    if detected_ssh_alias is None:
        raise CoordKitError(
            "HOSTS_CONFIG_INVALID",
            (
                "remote_ssh_alias must be supplied when legacy YAML does not "
                "specify ssh_alias or --environment"
            ),
            detail={"host_id": "remote", "field": "ssh_alias"},
        )

    toml_lines = [
        "# Generated by coord-kit split migration.",
        "# Machine bindings only.",
        "",
        f"schema_version = {SUPPORTED_SCHEMA_VERSION}",
        "",
        "[hosts.local]",
        f"python_path = {_toml_quote(local_python)}",
        f"scp_path = {_toml_quote(local_scp)}",
        "",
        "[hosts.remote]",
        f"python_path = {_toml_quote(remote_python)}",
        f"ssh_alias = {_toml_quote(detected_ssh_alias)}",
        "",
        "[executors.orca_agent]",
        'kind = "orca_agent"',
        f"binary_path = {_toml_quote(orca_binary)}",
        "",
        "[executors.remote_ssh]",
        'kind = "remote_ssh"',
        f"binary_path = {_toml_quote(ssh_binary)}",
        "",
        "[executors.local_cli]",
        'kind = "local_cli"',
        f"binary_path = {_toml_quote(local_cli_binary)}",
        "",
    ]
    toml_text = "\n".join(toml_lines)
    parsed = parse_coord_hosts_toml(toml_text, source_path="<migrated>")
    summary = {
        "schema_version": parsed.schema_version,
        "dropped_policy_sections": dropped_sections,
        "migrated_hosts": sorted(parsed.hosts.keys()),
        "migrated_executors": sorted(parsed.executors.keys()),
        "remote_ssh_alias": detected_ssh_alias,
    }
    return toml_text, parsed, summary


#: Physical-retirement receipt schema for retiring legacy out-of-repo
#: `coord-models.yaml` in the same batch as the TOML cutover.
LEGACY_RETIRE_RECEIPT_SCHEMA = "coord-kit/legacy-yaml-retirement@1"


def _enclosing_repo_root(path: Path) -> Path | None:
    """Repository checkout containing `path` (running checkout or any ancestor with `.git`)."""
    running = Path(__file__).resolve().parents[3]
    if checkout.is_path_inside(path, running):
        return running
    real = Path(os.path.realpath(str(path)))
    for anc in (real, *real.parents):
        if os.path.lexists(anc / ".git"):
            return anc
    return None


def retire_legacy_models_yaml(
    legacy_yaml_path: Path | str,
    *,
    hosts_path: Path | str | None = None,
    backup_root: Path | str,
    now_iso: str,
) -> dict[str, Any]:
    """Physically retire legacy `coord-models.yaml` in the same batch as cutover, with evidence.

    Order (fail-closed, original untouched until the verified backup exists):
    (1) credential paths refused by name; (2) the legacy file is a link-free regular
    `coord-models.yaml`; (3) `coord-hosts.toml` parses as a valid cutover target (the
    backup root is refused inside any repository checkout before that); (4) the split
    migration of the legacy content yields the same remote SSH alias as the TOML (bindings
    demonstrably migrated); (5) exclusive backup outside the legacy directory plus hash
    re-verify; (6) unlink plus lstat-proven absence; (7) the default dual-file check is
    clear; (8) an exclusive JSON receipt (content hashes, never content) lands next to
    the backup.
    """
    legacy = Path(legacy_yaml_path)
    hp = Path(hosts_path) if hosts_path is not None else DEFAULT_HOSTS_PATH
    broot = Path(backup_root)
    reject_credential_paths({"--legacy-yaml": legacy, "--hosts-file": hp, "--backup-dir": broot})
    if legacy.name != LEGACY_MODELS_YAML_FILENAME:
        raise CoordKitError(
            "LEGACY_RETIRE_REFUSED",
            f"only {LEGACY_MODELS_YAML_FILENAME} can be retired here: {legacy}",
            detail={"legacy_yaml_path": str(legacy), "reason": "not_legacy_models_yaml"},
        )
    if not broot.is_absolute():
        raise CoordKitError(
            "LEGACY_RETIRE_REFUSED",
            f"--backup-dir must be absolute: {broot}",
            detail={"reason": "backup_dir_not_absolute"},
        )
    enclosing = _enclosing_repo_root(broot)
    if enclosing is not None:
        raise CoordKitError(
            "LEGACY_RETIRE_REFUSED",
            f"--backup-dir must be outside any repository checkout: {broot} is inside {enclosing}",
            detail={
                "reason": "backup_inside_repo",
                "backup_dir": str(broot),
                "repo_root": str(enclosing),
            },
        )
    try:
        legacy_checked = _call_checkout(checkout.check_no_links_in_path, legacy, must_exist=True)
    except FileNotFoundError as exc:
        raise CoordKitError(
            "LEGACY_RETIRE_REFUSED",
            f"legacy file not found (already retired?): {legacy}",
            detail={"legacy_yaml_path": str(legacy), "reason": "legacy_absent"},
        ) from exc
    st = _call_checkout(checkout.check_lstat_no_link, legacy_checked, allow_missing=False)
    if st is None or not stat.S_ISREG(st.st_mode):
        raise CoordKitError(
            "LEGACY_RETIRE_REFUSED",
            f"legacy path is not a regular file: {legacy_checked}",
            detail={"reason": "legacy_not_regular"},
        )
    if checkout.is_path_inside(broot, legacy_checked.parent):
        raise CoordKitError(
            "LEGACY_RETIRE_REFUSED",
            "backup must live outside the legacy file's directory",
            detail={"reason": "backup_inside_legacy_dir", "backup_dir": str(broot)},
        )

    hosts_checked = _call_checkout(checkout.check_no_links_in_path, hp, must_exist=True)
    hosts_raw = _call_checkout(checkout.read_file_bytes_verified, hosts_checked)
    try:
        cfg = parse_coord_hosts_toml(hosts_raw.decode("utf-8"), source_path=str(hosts_checked))
    except UnicodeDecodeError as exc:
        raise CoordKitError(
            "ENCODING_INVALID", f"{hosts_checked} is not valid UTF-8: {exc}"
        ) from exc

    legacy_raw = _call_checkout(checkout.read_file_bytes_verified, legacy_checked)
    try:
        legacy_text = legacy_raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CoordKitError(
            "ENCODING_INVALID", f"{legacy_checked} is not valid UTF-8: {exc}"
        ) from exc
    _toml, _parsed, summary = migrate_legacy_models_yaml_to_hosts_toml(legacy_text)
    remote = cfg.hosts.get("remote")
    if remote is None or remote.ssh_alias != summary["remote_ssh_alias"]:
        raise CoordKitError(
            "LEGACY_RETIRE_REFUSED",
            (
                "coord-hosts.toml remote ssh_alias does not match the legacy file's migrated "
                "alias; finish the cutover first"
            ),
            detail={
                "reason": "bindings_not_migrated",
                "toml_alias": None if remote is None else remote.ssh_alias,
                "legacy_alias": summary["remote_ssh_alias"],
            },
        )

    legacy_sha = hashlib.sha256(legacy_raw).hexdigest()
    stamp = re.sub(r"[^0-9A-Za-z]", "", now_iso)
    bdir = _call_checkout(
        checkout.check_no_links_in_path,
        broot / f"coord-kit-legacy-yaml-retire-{stamp}",
        must_exist=False,
    )
    bdir.mkdir(parents=True, exist_ok=False)
    backup_file = bdir / (LEGACY_MODELS_YAML_FILENAME + ".retired")
    _call_checkout(checkout.write_file_exclusive_synced, backup_file, legacy_raw)
    backup_sha = hashlib.sha256(
        _call_checkout(checkout.read_file_bytes_verified, backup_file)
    ).hexdigest()
    if backup_sha != legacy_sha:
        raise CoordKitError(
            "LEGACY_RETIRE_REFUSED",
            "backup hash mismatch; original left in place",
            detail={"reason": "backup_hash_mismatch"},
        )

    os.unlink(legacy_checked)
    try:
        os.lstat(legacy_checked)
    except FileNotFoundError:
        absent_after = True
    else:
        absent_after = False
    if not absent_after:
        raise CoordKitError(
            "LEGACY_RETIRE_REFUSED",
            f"legacy file still present after unlink: {legacy_checked}",
            detail={"reason": "still_present"},
        )
    checked_candidates = check_dual_file_coexistence(hosts_checked, legacy_yaml_path=legacy_checked)

    receipt = {
        "schema": LEGACY_RETIRE_RECEIPT_SCHEMA,
        "retired_at": now_iso,
        "legacy_path": str(legacy_checked),
        "legacy_sha256": legacy_sha,
        "legacy_size_bytes": len(legacy_raw),
        "backup_path": str(backup_file),
        "backup_sha256": backup_sha,
        "hosts_path": str(hosts_checked),
        "hosts_sha256": hashlib.sha256(hosts_raw).hexdigest(),
        "migration_summary": summary,
        "legacy_absent_after": absent_after,
        "dual_file_check": {"status": "clear", "candidates": checked_candidates},
    }
    receipt_path = bdir / "retirement-receipt.json"
    _call_checkout(
        checkout.write_file_exclusive_synced,
        receipt_path,
        json.dumps(receipt, ensure_ascii=False, indent=2).encode("utf-8"),
    )
    return {**receipt, "receipt_path": str(receipt_path)}
