# SPDX-License-Identifier: Apache-2.0
"""Parse and validate the frozen esivo models YAML subset.

This standalone module implements a strict, safe parser and validator for
esivo engine channel, role ladder, scoring, and switch configuration files.
It rejects arbitrary YAML constructs outside the frozen v1 grammar and
reports failures through ``ConfigError`` with stable ASCII error codes.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import math
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any, NoReturn

__all__ = [
    "AGENTS",
    "CHANNEL_FIELDS",
    "ConfigError",
    "ENVIRONMENTS",
    "PROBES",
    "ROLES",
    "SCORE_LIMITS",
    "SECTIONS",
    "SWITCH_SOURCES",
    "load_config",
    "loads_config",
    "parse_yaml",
]

Scalar = bool | int | float | str


class ConfigError(ValueError):
    """Configuration parse or validation error with a stable machine-readable code.

    ``code`` is a stable ASCII identifier that callers and harnesses match on;
    ``detail`` holds optional human-facing context.
    """

    code: str
    detail: str

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


SECTIONS: frozenset[str] = frozenset({"channels", "ladder", "scoring", "switch"})
ROLES: tuple[str, str] = ("impl", "review")
#: Optional closed agent allowlist; empty means any valid identifier token is accepted.
AGENTS: frozenset[str] = frozenset()
ENVIRONMENTS: frozenset[str] = frozenset({"remote", "local"})
#: Optional closed probe allowlist; empty means any valid identifier token is accepted.
PROBES: frozenset[str] = frozenset()
CHANNEL_FIELDS: frozenset[str] = frozenset({"agent", "environment", "enabled", "probe"})
SCORE_LIMITS: Mapping[str, int] = MappingProxyType(
    {
        "w_week": 1,
        "w_five": 1,
        "time_weight_factor": 1,
        "greedy_reset_hours": 24,
    }
)
SWITCH_SOURCES: frozenset[str] = frozenset({"yaml", "db"})

_MAX_CONCURRENCY: int = (1 << 63) - 1
_RESERVED_UNQUOTED: frozenset[str] = frozenset({"inf", "infinity", "nan", "null"})
_KEY: re.Pattern[str] = re.compile(r"[A-Za-z_][A-Za-z_0-9-]*")
_DECIMAL: re.Pattern[str] = re.compile(r"[+-]?[0-9]+(?:\.[0-9]+)?")
_TOKEN: re.Pattern[str] = re.compile(
    r'''(?:"(?:[^"\\\x00-\x1f]|\\.)*"|'(?:[^'\x00-\x1f]|'')*'|'''
    r"""[{}\[\]:,]|[+-]?[0-9]+(?:\.[0-9]+)?|[A-Za-z_][A-Za-z_0-9-]*)"""
)


def _reject(detail: str) -> NoReturn:
    raise ConfigError("yaml_grammar_rejected", detail)


def _tokens(line: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    while pos < len(line):
        if line[pos] == " ":
            pos += 1
            continue
        if line[pos] == "#" and (pos == 0 or line[pos - 1] == " "):
            break
        match = _TOKEN.match(line, pos)
        if match is None:
            _reject(f"invalid token: {line[pos:]}")
        tokens.append(match[0])
        pos = match.end()
    return tokens


def _scalar(tokens: list[str]) -> Scalar:
    if len(tokens) != 1:
        _reject("expected one scalar")
    token = tokens[0]
    if token == "true" or token == "false":
        return token == "true"
    if _DECIMAL.fullmatch(token):
        if "." not in token:
            return int(token)
        value = float(token)
        if math.isfinite(value):
            return value
        _reject("non-finite decimal")
    if _KEY.fullmatch(token) and token.lower() not in _RESERVED_UNQUOTED:
        return token
    if token.startswith("'"):
        return token[1:-1].replace("''", "'")
    if token.startswith('"'):
        try:
            parsed = json.loads(token)
        except ValueError:
            _reject("invalid quoted string")
        if isinstance(parsed, str):
            return parsed
        _reject("invalid quoted string")
    _reject("invalid scalar")


def _field(tokens: list[str]) -> tuple[str, list[str]]:
    if len(tokens) < 2 or not _KEY.fullmatch(tokens[0]) or tokens[1] != ":":
        _reject("expected a mapping field")
    return tokens[0], tokens[2:]


def _insert(mapping: dict[str, Any], key: str, value: Any) -> None:
    if key in mapping:
        raise ConfigError("duplicate_field", key)
    mapping[key] = value


def _flow_entries(tokens: list[str], opener: str, closer: str) -> list[list[str]]:
    if len(tokens) < 2 or tokens[0] != opener or tokens[-1] != closer:
        _reject(f"expected a flow collection delimited by {opener}{closer}")
    if len(tokens) == 2:
        return []
    entries: list[list[str]] = [[]]
    for token in tokens[1:-1]:
        if token in {"{", "}", "[", "]"}:
            _reject("nested flow collection")
        if token == ",":
            entries.append([])
        else:
            entries[-1].append(token)
    return entries


def _channel(tokens: list[str]) -> dict[str, Scalar]:
    mapping: dict[str, Scalar] = {}
    for entry in _flow_entries(tokens, "{", "}"):
        key, value = _field(entry)
        _insert(mapping, key, _scalar(value))
    return mapping


def parse_yaml(text: str) -> dict[str, Any]:
    """Parse block sections with inline or indented channel flow mappings."""
    config: dict[str, Any] = {}
    section: str | None = None
    section_indent: int | None = None
    pending_channel: str | None = None
    channel_indent: int | None = None
    for line in text.split("\n"):
        line = line.removesuffix("\r")
        content = line.lstrip(" ")
        tokens = _tokens(content)
        if not tokens:
            continue
        indent = len(line) - len(content)
        if pending_channel is not None:
            if (
                section_indent is None
                or indent <= section_indent
                or (channel_indent is not None and indent != channel_indent)
            ):
                _reject("expected an indented channel flow mapping")
            channel_indent = indent
            _insert(config["channels"], pending_channel, _channel(tokens))
            pending_channel = None
            continue
        key, value = _field(tokens)
        if indent == 0:
            if key not in SECTIONS or value:
                _reject("expected a block section")
            _insert(config, key, {})
            section = key
            section_indent = None
            continue
        if section is None or (section_indent is not None and indent != section_indent):
            _reject("invalid section indentation")
        section_indent = indent
        if section == "channels" and not value:
            pending_channel = key
            continue
        parsed: Any
        if section == "channels":
            parsed = _channel(value)
        elif section == "ladder":
            parsed = [_scalar(entry) for entry in _flow_entries(value, "[", "]")]
        else:
            parsed = _scalar(value)
        _insert(config[section], key, parsed)
    if pending_channel is not None:
        _reject("missing channel flow mapping")
    return config


def _validate(
    config: dict[str, Any],
    *,
    agents: frozenset[str] | None = None,
    probes: frozenset[str] | None = None,
) -> dict[str, Any]:
    if config.keys() != SECTIONS:
        _reject("missing section")
    allowed_agents = AGENTS if agents is None else agents
    allowed_probes = PROBES if probes is None else probes
    channels: dict[str, dict[str, Any]] = config["channels"]
    identities: set[tuple[str, str]] = set()
    for channel, fields in channels.items():
        if fields.keys() - {"concurrency"} != CHANNEL_FIELDS:
            _reject(f"{channel}: invalid channel fields")
        concurrency = fields.setdefault("concurrency", 1)
        agent = fields["agent"]
        probe = fields["probe"]
        if (
            type(agent) is not str
            or _KEY.fullmatch(agent) is None
            or (allowed_agents and agent not in allowed_agents)
            or fields["environment"] not in ENVIRONMENTS
            or type(fields["enabled"]) is not bool
            or type(probe) is not str
            or _KEY.fullmatch(probe) is None
            or (allowed_probes and probe not in allowed_probes)
            or type(concurrency) is not int
            or not 0 <= concurrency <= _MAX_CONCURRENCY
        ):
            _reject(f"{channel}: invalid channel field value")
        identity = (fields["agent"], fields["environment"])
        if identity in identities:
            raise ConfigError("duplicate_agent_env")
        identities.add(identity)

    ladder: dict[str, list[Any]] = config["ladder"]
    if ladder.keys() != set(ROLES):
        _reject("ladder must contain impl and review")
    for role in ROLES:
        names = ladder[role]
        if any(name not in channels for name in names):
            raise ConfigError("unknown_channel_ref")
        if len(set(names)) != len(names):
            raise ConfigError("duplicate_channel_ref")
    if set(ladder["impl"]) & set(ladder["review"]):
        raise ConfigError("duplicate_role_ref")

    scoring: dict[str, Any] = config["scoring"]
    if scoring.keys() != SCORE_LIMITS.keys():
        _reject("invalid scoring fields")
    if (
        any(
            type(scoring[key]) not in (int, float) or not 0 <= scoring[key] <= limit
            for key, limit in SCORE_LIMITS.items()
        )
        or not math.isclose(
            scoring["w_week"] + scoring["w_five"], 1, rel_tol=0, abs_tol=1e-12
        )
    ):
        raise ConfigError("scoring_param_out_of_range")

    switch: dict[str, Any] = config["switch"]
    if switch.keys() != {"selection_source"}:
        _reject("invalid switch fields")
    if switch["selection_source"] not in SWITCH_SOURCES:
        raise ConfigError("invalid_switch_value")
    return config


def loads_config(
    text: str,
    *,
    agents: frozenset[str] | None = None,
    probes: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Return parsed and validated configuration with stable consumer error codes."""
    try:
        return _validate(parse_yaml(text), agents=agents, probes=probes)
    except ConfigError as exc:
        if exc.code != "duplicate_field":
            raise
        raise ConfigError("yaml_grammar_rejected", str(exc)) from exc
    except ValueError as exc:
        raise ConfigError("yaml_grammar_rejected", str(exc)) from exc


def load_config(
    path: Path | str,
    *,
    agents: frozenset[str] | None = None,
    probes: frozenset[str] | None = None,
) -> tuple[dict[str, Any], str]:
    """Use one byte snapshot for validation and its receipt hash."""
    try:
        data = Path(path).read_bytes()
        text = data.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigError("yaml_grammar_rejected", str(exc)) from exc
    return loads_config(text, agents=agents, probes=probes), hashlib.sha256(data).hexdigest()
