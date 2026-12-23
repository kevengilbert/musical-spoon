from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import math
import os
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO


_MISSING = object()


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def _get_path(value: Any, path: str) -> Any:
    current = value
    for component in path.split("."):
        if not isinstance(current, dict) or component not in current:
            return _MISSING
        current = current[component]
    return current


def _flatten(value: Any, prefix: tuple[str, ...] = ()) -> dict[str, Any]:
    if isinstance(value, dict) and value:
        flattened: dict[str, Any] = {}
        for key in sorted(value):
            child_path = prefix + (key,)
            flattened.update(_flatten(value[key], child_path))
        return flattened
    if prefix:
        path = "/" + "/".join(
            component.replace("~", "~0").replace("/", "~1") for component in prefix
        )
        return {path: value}
    return {}


def parse_hash_fields(value: str) -> tuple[str, ...] | None:
    if value.strip() == "*":
        return None
    fields = tuple(dict.fromkeys(part.strip() for part in value.split(",") if part.strip()))
    if not fields:
        raise ValueError("HASH_FIELDS must be '*' or a comma-separated list of field paths")
    return fields


def _parse_bool(value: str, name: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be true or false")


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON value {value!r} is not supported")


@dataclass(frozen=True)
class GateConfig:
    window_seconds: float = 300.0
    hash_fields: tuple[str, ...] | None = None
    strict_diff: bool = True
    key_field: str = "entity_id"

    def __post_init__(self) -> None:
        if not math.isfinite(self.window_seconds) or self.window_seconds < 0:
            raise ValueError("window_seconds must be a finite, non-negative number")
        if not self.key_field.strip():
            raise ValueError("key_field cannot be empty")
        if self.hash_fields is not None and not self.hash_fields:
            raise ValueError("hash_fields must contain at least one field")


@dataclass
class GateMetrics:
    events_analyzed: int = 0
    events_forwarded: int = 0
    duplicates_dropped: int = 0
    unchanged_dropped: int = 0
    estimated_tokens_saved: int = 0

    @property
    def events_dropped(self) -> int:
        return self.duplicates_dropped + self.unchanged_dropped

    def as_dict(self, cost_per_1k_tokens: float | None = None) -> dict[str, Any]:
        analyzed = self.events_analyzed
        report: dict[str, Any] = {
            "events_analyzed": analyzed,
            "events_forwarded": self.events_forwarded,
            "events_dropped": self.events_dropped,
            "duplicates_dropped": self.duplicates_dropped,
            "unchanged_dropped": self.unchanged_dropped,
            "dropped_percent": round(self.events_dropped * 100 / analyzed, 2) if analyzed else 0.0,
            "estimated_tokens_saved": self.estimated_tokens_saved,
            "token_estimation_method": "ceil(serialized_payload_characters / 4)",
        }
        report["estimated_cost_saved"] = (
            round(self.estimated_tokens_saved * cost_per_1k_tokens / 1000, 6)
            if cost_per_1k_tokens is not None
            else None
        )
        return report


@dataclass(frozen=True)
class ProcessResult:
    forwarded: bool
    reason: str
    event: dict[str, Any]
    changed_fields: tuple[str, ...] = ()
    changed_mask: int = 0
    predecessor_version: str | None = None


@dataclass(frozen=True)
class _StateRecord:
    order_key: tuple[float, int]
    version: str | None
    snapshot: dict[str, Any]


class PredecessorIndex:
    def __init__(self) -> None:
        self._keys: dict[str, list[tuple[float, int]]] = {}
        self._records: dict[str, list[_StateRecord]] = {}
        self._versions: dict[tuple[str, str], _StateRecord] = {}

    def find(
        self,
        entity_key: str,
        before: tuple[float, int],
        previous_version: str | None = None,
    ) -> _StateRecord | None:
        if previous_version is not None:
            return self._versions.get((entity_key, previous_version))
        keys = self._keys.get(entity_key)
        records = self._records.get(entity_key)
        if not keys or not records:
            return None
        position = bisect.bisect_left(keys, before) - 1
        return records[position] if position >= 0 else None

    def add(self, entity_key: str, record: _StateRecord) -> None:
        keys = self._keys.setdefault(entity_key, [])
        records = self._records.setdefault(entity_key, [])
        position = bisect.bisect_right(keys, record.order_key)
        keys.insert(position, record.order_key)
        records.insert(position, record)
        if record.version is not None:
            self._versions[(entity_key, record.version)] = record


class DeterministicGate:
    def __init__(self, config: GateConfig | None = None) -> None:
        self.config = config or GateConfig()
        self.metrics = GateMetrics()
        self.predecessors = PredecessorIndex()
        self._recent: dict[str, tuple[float, int]] = {}
        self._expiry_queue: deque[tuple[float, int, str]] = deque()
        self._generation = 0
        self._sequence = 0
        self._field_bits: dict[str, int] = {}

    def _snapshot(self, event: dict[str, Any]) -> dict[str, Any]:
        if self.config.hash_fields is None:
            return _flatten(event)
        snapshot: dict[str, Any] = {}
        for path in self.config.hash_fields:
            value = _get_path(event, path)
            if value is not _MISSING:
                snapshot[path] = value
        return snapshot

    def _is_duplicate(self, digest: str, now: float) -> bool:
        cutoff = now - self.config.window_seconds
        while self._expiry_queue and self._expiry_queue[0][0] <= cutoff:
            timestamp, generation, old_digest = self._expiry_queue.popleft()
            if self._recent.get(old_digest) == (timestamp, generation):
                del self._recent[old_digest]

        previous = self._recent.get(digest)
        duplicate = previous is not None and now - previous[0] < self.config.window_seconds
        self._generation += 1
        entry = (now, self._generation)
        self._recent[digest] = entry
        self._expiry_queue.append((now, self._generation, digest))
        return duplicate

    def _order_key(self, event: dict[str, Any]) -> tuple[float, int]:
        value = event.get("timestamp")
        if value is None:
            value = event.get("version")
        number: float | None = None
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if math.isfinite(float(value)):
                number = float(value)
        elif isinstance(value, str):
            try:
                number = float(value)
            except ValueError:
                try:
                    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=timezone.utc)
                    number = parsed.timestamp()
                except ValueError:
                    number = None
        return (number if number is not None else float(self._sequence), self._sequence)

    def _changed_mask(
        self,
        previous: dict[str, Any] | None,
        current: dict[str, Any],
    ) -> tuple[int, tuple[str, ...]]:
        fields = sorted(set(previous or {}) | set(current))
        for name in fields:
            if name not in self._field_bits:
                self._field_bits[name] = len(self._field_bits)

        if previous is None:
            mask = 0
            for name in fields:
                mask |= 1 << self._field_bits[name]
        else:
            previous_boolean_mask = 0
            current_boolean_mask = 0
            other_changes_mask = 0
            for name in fields:
                old = previous.get(name, _MISSING)
                new = current.get(name, _MISSING)
                bit = 1 << self._field_bits[name]
                if type(old) is bool and type(new) is bool:
                    if old:
                        previous_boolean_mask |= bit
                    if new:
                        current_boolean_mask |= bit
                elif old is _MISSING or new is _MISSING or old != new:
                    other_changes_mask |= bit
            mask = (previous_boolean_mask ^ current_boolean_mask) | other_changes_mask

        changed = tuple(name for name in fields if mask & (1 << self._field_bits[name]))
        return mask, changed

    def process(self, event: dict[str, Any], now: float | None = None) -> ProcessResult:
        if not isinstance(event, dict):
            raise ValueError("each event must be a JSON object")
        serialized_event = canonical_json(event)
        self.metrics.events_analyzed += 1
        snapshot = self._snapshot(event)
        key_value = _get_path(event, self.config.key_field)
        entity_key = canonical_json("__global__" if key_value is _MISSING else key_value)
        fingerprint = (
            serialized_event
            if self.config.hash_fields is None
            else canonical_json({"entity": entity_key, "state": snapshot})
        )
        digest = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()
        event_time = time.monotonic() if now is None else float(now)

        if self._is_duplicate(digest, event_time):
            self.metrics.duplicates_dropped += 1
            self.metrics.estimated_tokens_saved += math.ceil(len(serialized_event) / 4)
            return ProcessResult(False, "duplicate", event)

        self._sequence += 1
        order_key = self._order_key(event)
        requested_version = event.get("previous_version", event.get("prev_version"))
        previous_version = None if requested_version is None else str(requested_version)
        predecessor = self.predecessors.find(entity_key, order_key, previous_version)
        changed_mask, changed_fields = self._changed_mask(
            predecessor.snapshot if predecessor is not None else None,
            snapshot,
        )

        if self.config.strict_diff and predecessor is not None and not changed_fields:
            self.metrics.unchanged_dropped += 1
            self.metrics.estimated_tokens_saved += math.ceil(len(serialized_event) / 4)
            return ProcessResult(
                False,
                "unchanged",
                event,
                changed_fields,
                changed_mask,
                predecessor.version,
            )

        version_value = event.get("version")
        version = None if version_value is None else str(version_value)
        self.predecessors.add(
            entity_key,
            _StateRecord(order_key, version, snapshot),
        )
        self.metrics.events_forwarded += 1
        return ProcessResult(
            True,
            "forwarded",
            event,
            changed_fields,
            changed_mask,
            predecessor.version if predecessor is not None else None,
        )


def _event_lines(stream: TextIO, path: Path):
    for line_number, line in enumerate(stream, start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(line, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
        if not isinstance(event, dict):
            raise ValueError(f"{path}:{line_number}: each JSONL record must be an object")
        yield event


def _add_output_event(stream: TextIO, output_format: str, event: dict[str, Any], first: bool) -> bool:
    if output_format == "jsonl":
        stream.write(canonical_json(event) + "\n")
    elif output_format == "json":
        if not first:
            stream.write(",")
        stream.write(canonical_json(event))
    return False


def _write_report(stream: TextIO, metrics: GateMetrics, cost_per_1k_tokens: float | None) -> None:
    report = metrics.as_dict(cost_per_1k_tokens)
    stream.write(canonical_json(report) + "\n")


def _human_report(metrics: GateMetrics, cost_per_1k_tokens: float | None) -> str:
    report = metrics.as_dict(cost_per_1k_tokens)
    lines = [
        f"Events analyzed : {report['events_analyzed']:,}",
        f"Events dropped  : {report['events_dropped']:,} ({report['dropped_percent']:.2f}%)",
        f"  Duplicates    : {report['duplicates_dropped']:,}",
        f"  Unchanged     : {report['unchanged_dropped']:,}",
        f"Events forwarded: {report['events_forwarded']:,}",
        f"Est. tokens saved: {report['estimated_tokens_saved']:,} (characters / 4 heuristic)",
    ]
    if report["estimated_cost_saved"] is not None:
        lines.append(f"Est. cost saved : ${report['estimated_cost_saved']:.6f}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Filter JSONL events with exact hashing and deterministic state diffs."
    )
    parser.add_argument("--input", required=True, help="Input file containing one JSON object per line")
    parser.add_argument("--output", required=True, help="Path for filtered output")
    parser.add_argument("--report", action="store_true", help="Print reduction metrics to stderr")
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=os.environ.get("WINDOW_SECONDS", "300"),
        help="Duplicate window (default: WINDOW_SECONDS or 300)",
    )
    parser.add_argument(
        "--hash-fields",
        default=os.environ.get("HASH_FIELDS", "*"),
        help="'*' or comma-separated field paths used for hashing and state diffs",
    )
    parser.add_argument(
        "--strict-diff",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Drop unchanged state after duplicate checking (default: STRICT_DIFF or true)",
    )
    parser.add_argument(
        "--output-format",
        choices=("jsonl", "json", "summary"),
        default=None,
        help="Output representation (default: OUTPUT_FORMAT or jsonl)",
    )
    parser.add_argument(
        "--key-field",
        default="entity_id",
        help="Field path identifying a state stream (default: entity_id)",
    )
    parser.add_argument(
        "--cost-per-1k-tokens",
        type=float,
        help="Optional token price in USD per 1,000 tokens for estimated savings",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.strict_diff is None:
            args.strict_diff = _parse_bool(os.environ.get("STRICT_DIFF", "true"), "STRICT_DIFF")
        if args.output_format is None:
            args.output_format = os.environ.get("OUTPUT_FORMAT", "jsonl")
        if args.output_format not in {"jsonl", "json", "summary"}:
            parser.error("OUTPUT_FORMAT must be jsonl, json, or summary")
        hash_fields = parse_hash_fields(args.hash_fields)
        config = GateConfig(
            window_seconds=args.window_seconds,
            hash_fields=hash_fields,
            strict_diff=args.strict_diff,
            key_field=args.key_field,
        )
        if args.cost_per_1k_tokens is not None and (
            not math.isfinite(args.cost_per_1k_tokens) or args.cost_per_1k_tokens < 0
        ):
            raise ValueError("cost-per-1k-tokens must be a finite, non-negative number")

        input_path = Path(args.input).expanduser()
        output_path = Path(args.output).expanduser()
        if input_path.resolve() == output_path.resolve():
            raise ValueError("input and output paths must be different")

        gate = DeterministicGate(config)
        output_path = output_path.resolve()
        temporary_path: str | None = None
        try:
            with input_path.open("r", encoding="utf-8") as source:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    newline="\n",
                    prefix=f".{output_path.name}.",
                    suffix=".tmp",
                    dir=output_path.parent,
                    delete=False,
                ) as destination:
                    temporary_path = destination.name
                    first_json_event = True
                    if args.output_format == "json":
                        destination.write("[")
                    for event in _event_lines(source, input_path):
                        result = gate.process(event)
                        if result.forwarded and args.output_format != "summary":
                            first_json_event = _add_output_event(
                                destination,
                                args.output_format,
                                result.event,
                                first_json_event,
                            )
                    if args.output_format == "json":
                        destination.write("]")
                    elif args.output_format == "summary":
                        _write_report(destination, gate.metrics, args.cost_per_1k_tokens)
            os.replace(temporary_path, output_path)
            temporary_path = None
        finally:
            if temporary_path is not None:
                try:
                    os.unlink(temporary_path)
                except FileNotFoundError:
                    pass

        if args.report:
            print(_human_report(gate.metrics, args.cost_per_1k_tokens), file=sys.stderr)
        return 0
    except (OSError, ValueError) as exc:
        print(f"deterministic-gate: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
