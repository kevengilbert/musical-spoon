# Deterministic Gate

A small, zero-dependency Python pre-filter for newline-delimited JSON events. It uses SHA-256 fingerprints for exact deduplication, bitmasks for state-change flags, and an in-memory predecessor index. No LLM, database, or network connection is required.

## Requirements

- Python 3.10 or newer

## Quick start

```powershell
cd "C:\path\to\Deterministic-Gate"
python gate.py --input sample_events.jsonl --output filtered_events.jsonl --report
```

The input is UTF-8 JSONL: one JSON object per nonblank line. The output contains only forwarded objects. JSON objects are serialized canonically (sorted keys and compact separators); input key order does not affect deduplication.

Run the focused tests with:

```powershell
python -m unittest discover -s tests -v
```

## How decisions work

1. **Exact deduplication:** The selected fields and entity key are canonicalized and SHA-256 hashed. A repeated fingerprint for the same entity within the configured window is dropped. The window uses processing time, not an event's timestamp.
2. **State diff:** The same selected fields form the state snapshot. Boolean flag changes are isolated with XOR; other JSON values are compared exactly. Each changed field is assigned a stable bit position for the lifetime of the process. The first event for a key establishes its state and is forwarded.
3. **Predecessors:** Forwarded states are indexed per entity, ordered by an ISO/numeric `timestamp`, numeric `version`, or arrival order. A `previous_version` (or `prev_version`) requests that exact approved version; otherwise the nearest earlier approved state is selected. An explicit version that is not in the index does not fall back to another version.

By default, `entity_id` identifies an entity. Events without that field share one global state stream; choose a different field with `--key-field` if needed. `--hash-fields` accepts `*` or comma-separated dotted field paths such as `entity_id,state.online`. With `*`, the complete canonical event is hashed and nested objects are flattened into escaped JSON Pointer paths for state diffs. Choosing specific fields makes other payload differences irrelevant to deduplication and state filtering.

## Options and environment

| Option | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `--window-seconds` | `WINDOW_SECONDS` | `300` | Sliding window for identical fingerprints |
| `--hash-fields` | `HASH_FIELDS` | `*` | `*` or comma-separated JSON field paths |
| `--strict-diff` / `--no-strict-diff` | `STRICT_DIFF` | `true` | Drop unchanged states after deduplication |
| `--output-format` | `OUTPUT_FORMAT` | `jsonl` | `jsonl`, `json`, or `summary` |
| `--key-field` | — | `entity_id` | Field path separating state streams |
| `--cost-per-1k-tokens` | — | unset | Optional USD rate used for cost estimates |

Example with a selected state field:

```powershell
python gate.py --input events.jsonl --output filtered.jsonl --hash-fields "entity_id,state.online" --report
```

`jsonl` writes one forwarded object per line. `json` writes a JSON array. `summary` writes metrics only. `--report` prints the same batch metrics to stderr, so it can be used with any output format.

## Metrics and scope

The report includes analyzed, forwarded, duplicate, and unchanged event counts, plus the dropped percentage. Token savings are a rough `ceil(serialized payload characters / 4)` estimate for dropped events—not tokenizer measurements. Cost savings are omitted (`null`) unless a price is supplied.

This MVP processes one input stream at a time and keeps its deduplication window and predecessor history in memory. State is not persisted between runs. Input and output paths must differ; output is replaced only after a successful run. The predecessor lookup uses binary search over approved states; inserting out-of-order events can require shifting the in-memory index.

## License

MIT
