# Deterministic Gate

A lightweight, zero-LLM pre-filter that sits in front of AI agents, alerting pipelines, and log ingestion streams. Instead of paying inference or SIEM costs to inspect every incoming payload, Deterministic Gate uses exact hashing, state bitmasks, and predecessor lookups to drop duplicate events and routine noise in microseconds—forwarding only novel events and meaningful state deltas downstream.

## Why It Exists

Most agentic workflows and monitoring stacks burn the majority of their budget on redundant context:

- Duplicate webhooks and retry storms triggering repeated LLM runs
- Unchanged status payloads bloating context windows
- High-volume logs forwarded to expensive inference or SIEM layers before any deduplication happens

Deterministic Gate moves the loop controller out of the LLM and into a fast, predictable data-structure layer.

## How It Works

```text
Incoming Events (JSON / Logs / Webhooks)
                  │
                  ▼
┌─────────────────────────────────────────┐
│           Deterministic Gate            │
│  1. Exact Hash Deduplication   O(1)     │
│  2. Bitmask State Diff         O(1)     │
│  3. Predecessor Lookup         O(log n) │
└─────────────────────────────────────────┘
          │                    │
 [Duplicate / Noise]    [Novel / Delta]
          │                    │
       Dropped            Forwarded to
   ($0, 0 tokens)       LLM / Alert / SIEM
```

- **Exact Hash Deduplication:** Normalizes incoming payloads and drops duplicates within a configurable window in `O(1)` time.
- **Bitmask State Diffing:** Compares compact state flags against the last known state using bitwise `XOR` to isolate exactly which fields changed.
- **Predecessor Lookup:** Fetches only the exact prior approved state or version (ordered by timestamp or version ID) rather than performing fuzzy vector searches.

## Features

- **Deterministic & Auditable:** Every drop/forward decision is rule- or hash-based—no black-box routing or hallucination risk.
- **Minimal Overhead:** Built on standard primitives (hashing, bitwise flags, sorted lookups) with no GPU or external database required.
- **Drop-In Input/Output:** Accepts JSON payloads, webhooks, or newline-delimited logs and emits filtered payloads alongside reduction metrics.
- **Built-In Savings Telemetry:** Reports total events analyzed, percentage dropped, and estimated token/cost savings per batch.

## Quick Start

```bash
git clone https://github.com/your-org/deterministic-gate.git
cd deterministic-gate
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Run the gate against a sample log or JSON payload:

```bash
python gate.py --input sample_events.jsonl --output filtered_events.jsonl --report
```

## Example Output

```text
Events analyzed : 10,000
Events dropped  : 8,740 (87.4%)
Events forwarded: 1,260 (12.6%)
Est. token save : ~4.3M tokens
```

## Configuration

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WINDOW_SECONDS` | `300` | Deduplication time window for identical payload hashes |
| `HASH_FIELDS` | `*` | Comma-separated JSON keys used to compute the state hash |
| `STRICT_DIFF` | `true` | Forward only events with at least one flipped state bit |
| `OUTPUT_FORMAT` | `jsonl` | Output format (`jsonl`, `json`, or `summary`) |

## License

MIT
