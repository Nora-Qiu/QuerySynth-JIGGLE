# QuerySynth Framework

This directory organizes the QuerySynth pipeline scripts by stage.

## Directory Layout

| Directory | Stage | Contents |
|---|---|---|
| `strategy_generator/` | Strategy Generator Agent | `Conductor.py`, `LogicGenerator.py`, `gemini_report/gemini_client.py` |
| `packet_generation/` | Packet Generation | `run_vectors.py`, `dns_runner.py`, `dns_tester.py`, `dns_psm.py`, `dns_seed_generator.py`, `ana/raw_dns_parser.py` |

## Setup

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r querysynth/requirements.txt
export GEMINI_API_KEY="your-api-key"
export GEMINI_MODEL="gemini-2.5-pro"  # optional, override with any newer model
```

## Notes

- The QuerySynth pipeline is model-agnostic. `strategy_generator/gemini_report/gemini_client.py` reads `GEMINI_API_KEY` and `GEMINI_MODEL` from the environment, so you can switch to any newer Gemini model or replace the client wrapper with another LLM provider.
- `packet_generation/run_vectors.py` reads `corpus/vectors.csv` and defaults to `127.0.0.1:55001`. Only run active DNS tests against local or explicitly authorized resolvers.
