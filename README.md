# QuerySynth and the JIGGLE Attack

Artifacts for **Knocking on the Front Door: An LLM-Guided Systematic Analysis of DNS Query Processing Vulnerabilities**, IEEE S&P 2026.

## Repository Structure

| Directory | Contents |
|---|---|
| [spm](spm/README.md) | Structured Protocol Model (`spm_full.json`) and the 299-file RFC corpus (`rfc_corpus/`) |
| [querysynth](querysynth/README.md) | QuerySynth pipeline scripts (strategy generation and packet generation) |
| [strategies](strategies/README.md) | Representative subset of constraint-based and logic-based mutation strategies |
| [corpus](corpus/README.md) | Representative subset of normalized mutation patterns and packet-generation code |
| [normalized_vectors](normalized_vectors/README.md) | Normalized representative vectors, corresponding strategies, and standalone vector runner |

## Local Usage

The QuerySynth pipeline is model-agnostic. Although our original experiments used Gemini 2.5 Pro, the LLM client reads `GEMINI_MODEL` from the environment so you can run it with any newer Gemini model or swap in another LLM backend.

The default target in `querysynth/packet_generation/run_vectors.py` points to `127.0.0.1:55001`. Only run active tests against resolvers you operate or are explicitly authorized to test.

### Directly Testing Normalized Vectors

The packet-generation code under `querysynth/` is an archived snapshot from the
experimental pipeline. To directly generate and test the normalized
representative vectors, use the standalone runner in
[`normalized_vectors/`](normalized_vectors/README.md):

```bash
cd normalized_vectors
python3 poc_runner.py --list
python3 poc_runner.py --target <resolver_ip> --all --qname <domain>
```