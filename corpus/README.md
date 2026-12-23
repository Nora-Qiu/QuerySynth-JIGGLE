# Corpus

This directory provides a representative non-high-risk subset of the QuerySynth malformed query corpus. High-risk vectors that directly enable exploitation (A1 Pulsing DoS, A2 Covert Channel, and B Asymmetric-Parsing Poisoning) are withheld until vendor patches are deployed.

| File | Description |
|---|---|
| `vectors.csv` | Packet-generation code corpus (178 representative vectors mapped to 155 normalized patterns) |
| `normalized_vectors.csv` | Catalog of the 155 normalized mutation patterns and their original-ID memberships |

`vectors.csv` columns: `id`, `description`, `normalized_id`, `normalized`, `command`.
