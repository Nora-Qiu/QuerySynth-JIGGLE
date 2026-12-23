# Normalized Representative Vectors

This directory contains normalized representative vectors (one representative per normalized mutation pattern) and their corresponding strategies.

- `normalized_representative_vectors.csv`: 756 representative vectors
- `constraint_based_source_vectors.json`: 108 constraint-based strategies
- `logic_based_source_vectors.json`: 648 logic-based strategies (135 categories)
- `poc_runner.py`: standalone PoC runner

```bash
python3 poc_runner.py --list
python3 poc_runner.py --target <resolver_ip> --all [--qname <domain>] [--transport udp|tcp]
```

`--qname` only affects generic queries. Vectors that use a fixed test domain ignore it.
