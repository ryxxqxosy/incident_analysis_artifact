# Reproducing the reported measurements

Run:

```bash
python3 scripts/reproduce_measurements.py
```

The released records produce the following paper-aligned measurements:

| Measurement | Result |
|---|---:|
| Incidents | 75 |
| Documented TBSG-qualified boundaries | 96 |
| Single-boundary incidents | 58 / 75 (77.3%) |
| Multi-boundary incidents | 17 / 75 (22.7%) |
| Two / three / four-boundary incidents | 14 / 2 / 1 |
| Strict propagation among multi-boundary incidents | 12 / 17 (70.6%) |
| Strict propagation in the full corpus | 12 / 75 (16.0%) |
| Identity | 42 / 75 (56.0%) |
| Spatial | 29 / 75 (38.7%) |
| Temporal | 34 / 75 (45.3%) |
| Interpretation | 41 / 75 (54.7%) |
| One / two / three / four dimensions | 23 / 36 / 13 / 3 |
| More than one dimension | 52 / 75 (69.3%) |
| Propagated Identity / Interpretation boundaries | 5 / 7 |
| Propagated Spatial / Temporal boundaries | 0 / 0 |
| CVE/NVD / separate public-report incidents | 28 / 47 |

The paper rounds percentages to whole numbers in prose where indicated.

## Table generation

Run:

```bash
python3 scripts/generate_tables.py
```

This generates:

- `generated/table3_rows.tex` — 75 incident rows.
- `generated/table4_rows.tex` — 12 strict-propagation rows.

For non-CVE incident rows, the generated source cell uses the BibTeX key in `paper_source_key`. For CVE rows, the source cell is left as `--`, matching the submitted paper's Table 3 convention.
