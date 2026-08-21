# TBSG Open Science Artifact

This repository accompanies the paper **“Trust Boundary Semantic Gaps: A Multi-dimensional Analysis and Mitigation for Security-by-Design.”**

## Scope

The artifact supports **reproduction of the incident-corpus measurements** reported in Section 3.2 and the incident/propagation tables in the appendix. It contains the released incident-level records, the underlying boundary-level records, the strict-propagation decisions for all multi-boundary incidents, public source locators, and small scripts that deterministically aggregate the released records.

The scripts do not add new classifications or scoring. They reproduce measurements from the released records.

## Repository contents

- `data/incidents.csv` — 75 incident-level records used for Table 3 and corpus-level counts.
- `data/boundaries.csv` — 96 documented TBSG-qualified boundary records. Incident-level dimension marks are unions over these rows.
- `data/propagation_audit.csv` — decisions for all 17 multi-boundary incidents under the paper's strict same-requirement propagation rule.
- `data/sources.csv` — source identifiers and public URLs used by the released records.
- `sources/references.bib` — focused BibTeX entries for public reports and technical references used by the artifact.
- `scripts/reproduce_measurements.py` — reproduces the reported corpus measurements.
- `scripts/generate_tables.py` — generates LaTeX row bodies for Appendix Tables 3 and 4.
- `generated/` — generated table row bodies produced by the script.

## Quick start

Requirements: Python 3.9+; no third-party packages.

```bash
python3 scripts/reproduce_measurements.py
python3 scripts/generate_tables.py
```

The first command prints the incident count, boundary count, boundary-count distribution, MDTBSG frequencies, multi-dimension counts, strict-propagation counts, propagation dimensions, and Table 3 source-class counts. The second command writes the row bodies for the appendix tables.

## Paper-aligned measurement unit

- Boundary counts are counts of **documented TBSG-qualified crossings**.
- MDTBSG frequencies are **per incident**: an incident contributes at most once to a dimension even if that dimension appears at multiple boundaries.
- `propagation=1` means that at least one downstream documented boundary preserves the **same unestablished security requirement** from an earlier boundary. Causal continuation of an exploit path alone is not counted.
- `source_class` follows the paper's Table 3 convention: 28 incidents are represented by CVE/NVD records and 47 by separate public reports.

## Source traceability

`data/sources.csv` provides public URLs for source locators. For incident rows with a CVE, the locator points to the corresponding NVD record. For non-CVE rows, the source key refers to a public report in `sources/references.bib`.

No private incident data, exploit binaries, malware samples, credentials, or identifying author information are required to reproduce the reported measurements.
