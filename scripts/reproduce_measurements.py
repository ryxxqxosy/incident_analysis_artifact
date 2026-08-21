#!/usr/bin/env python3
"""Reproduce the incident-corpus measurements reported in the paper.

This script performs deterministic aggregation over the released CSV records.
It uses only the Python standard library.
"""
from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"

def read_csv(name: str):
    with (DATA / name).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def pct(n: int, d: int) -> str:
    return f"{100.0*n/d:.1f}%"

incidents = read_csv("incidents.csv")
boundaries = read_csv("boundaries.csv")
audit = read_csv("propagation_audit.csv")

n_inc = len(incidents)
n_bound = len(boundaries)

tb_dist = Counter(int(r["tb_count"]) for r in incidents)
multi = sum(int(r["tb_count"]) >= 2 for r in incidents)
single = n_inc - multi
prop = sum(int(r["propagation"]) for r in incidents)

dims = {
    "Identity": sum(int(r["identity"]) for r in incidents),
    "Spatial": sum(int(r["spatial"]) for r in incidents),
    "Temporal": sum(int(r["temporal"]) for r in incidents),
    "Interpretation": sum(int(r["interpretation"]) for r in incidents),
}
dim_count_dist = Counter(
    int(r["identity"]) + int(r["spatial"]) + int(r["temporal"]) + int(r["interpretation"])
    for r in incidents
)
multi_dim = sum(v for k, v in dim_count_dist.items() if k > 1)

source_dist = Counter(r["source_class"] for r in incidents)

p3_rows = [r for r in boundaries if r["propagation_role"] == "P3-propagated"]
p3_dims = Counter(r["propagated_dimension"] for r in p3_rows)

print("TBSG incident-corpus measurements")
print("=" * 34)
print(f"Incidents: {n_inc}")
print(f"Documented TBSG-qualified boundaries: {n_bound}")
print(f"Single-boundary incidents: {single}/{n_inc} ({pct(single, n_inc)})")
print(f"Multi-boundary incidents: {multi}/{n_inc} ({pct(multi, n_inc)})")
print(
    "Boundary-count distribution: "
    f"1={tb_dist[1]}, 2={tb_dist[2]}, 3={tb_dist[3]}, 4={tb_dist[4]}"
)
print(f"Strict propagation: {prop}/{multi} multi-boundary incidents ({pct(prop, multi)})")
print(f"Strict propagation: {prop}/{n_inc} full corpus ({pct(prop, n_inc)})")
print(f"Strict propagated downstream boundaries: {len(p3_rows)}")
print()
print("MDTBSG incident-level frequencies")
for name in ("Identity", "Spatial", "Temporal", "Interpretation"):
    n = dims[name]
    print(f"{name}: {n}/{n_inc} ({pct(n, n_inc)})")
print()
print("Dimensions per incident")
for k in (1, 2, 3, 4):
    n = dim_count_dist[k]
    print(f"{k} dimension(s): {n}/{n_inc} ({pct(n, n_inc)})")
print(f"More than one dimension: {multi_dim}/{n_inc} ({pct(multi_dim, n_inc)})")
print()
print("Strict-propagation dimensions")
for name in ("Identity", "Spatial", "Temporal", "Interpretation"):
    print(f"{name}: {p3_dims[name]}")
print()
print("Table 3 source classes")
print(f"CVE/NVD incidents: {source_dist['CVE/NVD']}")
print(f"Public-report incidents: {source_dist['public report']}")
print()
print("Propagation audit")
print(f"Multi-boundary incidents represented: {len(audit)}")
print(f"Rows coded propagated: {sum(r['decision'] == 'propagated' for r in audit)}")
print(f"Rows coded not propagated: {sum(r['decision'] == 'not_propagated' for r in audit)}")
