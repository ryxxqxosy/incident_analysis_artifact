#!/usr/bin/env python3
"""Generate LaTeX row bodies corresponding to Appendix Tables 3 and 4."""
from __future__ import annotations

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
OUT = ROOT / "generated"
OUT.mkdir(exist_ok=True)

def read_csv(name: str):
    with (DATA / name).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def esc(s: str) -> str:
    return (
        s.replace("\\", r"\textbackslash{}")
         .replace("&", r"\&")
         .replace("%", r"\%")
         .replace("$", r"\$")
         .replace("#", r"\#")
         .replace("_", r"\_")
         .replace("{", r"\{")
         .replace("}", r"\}")
    )

def mark(v: str) -> str:
    return r"\tbmark" if int(v) else "--"

incidents = read_csv("incidents.csv")
audit = read_csv("propagation_audit.csv")

table3 = []
for r in incidents:
    cve = r["cve"]
    if ";" in cve:
        parts = [x.replace("CVE-", "").strip() for x in cve.split(";")]
        cve_tex = r"\shortstack{" + r"\\".join(esc(x) for x in parts) + "}"
    elif cve:
        cve_tex = esc(cve.replace("CVE-", ""))
    else:
        cve_tex = "--"

    src = "--" if cve else rf"\cite{{{r['paper_source_key']}}}"
    row = (
        f"{r['incident_id']} & {esc(r['incident'])} & {cve_tex} & {r['tb_count']} & "
        f"{mark(r['propagation'])} & {mark(r['identity'])} & {mark(r['spatial'])} & "
        f"{mark(r['temporal'])} & {mark(r['interpretation'])} & {src} \\\\"
    )
    table3.append(row)

table4 = []
for r in audit:
    if r["decision"] != "propagated":
        continue
    dim = "Id" if r["dimension"] == "Identity" else "In"
    path = f"{r['origin_boundary'].split('-')[-1].replace('B','TB')}"+r"$\rightarrow$"+f"{r['downstream_boundary'].split('-')[-1].replace('B','TB')}"
    src = "--" if r["paper_source_locator"].startswith("CVE-") else rf"\cite{{{r['paper_source_locator']}}}"
    table4.append(
        f"I{int(r['incident_id']):02d} & {esc(r['incident'])} & {path} & {dim} & "
        f"{esc(r['shared_requirement'])} & {src} \\\\"
    )

(OUT / "table3_rows.tex").write_text("\n".join(table3) + "\n", encoding="utf-8")
(OUT / "table4_rows.tex").write_text("\n".join(table4) + "\n", encoding="utf-8")
print(f"Wrote {len(table3)} Table 3 rows to {OUT / 'table3_rows.tex'}")
print(f"Wrote {len(table4)} Table 4 rows to {OUT / 'table4_rows.tex'}")
