#!/usr/bin/env python3
"""Replay platform exports through the production connectors without executing them."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

SUPPORTED = {
    "identity": {"okta-export", "entra-export"},
    "gateway": {"litellm-export", "bedrock-export"},
    "lowcode": {"powerplatform-export", "n8n-export"},
    "saas": {"slack-export", "github-export"},
    "cloud": {"aws-export", "k8s-export"},
}


def write_inputs(case: dict, inputs: Path) -> None:
    for relative, body in (case.get("files") or {}).items():
        if relative.startswith("home/"):
            continue
        target = inputs / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body)


def run_case(case: dict, connector: Path, work: Path) -> dict:
    case_id = case["id"]
    inputs = work / case_id / "inputs"
    inputs.mkdir(parents=True)
    write_inputs(case, inputs)
    output = inputs.parent / "result.json"
    completed = subprocess.run(
        [str(connector), "-surface", case["surface"], "-input", str(inputs), "-output", str(output)],
        capture_output=True, text=True, timeout=30,
    )
    if completed.returncode != 0:
        return {"id": case_id, "status": "error", "reason": completed.stderr[-1000:]}
    try:
        result = json.loads(output.read_text())
    except (OSError, json.JSONDecodeError) as error:
        return {"id": case_id, "status": "error", "reason": str(error)}
    return {"id": case_id, "status": "ok", "result": result}


def score(cases: list[dict], rows: list[dict]) -> tuple[dict, list[dict]]:
    totals = Counter()
    reports = []
    by_surface: dict[str, Counter] = {}
    for case, row in zip(cases, rows):
        surface_totals = by_surface.setdefault(case["surface"], Counter())
        if row["status"] != "ok":
            if case["truth"].get("expected"):
                totals["fn"] += len(case["truth"]["expected"])
                surface_totals["fn"] += len(case["truth"]["expected"])
            reports.append({"id": case["id"], "status": row["status"], "reason": row.get("reason", "")})
            continue
        entities = row["result"].get("entities", [])
        keyed = {}
        for entity in entities:
            if entity.get("key"):
                keyed[entity["key"]] = entity.get("label", "")
        expected = {item["key"]: item for item in case["truth"].get("expected", [])}
        tolerated = set(case["truth"].get("tolerated", []))
        decoys = set(case["truth"].get("decoys", []))
        matched = set(keyed) & set(expected)
        fp = {key for key in keyed if key not in expected and key not in tolerated}
        hit_decoys = fp & decoys
        totals["tp"] += len(matched)
        totals["fn"] += len(expected) - len(matched)
        totals["fp"] += len(fp)
        totals["decoy_hits"] += len(hit_decoys)
        totals["decoy_entities"] += len(decoys)
        totals["agent_tp"] += sum(1 for key in matched if expected[key].get("label") == "agent")
        totals["agent_false_alarms"] += sum(1 for key, label in keyed.items() if label == "agent" and key in expected and expected[key].get("label") != "agent")
        surface_totals.update({
            "tp": len(matched), "fn": len(expected) - len(matched), "fp": len(fp),
            "decoy_hits": len(hit_decoys), "decoy_entities": len(decoys),
        })
        reports.append({
            "id": case["id"], "surface": case["surface"], "status": "ok",
            "expected": sorted(expected), "matched": sorted(matched),
            "fp": sorted(fp), "emitted": sorted(keyed), "issues": row["result"].get("issues", []),
        })
    precision = totals["tp"] / (totals["tp"] + totals["fp"]) if totals["tp"] + totals["fp"] else 0.0
    recall = totals["tp"] / (totals["tp"] + totals["fn"]) if totals["tp"] + totals["fn"] else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    specificity = (totals["decoy_entities"] - totals["decoy_hits"]) / totals["decoy_entities"] if totals["decoy_entities"] else 1.0
    metrics = dict(totals)
    metrics.update({
        "precision": round(precision, 6), "recall": round(recall, 6), "f1": round(f1, 6),
        "specificity": round(specificity, 6),
    })
    metrics["by_surface"] = {name: dict(values) for name, values in sorted(by_surface.items())}
    return metrics, reports


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--connector", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--work-dir")
    args = parser.parse_args()
    corpus = json.loads(Path(args.corpus).read_text())
    cases = [case for case in corpus["cases"] if case["modality"] in SUPPORTED.get(case["surface"], set())]
    temporary = None
    work = Path(args.work_dir) if args.work_dir else Path(tempfile.mkdtemp(prefix="ag-platform-"))
    if not args.work_dir:
        temporary = work
    rows = [run_case(case, Path(args.connector).resolve(), work) for case in cases]
    metrics, reports = score(cases, rows)
    Path(args.output).write_text(json.dumps(metrics, indent=2) + "\n")
    Path(args.report).write_text(json.dumps(reports, indent=2) + "\n")
    print(json.dumps(metrics, indent=2))
    for report in reports:
        if report["status"] != "ok" or report.get("fp") or len(report.get("matched", [])) != len(report.get("expected", [])):
            print("CASE", report["id"], "status=" + report["status"], "expected", report.get("expected", []), "matched", report.get("matched", []), "fp", report.get("fp", []), report.get("issues", []))
    if temporary:
        shutil.rmtree(temporary, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
