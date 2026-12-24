#!/usr/bin/env python3
"""Replay ShadowBench endpoint/runtime cases through the real discovery engine.

This adapter materializes case files into an isolated temporary HOME and does
not execute commands from the corpus. The benchmark corpus and runner remain
the source of truth.
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional


def normalize_path(path: str, home: Path) -> Optional[str]:
    value = path.strip()
    if not value:
        return None
    try:
        return Path(value).resolve().relative_to(home.resolve()).as_posix()
    except ValueError:
        try:
            return Path(value).relative_to(home).as_posix()
        except ValueError:
            return None


def run_case(case: dict, replay: Path, rules: Path, work_root: Path) -> dict:
    case_id = case["id"]
    base = work_root / case_id
    home = base / "home"
    if base.exists():
        shutil.rmtree(base)
    home.mkdir(parents=True)
    for relative, body in case.get("files", {}).items():
        if relative.startswith("home/"):
            target = home / relative[len("home/"):]
        else:
            target = base / "inputs" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body)
    inputs = base / "inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    output = base / "result.json"
    mode = "runtime" if case["surface"] == "runtime" else "endpoint"
    command = [str(replay), "-rules", str(rules), "-input", str(inputs), "-home", str(home),
               "-mode", mode, "-output", str(output)]
    live = case.get("modality") == "live"
    if live:
        process_input = inputs / "live_processes.json"
        process_input.write_text(json.dumps(case.get("processes", [])))
        command.extend(["-processes", str(process_input)])
    completed = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if completed.returncode != 0:
        return {"id": case_id, "error": completed.stderr[-500:]}

    data = json.loads(output.read_text())
    entities: set[str] = set()
    details = []
    for asset in data.get("agents", []):
        if asset.get("asset_type") == "process":
            pid = str(asset.get("process", {}).get("pid", ""))
            if pid and pid != "0":
                if live:
                    # Live cases use positional proc:N keys. The adapter maps
                    # them to PID 100000+N; real host PIDs are never used.
                    index = int(pid) - 100000 if pid.isdigit() else -1
                    if index >= 0:
                        entities.add(f"proc:{index}")
                else:
                    entities.add("process:" + pid)
        for item in asset.get("files", []) or []:
            relative = normalize_path(item.get("path", ""), home)
            if relative:
                entities.add("artifact:" + relative)
                for parent in Path(relative).parents:
                    if str(parent) != ".":
                        entities.add("artifact:" + parent.as_posix())
        for skill in asset.get("skills", []) or []:
            relative = normalize_path(skill.get("file_path", ""), home)
            if relative:
                entities.add("artifact:" + relative)
                for parent in Path(relative).parents:
                    if str(parent) != ".":
                        entities.add("artifact:" + parent.as_posix())
        details.append({
            "name": asset.get("name"),
            "category": asset.get("category"),
            "asset_type": asset.get("asset_type"),
            "confidence": asset.get("confidence"),
        })
    return {
        "id": case_id, "entities": sorted(entities), "details": details,
        "truth": case.get("truth", {}), "label": case["label"],
        "surface": case["surface"], "mode": mode,
    }


def matches(entity: str, expected: str) -> bool:
    if entity == expected:
        return True
    if entity.startswith("artifact:") and expected.startswith("artifact:"):
        path = entity[len("artifact:"):]
        directory = expected[len("artifact:"):].rstrip("/")
        return path.startswith(directory + "/")
    return False


def score(rows: list[dict]) -> tuple[dict, list[dict]]:
    totals = {
        "tp": 0, "fp": 0, "fn": 0, "tn_decoy": 0, "decoy_entities": 0,
        "positive_cases": 0, "negative_cases": 0, "case_fp": 0, "case_fn": 0,
    }
    report = []
    for row in rows:
        if "error" in row:
            print("ERR", row["id"], row["error"])
            continue
        expected = [item["key"] for item in row["truth"].get("expected", [])]
        tolerated = set(row["truth"].get("tolerated", []))
        decoys = set(row["truth"].get("decoys", []))
        entities = set(row["entities"])
        matched = [item for item in expected if any(matches(entity, item) for entity in entities)]
        false_positives = set()
        for entity in entities:
            if any(matches(entity, item) for item in expected):
                continue
            if entity in decoys:
                false_positives.add(entity)
                continue
            if entity in tolerated:
                continue
            false_positives.add(entity)
        decoy_hits = entities & decoys
        totals["tp"] += len(matched)
        totals["fn"] += len(expected) - len(matched)
        totals["fp"] += len(false_positives)
        totals["decoy_entities"] += len(decoys)
        totals["tn_decoy"] += len(decoys - decoy_hits)
        totals["positive_cases"] += bool(expected)
        totals["negative_cases"] += not expected
        totals["case_fp"] += bool(false_positives)
        totals["case_fn"] += len(matched) < len(expected)
        if false_positives or len(matched) < len(expected):
            report.append({
                "id": row["id"], "label": row["label"], "expected": expected,
                "matched": matched, "fp": sorted(false_positives),
                "entities": sorted(entities),
            })
    tp, fp, fn = totals["tp"], totals["fp"], totals["fn"]
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    specificity = totals["tn_decoy"] / totals["decoy_entities"] if totals["decoy_entities"] else 0.0
    return {**totals, "precision": precision, "recall": recall, "f1": f1,
            "specificity": specificity}, report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", required=True, help="ShadowBench corpus.json")
    parser.add_argument("--replay", required=True, help="project shadowbench-replay binary")
    parser.add_argument("--rules", default="rules/agents.yaml", help="discovery rules YAML")
    parser.add_argument("--surfaces", default="endpoint,runtime")
    parser.add_argument("--modalities", default="home,snapshot,live")
    parser.add_argument("--work-dir", default="")
    parser.add_argument("--output", default="")
    args = parser.parse_args()

    corpus = json.loads(Path(args.corpus).read_text())["cases"]
    surfaces = {item.strip() for item in args.surfaces.split(",") if item.strip()}
    modalities = {item.strip() for item in args.modalities.split(",") if item.strip()}
    selected = [case for case in corpus
                if case["surface"] in surfaces and case["modality"] in modalities]
    replay = Path(args.replay).resolve()
    rules = Path(args.rules).resolve()
    temporary = None
    work_root = Path(args.work_dir)
    if not args.work_dir:
        temporary = tempfile.TemporaryDirectory(prefix="agenticguard-shadowbench-")
        work_root = Path(temporary.name)
    work_root.mkdir(parents=True, exist_ok=True)
    rows = [run_case(case, replay, rules, work_root) for case in selected]
    metrics, report = score(rows)
    print(json.dumps(metrics, indent=2, ensure_ascii=False))
    for item in report:
        print("CASE", item["id"], "label=" + item["label"])
        print("  expected", item["expected"])
        print("  matched ", item["matched"])
        print("  fp      ", item["fp"][:20])
        print("  emitted ", item["entities"][:20])
    if args.output:
        Path(args.output).write_text(json.dumps(rows, indent=2, ensure_ascii=False))
    if temporary:
        temporary.cleanup()
    return 0


if __name__ == "__main__":
    sys.exit(main())
