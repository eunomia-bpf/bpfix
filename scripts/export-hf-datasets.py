#!/usr/bin/env python3
"""Export bpfix-bench and bpfix-empirical as Hugging Face dataset folders.

Each output folder holds one JSON Lines file under data/ and a README.md
dataset card, so it can be uploaded as is, for example with
`huggingface-cli upload <org>/bpfix-bench <out>/bpfix-bench --repo-type dataset`.
The GitHub tree stays the source of truth; this script only reads it.

Run scripts/restore-empirical-fixtures.sh first if the empirical export should
carry the replay verifier logs.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/eunomia-bpf/bpfix"

BENCH_FILES = {
    "buggy_source": "buggy.bpf.c",
    "fixed_source": "fixed.bpf.c",
    "verifier_log": "verifier.log",
    "diagnostic": "diagnostic.txt",
    "oracle": "test.py",
    "case_readme": "README.md",
}


def read_optional(path: pathlib.Path) -> str | None:
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def export_bench(root: pathlib.Path, split: str) -> list[dict]:
    bench = root / "bpfix-bench"
    manifest = json.loads((bench / "splits" / f"{split}.manifest.json").read_text(encoding="utf-8"))
    default_oracle = manifest.get("case_defaults", {}).get("oracle_kind", [])
    oracle_kinds = {case["case_id"]: case.get("oracle_kind", default_oracle) for case in manifest.get("cases", [])}
    rows = []
    for line in (bench / "splits" / f"{split}.txt").read_text(encoding="utf-8").splitlines():
        case_id = line.strip()
        if not case_id or case_id.startswith("#"):
            continue
        case_dir = bench / "cases" / case_id
        row = {"case_id": case_id, "split": split, "oracle_kind": oracle_kinds.get(case_id, default_oracle)}
        for field, name in BENCH_FILES.items():
            row[field] = read_optional(case_dir / name)
        if row["buggy_source"] is None:
            raise SystemExit(f"{case_id}: missing buggy.bpf.c")
        rows.append(row)
    return rows


def export_empirical(root: pathlib.Path) -> list[dict]:
    corpus = root / "bpfix-empirical"
    manifest = yaml.safe_load((corpus / "manifest.yaml").read_text(encoding="utf-8"))
    defaults = manifest.get("case_defaults", {})
    source_file = defaults.get("reproducer", {}).get("source_file", "prog.c")
    log_file = defaults.get("capture", {}).get("verifier_log", "replay-verifier.log")
    rows = []
    for entry in manifest["cases"]:
        case_dir = corpus / entry["path"]
        case = yaml.safe_load((case_dir / "case.yaml").read_text(encoding="utf-8"))
        source = case.get("source", {})
        capture = case.get("capture", {})
        label = case.get("label", {})
        rows.append(
            {
                "case_id": entry["case_id"],
                "source_kind": entry.get("source_kind"),
                "source_url": source.get("url"),
                "environment_id": manifest.get("environment_id"),
                "terminal_error": capture.get("terminal_error"),
                "rejected_insn_idx": capture.get("rejected_insn_idx"),
                "taxonomy_class": label.get("taxonomy_class"),
                "error_id": label.get("error_id"),
                "fix_type": label.get("fix_type"),
                "root_cause_description": label.get("root_cause_description"),
                "fix_direction": label.get("fix_direction"),
                "root_cause_insn_idx": label.get("root_cause_insn_idx"),
                "source": read_optional(case_dir / source_file),
                "verifier_log": read_optional(case_dir / log_file),
                "case_yaml": (case_dir / "case.yaml").read_text(encoding="utf-8"),
            }
        )
    return rows


def write_jsonl(path: pathlib.Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")


def card(name: str, pretty: str, data_file: str, rows: int, summary: str, fields: str) -> str:
    return f"""---
license: mit
pretty_name: {pretty}
tags:
- ebpf
- linux-kernel
- verifier
- program-repair
size_categories:
- n<1K
configs:
- config_name: default
  data_files:
  - split: train
    path: {data_file}
---

# {pretty}

{summary}

This copy is exported from [{REPO_URL}]({REPO_URL}) (`{name}/`), which stays the
source of truth; see `{name}/README.md` there for the full contract, the
replay tooling and how results are reported. Rows: {rows}.

## Fields

{fields}

## Loading

```python
from datasets import load_dataset

ds = load_dataset("<org>/{name}", split="train")
```
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out", type=pathlib.Path, help="output directory")
    parser.add_argument("--bench-split", default="main", help="bpfix-bench split name (default: main)")
    args = parser.parse_args()

    bench_rows = export_bench(REPO_ROOT, args.bench_split)
    bench_dir = args.out / "bpfix-bench"
    write_jsonl(bench_dir / "data" / f"{args.bench_split}.jsonl", bench_rows)
    (bench_dir / "README.md").write_text(
        card(
            "bpfix-bench",
            "BPFix-Bench",
            f"data/{args.bench_split}.jsonl",
            len(bench_rows),
            "Source-first eBPF verifier repair benchmark: each task is a BPF C program the "
            "kernel verifier rejects. A repair counts only when the candidate source compiles, "
            "loads through the verifier and passes the case oracle.",
            "- `case_id`, `split`, `oracle_kind`\n"
            "- `buggy_source`: the program given to the model (`buggy.bpf.c`)\n"
            "- `verifier_log`: the raw verifier log of the rejected load\n"
            "- `diagnostic`: BPFix output generated from that log\n"
            "- `fixed_source`: a checked-in reference repair\n"
            "- `oracle`: the case's `test.py`; running it needs the GitHub checkout and a kernel\n"
            "- `case_readme`: the case description",
        ),
        encoding="utf-8",
    )

    empirical_rows = export_empirical(REPO_ROOT)
    empirical_dir = args.out / "bpfix-empirical"
    write_jsonl(empirical_dir / "data" / "cases.jsonl", empirical_rows)
    (empirical_dir / "README.md").write_text(
        card(
            "bpfix-empirical",
            "BPFix empirical verifier-failure corpus",
            "data/cases.jsonl",
            len(empirical_rows),
            "Replayable eBPF verifier failures collected from Stack Overflow, GitHub issues, "
            "GitHub commits and kernel selftests, each with a labelled root cause.",
            "- `case_id`, `source_kind`, `source_url`, `environment_id`\n"
            "- `terminal_error`, `rejected_insn_idx`: what the verifier rejected and where\n"
            "- `taxonomy_class`, `error_id`, `fix_type`, `root_cause_description`, "
            "`fix_direction`, `root_cause_insn_idx`: the label\n"
            "- `source`: the reproducer program\n"
            "- `verifier_log`: the replay log (empty unless the fixtures were restored before export)\n"
            "- `case_yaml`: the full case record",
        ),
        encoding="utf-8",
    )

    missing_logs = sum(1 for row in empirical_rows if row["verifier_log"] is None)
    print(f"bpfix-bench: {len(bench_rows)} rows -> {bench_dir}")
    print(f"bpfix-empirical: {len(empirical_rows)} rows -> {empirical_dir}")
    if missing_logs:
        print(
            f"note: {missing_logs} empirical cases have no replay log; "
            "run scripts/restore-empirical-fixtures.sh first to include them",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
