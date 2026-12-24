#!/usr/bin/env bash
set -uo pipefail

report_dir="$(mktemp -d)"
final_report="${GITLEAKS_REPORT_PATH:-gitleaks-report.json}"
trap 'rm -rf "$report_dir"' EXIT

targets=(".")
while IFS= read -r module_path; do
  if [[ "$module_path" == ".helm" || "$module_path" == */.helm ]]; then
    echo "Skipping $module_path"
  elif [[ -n "$module_path" ]]; then
    targets+=("$module_path")
  fi
done < <(git submodule foreach --quiet --recursive 'echo "$displaypath"')

failed_targets=()
idx=0

for target in "${targets[@]}"; do
  idx=$((idx + 1))
  out_file="${report_dir}/report_${idx}.json"
  echo ""
  echo "GITLEAKS ANALYSIS FOR: $target"

  if (
    cd "$target" && gitleaks detect \
      --source . \
      --report-format json \
      --report-path "$out_file" \
      --redact \
      --exit-code 0
  ); then
    echo "OK: $target"
  else
    rc=$?
    echo "SCAN ERROR (exit $rc): $target"
    failed_targets+=("$target")
  fi

  printf '%s\n' "$target" > "${report_dir}/target_${idx}.txt"
done

python3 - "$report_dir" "$final_report" <<'PY'
import json
import os
import posixpath
import sys

report_dir, final_report = sys.argv[1], sys.argv[2]
merged = []

target_files = sorted(
    (
        int(name.removeprefix("target_").removesuffix(".txt")),
        os.path.join(report_dir, name),
    )
    for name in os.listdir(report_dir)
    if name.startswith("target_") and name.endswith(".txt")
)

for idx, target_file in target_files:
    out_file = os.path.join(report_dir, f"report_{idx}.json")
    if not os.path.exists(out_file) or os.path.getsize(out_file) == 0:
        continue

    with open(target_file, encoding="utf-8") as tf:
        prefix = tf.read().strip()

    with open(out_file, encoding="utf-8") as rf:
        items = json.load(rf) or []

    for item in items:
        if isinstance(item, dict) and isinstance(item.get("File"), str):
            if prefix in ("", ".", "./"):
                item["File"] = posixpath.normpath(item["File"])
            else:
                item["File"] = posixpath.normpath(posixpath.join(prefix, item["File"]))
        merged.append(item)

with open(final_report, "w", encoding="utf-8") as out:
    json.dump(merged, out, ensure_ascii=False, indent=2)
PY

if (( ${#failed_targets[@]} > 0 )); then
  echo "Warning: targets with scanner errors: ${failed_targets[*]}"
fi
