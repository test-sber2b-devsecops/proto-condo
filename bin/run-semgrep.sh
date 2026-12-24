#!/usr/bin/env bash
set -uo pipefail

export SEMGREP_RULES="p/default p/expressjs p/react p/nextjs p/sql-injection p/jwt p/cwe-top-25 p/owasp-top-ten p/r2c-security-audit p/command-injection p/insecure-transport p/secrets p/xss p/gitleaks p/security-code-scan"

scan_all=false
specified_directory=""
report_dir="$(mktemp -d)"
final_report="${SEMGREP_REPORT_PATH:-semgrep-report.json}"
trap 'rm -rf "$report_dir"' EXIT

while getopts "ad:" flag; do
  case "${flag}" in
    a) scan_all=true ;;
    d) specified_directory="${OPTARG}" ;;
  esac
done

targets=()
if [[ -n "$specified_directory" ]]; then
  targets+=("$specified_directory")
elif [[ "$scan_all" == false ]]; then
  targets+=(".")
else
  targets+=(".")
  while IFS= read -r module_path; do
    if [[ "$module_path" == ".helm" || "$module_path" == */.helm ]]; then
      echo "Skipping $module_path"
    elif [[ -n "$module_path" ]]; then
      targets+=("$module_path")
    fi
  done < <(git submodule foreach --quiet --recursive 'echo "$displaypath"')
fi

failed_targets=()
idx=0

for target in "${targets[@]}"; do
  idx=$((idx + 1))
  out_file="${report_dir}/report_${idx}.json"
  echo ""
  echo "SEMGREP ANALYSIS FOR: $target"

  if (cd "$target" && semgrep scan . --json --output "$out_file"); then
    echo "OK: $target"
  else
    rc=$?
    echo "SCAN ERROR (exit $rc): $target"
    failed_targets+=("$target")
  fi

  # Сохраняем префикс пути для склейки отчёта
  printf '%s\n' "$target" > "${report_dir}/target_${idx}.txt"
done

python3 - "$report_dir" "$final_report" <<'PY'
import json
import os
import posixpath
import sys

report_dir, final_report = sys.argv[1], sys.argv[2]
merged = {
    "version": None,
    "results": [],
    "errors": [],
    "paths": {"scanned": []},
    "interfile_languages_used": [],
}

target_files = sorted(
    (
        int(name.removeprefix("target_").removesuffix(".txt")),
        os.path.join(report_dir, name),
    )
    for name in os.listdir(report_dir)
    if name.startswith("target_") and name.endswith(".txt")
)

def normalize_path(prefix: str, path: str) -> str:
    if prefix in ("", ".", "./"):
        return posixpath.normpath(path)
    return posixpath.normpath(posixpath.join(prefix, path))

for idx, target_file in target_files:
    out_file = os.path.join(report_dir, f"report_{idx}.json")
    if not os.path.exists(out_file) or os.path.getsize(out_file) == 0:
        continue

    with open(target_file, encoding="utf-8") as tf:
        prefix = tf.read().strip()

    with open(out_file, encoding="utf-8") as rf:
        data = json.load(rf)

    if merged["version"] is None and data.get("version"):
        merged["version"] = data["version"]

    for item in data.get("results", []):
        if "path" in item:
            item["path"] = normalize_path(prefix, item["path"])
        merged["results"].append(item)

    for err in data.get("errors", []):
        if isinstance(err, dict) and isinstance(err.get("path"), str):
            err["path"] = normalize_path(prefix, err["path"])
        merged["errors"].append(err)

    scanned = data.get("paths", {}).get("scanned", [])
    merged["paths"]["scanned"].extend(normalize_path(prefix, p) for p in scanned)

    for lang in data.get("interfile_languages_used", []):
        if lang not in merged["interfile_languages_used"]:
            merged["interfile_languages_used"].append(lang)

with open(final_report, "w", encoding="utf-8") as out:
    json.dump(merged, out, ensure_ascii=False, indent=2)
PY

if (( ${#failed_targets[@]} > 0 )); then
  echo "Warning: targets with scanner errors: ${failed_targets[*]}"
fi
