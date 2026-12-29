#!/usr/bin/env bash
set -euo pipefail

# Run from the Infosec Toolkit repository root after extracting the update ZIP.
if [[ ! -f "pyproject.toml" || ! -d "infosec_toolkit" || ! -d "samples" ]]; then
  echo "Error: run this script from the Infosec Toolkit repository root." >&2
  exit 1
fi

move_file_safely() {
  local source="$1"
  local destination="$2"
  [[ -f "$source" ]] || return 0
  mkdir -p "$(dirname "$destination")"
  if [[ -e "$destination" ]]; then
    if cmp -s -- "$source" "$destination"; then
      rm -- "$source"
    else
      echo "Conflict: both files exist and differ:" >&2
      echo "  old: $source" >&2
      echo "  new: $destination" >&2
      echo "Resolve this conflict manually; neither file was changed." >&2
      return 1
    fi
  else
    mv -- "$source" "$destination"
  fi
}

# Move the numbered forensic challenge files into their new categories.
for number in $(seq -w 1 10); do
  for source in samples/${number}_*; do
    [[ -f "$source" ]] || continue
    move_file_safely "$source" "samples/extraction/$(basename "$source")"
  done
done
for number in $(seq -w 11 20); do
  for source in samples/${number}_*; do
    [[ -f "$source" ]] || continue
    move_file_safely "$source" "samples/analysis/$(basename "$source")"
  done
done

# Move clean embedding carriers and payloads, preserving any nested paths.
for old_root in samples/carriers samples/payloads; do
  [[ -d "$old_root" ]] || continue
  if [[ "$old_root" == "samples/carriers" ]]; then
    new_root="samples/embedding/carriers"
  else
    new_root="samples/embedding/payloads"
  fi
  while IFS= read -r -d '' source; do
    relative="${source#"$old_root"/}"
    move_file_safely "$source" "$new_root/$relative"
  done < <(find "$old_root" -type f -print0)
  find "$old_root" -depth -type d -empty -delete
  [[ ! -d "$old_root" ]] || echo "Kept non-empty legacy folder: $old_root"
done

# Preserve any locally supplied clean reference samples by moving them under analysis/clean.
old_clean="samples/clean"
if [[ -d "$old_clean" ]]; then
  while IFS= read -r -d '' source; do
    relative="${source#"$old_clean"/}"
    move_file_safely "$source" "samples/analysis/clean/$relative"
  done < <(find "$old_clean" -type f -print0)
  find "$old_clean" -depth -type d -empty -delete
  [[ ! -d "$old_clean" ]] || echo "Kept non-empty legacy folder: $old_clean"
fi

# The current versions are now in docs/practice/. Remove only the obsolete copies in samples/.
for filename in SOLUTIONS.md ANSWER-KEY.txt; do
  if [[ -f "samples/$filename" && -f "docs/practice/$filename" ]]; then
    rm -- "samples/$filename"
  fi
done

# Remove an empty legacy clean folder left after migration.
rmdir samples/clean 2>/dev/null || true

echo "Sample layout migration complete."
echo "Extraction challenges: samples/extraction/"
echo "Embedding files:      samples/embedding/carriers/ and samples/embedding/payloads/"
echo "Analysis challenges:  samples/analysis/"
echo "Practice solutions:   docs/practice/SOLUTIONS.md"
echo "Spoiler answer key:   docs/practice/ANSWER-KEY.txt"
