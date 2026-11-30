#!/usr/bin/env bash
#
# ci-failures.sh — collect all failures from a GitHub Actions run into one file.
#
# Usage:
#   scripts/ci-failures.sh [RUN_ID] [OUT_FILE]
#
#   RUN_ID    defaults to the most recent workflow run for this repo
#   OUT_FILE  defaults to ci-failures-<RUN_ID>.txt in the current directory
#
# For every non-successful job the file contains:
#   - job name, conclusion, URL, and the names of its failed steps
#   - the pytest "short test summary info" block (FAILED/ERROR lines + tally)
#   - all ##[error] annotations
#   - for non-pytest failures, the tail of the failed step log
#
# Requires: gh (authenticated), jq, perl.

set -euo pipefail

RUN_ID="${1:-}"
if [ -z "$RUN_ID" ]; then
  RUN_ID="$(gh run list --limit 1 --json databaseId --jq '.[0].databaseId')"
  echo "No run id given — using most recent run: $RUN_ID" >&2
fi

OUT="${2:-ci-failures-${RUN_ID}.txt}"
TMPDIR_LOCAL="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_LOCAL"' EXIT

# gh log lines look like:  <job>\t<step>\t2026-07-01T12:00:00.0000000Z <text>
strip_prefix() {
  perl -pe 's/^[^\t]*\t[^\t]*\t//; s/^\d{4}-\d{2}-\d{2}T[\d:.]+Z ?//'
}

{
  echo "# CI failures for run $RUN_ID"
  gh run view "$RUN_ID" \
    --json displayTitle,workflowName,headBranch,headSha,event,conclusion,url \
    --jq '"# \(.workflowName) — \(.displayTitle)\n# branch=\(.headBranch) sha=\(.headSha[0:10]) event=\(.event) conclusion=\(.conclusion // "in_progress")\n# \(.url)"'
  echo "# generated: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo
} > "$OUT"

# TSV of non-successful jobs: id, conclusion, url, name
gh run view "$RUN_ID" --json jobs --jq '
  .jobs[]
  | select(.conclusion != null and .conclusion != "success" and .conclusion != "skipped")
  | [.databaseId, .conclusion, (.url // ""), .name] | @tsv
' > "$TMPDIR_LOCAL/jobs.tsv"

if [ ! -s "$TMPDIR_LOCAL/jobs.tsv" ]; then
  echo "No failed jobs found in run $RUN_ID" | tee -a "$OUT"
  exit 0
fi

JOB_COUNT="$(wc -l < "$TMPDIR_LOCAL/jobs.tsv" | tr -d ' ')"
echo "# non-successful jobs: $JOB_COUNT" >> "$OUT"
echo >> "$OUT"

while IFS=$'\t' read -r JOB_ID CONCLUSION JOB_URL NAME; do
  echo "collecting: $NAME (job $JOB_ID, $CONCLUSION)" >&2

  {
    echo "======================================================================"
    echo "== JOB: $NAME"
    echo "== conclusion: $CONCLUSION"
    echo "== url: $JOB_URL"
    gh run view "$RUN_ID" --json jobs --jq "
      .jobs[] | select(.databaseId == $JOB_ID)
      | .steps[] | select(.conclusion == \"failure\")
      | \"== failed step: \(.name)\""
    echo
  } >> "$OUT"

  LOG_FILE="$TMPDIR_LOCAL/job-$JOB_ID.log"
  if ! gh run view --job "$JOB_ID" --log-failed 2>/dev/null | strip_prefix > "$LOG_FILE"; then
    echo "  (could not fetch failed-step logs for this job)" >> "$OUT"
    echo >> "$OUT"
    continue
  fi

  # pytest short test summary (includes every FAILED/ERROR line + final tally)
  if grep -qE '=+ short test summary info =+' "$LOG_FILE"; then
    echo "---- pytest short test summary ----" >> "$OUT"
    sed -n '/=* short test summary info =*/,$p' "$LOG_FILE" >> "$OUT"
    echo >> "$OUT"
  fi

  # any FAILED/ERROR summary lines that appear outside the summary block
  if grep -qE '^(FAILED|ERROR) ' "$LOG_FILE"; then
    echo "---- FAILED/ERROR lines ----" >> "$OUT"
    grep -E '^(FAILED|ERROR) ' "$LOG_FILE" | sort -u >> "$OUT"
    echo >> "$OUT"
  fi

  # workflow error annotations (exit codes, action-level errors)
  if grep -q '##\[error\]' "$LOG_FILE"; then
    echo "---- error annotations ----" >> "$OUT"
    grep '##\[error\]' "$LOG_FILE" >> "$OUT"
    echo >> "$OUT"
  fi

  # non-pytest failure (build, lint, install, shell): keep the log tail
  if ! grep -qE '=+ short test summary info =+|^(FAILED|ERROR) ' "$LOG_FILE"; then
    echo "---- failed step log (last 200 lines) ----" >> "$OUT"
    tail -n 200 "$LOG_FILE" >> "$OUT"
    echo >> "$OUT"
  fi
done < "$TMPDIR_LOCAL/jobs.tsv"

echo >&2
echo "Wrote $OUT" >&2
grep -c '^FAILED ' "$OUT" >/dev/null 2>&1 && \
  echo "Total unique FAILED lines: $(grep -E '^FAILED ' "$OUT" | sort -u | wc -l | tr -d ' ')" >&2 || true
