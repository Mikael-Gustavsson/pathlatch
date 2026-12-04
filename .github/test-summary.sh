#!/usr/bin/env bash
# Writes a Markdown summary of a `go test -json` run, with coverage, for the
# GitHub Actions job summary. Coverage is per package, by all tests (run
# the tests with -coverpkg=./...): sftpfront, for example, is mostly
# exercised by the end-to-end tests in sshd.
#
# Usage: test-summary.sh TEST_JSON [COVERAGE_PROFILE] >> "$GITHUB_STEP_SUMMARY"
set -euo pipefail

json=$1
cover=${2:-}

module=$(go list -m)

# Coverage per package directory from the profile: a block counts as
# covered if any test binary ran it.
coverage_json='{}'
total=''
if [ -n "$cover" ] && [ -s "$cover" ]; then
  coverage_json=$(tail -n +2 "$cover" | awk -v mod="$module/" '
    { key = $1; stmts[key] = $2; if ($3 > 0) hit[key] = 1
      f = substr($1, 1, index($1, ":") - 1); sub("/[^/]*$", "", f); sub("^" mod, "", f); pkg[key] = f }
    END {
      for (k in stmts) { all[pkg[k]] += stmts[k]; t += stmts[k]; if (k in hit) { cov[pkg[k]] += stmts[k]; c += stmts[k] } }
      printf "{"; sep = ""
      for (p in all) { printf "%s\"%s\":\"%.1f %%\"", sep, p, 100 * cov[p] / all[p]; sep = "," }
      printf ",\"total\":\"%.1f %%\"}", 100 * c / t
    }')
  total=$(jq -r .total <<<"$coverage_json")
fi

echo "## Tests"
echo

# Top-level tests (subtests are counted separately).
jq -rs '
  [ .[] | select(.Test != null and (.Action == "pass" or .Action == "fail" or .Action == "skip")) ] as $t
  | ($t | map(select(.Test | contains("/") | not))) as $top
  | ($t | map(select(.Test | contains("/")))) as $sub
  | "**\($top | map(select(.Action == "pass")) | length) passed, \($top | map(select(.Action == "fail")) | length) failed, \($top | map(select(.Action == "skip")) | length) skipped** (tests), and \($sub | length) subtests.\n"
' "$json"

echo "| Package | Result | Tests | Passed | Failed | Skipped | Coverage | Time |"
echo "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |"
jq -rs --arg mod "$module/" --argjson cov "$coverage_json" '
  def icon(n): if . == "fail" then "❌ fail" elif n == 0 then "➖ no tests" else "✅ pass" end;
  (map(select(.Test == null and (.Action == "pass" or .Action == "fail" or .Action == "skip")))
    | map({key: .Package, value: {action: .Action, elapsed: .Elapsed}}) | from_entries) as $pkg
  | (map(select(.Test != null and (.Test | contains("/") | not) and (.Action == "pass" or .Action == "fail" or .Action == "skip")))
    | group_by(.Package) | map({key: .[0].Package, value: {
        n: length,
        pass: map(select(.Action == "pass")) | length,
        fail: map(select(.Action == "fail")) | length,
        skip: map(select(.Action == "skip")) | length}}) | from_entries) as $cnt
  | $pkg | keys[] as $p
  | ($p | ltrimstr($mod)) as $d
  | "| `\($d)` | \($pkg[$p].action | icon($cnt[$p].n // 0)) | \($cnt[$p].n // 0) | \($cnt[$p].pass // 0) | \($cnt[$p].fail // 0) | \($cnt[$p].skip // 0) | \($cov[$d] // "–") | \($pkg[$p].elapsed // 0) s |"
' "$json"
echo

if [ -n "$total" ]; then
  echo "**Statement coverage, all tests:** $total"
  echo
fi

failed=$(jq -rs '[ .[] | select(.Action == "fail" and .Test != null) | "- `\(.Package | split("/") | last)` `\(.Test)`" ] | unique | .[]' "$json")
if [ -n "$failed" ]; then
  echo "### Failed"
  echo
  echo "$failed"
  echo
fi

skipped=$(jq -rs '[ .[] | select(.Action == "skip" and .Test != null) | "- `\(.Package | split("/") | last)` `\(.Test)`" ] | unique | .[]' "$json")
if [ -n "$skipped" ]; then
  echo "### Skipped"
  echo
  echo "$skipped"
  echo
fi

echo "<details><summary>Slowest tests</summary>"
echo
echo "| Test | Package | Time |"
echo "| --- | --- | ---: |"
jq -rs '
  map(select(.Test != null and (.Test | contains("/") | not) and (.Action == "pass" or .Action == "fail")))
  | sort_by(-.Elapsed) | .[:10][]
  | "| `\(.Test)` | `\(.Package | split("/") | last)` | \(.Elapsed) s |"
' "$json"
echo
echo "</details>"
