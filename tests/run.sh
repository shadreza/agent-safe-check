#!/bin/sh
# Run all tests in parallel, on half of the processors and at least four.
# Exit status is not 0 if one test fails.
cd "$(dirname "$0")/.." || exit 2
JOBS=$(( $(getconf _NPROCESSORS_ONLN) / 2 )); [ "$JOBS" -ge 4 ] || JOBS=4
for f in tests/test_*.py; do
  m=$(basename "$f" .py)
  awk -v m="$m" '/^class /{split($2,a,/[(:]/); c=a[1]} /^    def test_/{split($2,a,"("); print m "." c "." a[1]}' "$f"
done | xargs -P "$JOBS" -I{} sh -c 'out=$(PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.{} 2>&1) && echo "PASS {}" || { echo "FAIL {}"; echo "$out" | tail -8; exit 1; }'
