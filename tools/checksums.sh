#!/bin/sh
# Write SHA256SUMS again after you changed the tool. First read your change: git diff
cd "$(dirname "$0")/.." || exit 2
python3 -I -S -B -c 'import sys
sys.path.insert(0, ".")
from checker import integrity
integrity.LIST.write_text(integrity.make_list())'
sha256sum -c SHA256SUMS --quiet 2>/dev/null || shasum -a 256 -c SHA256SUMS >/dev/null && echo "SHA256SUMS is correct"
