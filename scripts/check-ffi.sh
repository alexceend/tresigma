#!/usr/bin/env bash
# Static check of every Rust `extern "C"` declaration against the C prototypes (integer widths on ARM32 and LP64). See scripts/check_ffi.py.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -I scripts/check_ffi.py --selftest   # the checker must still catch the historical i64-vs-long bug
python3 -I scripts/check_ffi.py "$@"
