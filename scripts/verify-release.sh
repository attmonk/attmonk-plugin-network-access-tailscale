#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
python3 - "$@" <<'PY'
import json,re,sys
version=json.load(open('manifest.json'))['version']
if not re.fullmatch(r'\d+\.\d+\.\d+',version): raise SystemExit('manifest version must be MAJOR.MINOR.PATCH')
if len(sys.argv)>1 and sys.argv[1] and sys.argv[1]!=version: raise SystemExit('manifest version does not match requested release')
PY
if [[ "${2:-}" == --version-only ]]; then exit 0; fi
make check
