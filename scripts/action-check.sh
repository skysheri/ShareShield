#!/usr/bin/env bash
set -euo pipefail
# Paths are supplied as data, never interpolated into shell code.
fail() { printf '%s\n' 'Invalid workspace input or scan error.' >&2; exit 2; }
workspace="$(realpath -e -- "${GITHUB_WORKSPACE:?}")" || fail
inside() {
  local value="$1" resolved
  [[ -n "$value" && "$value" != /* ]] || fail
  resolved="$(realpath -e -- "$workspace/$value" 2>/dev/null)" || fail
  [[ "$resolved" == "$workspace" || "$resolved" == "$workspace/"* ]] || fail
  printf '%s' "$resolved"
}
root="$(inside "${INPUT_ROOT:?}")" || fail
cd "${GITHUB_ACTION_PATH:?}"
status=0
# Do not load Python modules from the checked-out project or inherited PYTHONPATH.
python3 -E -s -m shareshield scan "$root" >/dev/null 2>&1 || status=$?
case "$status" in
  0) printf '%s\n' 'No potential findings or exclusions reported by scanner.' ;;
  1) printf '%s\n' 'Potential findings or exclusions require local review.' >&2 ;;
  *) fail ;;
esac
exit "$status"
