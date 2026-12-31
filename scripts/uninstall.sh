#!/usr/bin/env bash
set -euo pipefail

PREFIX="${HOME}/.local"
REMOVE_STATE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      PREFIX="$2"
      shift 2
      ;;
    --remove-state)
      REMOVE_STATE=1
      shift
      ;;
    --help|-h)
      echo "Usage: scripts/uninstall.sh [--prefix DIR] [--remove-state]"
      echo "Removes only verified agent-procs symlink and runtime copy (and optional state dir)."
      echo "Never touches unrelated files or configurations."
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

LINK="${PREFIX}/bin/agent-procs"
DEST_SHARE="${PREFIX}/share/agent-procs"

if [[ -L "${LINK}" ]]; then
  TARGET="$(readlink "${LINK}")"
  case "${TARGET}" in
    */agent-procs/bin/agent-procs)
      rm -f "${LINK}"
      echo "Removed symlink: ${LINK}"
      ;;
    *)
      echo "Refusing to remove symlink pointing to unrelated target: ${LINK} -> ${TARGET}" >&2
      exit 1
      ;;
  esac
elif [[ -e "${LINK}" ]]; then
  echo "Refusing to remove non-symlink at ${LINK}" >&2
  exit 1
else
  echo "Not installed at ${LINK}"
fi

if [[ -L "${DEST_SHARE}" ]]; then
  echo "Refusing to remove symlink runtime path: ${DEST_SHARE}" >&2
  exit 1
elif [[ -d "${DEST_SHARE}" ]]; then
  if [[ -f "${DEST_SHARE}/agent_procs/__init__.py" && -f "${DEST_SHARE}/bin/agent-procs" ]]; then
    rm -rf "${DEST_SHARE}"
    echo "Removed runtime copy: ${DEST_SHARE}"
  else
    echo "Refusing to remove unrelated directory at ${DEST_SHARE}" >&2
    exit 1
  fi
fi

if [[ "${REMOVE_STATE}" -eq 1 ]]; then
  STATE_DIR="${AGENT_PROCS_STATE_DIR:-${HOME}/.local/state/agent-procs}"
  if [[ -L "${STATE_DIR}" ]]; then
    echo "Refusing to remove symlink state path: ${STATE_DIR}" >&2
    exit 1
  elif [[ -d "${STATE_DIR}" ]]; then
    rm -rf "${STATE_DIR}"
    echo "Removed state directory: ${STATE_DIR}"
  fi
fi
