#!/usr/bin/env bash
set -euo pipefail

PREFIX="${HOME}/.local"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      PREFIX="$2"
      shift 2
      ;;
    --help|-h)
      echo "Usage: scripts/install.sh [--prefix DIR]"
      echo "Copies the distributable runtime into <prefix>/share/agent-procs and symlinks"
      echo "<prefix>/bin/agent-procs without modifying shell configs, LaunchAgents, or unrelated files."
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${PREFIX}/bin"
SHARE_DIR="${PREFIX}/share"
DEST_SHARE="${SHARE_DIR}/agent-procs"
DEST_BIN="${BIN_DIR}/agent-procs"
EXPECTED_LINK="${DEST_SHARE}/bin/agent-procs"

# Fail closed if an unrelated binary/file or foreign symlink already occupies <prefix>/bin/agent-procs.
if [[ -e "${DEST_BIN}" || -L "${DEST_BIN}" ]]; then
  if [[ -L "${DEST_BIN}" ]]; then
    CUR_TARGET="$(readlink "${DEST_BIN}")"
    case "${CUR_TARGET}" in
      */agent-procs/bin/agent-procs) ;;
      *)
        echo "Refusing to overwrite unrelated symlink at ${DEST_BIN} -> ${CUR_TARGET}" >&2
        exit 1
        ;;
    esac
  else
    echo "Refusing to overwrite existing non-symlink file at ${DEST_BIN}" >&2
    exit 1
  fi
fi

# Fail closed if <prefix>/share/agent-procs exists and is unrelated or a symlink.
if [[ -L "${DEST_SHARE}" ]]; then
  echo "Refusing symlink destination directory: ${DEST_SHARE}" >&2
  exit 1
elif [[ -d "${DEST_SHARE}" && ! -f "${DEST_SHARE}/agent_procs/__init__.py" ]]; then
  echo "Refusing to overwrite unrelated directory at ${DEST_SHARE}" >&2
  exit 1
fi

mkdir -p "${BIN_DIR}" "${SHARE_DIR}"

# Install/upgrade strictly via a sibling staging copy (keeps dev checkout separate from runtime).
if [[ "${SRC_DIR}" != "${DEST_SHARE}" ]]; then
  STAGE="${SHARE_DIR}/.agent-procs.stage.$$"
  trap 'rm -rf "${STAGE}"' EXIT
  mkdir -p "${STAGE}"
  cp -a "${SRC_DIR}/bin" "${SRC_DIR}/agent_procs" "${SRC_DIR}/adapters" "${SRC_DIR}/docs" "${STAGE}/"
  cp -a "${SRC_DIR}/README.md" "${SRC_DIR}/CHANGELOG.md" "${SRC_DIR}/LICENSE" "${STAGE}/"
  # Remove any copied __pycache__ / *.pyc files.
  find "${STAGE}" \( -name '__pycache__' -o -name '*.pyc' -o -name '.DS_Store' \) -exec rm -rf {} +
  chmod +x "${STAGE}/bin/agent-procs"
  if [[ -d "${DEST_SHARE}" ]]; then
    OLD="${SHARE_DIR}/.agent-procs.old.$$"
    mv "${DEST_SHARE}" "${OLD}"
    if mv "${STAGE}" "${DEST_SHARE}"; then
      rm -rf "${OLD}"
    else
      mv "${OLD}" "${DEST_SHARE}"
      echo "Failed to swap installed runtime into place; restored previous install." >&2
      exit 1
    fi
  else
    mv "${STAGE}" "${DEST_SHARE}"
  fi
  trap - EXIT
else
  chmod +x "${DEST_SHARE}/bin/agent-procs"
fi

ln -sf "${EXPECTED_LINK}" "${DEST_BIN}"
echo "Installed runtime : ${DEST_SHARE}"
echo "Installed CLI link: ${DEST_BIN} -> ${EXPECTED_LINK}"
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) echo "Note: ${BIN_DIR} is not currently on PATH. Add it in your shell or set AGENT_PROCS_BIN=${DEST_BIN}." ;;
esac
