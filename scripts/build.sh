#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUL_BIN="${RUL_BIN:-$(command -v rul || echo "${HOME}/.cargo/bin/rul")}"

if [[ ! -x "${RUL_BIN}" ]]; then
  echo "error: rul binary not found (set RUL_BIN or add rul to PATH)" >&2
  exit 1
fi

if [[ -z "${RUL_STDLIB_DIR:-}" ]]; then
  for cand in \
    "${REPO_ROOT}/../rul/stdlib" \
    "${REPO_ROOT}/../test/rul/stdlib" \
    "${HOME}/Project/rul/stdlib"; do
    if [[ -d "${cand}" && -f "${cand}/json_tape.rls" ]]; then
      RUL_STDLIB_DIR="${cand}"
      break
    fi
  done
fi

if [[ -z "${RUL_STDLIB_DIR:-}" || ! -d "${RUL_STDLIB_DIR}" ]]; then
  echo "error: RUL_STDLIB_DIR not found (set RUL_STDLIB_DIR to Rul stdlib directory)" >&2
  exit 1
fi

OUT_DIR="${ZCA_RL_OUT:-${XDG_CACHE_HOME:-${HOME}/.cache}/zca-rl}"
M1_DIR="${ZCA_RL_M1_DIR:-${REPO_ROOT}/src}"
M2_DIR="${ZCA_RL_M2_DIR:-${REPO_ROOT}/src}"
M3_DIR="${ZCA_RL_M3_DIR:-${REPO_ROOT}/src}"
BIN_DIR="${ZCA_RL_BIN_DIR:-${REPO_ROOT}/bin}"

CHECK_ONLY=0
if [[ "${1:-}" == "--check-only" ]]; then
  CHECK_ONLY=1
fi

STDLIB_MODS=(
  "${RUL_STDLIB_DIR}/io.rls"
  "${RUL_STDLIB_DIR}/hex.rls"
  "${RUL_STDLIB_DIR}/base64.rls"
  "${RUL_STDLIB_DIR}/json_tape.rls"
  "${RUL_STDLIB_DIR}/tls.rls"
  "${RUL_STDLIB_DIR}/http_client.rls"
  "${RUL_STDLIB_DIR}/ws_frame.rls"
)

APP_MODS=(
  "${M1_DIR}/zca_crypto.rls"
  "${M1_DIR}/zca_context.rls"
  "${M1_DIR}/zca_http.rls"
  "${M2_DIR}/zca_auth.rls"
  "${M2_DIR}/zca_ws.rls"
  "${M3_DIR}/zca_apis.rls"
  "${BIN_DIR}/zca_worker.rls"
)

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  checked=0
  for mod in "${APP_MODS[@]}"; do
    if [[ -f "${mod}" ]]; then
      "${RUL_BIN}" check --module "${mod}"
      checked=$((checked + 1))
    fi
  done
  if [[ "${checked}" -eq 0 ]]; then
    echo "error: no .rls modules found to check" >&2
    exit 1
  fi
  echo "[zca-rl] checked ${checked} module(s) OK"
  exit 0
fi

for mod in "${STDLIB_MODS[@]}" "${APP_MODS[@]}"; do
  if [[ ! -f "${mod}" ]]; then
    echo "error: missing required module: ${mod}" >&2
    exit 1
  fi
done

echo "[zca-rl] Checking all modules..."
for mod in "${APP_MODS[@]}"; do
  "${RUL_BIN}" check --module "${mod}"
done

mkdir -p "${OUT_DIR}"
LINKED_RL="${OUT_DIR}/zca-worker.rl"
OUT_BIN="${OUT_DIR}/zca-worker"

echo "[zca-rl] Linking modules -> ${LINKED_RL}..."
"${RUL_BIN}" link -O \
  "${STDLIB_MODS[@]}" \
  "${APP_MODS[@]}" \
  --entry zca_worker::main \
  -o "${LINKED_RL}"

echo "[zca-rl] Building native binary -> ${OUT_BIN}..."
"${RUL_BIN}" build -O -o "${OUT_BIN}" "${LINKED_RL}"
chmod +x "${OUT_BIN}"

echo "[zca-rl] Built ${OUT_BIN} ($(wc -c < "${OUT_BIN}") bytes)"
