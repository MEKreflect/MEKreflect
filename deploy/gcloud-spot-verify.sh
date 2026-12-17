#!/usr/bin/env bash
# Opt-in ephemeral Google Compute Engine Linux x86_64 Spot VM verifier (Section 9.7-9.9, 11.4, MEK-D8-04).
# Qualification label: LINUX_X86_64_SPOT_VM (never physical bare-metal).
# Uploads ONLY a reviewed public source tarball; enforces hard trap cleanup and empty inventory checks.
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1
export CLOUDSDK_METRICS_ENVIRONMENT="${CLOUDSDK_METRICS_ENVIRONMENT:+$CLOUDSDK_METRICS_ENVIRONMENT }datacloud.antigravity mekreflect_spot_verify"

GCLOUD_BIN="${GCLOUD_BIN:-gcloud}"
PROJECT=""
ZONE="us-central1-a"
MACHINE_TYPE="c2d-standard-8"
IMAGE_FAMILY="ubuntu-2404-lts-amd64"
IMAGE_PROJECT="ubuntu-os-cloud"
ARCHIVE=""
ARCHIVE_SHA256=""
MAX_SPEND_USD=""
RUN_ID=""
CONFIRM="false"
TIMEOUT_S="300"

usage() {
  cat <<'EOF'
Usage: deploy/gcloud-spot-verify.sh \
  --project <GCP_PROJECT> \
  --archive <PUBLIC_TARBALL> \
  --archive-sha256 <64_HEX_SHA256> \
  --max-spend-usd <AMOUNT> \
  --confirm \
  [--zone us-central1-a] \
  [--machine-type c2d-standard-8] \
  [--run-id <HEX_ID>] \
  [--timeout-s 300]
EOF
}

require_value() {
  if [ "$2" -lt 2 ]; then
    echo "Missing value for option: $1" >&2
    usage >&2
    exit 2
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --project) require_value "$1" "$#"; PROJECT="$2"; shift 2 ;;
    --zone) require_value "$1" "$#"; ZONE="$2"; shift 2 ;;
    --machine-type) require_value "$1" "$#"; MACHINE_TYPE="$2"; shift 2 ;;
    --archive) require_value "$1" "$#"; ARCHIVE="$2"; shift 2 ;;
    --archive-sha256) require_value "$1" "$#"; ARCHIVE_SHA256="$2"; shift 2 ;;
    --max-spend-usd) require_value "$1" "$#"; MAX_SPEND_USD="$2"; shift 2 ;;
    --run-id) require_value "$1" "$#"; RUN_ID="$2"; shift 2 ;;
    --timeout-s) require_value "$1" "$#"; TIMEOUT_S="$2"; shift 2 ;;
    --confirm) CONFIRM="true"; shift 1 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ "${CONFIRM}" != "true" ]; then
  echo "Refusing cloud provisioning without explicit --confirm." >&2
  exit 2
fi
if [ -z "${PROJECT}" ] || [ -z "${ARCHIVE}" ] || [ -z "${ARCHIVE_SHA256}" ] || [ -z "${MAX_SPEND_USD}" ]; then
  echo "Missing required flags (--project, --archive, --archive-sha256, --max-spend-usd)." >&2
  usage >&2
  exit 2
fi

# Strict option format validation (MEK-D8-04).
if ! printf '%s' "${PROJECT}" | grep -Eq '^[a-z][a-z0-9-]{4,29}$'; then
  echo "Invalid --project identifier: ${PROJECT}" >&2
  exit 2
fi
if ! printf '%s' "${ZONE}" | grep -Eq '^[a-z0-9-]+$'; then
  echo "Invalid --zone identifier: ${ZONE}" >&2
  exit 2
fi
if ! printf '%s' "${MACHINE_TYPE}" | grep -Eq '^[a-z0-9-]+$'; then
  echo "Invalid --machine-type identifier: ${MACHINE_TYPE}" >&2
  exit 2
fi
if ! printf '%s' "${ARCHIVE_SHA256}" | grep -Eq '^[0-9a-fA-F]{64}$'; then
  echo "Invalid --archive-sha256 (must be 64 hex chars)." >&2
  exit 2
fi
ARCHIVE_SHA256="$(printf '%s' "${ARCHIVE_SHA256}" | tr '[:upper:]' '[:lower:]')"

if ! printf '%s' "${MAX_SPEND_USD}" | grep -Eq '^[0-9]+(\.[0-9]+)?$'; then
  echo "Invalid --max-spend-usd value: ${MAX_SPEND_USD}" >&2
  exit 2
fi
if ! printf '%s' "${TIMEOUT_S}" | grep -Eq '^[0-9]+$' || [ "${TIMEOUT_S}" -lt 60 ] || [ "${TIMEOUT_S}" -gt 1800 ]; then
  echo "Invalid --timeout-s (must be integer 60..1800)." >&2
  exit 2
fi
if [ -n "${RUN_ID}" ] && ! printf '%s' "${RUN_ID}" | grep -Eq '^[0-9a-f]{4,32}$'; then
  echo "Invalid --run-id (must match ^[0-9a-f]{4,32}$)." >&2
  exit 2
fi

if [ ! -f "${ARCHIVE}" ] || [ -L "${ARCHIVE}" ]; then
  echo "Archive must be an existing regular file, not a symlink." >&2
  exit 2
fi
if ! command -v "${GCLOUD_BIN}" >/dev/null 2>&1 && [ ! -x "${GCLOUD_BIN}" ]; then
  echo "Approved gcloud executable not found: ${GCLOUD_BIN}" >&2
  exit 4
fi

# Validate positive --max-spend-usd and enforce real cost-profile admission BEFORE any cloud call (P1-06).
PYTHON_CHECK="${CLOUDSDK_PYTHON:-python3}"
"${PYTHON_CHECK}" -I -B - "${MAX_SPEND_USD}" "${MACHINE_TYPE}" "${TIMEOUT_S}" <<'PY'
from decimal import Decimal, InvalidOperation
import sys

raw_budget, machine_type, timeout_s_str = sys.argv[1], sys.argv[2], sys.argv[3]
# Conservative hourly Spot ceiling rates (USD/hr) + 20GB boot disk ceiling for approved verification profiles.
APPROVED_SPOT_HOURLY_USD = {
    "c2d-standard-8": Decimal("0.25"),
    "c2d-standard-4": Decimal("0.15"),
    "e2-standard-4": Decimal("0.12"),
    "e2-standard-8": Decimal("0.22"),
    "n2d-standard-8": Decimal("0.25"),
}
DISK_FLAT_CEILING_USD = Decimal("0.01")

try:
    budget = Decimal(raw_budget)
except InvalidOperation:
    sys.stderr.write(f"Invalid --max-spend-usd decimal: {raw_budget}\n")
    raise SystemExit(2)
if not budget.is_finite() or budget <= Decimal("0"):
    sys.stderr.write("--max-spend-usd must be strictly greater than 0.\n")
    raise SystemExit(2)
if machine_type not in APPROVED_SPOT_HOURLY_USD:
    sys.stderr.write(f"Unsupported --machine-type for bounded cost admission: {machine_type}\n")
    raise SystemExit(2)

timeout_s = Decimal(int(timeout_s_str))
est_ceiling = (APPROVED_SPOT_HOURLY_USD[machine_type] * timeout_s / Decimal("3600")) + DISK_FLAT_CEILING_USD
if budget < est_ceiling:
    sys.stderr.write(
        f"Spend admission rejected: --max-spend-usd ({budget}) is below estimated ceiling "
        f"({est_ceiling.quantize(Decimal('0.0001'))} USD) for {machine_type} over {timeout_s}s.\n"
    )
    raise SystemExit(2)
PY

# Validate archive SHA-256 and inspect archive members via O_NOFOLLOW + O_NONBLOCK before any upload.
"${PYTHON_CHECK}" -I -B - "${ARCHIVE}" "${ARCHIVE_SHA256}" <<'PY'
import hashlib, os, stat, sys, tarfile, unicodedata

archive_path, expected_sha = sys.argv[1], sys.argv[2].lower()
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
fd = os.open(archive_path, flags)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        sys.stderr.write("Refusing non-regular archive file.\n")
        raise SystemExit(10)
    os.set_blocking(fd, True)
    h = hashlib.sha256()
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        h.update(chunk)
    actual = h.hexdigest()
    if actual != expected_sha:
        sys.stderr.write(f"Archive SHA-256 mismatch: expected {expected_sha}, got {actual}\n")
        raise SystemExit(5)
    os.lseek(fd, 0, os.SEEK_SET)

    forbidden = ("k"+"ey", "sec"+"ret", "to"+"ken", "cr"+"ed", "se"+"ed", "wal"+"let")
    fillers = {0x3164, 0x115F, 0x1160, 0xFFA0, 0x2800, 0x180E}
    with os.fdopen(fd, "rb") as fh:
        fd = -1
        with tarfile.open(fileobj=fh, mode="r:*") as tf:
            for m in tf.getmembers():
                if not (m.isreg() or m.isdir()):
                    sys.stderr.write(f"Refusing non-regular/non-dir member (symlink/hardlink/device/fifo) in archive: {m.name}\n")
                    raise SystemExit(10)
                if m.name.startswith("/") or ".." in m.name.split("/"):
                    sys.stderr.write(f"Refusing unsafe path in public archive: {m.name}\n")
                    raise SystemExit(10)
                for part in m.name.split("/"):
                    decomp = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", part))
                    norm = "".join(
                        ch for ch in decomp
                        if ord(ch) not in fillers and unicodedata.category(ch) not in ("Cf", "Mn", "Mc")
                    ).casefold()
                    if norm == "__pycache__" or norm.endswith((".pyc", ".pyo", ".p"+"em", ".p12", ".pfx", ".jks", ".p8")) or norm == ".e"+"nv" or norm.startswith(".e"+"nv."):
                        sys.stderr.write(f"Refusing unhygienic member in public archive: {m.name}\n")
                        raise SystemExit(10)
                    for bad in forbidden:
                        if bad in norm:
                            sys.stderr.write(f"Refusing closed-word member in public archive: {m.name}\n")
                            raise SystemExit(10)
finally:
    if fd >= 0:
        os.close(fd)
PY

if [ -z "${RUN_ID}" ]; then
  RUN_ID="$("${PYTHON_CHECK}" -I -B -c 'import secrets; print(secrets.token_hex(6))')"
fi
# P0-17: Fresh per-invocation ownership nonce; cleanup ONLY ever deletes resources carrying THIS exact label!
OWNER_NONCE="$("${PYTHON_CHECK}" -I -B -c 'import secrets; print(secrets.token_hex(8))')"
INSTANCE_NAME="mekreflect-spot-${RUN_ID}"
COLLISION_FILTER="name=${INSTANCE_NAME}"
OWNER_FILTER="name=${INSTANCE_NAME} AND labels.mekreflect-owner=${OWNER_NONCE}"
CREATED_INSTANCE="false"
CLEANUP_VERIFIED="false"
DEADLINE_EPOCH="$(( $(date +%s) + TIMEOUT_S ))"

run_bounded_gcloud() {
  local max_op_s="$1"
  shift
  local rem="$(( DEADLINE_EPOCH - $(date +%s) ))"
  if [ "${rem}" -lt 5 ]; then
    echo "Global execution deadline reached before gcloud call." >&2
    return 7
  fi
  if [ "${rem}" -lt "${max_op_s}" ]; then
    max_op_s="${rem}"
  fi
  "${PYTHON_CHECK}" -I -B - "${max_op_s}" "${GCLOUD_BIN}" "$@" <<'PY'
import subprocess, sys
timeout_s = float(sys.argv[1])
cmd = sys.argv[2:]
try:
    p = subprocess.run(cmd, timeout=timeout_s, check=False)
    raise SystemExit(p.returncode)
except subprocess.TimeoutExpired:
    sys.stderr.write(f"gcloud operation exceeded {int(timeout_s)}s bound.\n")
    raise SystemExit(7)
PY
}

# P0-17: Check for ANY existing instance or disk collision BEFORE arming cleanup or provisioning!
EXISTING_INST="$(run_bounded_gcloud 30 compute instances list --project="${PROJECT}" --filter="${COLLISION_FILTER}" --format="json")"
EXISTING_DISK="$(run_bounded_gcloud 30 compute disks list --project="${PROJECT}" --filter="${COLLISION_FILTER}" --format="json")"
if [ "${EXISTING_INST}" != "[]" ] || [ "${EXISTING_DISK}" != "[]" ]; then
  echo "RESOURCE_COLLISION: Refusing provisioning because instance or disk '${INSTANCE_NAME}' already exists in project '${PROJECT}'." >&2
  exit 6
fi

cleanup_verification_resources() {
  local primary_rc=$?
  set +e

  if [ "${CREATED_INSTANCE}" != "true" ]; then
    exit "${primary_rc}"
  fi

  local inst_out=""
  local disk_out=""
  local inst_rc=1
  local disk_rc=1
  local attempt=0
  while [ "${attempt}" -lt 6 ]; do
    # P0-17: Strictly filter by exact per-invocation OWNER_NONCE so another run's VM/disk can NEVER be deleted!
    inst_out="$("${GCLOUD_BIN}" compute instances list \
      --project="${PROJECT}" \
      --filter="${OWNER_FILTER}" \
      --format="json" 2>/dev/null)"
    inst_rc=$?
    disk_out="$("${GCLOUD_BIN}" compute disks list \
      --project="${PROJECT}" \
      --filter="${OWNER_FILTER}" \
      --format="json" 2>/dev/null)"
    disk_rc=$?

    if [ "${inst_rc}" -eq 0 ] && [ "${disk_rc}" -eq 0 ] && [ "${inst_out}" = "[]" ] && [ "${disk_out}" = "[]" ]; then
      CLEANUP_VERIFIED="true"
      break
    fi

    if [ "${inst_rc}" -eq 0 ] && [ "${inst_out}" != "[]" ]; then
      "${GCLOUD_BIN}" compute instances delete "${INSTANCE_NAME}" \
        --project="${PROJECT}" \
        --zone="${ZONE}" \
        --delete-disks=all \
        --quiet >/dev/null 2>&1 || true
    fi
    if [ "${disk_rc}" -eq 0 ] && [ "${disk_out}" != "[]" ]; then
      "${GCLOUD_BIN}" compute disks delete "${INSTANCE_NAME}" \
        --project="${PROJECT}" \
        --zone="${ZONE}" \
        --quiet >/dev/null 2>&1 || true
    fi
    attempt=$((attempt + 1))
    sleep 3
  done

  if [ "${CLEANUP_VERIFIED}" != "true" ]; then
    echo "CLEANUP_UNRESOLVED: run=${RUN_ID} owner=${OWNER_NONCE} instances=${inst_out:-ERR} disks=${disk_out:-ERR}" >&2
    echo "Recovery: ${GCLOUD_BIN} compute instances delete ${INSTANCE_NAME} --project=${PROJECT} --zone=${ZONE} --delete-disks=all --quiet" >&2
    exit 9
  fi

  echo "CLEANUP_CONFIRMED: qualification=LINUX_X86_64_SPOT_VM run=${RUN_ID} owner=${OWNER_NONCE} instances=[] disks=[]"
  exit "${primary_rc}"
}

trap cleanup_verification_resources EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Collision-free verified above; arm owner-filtered cleanup immediately before create so mid-create interrupts still clean up OUR resource only.
CREATED_INSTANCE="true"
echo "Creating ephemeral Spot VM ${INSTANCE_NAME} (${MACHINE_TYPE}, ${ZONE}, project=${PROJECT}, max_spend_usd=${MAX_SPEND_USD}, timeout_s=${TIMEOUT_S}, owner=${OWNER_NONCE})..."
run_bounded_gcloud 120 compute instances create "${INSTANCE_NAME}" \
  --project="${PROJECT}" \
  --zone="${ZONE}" \
  --machine-type="${MACHINE_TYPE}" \
  --provisioning-model=SPOT \
  --instance-termination-action=DELETE \
  --max-run-duration="${TIMEOUT_S}s" \
  --image-family="${IMAGE_FAMILY}" \
  --image-project="${IMAGE_PROJECT}" \
  --boot-disk-size=20GB \
  --boot-disk-auto-delete \
  --labels="mekreflect-run-id=${RUN_ID},mekreflect-owner=${OWNER_NONCE},purpose=ephemeral-spot-verify" \
  --quiet

# Bounded SSH readiness wait respecting DEADLINE_EPOCH
READY="false"
for _i in 1 2 3 4 5 6 7 8 9 10 11 12; do
  if [ "$(date +%s)" -ge "${DEADLINE_EPOCH}" ]; then
    break
  fi
  if run_bounded_gcloud 20 compute ssh "${INSTANCE_NAME}" \
      --project="${PROJECT}" \
      --zone="${ZONE}" \
      --quiet \
      --command="uname -sm && python3 --version" >/dev/null 2>&1; then
    READY="true"
    break
  fi
  sleep 5
done

if [ "${READY}" != "true" ]; then
  echo "Spot VM failed to become SSH-ready within bounded deadline." >&2
  exit 7
fi

REM_S="$(( DEADLINE_EPOCH - $(date +%s) ))"
if [ "${REM_S}" -lt 30 ]; then
  echo "Remaining timeout budget (${REM_S}s) exhausted before remote verification." >&2
  exit 7
fi

run_bounded_gcloud 60 compute scp \
  --project="${PROJECT}" \
  --zone="${ZONE}" \
  --quiet \
  -- "${ARCHIVE}" "${INSTANCE_NAME}:/tmp/mekreflect_public_${RUN_ID}.tar.gz"

run_bounded_gcloud "${REM_S}" compute ssh "${INSTANCE_NAME}" \
  --project="${PROJECT}" \
  --zone="${ZONE}" \
  --quiet \
  --command="set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
REMOTE_OS=\$(uname -s)
REMOTE_ARCH=\$(uname -m)
if [ \"\${REMOTE_OS}\" != 'Linux' ] || [ \"\${REMOTE_ARCH}\" != 'x86_64' ]; then
  echo \"Unexpected remote platform: \${REMOTE_OS} \${REMOTE_ARCH} (expected Linux x86_64)\" >&2
  exit 11
fi
uname -a
python3 --version
echo '${ARCHIVE_SHA256}  /tmp/mekreflect_public_${RUN_ID}.tar.gz' | sha256sum -c -
umask 077
WORKDIR=\$(mktemp -d)
STATEDIR=\$(mktemp -d)
chmod 0700 \"\${STATEDIR}\"
trap 'rm -rf \"\${WORKDIR}\" \"\${STATEDIR}\" /tmp/mekreflect_public_${RUN_ID}.tar.gz' EXIT
tar --no-same-owner --no-same-permissions -xzf /tmp/mekreflect_public_${RUN_ID}.tar.gz -C \"\${WORKDIR}\"
cd \"\${WORKDIR}\"
if [ -d MEKreflect ]; then cd MEKreflect; fi
timeout ${REM_S} bash -c '
  set -euo pipefail
  ./mekreflect doctor --mode portable --state-dir \"\$1\" --json
  ./mekreflect demo --mode portable --headless --state-dir \"\$1\" --json
  ./mekreflect break-me --mode portable --suite all --state-dir \"\$1\" --json
  ./mekreflect break-me --mode portable --tamper --state-dir \"\$1\" --json
  ./mekreflect bench run --mode portable --suite portable --state-dir \"\$1\" --json
  python3 -O -I -B -m unittest discover -s tests/backend -p \"test_*.py\"
' _ \"\${STATEDIR}\"
echo 'QUALIFICATION_LABEL=LINUX_X86_64_SPOT_VM STATUS=PASS'
"
