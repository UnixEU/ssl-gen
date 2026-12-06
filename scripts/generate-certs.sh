#!/bin/sh
set -efu
umask 077

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ENV_FILE:-${PROJECT_ROOT}/.env}"

fail() {
  echo "Error: $1" >&2
  exit 1
}

trim() {
  printf '%s\n' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

is_truthy() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    1|yes|true) return 0 ;;
    *) return 1 ;;
  esac
}

is_ipv4() {
  echo "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
}

is_ipv6() {
  echo "$1" | grep -Eq '^[0-9a-fA-F:]+$' && echo "$1" | grep -q ':'
}

is_ip() {
  is_ipv4 "$1" || is_ipv6 "$1"
}

load_env() {
  env_file="$1"
  while IFS= read -r line || [ -n "${line}" ]; do
    case "${line}" in
      ''|'#'*) continue ;;
    esac

    line=$(printf '%s\n' "${line}" | sed 's/^[[:space:]]*export[[:space:]]*//')
    key=${line%%=*}
    value=${line#*=}

    key=$(trim "${key}")
    value=$(trim "${value}")

    case "${value}" in
      \"*\") value=${value#\"}; value=${value%\"} ;;
      \'*\') value=${value#\'}; value=${value%\'} ;;
    esac

    case "${key}" in
      ROOT_CA_*|CERT_*|KEY_TYPE|KEY_SIZE|SIGNATURE_DIGEST|FORCE_REGENERATE|EXPORT_P12|P12_PASSWORD)
      export "${key}=${value}" ;;
    esac
  done < "${env_file}"
}

validate_country() {
  label="$1"
  value="$2"
  echo "${value}" | grep -Eq '^[A-Za-z]{2}$' \
    || fail "${label} must be a two-letter country code (e.g. US)"
}

validate_positive_int() {
  label="$1"
  value="$2"
  echo "${value}" | grep -Eq '^[0-9]+$' \
    || fail "${label} must be a positive integer"
  [ "${value}" -gt 0 ] || fail "${label} must be greater than 0"
}

validate_safe_name() {
  label="$1"
  value="$2"
  echo "${value}" | grep -Eq '^[a-zA-Z0-9._-]+$' \
    || fail "${label} may only contain letters, numbers, dots, underscores, and hyphens"
  case "${value}" in .* ) fail "${label} must not start with a dot" ;; esac
}

append_san_entry() {
  entry="$1"
  if is_ip "${entry}"; then
    echo "IP.${ip_index} = ${entry}" >> "${EXT_FILE}"
    ip_index=$((ip_index + 1))
    has_san=1
  else
    case "${entry}" in *[!a-zA-Z0-9.*_-]*) fail "Invalid DNS SAN" ;; esac
    echo "DNS.${dns_index} = ${entry}" >> "${EXT_FILE}"
    dns_index=$((dns_index + 1))
    has_san=1
  fi
}

process_csv_entries() {
  csv_value="$1"
  OLD_IFS="${IFS}"
  IFS=','
  for entry in ${csv_value}; do
    entry=$(trim "${entry}")
    if [ -n "${entry}" ]; then
      append_san_entry "${entry}"
    fi
  done
  IFS="${OLD_IFS}"
}

# Key settings
#
#   Certificate (leaf):  KEY_TYPE / KEY_SIZE
#   Root CA:             ROOT_CA_KEY_TYPE / ROOT_CA_KEY_SIZE
#
# ROOT_CA_KEY_TYPE and ROOT_CA_KEY_SIZE are optional. When they are empty the Root CA
# uses KEY_TYPE and KEY_SIZE, exactly like earlier versions where one setting covered
# both. When no size is set at all, the historical defaults apply: P-256 for EC, or a
# 4096-bit RSA Root CA and a 2048-bit RSA certificate. .env.example sets P-384 for both.
validate_key_size() {
  label="$1"
  type="$2"
  size="$3"
  case "${type}" in
    rsa)
      case "${size}" in
        ""|2048|3072|4096) ;;
        *) fail "${label} for rsa must be 2048, 3072, or 4096" ;;
      esac
      ;;
    ec)
      case "${size}" in
        ""|256|384|521) ;;
        *) fail "${label} for ec must be 256, 384, or 521" ;;
      esac
      ;;
  esac
}

# Prints the key type for a role: "ca" or "cert".
role_key_type() {
  if [ "$1" = "ca" ] && [ -n "${ROOT_CA_KEY_TYPE}" ]; then
    printf '%s' "${ROOT_CA_KEY_TYPE}"
  else
    printf '%s' "${KEY_TYPE}"
  fi
}

# Prints the key size for a role, falling back to the historical default.
role_key_size() {
  key_role="$1"
  key_type=$(role_key_type "${key_role}")
  size="${KEY_SIZE}"
  if [ "${key_role}" = "ca" ]; then
    if [ -n "${ROOT_CA_KEY_SIZE}" ]; then
      size="${ROOT_CA_KEY_SIZE}"
    elif [ "${key_type}" != "${KEY_TYPE}" ]; then
      size=""
    fi
  fi
  if [ -z "${size}" ]; then
    if [ "${key_type}" = "rsa" ]; then
      if [ "${key_role}" = "cert" ]; then size="2048"; else size="4096"; fi
    else
      size="256"
    fi
  fi
  printf '%s' "${size}"
}

curve_for_size() {
  case "$1" in
    256) printf '%s' "prime256v1" ;;
    384) printf '%s' "secp384r1" ;;
    521) printf '%s' "secp521r1" ;;
  esac
}

key_label() {
  key_role="$1"
  key_type=$(role_key_type "${key_role}")
  key_size=$(role_key_size "${key_role}")
  if [ "${key_type}" = "rsa" ]; then
    printf '%s-bit RSA' "${key_size}"
  else
    printf 'ECDSA P-%s (%s)' "${key_size}" "$(curve_for_size "${key_size}")"
  fi
}

generate_private_key() {
  output_key="$1"
  role="$2"
  key_type=$(role_key_type "${role}")
  key_size=$(role_key_size "${role}")

  if [ "${key_type}" = "rsa" ]; then
    if [ -n "${passphrase}" ]; then
      printf '%s\n' "${passphrase}" | openssl genrsa 3<&0 -aes256 -passout fd:3 -out "${output_key}" "${key_size}"
    else
      openssl genrsa -out "${output_key}" "${key_size}"
    fi
  else
    curve=$(curve_for_size "${key_size}")
    if [ -n "${passphrase}" ]; then
      printf '%s\n' "${passphrase}" | openssl genpkey 3<&0 -algorithm EC -aes256 -pass fd:3 \
        -pkeyopt "ec_paramgen_curve:${curve}" -out "${output_key}"
    else
      openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:${curve}" -out "${output_key}"
    fi
  fi
  chmod 600 "${output_key}"
}

# Signature digest matched to the signing key: P-256 -> sha256, P-384 -> sha384,
# P-521 -> sha512, RSA below 3072 bits -> sha256, RSA 3072 bits or more -> sha384.
auto_digest() {
  digest_type="$1"
  digest_size="$2"
  case "${digest_type}" in
    ec)
      case "${digest_size}" in
        384) printf '%s' "sha384" ;;
        521) printf '%s' "sha512" ;;
        *) printf '%s' "sha256" ;;
      esac
      ;;
    rsa)
      if [ "${digest_size}" -ge 3072 ] 2>/dev/null; then
        printf '%s' "sha384"
      else
        printf '%s' "sha256"
      fi
      ;;
    *) printf '%s' "sha256" ;;
  esac
}

# Reads the public key of a certificate and sets CERT_INFO_TYPE (ec, rsa, other),
# CERT_INFO_SIZE (curve size or RSA bits) and CERT_INFO_CURVE (OpenSSL curve name).
read_cert_key_info() {
  info_text=$(openssl x509 -in "$1" -noout -text 2>/dev/null) || info_text=""
  CERT_INFO_TYPE="other"
  CERT_INFO_SIZE=""
  CERT_INFO_CURVE=""
  info_algorithm=$(printf '%s\n' "${info_text}" | sed -n 's/^[[:space:]]*Public Key Algorithm:[[:space:]]*//p' | head -n 1)
  info_bits=$(printf '%s\n' "${info_text}" | sed -n 's/.*Public-Key:[[:space:]]*(\([0-9][0-9]*\)[[:space:]]*bit).*/\1/p' | head -n 1)
  case "${info_algorithm}" in
    id-ecPublicKey)
      CERT_INFO_TYPE="ec"
      CERT_INFO_SIZE="${info_bits}"
      CERT_INFO_CURVE=$(printf '%s\n' "${info_text}" | sed -n 's/^[[:space:]]*ASN1 OID:[[:space:]]*//p' | head -n 1)
      ;;
    rsaEncryption)
      CERT_INFO_TYPE="rsa"
      CERT_INFO_SIZE="${info_bits}"
      ;;
  esac
}

print_cert_dates() {
  label="$1"
  cert_path="$2"
  start_date=$(openssl x509 -in "${cert_path}" -noout -startdate | sed 's/notBefore=//')
  end_date=$(openssl x509 -in "${cert_path}" -noout -enddate | sed 's/notAfter=//')
  echo "  ${label}:"
  echo "    Valid from: ${start_date}"
  echo "    Valid until: ${end_date}"
}

if [ -f "${ENV_FILE}" ]; then
  load_env "${ENV_FILE}"
else
  fail ".env file not found at ${ENV_FILE}. Run 'docker compose run --rm ssl-gen setup' or start the web UI to create it from .env.example."
fi

require_var() {
  var_name="$1"
  eval "value=\${$var_name:-}"
  if [ -z "${value}" ]; then
    fail "required variable '${var_name}' is not set in .env"
  fi
}

require_var ROOT_CA_NAME
require_var ROOT_CA_COUNTRY
require_var ROOT_CA_STATE
require_var ROOT_CA_LOCALITY
require_var ROOT_CA_ORGANIZATION
require_var ROOT_CA_ORGANIZATIONAL_UNIT
require_var ROOT_CA_COMMON_NAME
require_var ROOT_CA_VALIDITY_DAYS
require_var CERT_NAME
require_var CERT_COUNTRY
require_var CERT_STATE
require_var CERT_LOCALITY
require_var CERT_ORGANIZATION
require_var CERT_ORGANIZATIONAL_UNIT
require_var CERT_COMMON_NAME
require_var CERT_DNS_NAMES
require_var CERT_VALIDITY_DAYS

KEY_TYPE="${KEY_TYPE:-ec}"
KEY_SIZE="${KEY_SIZE:-}"
ROOT_CA_KEY_TYPE="${ROOT_CA_KEY_TYPE:-}"
ROOT_CA_KEY_SIZE="${ROOT_CA_KEY_SIZE:-}"
SIGNATURE_DIGEST="${SIGNATURE_DIGEST:-auto}"
FORCE_REGENERATE="${FORCE_REGENERATE:-no}"
EXPORT_P12="${EXPORT_P12:-no}"
P12_PASSWORD="${SSL_GEN_P12_PASSWORD:-${P12_PASSWORD:-}}"
CERT_IP_ADDRESSES="${CERT_IP_ADDRESSES:-}"
ROOT_CA_PASSPHRASE="${SSL_GEN_CA_PASSPHRASE:-${ROOT_CA_PASSPHRASE:-}}"

if [ "${SSL_GEN_READ_SECRET_FD:-no}" = yes ]; then
  IFS= read -r ROOT_CA_PASSPHRASE <&3 || fail "Could not read the signing passphrase"
  IFS= read -r P12_PASSWORD <&3 || fail "Could not read the PKCS#12 password"
  exec 3<&-
fi
# Keep shell variables available to the password pipes without exporting them.
ca_secret="${ROOT_CA_PASSPHRASE}"
p12_secret="${P12_PASSWORD}"
unset ROOT_CA_PASSPHRASE P12_PASSWORD SSL_GEN_CA_PASSPHRASE SSL_GEN_P12_PASSWORD
ROOT_CA_PASSPHRASE="${ca_secret}"
P12_PASSWORD="${p12_secret}"
unset ca_secret p12_secret

case "${KEY_TYPE}" in
  ec|rsa) ;;
  *) fail "KEY_TYPE must be 'ec' or 'rsa'" ;;
esac

case "${ROOT_CA_KEY_TYPE}" in
  ""|ec|rsa) ;;
  *) fail "ROOT_CA_KEY_TYPE must be 'ec' or 'rsa' (or empty to use KEY_TYPE)" ;;
esac

validate_key_size "KEY_SIZE" "${KEY_TYPE}" "${KEY_SIZE}"
validate_key_size "ROOT_CA_KEY_SIZE" "$(role_key_type ca)" "${ROOT_CA_KEY_SIZE}"

case "${SIGNATURE_DIGEST}" in
  ""|auto|sha256|sha384|sha512) ;;
  *) fail "SIGNATURE_DIGEST must be auto, sha256, sha384, or sha512" ;;
esac
[ -n "${SIGNATURE_DIGEST}" ] || SIGNATURE_DIGEST="auto"

validate_safe_name "ROOT_CA_NAME" "${ROOT_CA_NAME}"
validate_safe_name "CERT_NAME" "${CERT_NAME}"
validate_country "ROOT_CA_COUNTRY" "${ROOT_CA_COUNTRY}"
validate_country "CERT_COUNTRY" "${CERT_COUNTRY}"
validate_positive_int "ROOT_CA_VALIDITY_DAYS" "${ROOT_CA_VALIDITY_DAYS}"
validate_positive_int "CERT_VALIDITY_DAYS" "${CERT_VALIDITY_DAYS}"

[ "${CERT_NAME}" != "${ROOT_CA_NAME}" ] || fail "Certificate name must differ from the Root CA name"
case "${CERT_NAME}" in *-server|*-fullchain) fail "Certificate name uses a reserved bundle suffix" ;; esac

CERTS_DIR="${PROJECT_ROOT}/certs"
OUTPUT_DIR="${CERTS_DIR}/${ROOT_CA_NAME}"
[ ! -L "${CERTS_DIR}" ] && [ ! -L "${OUTPUT_DIR}" ] || fail "Certificate paths must not be symbolic links"

ROOT_CA_KEY="${OUTPUT_DIR}/${ROOT_CA_NAME}.key"
ROOT_CA_CERT="${OUTPUT_DIR}/${ROOT_CA_NAME}.crt"
CA_EXT_FILE="${OUTPUT_DIR}/${ROOT_CA_NAME}-extensions.cnf"
CERT_KEY="${OUTPUT_DIR}/${CERT_NAME}.key"
CERT_CSR="${OUTPUT_DIR}/${CERT_NAME}.csr"
CERT_CRT="${OUTPUT_DIR}/${CERT_NAME}.crt"
CERT_PEM="${OUTPUT_DIR}/${CERT_NAME}.pem"
CERT_FULLCHAIN="${OUTPUT_DIR}/${CERT_NAME}-fullchain.pem"
CERT_SERVER="${OUTPUT_DIR}/${CERT_NAME}-server.pem"
CERT_P12="${OUTPUT_DIR}/${CERT_NAME}.p12"
EXT_FILE="${OUTPUT_DIR}/${CERT_NAME}-extensions.cnf"

root_ca_subject="/C=${ROOT_CA_COUNTRY}/ST=${ROOT_CA_STATE}/L=${ROOT_CA_LOCALITY}/O=${ROOT_CA_ORGANIZATION}/OU=${ROOT_CA_ORGANIZATIONAL_UNIT}/CN=${ROOT_CA_COMMON_NAME}"
cert_subject="/C=${CERT_COUNTRY}/ST=${CERT_STATE}/L=${CERT_LOCALITY}/O=${CERT_ORGANIZATION}/OU=${CERT_ORGANIZATIONAL_UNIT}/CN=${CERT_COMMON_NAME}"

cn_in_san=0
OLD_IFS="${IFS}"
IFS=','
for entry in ${CERT_DNS_NAMES}; do
  entry=$(trim "${entry}")
  if [ "${entry}" = "${CERT_COMMON_NAME}" ]; then
    cn_in_san=1
    break
  fi
done
IFS="${OLD_IFS}"
[ "${cn_in_san}" -eq 1 ] || fail "CERT_COMMON_NAME (${CERT_COMMON_NAME}) must appear in CERT_DNS_NAMES"

CSR_INPUT="${SSL_GEN_CSR:-}"
if [ -n "${CSR_INPUT}" ]; then
  [ -f "${CSR_INPUT}" ] || fail "CSR file was not found"
  [ ! -e "${CERT_KEY}" ] || fail "Choose a new certificate name for the externally managed key"
  if is_truthy "${EXPORT_P12}"; then
    fail "PKCS#12 export requires a locally generated private key"
  fi
fi

if is_truthy "${EXPORT_P12}" && [ -z "${P12_PASSWORD}" ]; then
  fail "Set a password explicitly to export a PKCS#12 bundle"
fi

for artifact in "${ROOT_CA_KEY}" "${ROOT_CA_CERT}" "${CA_EXT_FILE}" "${CERT_KEY}" "${CERT_CSR}" "${CERT_CRT}" "${CERT_PEM}" "${CERT_FULLCHAIN}" "${CERT_SERVER}" "${CERT_P12}" "${EXT_FILE}"; do
  [ ! -L "${artifact}" ] || fail "Certificate artifacts must not be symbolic links"
done

mkdir -p "${OUTPUT_DIR}"
lock_dir="${OUTPUT_DIR}/.write-lock"
mkdir "${lock_dir}" || fail "Certificate store is locked"
stage=""
publishing=no
committed=no
cleanup() {
  if [ -n "${stage}" ] && [ -d "${stage}" ]; then
    if [ "${publishing}" = yes ] && [ "${committed}" = no ]; then
      while IFS= read -r name; do
        [ -f "${stage}/publishing/${name}" ] || continue
        if [ -f "${stage}/old/${name}" ]; then
          mv -f "${stage}/old/${name}" "${OUTPUT_DIR}/${name}" || return 1
        elif [ ! -f "${stage}/new/${name}" ]; then
          rm -f "${OUTPUT_DIR}/${name}" || return 1
        fi
      done < "${stage}/files"
    fi
    rm -rf "${stage}"
  fi
  rmdir "${lock_dir}"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ -f "${CERT_CRT}" ]; then
  if is_truthy "${FORCE_REGENERATE}"; then
    echo "FORCE_REGENERATE enabled — overwriting existing certificate '${CERT_NAME}'."
  else
    echo "Certificate '${CERT_NAME}' already exists in '${OUTPUT_DIR}'."
    echo "Set FORCE_REGENERATE=yes in .env to overwrite."
    exit 0
  fi
fi

stage=$(mktemp -d "${OUTPUT_DIR}/.issuance.XXXXXX")
mkdir "${stage}/new" "${stage}/old" "${stage}/publishing"
CERT_KEY="${stage}/new/${CERT_NAME}.key"
CERT_CSR="${stage}/new/${CERT_NAME}.csr"
CERT_CRT="${stage}/new/${CERT_NAME}.crt"
CERT_PEM="${stage}/new/${CERT_NAME}.pem"
CERT_FULLCHAIN="${stage}/new/${CERT_NAME}-fullchain.pem"
CERT_SERVER="${stage}/new/${CERT_NAME}-server.pem"
CERT_P12="${stage}/new/${CERT_NAME}.p12"
EXT_FILE="${stage}/new/${CERT_NAME}-extensions.cnf"

ISSUER_DIR="${OUTPUT_DIR}/.issuer"
ISSUER_CERT="${ROOT_CA_CERT}"
ISSUER_KEY="${ROOT_CA_KEY}"
USE_INTERMEDIATE=no
if [ -e "${ISSUER_DIR}" ] || [ -L "${ISSUER_DIR}" ]; then
  [ -d "${ISSUER_DIR}" ] && [ ! -L "${ISSUER_DIR}" ] || fail "Invalid intermediate directory"
  ISSUER_CERT="${ISSUER_DIR}/cert.pem"
  ISSUER_KEY="${ISSUER_DIR}/key.pem"
  for artifact in "${ISSUER_CERT}" "${ISSUER_KEY}"; do
    [ -f "${artifact}" ] && [ ! -L "${artifact}" ] || fail "Intermediate requires cert.pem and key.pem"
  done
  [ -f "${ROOT_CA_CERT}" ] || fail "The intermediate requires the public Root CA certificate"
  openssl verify -CAfile "${ROOT_CA_CERT}" "${ISSUER_CERT}" >/dev/null ||
    fail "Intermediate certificate failed verification"
  openssl x509 -in "${ISSUER_CERT}" -noout -ext basicConstraints | grep -q 'CA:TRUE' ||
    fail "Intermediate certificate must be a CA"
  USE_INTERMEDIATE=yes
fi

if [ "${USE_INTERMEDIATE}" = yes ] || [ -f "${ROOT_CA_KEY}" ] || [ -f "${ROOT_CA_CERT}" ]; then
  [ -f "${ISSUER_KEY}" ] && [ -f "${ROOT_CA_CERT}" ] || fail "Existing Root CA is missing its key or certificate"
  if [ -z "${ROOT_CA_PASSPHRASE}" ] && grep -q ENCRYPTED "${ISSUER_KEY}" && [ -t 0 ]; then
    printf 'Signing key passphrase: ' >&2
    stty -echo
    trap 'stty echo; exit 1' HUP INT TERM
    IFS= read -r ROOT_CA_PASSPHRASE || ROOT_CA_PASSPHRASE=""
    stty echo
    trap 'exit 1' HUP INT TERM
    printf '\n' >&2
  fi
  echo "Found existing Root CA in '${OUTPUT_DIR}'. Reusing it."
  printf '%s\n' "${ROOT_CA_PASSPHRASE}" | openssl pkey 3<&0 -in "${ISSUER_KEY}" -passin fd:3 -noout >/dev/null 2>&1 \
    || fail "Could not unlock existing Root CA key. Check ROOT_CA_PASSPHRASE."
else
  ROOT_CA_KEY="${stage}/new/${ROOT_CA_NAME}.key"
  ROOT_CA_CERT="${stage}/new/${ROOT_CA_NAME}.crt"
  CA_EXT_FILE="${stage}/new/${ROOT_CA_NAME}-extensions.cnf"
  ISSUER_CERT="${ROOT_CA_CERT}"
  ISSUER_KEY="${ROOT_CA_KEY}"
  echo "Generating new Root CA '${ROOT_CA_NAME}' ($(key_label ca))..."
  passphrase="${ROOT_CA_PASSPHRASE}"
  generate_private_key "${ROOT_CA_KEY}" "ca"

  cat > "${CA_EXT_FILE}" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]

[v3_ca]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
EOF

  ca_digest="${SIGNATURE_DIGEST}"
  if [ "${ca_digest}" = "auto" ]; then
    ca_digest=$(auto_digest "$(role_key_type ca)" "$(role_key_size ca)")
  fi

  if [ -n "${ROOT_CA_PASSPHRASE}" ]; then
    printf '%s\n' "${ROOT_CA_PASSPHRASE}" | openssl req 3<&0 -x509 -new \
      -key "${ROOT_CA_KEY}" \
      -passin fd:3 \
      "-${ca_digest}" \
      -days "${ROOT_CA_VALIDITY_DAYS}" \
      -out "${ROOT_CA_CERT}" \
      -subj "${root_ca_subject}" \
      -config "${CA_EXT_FILE}" \
      -extensions v3_ca
  else
    openssl req -x509 -new -nodes \
      -key "${ROOT_CA_KEY}" \
      "-${ca_digest}" \
      -days "${ROOT_CA_VALIDITY_DAYS}" \
      -out "${ROOT_CA_CERT}" \
      -subj "${root_ca_subject}" \
      -config "${CA_EXT_FILE}" \
      -extensions v3_ca
  fi
  echo "Root CA created: ${ROOT_CA_CERT} (signed with ${ca_digest})"
fi

# Describe the Root CA that will sign the certificate. For a new Root CA this is the key
# just created, and for an existing one it is whatever key it already has, so signing
# with an older P-256 or RSA CA keeps working.
read_cert_key_info "${ISSUER_CERT}"
signing_key_type="${CERT_INFO_TYPE}"
signing_key_size="${CERT_INFO_SIZE}"
signing_key_curve="${CERT_INFO_CURVE}"
case "${signing_key_type}" in
  ec) signing_key_label="ECDSA P-${signing_key_size} (${signing_key_curve})" ;;
  rsa) signing_key_label="${signing_key_size}-bit RSA" ;;
  *) signing_key_label="unrecognized key type" ;;
esac

cert_digest="${SIGNATURE_DIGEST}"
if [ "${cert_digest}" = "auto" ]; then
  cert_digest=$(auto_digest "${signing_key_type}" "${signing_key_size}")
fi

warnings=""
if [ "${signing_key_type}" = "ec" ] && [ "${signing_key_size}" = "256" ]; then
  warnings="${warnings}Warning: the Root CA '${ROOT_CA_NAME}' uses an ECDSA P-256 key. Chrome will distrust CA certificates with P-256 keys that chain to public roots from 2027-03-15. Private roots you install yourself are not affected, but P-384 is recommended for new Root CAs. Consider creating a new Root CA with P-384.
"
elif [ "${signing_key_type}" = "rsa" ] && [ -n "${signing_key_size}" ] && [ "${signing_key_size}" -lt 3072 ]; then
  warnings="${warnings}Warning: the Root CA '${ROOT_CA_NAME}' uses a ${signing_key_size}-bit RSA key, which is legacy. Consider creating a new Root CA with P-384 or RSA 3072 or larger.
"
fi
leaf_key_type=$(role_key_type cert)
leaf_key_size=$(role_key_size cert)
if [ "${leaf_key_type}" = "rsa" ] && [ "${leaf_key_size}" -lt 3072 ]; then
  warnings="${warnings}Warning: a ${leaf_key_size}-bit RSA certificate key is legacy. P-384 or RSA 3072 or larger is recommended.
"
elif [ "${leaf_key_type}" = "ec" ] && [ "${leaf_key_size}" = "521" ]; then
  warnings="${warnings}Warning: Chrome and other browsers based on its TLS stack do not accept P-521 server certificates. Use P-384 for certificates that browsers must trust.
"
fi

cat > "${EXT_FILE}" <<EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
EOF

dns_index=1
ip_index=1
has_san=0
process_csv_entries "${CERT_DNS_NAMES}"
if [ -n "${CERT_IP_ADDRESSES}" ]; then
  process_csv_entries "${CERT_IP_ADDRESSES}"
fi
[ "${has_san}" -eq 1 ] || fail "At least one SAN entry (DNS or IP) is required in CERT_DNS_NAMES or CERT_IP_ADDRESSES"

echo "Signing with ${signing_key_label}, digest ${cert_digest}."
if [ -n "${CSR_INPUT}" ]; then
  openssl req -in "${CSR_INPUT}" -out "${CERT_CSR}"
  csr_verification=$(openssl req -in "${CERT_CSR}" -noout -verify 2>&1) ||
    fail "CSR signature did not verify"
  case "${csr_verification}" in
    *"verify OK"*) ;;
    *) fail "CSR signature did not verify" ;;
  esac
  openssl req -in "${CERT_CSR}" -noout -subject
else
  echo "Generating certificate '${CERT_NAME}' ($(key_label cert))..."
  passphrase=""
  generate_private_key "${CERT_KEY}" "cert"
  openssl req -new -key "${CERT_KEY}" -out "${CERT_CSR}" -subj "${cert_subject}"
fi

printf '%s\n' "${ROOT_CA_PASSPHRASE}" | openssl x509 3<&0 -req \
  -in "${CERT_CSR}" \
  -CA "${ISSUER_CERT}" \
  -CAkey "${ISSUER_KEY}" \
  -passin fd:3 \
  -set_serial "0x$(openssl rand -hex 16)" \
  -out "${CERT_CRT}" \
  -days "${CERT_VALIDITY_DAYS}" \
  "-${cert_digest}" \
  -extfile "${EXT_FILE}" \
  -subj "${cert_subject}"

cp "${CERT_CRT}" "${CERT_PEM}"
cp "${CERT_CRT}" "${CERT_SERVER}"
if [ "${USE_INTERMEDIATE}" = yes ]; then
  cat "${ISSUER_CERT}" >> "${CERT_SERVER}"
fi
cat "${CERT_SERVER}" "${ROOT_CA_CERT}" > "${CERT_FULLCHAIN}"

if is_truthy "${EXPORT_P12}"; then
  cp "${ROOT_CA_CERT}" "${stage}/trust-chain.pem"
  if [ "${USE_INTERMEDIATE}" = yes ]; then
    cat "${ISSUER_CERT}" "${ROOT_CA_CERT}" > "${stage}/trust-chain.pem"
  fi
  printf '%s\n' "${P12_PASSWORD}" | openssl pkcs12 3<&0 -export \
    -out "${CERT_P12}" \
    -inkey "${CERT_KEY}" \
    -in "${CERT_CRT}" \
    -certfile "${stage}/trust-chain.pem" \
    -passout fd:3
  chmod 600 "${CERT_P12}"
fi

set -- -CAfile "${ROOT_CA_CERT}" -purpose sslserver
if [ "${USE_INTERMEDIATE}" = yes ]; then
  set -- "$@" -untrusted "${ISSUER_CERT}"
fi
openssl verify "$@" "${CERT_CRT}" >/dev/null || fail "Generated certificate failed openssl verify"

openssl x509 -in "${CERT_CRT}" -pubkey -noout > "${stage}/certificate.pub"
if [ -n "${CSR_INPUT}" ]; then
  openssl req -in "${CERT_CSR}" -noout -pubkey > "${stage}/key.pub"
else
  openssl pkey -in "${CERT_KEY}" -pubout > "${stage}/key.pub"
fi
cmp -s "${stage}/certificate.pub" "${stage}/key.pub" || fail "Certificate and public key do not match"

(
  cd "${stage}/new"
  # The staged directory contains only files created by this invocation.
  ls -1
) > "${stage}/files"
if ! is_truthy "${EXPORT_P12}" && [ -f "${OUTPUT_DIR}/${CERT_NAME}.p12" ]; then
  printf '%s\n' "${CERT_NAME}.p12" >> "${stage}/files"
fi
publishing=yes
while IFS= read -r name; do
  if [ -e "${OUTPUT_DIR}/${name}" ]; then
    [ -f "${OUTPUT_DIR}/${name}" ] && [ ! -L "${OUTPUT_DIR}/${name}" ] || fail "Invalid artifact destination"
    ln "${OUTPUT_DIR}/${name}" "${stage}/old/${name}"
  fi
  : > "${stage}/publishing/${name}"
  if [ -f "${stage}/new/${name}" ]; then
    mv -f "${stage}/new/${name}" "${OUTPUT_DIR}/${name}"
  else
    rm -f "${OUTPUT_DIR}/${name}"
  fi
done < "${stage}/files"
committed=yes

if [ "${SSL_GEN_KEEP_PREVIOUS:-no}" = yes ] && [ -f "${stage}/old/${CERT_NAME}.crt" ]; then
  previous=$(mktemp -d "${OUTPUT_DIR}/.previous.XXXXXX") || previous=""
  if [ -n "${previous}" ] && rmdir "${previous}" && mv "${stage}/old" "${previous}"; then
    echo "Previous artifacts: ${previous}"
  else
    echo "Previous artifacts: ${stage}/old"
    stage=""
  fi
fi

ROOT_CA_CERT="${OUTPUT_DIR}/${ROOT_CA_NAME}.crt"
CERT_KEY="${OUTPUT_DIR}/${CERT_NAME}.key"
CERT_CSR="${OUTPUT_DIR}/${CERT_NAME}.csr"
CERT_CRT="${OUTPUT_DIR}/${CERT_NAME}.crt"
CERT_PEM="${OUTPUT_DIR}/${CERT_NAME}.pem"
CERT_FULLCHAIN="${OUTPUT_DIR}/${CERT_NAME}-fullchain.pem"
CERT_P12="${OUTPUT_DIR}/${CERT_NAME}.p12"

relative_output="./certs/${ROOT_CA_NAME}"
relative_root_ca="${relative_output}/${ROOT_CA_NAME}.crt"

echo ""
echo "Certificate generation complete."
echo "Output directory: ${OUTPUT_DIR}"
echo "  Root CA:     ${ROOT_CA_CERT}"
if [ -z "${CSR_INPUT}" ]; then echo "  Key:         ${CERT_KEY}"; fi
echo "  CSR:         ${CERT_CSR}"
echo "  Cert:        ${CERT_CRT}"
echo "  PEM:         ${CERT_PEM}"
echo "  Full chain:  ${CERT_FULLCHAIN}"
echo "  Server bundle: ${OUTPUT_DIR}/${CERT_NAME}-server.pem"
if is_truthy "${EXPORT_P12}"; then
  echo "  PKCS#12:     ${CERT_P12}"
fi
if [ -n "${warnings}" ]; then
  echo ""
  printf '%s' "${warnings}"
fi
echo ""
echo "Validity:"
print_cert_dates "Root CA" "${ROOT_CA_CERT}"
print_cert_dates "Certificate" "${CERT_CRT}"
echo ""
echo "Trust the Root CA:"
echo "  macOS:"
echo "    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ${relative_root_ca}"
echo "  Linux (Debian/Ubuntu):"
echo "    sudo cp ${relative_root_ca} /usr/local/share/ca-certificates/${ROOT_CA_NAME}.crt"
echo "    sudo update-ca-certificates"
echo "  Windows:"
echo "    Import ${relative_root_ca} into Trusted Root Certification Authorities via certmgr.msc"