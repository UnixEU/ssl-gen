#!/bin/sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TEST_ENV="${PROJECT_ROOT}/.env.test"
TEST_CA_NAME="test-root-ca"
TEST_OUTPUT_DIR="${PROJECT_ROOT}/certs/${TEST_CA_NAME}"

cd "${PROJECT_ROOT}"

cleanup() {
  rm -rf "${TEST_OUTPUT_DIR}"
  rm -f "${TEST_ENV}" "${TEST_ENV}".*
}

trap cleanup EXIT

cp .env.example "${TEST_ENV}"
sed \
  -e "s/^ROOT_CA_NAME=.*/ROOT_CA_NAME=${TEST_CA_NAME}/" \
  -e "s/^CERT_NAME=.*/CERT_NAME=test-local-cert/" \
  -e "s/^EXPORT_P12=.*/EXPORT_P12=yes/" \
  -e "s/^P12_PASSWORD=.*/P12_PASSWORD=test-only-passphrase/" \
  -e "s/^FORCE_REGENERATE=.*/FORCE_REGENERATE=yes/" \
  "${TEST_ENV}" > "${TEST_ENV}.tmp"
mv "${TEST_ENV}.tmp" "${TEST_ENV}"

echo "Running certificate generation..."
ENV_FILE="${TEST_ENV}" /bin/sh "${PROJECT_ROOT}/scripts/generate-certs.sh"

required_files="
${TEST_OUTPUT_DIR}/${TEST_CA_NAME}.key
${TEST_OUTPUT_DIR}/${TEST_CA_NAME}.crt
${TEST_OUTPUT_DIR}/test-local-cert.key
${TEST_OUTPUT_DIR}/test-local-cert.csr
${TEST_OUTPUT_DIR}/test-local-cert.crt
${TEST_OUTPUT_DIR}/test-local-cert.pem
${TEST_OUTPUT_DIR}/test-local-cert-fullchain.pem
${TEST_OUTPUT_DIR}/test-local-cert-server.pem
${TEST_OUTPUT_DIR}/test-local-cert.p12
"

for file in ${required_files}; do
  if [ ! -f "${file}" ]; then
    echo "Error: expected file not found: ${file}" >&2
    exit 1
  fi
done

echo "Verifying certificate chain..."
openssl verify -CAfile "${TEST_OUTPUT_DIR}/${TEST_CA_NAME}.crt" \
  "${TEST_OUTPUT_DIR}/test-local-cert.crt"

echo "Verifying IP SAN entry..."
openssl x509 -in "${TEST_OUTPUT_DIR}/test-local-cert.crt" -noout -ext subjectAltName \
  | grep -q 'IP Address:127.0.0.1'

echo "Testing skip-on-existing behavior..."
sed 's/^FORCE_REGENERATE=.*/FORCE_REGENERATE=no/' "${TEST_ENV}" > "${TEST_ENV}.tmp"
mv "${TEST_ENV}.tmp" "${TEST_ENV}"
ENV_FILE="${TEST_ENV}" /bin/sh "${PROJECT_ROOT}/scripts/generate-certs.sh" | grep -q "already exists"

# --- Key type, curve, and digest options -------------------------------------------

cert_text() {
  openssl x509 -in "$1" -noout -text
}

assert_key() {
  # assert_key <cert> <key description pattern> <signature algorithm pattern>
  text=$(cert_text "$1")
  printf '%s\n' "${text}" | grep -Eq "$2" \
    || { echo "Error: $1 does not match key pattern '$2'" >&2; exit 1; }
  printf '%s\n' "${text}" | grep -Eq "Signature Algorithm: $3" \
    || { echo "Error: $1 does not use signature algorithm '$3'" >&2; exit 1; }
}

run_case() {
  # run_case <ca type> <ca size> <leaf type> <leaf size> <ca key pattern> <leaf key pattern> <sig pattern> [digest]
  sed \
    -e "s/^ROOT_CA_KEY_TYPE=.*/ROOT_CA_KEY_TYPE=$1/" \
    -e "s/^ROOT_CA_KEY_SIZE=.*/ROOT_CA_KEY_SIZE=$2/" \
    -e "s/^KEY_TYPE=.*/KEY_TYPE=$3/" \
    -e "s/^KEY_SIZE=.*/KEY_SIZE=$4/" \
    -e "s/^SIGNATURE_DIGEST=.*/SIGNATURE_DIGEST=${8:-auto}/" \
    "${TEST_ENV}" > "${TEST_ENV}.case"
  rm -rf "${TEST_OUTPUT_DIR}"
  echo "Case: Root CA $1 $2, certificate $3 $4, digest ${8:-auto}"
  ENV_FILE="${TEST_ENV}.case" /bin/sh "${PROJECT_ROOT}/scripts/generate-certs.sh" >/dev/null
  assert_key "${TEST_OUTPUT_DIR}/${TEST_CA_NAME}.crt" "$5" "$7"
  assert_key "${TEST_OUTPUT_DIR}/test-local-cert.crt" "$6" "$7"
  openssl verify -CAfile "${TEST_OUTPUT_DIR}/${TEST_CA_NAME}.crt" \
    "${TEST_OUTPUT_DIR}/test-local-cert.crt" >/dev/null
  rm -f "${TEST_ENV}.case"
}

echo "Checking the defaults in .env.example..."
grep -q '^ROOT_CA_KEY_SIZE=384$' .env.example
grep -q '^KEY_SIZE=384$' .env.example
run_case ec 384 ec 384 'ASN1 OID: secp384r1' 'ASN1 OID: secp384r1' 'ecdsa-with-SHA384'
run_case ec 256 ec 256 'ASN1 OID: prime256v1' 'ASN1 OID: prime256v1' 'ecdsa-with-SHA256'
run_case ec 521 ec 521 'ASN1 OID: secp521r1' 'ASN1 OID: secp521r1' 'ecdsa-with-SHA512'
run_case ec 384 ec 256 'ASN1 OID: secp384r1' 'ASN1 OID: prime256v1' 'ecdsa-with-SHA384'
run_case ec 384 ec 384 'ASN1 OID: secp384r1' 'ASN1 OID: secp384r1' 'ecdsa-with-SHA512' sha512
run_case rsa 3072 rsa 3072 'Public-Key: \(3072 bit\)' 'Public-Key: \(3072 bit\)' 'sha384WithRSAEncryption'
run_case rsa 4096 ec 384 'Public-Key: \(4096 bit\)' 'ASN1 OID: secp384r1' 'sha384WithRSAEncryption'

echo "Checking that an older .env without the new settings keeps working..."
grep -v -E '^(ROOT_CA_KEY_TYPE|ROOT_CA_KEY_SIZE|SIGNATURE_DIGEST)=' "${TEST_ENV}" \
  | sed -e "s/^KEY_SIZE=.*/KEY_SIZE=256/" > "${TEST_ENV}.legacy"
rm -rf "${TEST_OUTPUT_DIR}"
ENV_FILE="${TEST_ENV}.legacy" /bin/sh "${PROJECT_ROOT}/scripts/generate-certs.sh" >/dev/null
assert_key "${TEST_OUTPUT_DIR}/${TEST_CA_NAME}.crt" 'ASN1 OID: prime256v1' 'ecdsa-with-SHA256'

echo "Signing a P-384 certificate with an existing P-256 Root CA..."
sed -e "s/^KEY_SIZE=.*/KEY_SIZE=384/" \
  -e "s/^FORCE_REGENERATE=.*/FORCE_REGENERATE=yes/" "${TEST_ENV}.legacy" > "${TEST_ENV}.reuse"
output=$(ENV_FILE="${TEST_ENV}.reuse" /bin/sh "${PROJECT_ROOT}/scripts/generate-certs.sh")
printf '%s\n' "${output}" | grep -q 'Found existing Root CA'
printf '%s\n' "${output}" | grep -q 'Warning: the Root CA .* ECDSA P-256'
assert_key "${TEST_OUTPUT_DIR}/${TEST_CA_NAME}.crt" 'ASN1 OID: prime256v1' 'ecdsa-with-SHA256'
assert_key "${TEST_OUTPUT_DIR}/test-local-cert.crt" 'ASN1 OID: secp384r1' 'ecdsa-with-SHA256'
openssl verify -CAfile "${TEST_OUTPUT_DIR}/${TEST_CA_NAME}.crt" \
  "${TEST_OUTPUT_DIR}/test-local-cert.crt" >/dev/null
rm -f "${TEST_ENV}.legacy" "${TEST_ENV}.reuse"

echo "Checking that invalid key settings are rejected..."
sed -e "s/^ROOT_CA_KEY_SIZE=.*/ROOT_CA_KEY_SIZE=2048/" "${TEST_ENV}" > "${TEST_ENV}.bad"
if ENV_FILE="${TEST_ENV}.bad" /bin/sh "${PROJECT_ROOT}/scripts/generate-certs.sh" >/dev/null 2>&1; then
  echo "Error: ROOT_CA_KEY_SIZE=2048 with an EC Root CA should have been rejected" >&2
  exit 1
fi
sed -e "s/^SIGNATURE_DIGEST=.*/SIGNATURE_DIGEST=md5/" "${TEST_ENV}" > "${TEST_ENV}.bad"
if ENV_FILE="${TEST_ENV}.bad" /bin/sh "${PROJECT_ROOT}/scripts/generate-certs.sh" >/dev/null 2>&1; then
  echo "Error: SIGNATURE_DIGEST=md5 should have been rejected" >&2
  exit 1
fi
rm -f "${TEST_ENV}.bad"

echo "Checking that invalid reissuance preserves the published files..."
before=$(openssl dgst -sha256 "${TEST_OUTPUT_DIR}/test-local-cert.crt" "${TEST_OUTPUT_DIR}/test-local-cert.key")
sed -e 's/^FORCE_REGENERATE=.*/FORCE_REGENERATE=yes/' \
  -e 's/^CERT_IP_ADDRESSES=.*/CERT_IP_ADDRESSES=999.0.0.1/' "${TEST_ENV}" > "${TEST_ENV}.bad"
if ENV_FILE="${TEST_ENV}.bad" /bin/sh "${PROJECT_ROOT}/scripts/generate-certs.sh" >/dev/null 2>&1; then
  echo "Expected invalid IP SAN to fail" >&2
  exit 1
fi
[ "${before}" = "$(openssl dgst -sha256 "${TEST_OUTPUT_DIR}/test-local-cert.crt" "${TEST_OUTPUT_DIR}/test-local-cert.key")" ]
sed "s/^CERT_NAME=.*/CERT_NAME=${TEST_CA_NAME}/" "${TEST_ENV}" > "${TEST_ENV}.bad"
if ENV_FILE="${TEST_ENV}.bad" /bin/sh "${PROJECT_ROOT}/scripts/generate-certs.sh" >/dev/null 2>&1; then
  echo "Expected the Root CA name collision to fail" >&2
  exit 1
fi

echo "All tests passed."