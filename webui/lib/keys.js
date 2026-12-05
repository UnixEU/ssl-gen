// Key inspection helpers shared by the store listing and the reuse flow.
// All parsing works on `openssl x509 -noout -text` output.

const CHROME_P256_CA_DATE = "2027-03-15";

const NIST_CURVES = {
  prime256v1: "P-256",
  secp256r1: "P-256",
  secp384r1: "P-384",
  secp521r1: "P-521",
};

const CURVE_SIZES = { 256: "P-256", 384: "P-384", 521: "P-521" };

function digestFromSignatureAlgorithm(signatureAlgorithm = "") {
  const match = String(signatureAlgorithm).match(/sha-?(1|224|256|384|512)/i);
  return match ? `sha${match[1]}` : "";
}

function curveLabel(curve, bits) {
  if (curve && NIST_CURVES[curve]) {
    return NIST_CURVES[curve];
  }
  if (!curve && bits && CURVE_SIZES[bits]) {
    return CURVE_SIZES[bits];
  }
  return curve || "";
}

function parseKeyInfo(text) {
  const source = String(text || "");
  const algorithm = (source.match(/Public Key Algorithm:\s*(.+)$/m) || [])[1]?.trim() || "";
  const bitsMatch = source.match(/Public-Key:\s*\((\d+)\s*bit\)/i);
  const bits = bitsMatch ? Number(bitsMatch[1]) : null;
  const curve = (source.match(/ASN1 OID:\s*(.+)$/m) || [])[1]?.trim() || "";
  const signatureAlgorithm =
    (source.match(/^\s*Signature Algorithm:\s*(.+)$/m) || [])[1]?.trim() || "";

  let type = "other";
  if (/ecPublicKey/i.test(algorithm)) {
    type = "ec";
  } else if (/rsaEncryption/i.test(algorithm)) {
    type = "rsa";
  } else if (/ed25519/i.test(algorithm)) {
    type = "ed25519";
  }

  let summary = algorithm || "Unknown";
  if (type === "ec") {
    const label = curveLabel(curve, bits);
    summary = `ECDSA ${label || "EC"}${curve && label !== curve ? ` (${curve})` : ""}`;
  } else if (type === "rsa") {
    summary = bits ? `RSA ${bits}-bit` : "RSA";
  } else if (type === "ed25519") {
    summary = "Ed25519";
  }

  return {
    type,
    algorithm,
    bits,
    curve: curve || null,
    curveLabel: type === "ec" ? curveLabel(curve, bits) : "",
    summary,
    signatureAlgorithm,
    digest: digestFromSignatureAlgorithm(signatureAlgorithm),
  };
}

// Advice for the key of a Root CA. Returns an empty string when the key is fine.
function rootCaKeyWarning(key) {
  if (!key) {
    return "";
  }
  if (key.type === "ec" && key.bits === 256) {
    return (
      `ECDSA P-256 is not recommended for CAs. Chrome will distrust CA certificates with P-256 keys ` +
      `that chain to public roots from ${CHROME_P256_CA_DATE}. Private roots you install yourself are ` +
      `not affected, but this Root CA should be replaced with a P-384 one.`
    );
  }
  if (key.type === "rsa" && key.bits && key.bits < 3072) {
    return `RSA ${key.bits} is a legacy size. Replace this Root CA with P-384 or RSA 3072 or larger.`;
  }
  return "";
}

// Advice for the key of a server certificate.
function leafKeyWarning(key) {
  if (!key) {
    return "";
  }
  if (key.type === "rsa" && key.bits && key.bits < 3072) {
    return `RSA ${key.bits} is a legacy size. P-384 or RSA 3072 or larger is recommended.`;
  }
  if (key.type === "ec" && key.bits === 521) {
    return "Chrome does not accept P-521 server certificates. Use P-384 for browsers.";
  }
  return "";
}

// Defaults the reuse flow offers for a new certificate under an existing Root CA.
function recommendedLeafSize(type) {
  return type === "rsa" ? "3072" : "384";
}

module.exports = {
  CHROME_P256_CA_DATE,
  parseKeyInfo,
  rootCaKeyWarning,
  leafKeyWarning,
  recommendedLeafSize,
};
