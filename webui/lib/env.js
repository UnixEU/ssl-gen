const fs = require("fs");
const path = require("node:path");

const ENV_KEYS = [
  "ROOT_CA_NAME",
  "ROOT_CA_COUNTRY",
  "ROOT_CA_STATE",
  "ROOT_CA_LOCALITY",
  "ROOT_CA_ORGANIZATION",
  "ROOT_CA_ORGANIZATIONAL_UNIT",
  "ROOT_CA_COMMON_NAME",
  "ROOT_CA_VALIDITY_DAYS",
  "ROOT_CA_PASSPHRASE",
  "ROOT_CA_KEY_TYPE",
  "ROOT_CA_KEY_SIZE",
  "CERT_NAME",
  "CERT_COUNTRY",
  "CERT_STATE",
  "CERT_LOCALITY",
  "CERT_ORGANIZATION",
  "CERT_ORGANIZATIONAL_UNIT",
  "CERT_COMMON_NAME",
  "CERT_DNS_NAMES",
  "CERT_IP_ADDRESSES",
  "CERT_VALIDITY_DAYS",
  "KEY_TYPE",
  "KEY_SIZE",
  "SIGNATURE_DIGEST",
  "FORCE_REGENERATE",
  "EXPORT_P12",
  "P12_PASSWORD",
  "WEBUI_PORT",
  "WEBUI_BIND",
];

const ENV_SECTIONS = {
  rootCa: {
    title: "Root CA",
    keys: [
      "ROOT_CA_NAME",
      "ROOT_CA_COUNTRY",
      "ROOT_CA_STATE",
      "ROOT_CA_LOCALITY",
      "ROOT_CA_ORGANIZATION",
      "ROOT_CA_ORGANIZATIONAL_UNIT",
      "ROOT_CA_COMMON_NAME",
      "ROOT_CA_VALIDITY_DAYS",
      "ROOT_CA_PASSPHRASE",
      "ROOT_CA_KEY_TYPE",
      "ROOT_CA_KEY_SIZE",
    ],
  },
  certificate: {
    title: "Certificate",
    keys: [
      "CERT_NAME",
      "CERT_COUNTRY",
      "CERT_STATE",
      "CERT_LOCALITY",
      "CERT_ORGANIZATION",
      "CERT_ORGANIZATIONAL_UNIT",
      "CERT_COMMON_NAME",
      "CERT_DNS_NAMES",
      "CERT_IP_ADDRESSES",
      "CERT_VALIDITY_DAYS",
      "KEY_TYPE",
      "KEY_SIZE",
    ],
  },
  advanced: {
    title: "Advanced",
    keys: ["SIGNATURE_DIGEST", "FORCE_REGENERATE", "EXPORT_P12", "P12_PASSWORD"],
  },
  webui: {
    title: "Web UI",
    keys: ["WEBUI_BIND", "WEBUI_PORT"],
  },
};

const ENV_COMMENTS = {
  ROOT_CA_NAME: "Root CA identity and file naming",
  ROOT_CA_COUNTRY: "Root CA distinguished name fields",
  ROOT_CA_PASSPHRASE:
    "Optional passphrase to encrypt the Root CA private key (leave empty for none)",
  CERT_NAME: "SSL certificate identity and file naming",
  CERT_COUNTRY: "SSL certificate distinguished name fields",
  CERT_DNS_NAMES:
    "Subject Alternative Names (SAN), separated by commas\n# IP addresses in this list are auto-detected and added as IP SAN entries",
  CERT_IP_ADDRESSES:
    "Optional additional IP SAN entries, separated by commas",
  CERT_VALIDITY_DAYS: "SSL certificate validity in days",
  ROOT_CA_KEY_TYPE:
    "Root CA key algorithm: ec or rsa. Leave empty to use KEY_TYPE.\nOnly used when a new Root CA is created; an existing Root CA keeps its key.",
  ROOT_CA_KEY_SIZE:
    "Root CA key size.\nEC: 384 (P-384 / secp384r1, recommended), 521 (P-521 / secp521r1), or 256 (P-256 / prime256v1).\n  P-256 is NOT recommended for CAs: Chrome distrusts CA certificates with P-256 keys\n  that chain to public roots from 2027-03-15. Private roots are not affected.\nRSA: 3072 or 4096 (recommended), or 2048 (legacy).\nLeave empty to use KEY_SIZE (or the historical default when that is empty too).",
  KEY_TYPE: "Certificate key algorithm: ec or rsa",
  KEY_SIZE:
    "Key size for the certificate.\nEC: 384 (P-384 / secp384r1, recommended by CNSA 1.0 and Let's Encrypt), 256 (P-256 / prime256v1,\n  widely compatible), or 521 (P-521 / secp521r1, not accepted by Chrome for TLS).\nRSA: 3072 or 4096 (recommended), or 2048 (legacy).\nLeave empty to keep the historical default: P-256, or a 2048-bit RSA certificate\n(and a 4096-bit RSA Root CA when ROOT_CA_KEY_SIZE is empty too).",
  SIGNATURE_DIGEST:
    "Signature digest: auto, sha256, sha384, or sha512.\nauto matches the Root CA key: P-256 sha256, P-384 sha384, P-521 sha512,\nRSA 2048 sha256, RSA 3072 and 4096 sha384.",
  FORCE_REGENERATE:
    "Overwrite an existing certificate with the same CERT_NAME: yes or no",
  EXPORT_P12: "Export a PKCS#12 (.p12) bundle: yes or no",
  P12_PASSWORD: "Password used for the exported .p12 file",
  WEBUI_BIND: "Bind address for the web UI (localhost only)",
  WEBUI_PORT: "Port for the web UI on the bind address",
};

function trim(value) {
  return String(value).trim();
}

const RSA_KEY_SIZES = ["2048", "3072", "4096"];
const EC_KEY_SIZES = ["256", "384", "521"];

const SIGNATURE_DIGESTS = ["auto", "sha256", "sha384", "sha512"];

function keySizeError(keyType, keySize, label = "KEY_SIZE") {
  const type = trim(keyType || "");
  if (type !== "rsa" && type !== "ec") {
    return null;
  }

  const raw = trim(keySize ?? "");
  if (!raw) {
    return null;
  }

  const allowed = type === "rsa" ? RSA_KEY_SIZES : EC_KEY_SIZES;
  if (allowed.includes(raw)) {
    return null;
  }

  return type === "rsa"
    ? `${label} for rsa must be 2048, 3072, or 4096`
    : `${label} for ec must be 256, 384, or 521`;
}

function parseEnvFile(content) {
  const values = {};
  const lines = content.split(/\r?\n/);

  for (const line of lines) {
    if (!line || line.startsWith("#")) {
      continue;
    }

    const normalized = line.replace(/^\s*export\s+/, "");
    const separator = normalized.indexOf("=");
    if (separator === -1) {
      continue;
    }

    const key = trim(normalized.slice(0, separator));
    let value = normalized.slice(separator + 1);

    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }

    values[key] = value;
  }

  return values;
}

function readEnvFile(envPath) {
  if (!fs.existsSync(envPath)) {
    throw new Error(`.env file not found at ${envPath}`);
  }

  const content = fs.readFileSync(envPath, "utf8");
  const values = parseEnvFile(content);

  for (const key of ENV_KEYS) {
    if (!(key in values)) {
      values[key] = "";
    }
  }

  return values;
}

function readSavedEnvValues(envPath) {
  if (!fs.existsSync(envPath)) {
    return { exists: false, values: {} };
  }

  const parsed = parseEnvFile(fs.readFileSync(envPath, "utf8"));
  const values = {};

  for (const key of ENV_KEYS) {
    if (Object.prototype.hasOwnProperty.call(parsed, key)) {
      values[key] = parsed[key];
    }
  }

  return { exists: true, values };
}

function readMergedEnv(envPath, examplePath) {
  if (!examplePath || !fs.existsSync(examplePath)) {
    throw new Error(`.env.example file not found at ${examplePath}`);
  }

  const defaults = readEnvFile(examplePath);
  const saved = readSavedEnvValues(envPath);
  const values = { ...defaults, ...saved.values };

  // A .env written before the Root CA key settings existed used KEY_TYPE and KEY_SIZE
  // for the Root CA too. Show those effective values instead of the new defaults so
  // that generating with an older .env behaves exactly as it did.
  if (
    saved.exists &&
    !("ROOT_CA_KEY_TYPE" in saved.values) &&
    !("ROOT_CA_KEY_SIZE" in saved.values)
  ) {
    const type = trim(values.KEY_TYPE || "ec");
    values.ROOT_CA_KEY_TYPE = type;
    values.ROOT_CA_KEY_SIZE = trim(values.KEY_SIZE ?? "") || (type === "rsa" ? "4096" : "256");
  }

  return {
    values,
    defaults,
    envExists: saved.exists,
  };
}

function serializeEnvFile(values) {
  const emitted = new Set();
  const lines = [];

  const writeKey = (key) => {
    if (emitted.has(key)) {
      return;
    }

    const comment = ENV_COMMENTS[key];
    if (comment) {
      for (const commentLine of comment.split("\n")) {
        lines.push(`# ${commentLine}`);
      }
    }

    const value = values[key] ?? "";
    lines.push(`${key}=${value}`);
    emitted.add(key);
  };

  for (const section of Object.values(ENV_SECTIONS)) {
    for (const key of section.keys) {
      writeKey(key);
    }
    lines.push("");
  }

  for (const key of ENV_KEYS) {
    writeKey(key);
  }

  while (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }

  return `${lines.join("\n")}\n`;
}

const SECRET_FIELDS = ["ROOT_CA_PASSPHRASE", "P12_PASSWORD"];

function publicConfig(values) {
  const { ROOT_CA_PASSPHRASE, P12_PASSWORD, ...publicValues } = values;
  return publicValues;
}

function secretStatus(values) {
  return Object.fromEntries(SECRET_FIELDS.map((key) => [key, Boolean(values[key])]));
}

function writeEnvFile(envPath, values) {
  const content = serializeEnvFile(values);
  const temporary = fs.mkdtempSync(envPath + ".tmp-");
  const staged = path.join(temporary, "config");
  try {
    fs.writeFileSync(staged, content, { encoding: "utf8", mode: 0o600, flag: "wx" });
    fs.renameSync(staged, envPath);
  } finally {
    fs.rmSync(temporary, { recursive: true, force: true });
  }
  return content;
}

function validateConfig(values) {
  const errors = [];
  for (const key of ENV_KEYS) {
    if (values[key] != null && (typeof values[key] !== "string" || /[\r\n\0]/.test(values[key]))) {
      errors.push(`${key} must be a single line of text`);
    }
  }
  if (errors.length) return errors;

  const requireValue = (key, label) => {
    if (!trim(values[key] ?? "")) {
      errors.push(`${label} is required`);
    }
  };

  const safeName = (key, label) => {
    const value = values[key] ?? "";
    if (value && !/^[a-zA-Z0-9_-][a-zA-Z0-9._-]*$/.test(value)) {
      errors.push(
        `${label} may only contain letters, numbers, dots, underscores, and hyphens`,
      );
    }
  };

  const country = (key, label) => {
    const value = values[key] ?? "";
    if (value && !/^[A-Za-z]{2}$/.test(value)) {
      errors.push(`${label} must be a two-letter country code`);
    }
  };

  const positiveInt = (key, label) => {
    const value = values[key] ?? "";
    if (!/^[0-9]+$/.test(value) || Number(value) <= 0) {
      errors.push(`${label} must be a positive integer`);
    }
  };

  requireValue("ROOT_CA_NAME", "ROOT_CA_NAME");
  requireValue("CERT_NAME", "CERT_NAME");
  requireValue("CERT_COMMON_NAME", "CERT_COMMON_NAME");
  requireValue("CERT_DNS_NAMES", "CERT_DNS_NAMES");

  safeName("ROOT_CA_NAME", "ROOT_CA_NAME");
  safeName("CERT_NAME", "CERT_NAME");
  if (values.CERT_NAME === values.ROOT_CA_NAME) {
    errors.push("Certificate name must differ from the Root CA name");
  }
  if (/(?:-server|-fullchain)$/.test(values.CERT_NAME ?? "")) {
    errors.push("Certificate name uses a reserved bundle suffix");
  }
  country("ROOT_CA_COUNTRY", "ROOT_CA_COUNTRY");
  country("CERT_COUNTRY", "CERT_COUNTRY");
  positiveInt("ROOT_CA_VALIDITY_DAYS", "ROOT_CA_VALIDITY_DAYS");
  positiveInt("CERT_VALIDITY_DAYS", "CERT_VALIDITY_DAYS");

  if (!["ec", "rsa"].includes(values.KEY_TYPE ?? "ec")) {
    errors.push("KEY_TYPE must be 'ec' or 'rsa'");
  } else {
    const sizeError = keySizeError(values.KEY_TYPE ?? "ec", values.KEY_SIZE);
    if (sizeError) {
      errors.push(sizeError);
    }
  }

  const rootKeyType = trim(values.ROOT_CA_KEY_TYPE ?? "");
  if (!["", "ec", "rsa"].includes(rootKeyType)) {
    errors.push("ROOT_CA_KEY_TYPE must be 'ec' or 'rsa' (or empty to use KEY_TYPE)");
  } else {
    const effectiveType = rootKeyType || values.KEY_TYPE || "ec";
    const rootSizeError = keySizeError(
      effectiveType,
      values.ROOT_CA_KEY_SIZE,
      "ROOT_CA_KEY_SIZE",
    );
    if (rootSizeError) {
      errors.push(rootSizeError);
    }
  }

  const digest = trim(values.SIGNATURE_DIGEST ?? "");
  if (digest && !SIGNATURE_DIGESTS.includes(digest)) {
    errors.push("SIGNATURE_DIGEST must be auto, sha256, sha384, or sha512");
  }

  const dnsNames = (values.CERT_DNS_NAMES ?? "")
    .split(",")
    .map(trim)
    .filter(Boolean);
  const ipAddresses = (values.CERT_IP_ADDRESSES ?? "")
    .split(",")
    .map(trim)
    .filter(Boolean);

  if (dnsNames.length + ipAddresses.length === 0) {
    errors.push(
      "At least one SAN entry is required in CERT_DNS_NAMES or CERT_IP_ADDRESSES",
    );
  }

  if (!dnsNames.includes(trim(values.CERT_COMMON_NAME ?? ""))) {
    errors.push("CERT_COMMON_NAME must appear in CERT_DNS_NAMES");
  }

  const bind = trim(values.WEBUI_BIND ?? "127.0.0.1");
  if (bind !== "127.0.0.1") {
    errors.push("WEBUI_BIND must be 127.0.0.1");
  }

  const port = Number(values.WEBUI_PORT ?? "8443");
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    errors.push("WEBUI_PORT must be a valid port number");
  }

  return errors;
}

module.exports = {
  ENV_SECTIONS,
  readEnvFile,
  readMergedEnv,
  writeEnvFile,
  publicConfig,
  secretStatus,
  validateConfig,
  keySizeError,
};