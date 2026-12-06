const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const tls = require("node:tls");
const net = require("node:net");
const { X509Certificate } = require("node:crypto");
const { spawnSync } = require("node:child_process");
const { parseArgs } = require("node:util");
const { discoverStores, resolveDownloadArtifact } = require("./lib/certs");
const { readMergedEnv, validateConfig, writeEnvFile } = require("./lib/env");

const projectRoot = process.env.PROJECT_ROOT || path.resolve(__dirname, "..");
const DAY = 86400000;

function certificatePath(storeName, certName) {
  return resolveDownloadArtifact(projectRoot, storeName, certName, "crt").filePath;
}

function readCertificate(storeName, certName) {
  return new X509Certificate(fs.readFileSync(certificatePath(storeName, certName)));
}

function compareService(host, port, cert, root) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host,
      port,
      servername: net.isIP(host) ? undefined : host,
      ca: root.toString(),
      // A diagnostic needs to read the presented certificate even after validation fails.
      rejectUnauthorized: false,
      checkServerIdentity: (_, peer) => tls.checkServerIdentity(host, peer),
    }, () => {
      const presented = socket.getPeerX509Certificate();
      const hostnameMatches = presented && (net.isIP(host) ? presented.checkIP(host) :
        presented.checkHost(host, { subject: "never" }));
      console.log(`Expected fingerprint: ${cert.fingerprint256}`);
      console.log(`Presented fingerprint: ${presented?.fingerprint256 || "unavailable"}`);
      console.log(`TLS verification: ${socket.authorized && hostnameMatches ? "passed" :
        socket.authorizationError || "hostname mismatch"}`);
      const same = presented?.fingerprint256 === cert.fingerprint256;
      console.log(`Deployed certificate: ${same ? "matches disk" : "differs from disk"}`);
      const verified = same && socket.authorized && Boolean(hostnameMatches);
      socket.end();
      resolve(verified);
    });
    socket.setTimeout(5000, () => socket.destroy(new Error("TLS connection timed out")));
    socket.once("error", reject);
  });
}

async function check(args, values) {
  const [storeName, certName] = args;
  const days = Number(values.days ?? "30");
  if (!Number.isSafeInteger(days) || days < 0) throw new Error("--days must be a nonnegative integer");
  if (args.length > 2 || (values.host && !certName) || (values.port && !values.host)) {
    throw new Error("Use check [STORE [CERT]] [--days DAYS] [--host HOST --port PORT]");
  }

  const stores = discoverStores(projectRoot).filter((store) => !storeName || store.name === storeName);
  const items = stores.flatMap((store) => [
    ...(certName ? [] : [{ label: store.name, metadata: store.metadata }]),
    ...store.certificates.filter((cert) => !certName || cert.name === certName)
      .map((cert) => ({ label: `${store.name}/${cert.name}`, metadata: cert.metadata })),
  ]);
  if (storeName && !items.length) throw new Error("Certificate selection was not found");
  if (!items.length) console.log("No certificate stores found");

  let due = false;
  const now = Date.now();
  for (const { label, metadata } of items) {
    const remaining = Date.parse(metadata?.notAfter) - now;
    const status = !Number.isFinite(remaining) ? "unreadable" : remaining <= 0 ? "expired" :
      remaining <= days * DAY ? "renewal due" : "valid";
    console.log(`${label}: ${status} (${metadata?.notAfter || "expiry unavailable"})`);
    due ||= status !== "valid";
  }
  if (values.host) {
    const port = Number(values.port ?? "443");
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid TLS port");
    const verified = await compareService(values.host, port, readCertificate(storeName, certName),
      readCertificate(storeName, null));
    due ||= !verified;
  }
  process.exitCode = due ? 1 : 0;
}

function renew(args, values) {
  if (args.length !== 2) throw new Error("Use renew STORE CERT [--apply]");
  const [storeName, certName] = args;
  if (storeName === certName) throw new Error("The Root CA requires its own rotation workflow");
  const certPath = certificatePath(storeName, certName);
  if (!fs.lstatSync(path.join(path.dirname(certPath), `${certName}.key`),
    { throwIfNoEntry: false })?.isFile()) {
    throw new Error("Externally managed keys require a fresh CSR");
  }
  const cert = new X509Certificate(fs.readFileSync(certPath));
  const names = { DNS: [], "IP Address": [] };
  for (const entry of (cert.subjectAltName || "").split(/, */)) {
    const match = /^(DNS|IP Address):([a-z0-9.*:_-]+)$/i.exec(entry);
    if (!match || !names[match[1]] || (match[1] === "IP Address" && !net.isIP(match[2]))) {
      throw new Error("Renewal requires DNS or IP SANs that this generator can preserve");
    }
    names[match[1]].push(match[2]);
  }
  const commonName = cert.toLegacyObject().subject.CN;
  if (!names.DNS.includes(commonName)) {
    throw new Error("The existing certificate needs a common name in its DNS SANs");
  }

  const { values: saved } = readMergedEnv(path.join(projectRoot, ".env"),
    path.join(projectRoot, ".env.example"));
  if (saved.ROOT_CA_NAME !== storeName) {
    throw new Error("Select the target Root CA in .env before renewing");
  }
  const config = {
    ...saved,
    CERT_NAME: certName,
    CERT_COMMON_NAME: commonName,
    CERT_DNS_NAMES: names.DNS.join(","),
    CERT_IP_ADDRESSES: names["IP Address"].join(","),
    FORCE_REGENERATE: "yes",
  };
  const errors = validateConfig(config);
  if (errors.length) throw new Error(errors.join("\n"));
  console.log(`Renew ${storeName}/${certName} for ${config.CERT_VALIDITY_DAYS} days`);
  console.log(`DNS SANs: ${config.CERT_DNS_NAMES}\nIP SANs: ${config.CERT_IP_ADDRESSES || "none"}`);
  if (!values.apply) return;

  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "sslgen-renew-"));
  try {
    const envPath = path.join(temp, "config");
    writeEnvFile(envPath, config);
    const result = spawnSync("sh", [path.join(projectRoot, "scripts", "generate-certs.sh")], {
      env: { ...process.env, ENV_FILE: envPath, SSL_GEN_KEEP_PREVIOUS: "yes" },
      stdio: "inherit",
    });
    if (result.error) throw result.error;
    process.exitCode = result.status ?? 1;
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (command !== "check" && command !== "renew") {
    throw new Error("Use certctl.js check or certctl.js renew");
  }
  const options = command === "check" ?
    { days: { type: "string" }, host: { type: "string" }, port: { type: "string" } } :
    { apply: { type: "boolean" } };
  const { positionals, values } = parseArgs({ args, options, allowPositionals: true });
  if (command === "check") await check(positionals, values);
  else renew(positionals, values);
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 2;
});
