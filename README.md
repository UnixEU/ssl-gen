# SSL Certificate Generator

A Docker-based tool for creating self-signed SSL certificates with a reusable local Root CA. Configure everything through a single `.env` file and run one command to generate certificates.

## Goal

Provide one place to create and manage self-signed SSL certificates for local development. The project generates a private Root CA, uses it to sign server certificates, and stores all artifacts under `./certs/<ROOT_CA_NAME>/`. When you need more certificates later, it reuses the existing Root CA instead of creating a new one. A local web UI can edit the same `.env` file and generate certificates into that folder.

## Table of Contents

1. [Requirements](#1-requirements)
2. [Project Structure](#2-project-structure)
3. [Setup](#3-setup)
4. [Configuration](#4-configuration)
5. [Generating Your First Certificate](#5-generating-your-first-certificate)
6. [Generating Additional Certificates](#6-generating-additional-certificates)
7. [Web UI](#7-web-ui)
8. [Using the Certificates](#8-using-the-certificates)
9. [Trusting the Root CA Locally](#9-trusting-the-root-ca-locally)
10. [Security Notes](#10-security-notes)
11. [Testing](#11-testing)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. Requirements

Install these before generating certificates:

- [Docker](https://docs.docker.com/get-docker/)
- [Docker Compose](https://docs.docker.com/compose/install/) (v2+)
- `make` (optional, for convenience commands)

Ensure Docker is running before you generate certificates.

---

## 2. Project Structure

```
.
├── Dockerfile             # Alpine image with OpenSSL for certificate generation
├── docker-compose.yaml    # ssl-gen and webui services; project bind-mounted at /project
├── Makefile               # Convenience commands (setup, certs, webui, test, reset)
├── .env.example           # Configuration template (committed to git)
├── .env                   # Your local configuration (not committed)
├── certs/                 # Generated output: ./certs/<ROOT_CA_NAME>/
├── README.md
├── scripts/
│   ├── generate-certs.sh  # Certificate generation logic
│   ├── generate.sh        # Wrapper for docker compose run --rm ssl-gen generate
│   ├── generate-ui-ssl.sh # Self-signed TLS certificate for the web UI
│   ├── test.sh            # Wrapper for docker compose run --rm ssl-gen test
│   └── reset-project.sh   # Restore the project to template defaults
└── webui/                 # Local HTTPS UI (separate Node image)
    ├── Dockerfile
    ├── server.js
    └── public/
```

Generated certificates are written to `./certs/<ROOT_CA_NAME>/` (for example, `./certs/my-root-ca/`). Each Root CA has its own directory inside `certs/`. The `ssl-gen` and `webui` services both bind-mount the project directory, so files created in the container stay in that folder on the host.

---

## 3. Setup

Copy the template configuration to create your local `.env`:

```bash
make setup
```

Or manually:

```bash
cp .env.example .env
```

Edit `.env` with your Root CA and certificate details before generating.

---

## 4. Configuration

All settings live in `.env`. File and folder names are taken directly from `ROOT_CA_NAME` and `CERT_NAME`.

### Root CA Settings

| Variable | Description |
|----------|-------------|
| `ROOT_CA_NAME` | Folder name and base filename for the Root CA |
| `ROOT_CA_COUNTRY` | Two-letter country code (e.g. `US`) |
| `ROOT_CA_STATE` | State or province |
| `ROOT_CA_LOCALITY` | City or locality |
| `ROOT_CA_ORGANIZATION` | Organization name |
| `ROOT_CA_ORGANIZATIONAL_UNIT` | Department or unit |
| `ROOT_CA_COMMON_NAME` | Common Name (CN) for the Root CA |
| `ROOT_CA_VALIDITY_DAYS` | Root CA validity period in days |
| `ROOT_CA_PASSPHRASE` | Optional passphrase to encrypt the Root CA private key |
| `ROOT_CA_KEY_TYPE` | Root CA key algorithm: `ec` or `rsa`. Empty uses `KEY_TYPE`. Default `ec` |
| `ROOT_CA_KEY_SIZE` | Root CA key size: EC `256`, `384`, or `521`, or RSA `2048`, `3072`, or `4096`. Default `384`. Empty uses `KEY_SIZE`. See [Key types, curves, and digests](#key-types-curves-and-digests) |

### SSL Certificate Settings

| Variable | Description |
|----------|-------------|
| `CERT_NAME` | Base filename for the server certificate, key, and CSR |
| `CERT_COUNTRY` | Two-letter country code |
| `CERT_STATE` | State or province |
| `CERT_LOCALITY` | City or locality |
| `CERT_ORGANIZATION` | Organization name |
| `CERT_ORGANIZATIONAL_UNIT` | Department or unit |
| `CERT_COMMON_NAME` | Common Name (CN), typically the primary hostname |
| `CERT_DNS_NAMES` | SAN entries, separated by commas (IPs are auto-detected) |
| `CERT_IP_ADDRESSES` | Optional extra IP SAN entries, separated by commas |
| `CERT_VALIDITY_DAYS` | Certificate validity period in days |
| `KEY_TYPE` | Certificate key algorithm: `ec` or `rsa`. Default `ec` |
| `KEY_SIZE` | Certificate key size: EC `256`, `384`, or `521`, or RSA `2048`, `3072`, or `4096`. Default `384` |

### Advanced Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `SIGNATURE_DIGEST` | `auto` | `auto`, `sha256`, `sha384`, or `sha512`. `auto` matches the Root CA key |
| `FORCE_REGENERATE` | `no` | Set to `yes` to overwrite an existing `CERT_NAME` |
| `EXPORT_P12` | `no` | Export a PKCS#12 (`.p12`) bundle |
| `P12_PASSWORD` | blank | Required when exporting a new `.p12` bundle |

### Web UI Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `WEBUI_BIND` | `127.0.0.1` | Host address published for the web UI. Must be `127.0.0.1` |
| `WEBUI_PORT` | `8443` | Host port published for the web UI |

### Sample `.env`

```dotenv
ROOT_CA_NAME=my-root-ca
ROOT_CA_COUNTRY=US
ROOT_CA_STATE=California
ROOT_CA_LOCALITY=San Francisco
ROOT_CA_ORGANIZATION=My Company
ROOT_CA_ORGANIZATIONAL_UNIT=IT Department
ROOT_CA_COMMON_NAME=My Local Root CA
ROOT_CA_VALIDITY_DAYS=3650
ROOT_CA_PASSPHRASE=
ROOT_CA_KEY_TYPE=ec
ROOT_CA_KEY_SIZE=384

CERT_NAME=my-local-cert
CERT_COUNTRY=US
CERT_STATE=California
CERT_LOCALITY=San Francisco
CERT_ORGANIZATION=My Company
CERT_ORGANIZATIONAL_UNIT=Web Services
CERT_COMMON_NAME=localhost
CERT_DNS_NAMES=localhost,*.localhost,127.0.0.1
CERT_IP_ADDRESSES=
CERT_VALIDITY_DAYS=365
KEY_TYPE=ec
KEY_SIZE=384

SIGNATURE_DIGEST=auto
FORCE_REGENERATE=no
EXPORT_P12=no
P12_PASSWORD=

WEBUI_BIND=127.0.0.1
WEBUI_PORT=8443
```

### Field Notes

- **ROOT_CA_NAME** — Controls the output directory (`./certs/my-root-ca/`) and Root CA filenames.
- **CERT_NAME** — Controls server certificate filenames (`my-local-cert.key`, `.csr`, `.crt`, etc.).
- **CERT_DNS_NAMES** — Hostnames and IP addresses, comma-separated. IPs like `127.0.0.1` are automatically added as IP SAN entries.
- **CERT_COMMON_NAME** — Must appear in `CERT_DNS_NAMES`.
- **Values with spaces** — Work without quotes (e.g. `IT Department`). Quoting is optional.
- **ROOT_CA_KEY_TYPE / ROOT_CA_KEY_SIZE** — Key for a Root CA that is created in this run. An existing Root CA key is reused and never resized. Leave both empty to use `KEY_TYPE` and `KEY_SIZE`, which is how earlier versions behaved.
- **KEY_TYPE / KEY_SIZE** — Key for the certificate. For `ec`, `256` is P-256 (`prime256v1`), `384` is P-384 (`secp384r1`), and `521` is P-521 (`secp521r1`). For `rsa`, use `2048`, `3072`, or `4096`. When no size is set at all, the historical defaults apply: P-256, or a 4096-bit RSA Root CA and a 2048-bit RSA certificate. See [Key types, curves, and digests](#key-types-curves-and-digests).
- **SIGNATURE_DIGEST** — Digest used to sign the Root CA and the certificate. `auto` picks one that matches the key of the Root CA doing the signing. Set `sha256`, `sha384`, or `sha512` to override it.
- **FORCE_REGENERATE** — When `no`, re-running with the same `CERT_NAME` skips generation and prints a message.
- **WEBUI_BIND / WEBUI_PORT** — Host address and port used by `make webui`. `WEBUI_BIND` must stay `127.0.0.1`.

### Key types, curves, and digests

New Root CAs and certificates default to **ECDSA P-384** signed with **SHA-384**. Older settings still work.

| Choice | Root CA | Certificate | Notes |
|--------|---------|-------------|-------|
| EC P-384 (`384`) | Recommended | Recommended | CNSA 1.0 and Let's Encrypt recommend P-384 |
| EC P-256 (`256`) | Not recommended | Fine | From 2027-03-15 Chrome distrusts CA certificates with P-256 keys that chain to public roots. A private Root CA you install yourself is not affected, but new Root CAs should use P-384 |
| EC P-521 (`521`) | Limited support | Limited support | Chrome does not accept P-521 server certificates. Use it only for non-browser clients |
| RSA 3072 or 4096 | Recommended | Recommended | CNSA 1.0 allows RSA 3072 or larger |
| RSA 2048 | Legacy | Legacy | Still accepted, but marked legacy |

With `SIGNATURE_DIGEST=auto` the digest follows the key that signs: P-256 uses SHA-256, P-384 uses SHA-384, P-521 uses SHA-512, RSA 2048 uses SHA-256, and RSA 3072 or larger uses SHA-384. The digest of a certificate follows the Root CA that signs it, so a P-384 certificate signed by an older P-256 Root CA is signed with SHA-256.

**Existing files keep working.**

- A `.env` from an earlier version has no `ROOT_CA_KEY_TYPE` or `ROOT_CA_KEY_SIZE`. A new Root CA then uses `KEY_TYPE` and `KEY_SIZE`, exactly as before. Only `.env.example` and a fresh `.env` created from it use P-384.
- An existing Root CA is reused as is. Signing a certificate with an existing P-256 or RSA 2048 Root CA still works. The script prints a warning, and the web UI shows a **Replace CA** badge, because that Root CA should be replaced with a P-384 one.
- Ed25519 is not offered. Browsers do not accept Ed25519 certificates for TLS, so it would not help the main use of this tool.

To replace an old Root CA, use a new `ROOT_CA_NAME` (or delete the old store), generate with the defaults, and install the new Root CA in your trust stores.

---

## 5. Generating Your First Certificate

Once `.env` is configured:

```bash
make certs
```

Or:

```bash
./scripts/generate.sh
```

Or:

```bash
docker compose run --rm ssl-gen
```

The tool creates a new Root CA and signs your first certificate. On success it prints validity dates and platform-specific trust commands.

Output in `./certs/<ROOT_CA_NAME>/`:

```
certs/my-root-ca/
├── my-root-ca.key
├── my-root-ca.crt
├── my-local-cert.key
├── my-local-cert.csr
├── my-local-cert.crt
├── my-local-cert.pem
├── my-local-cert-fullchain.pem
├── my-local-cert.p12
└── my-local-cert-extensions.cnf
```

---

## 6. Generating Additional Certificates

When you need another certificate under an existing Root CA:

1. Keep `ROOT_CA_NAME` unchanged.
2. Update `CERT_NAME` and certificate-specific fields.
3. Run `make certs` again.

If a certificate with the same `CERT_NAME` already exists, generation is skipped unless `FORCE_REGENERATE=yes`.

Example — add a certificate for an API service:

```dotenv
ROOT_CA_NAME=my-root-ca
CERT_NAME=api-local-cert
CERT_COMMON_NAME=api.localhost
CERT_DNS_NAMES=api.localhost,*.api.localhost
FORCE_REGENERATE=no
```

---

## 7. Web UI

The web UI is a separate container. It edits `.env`, runs certificate generation, and lists stores under `./certs/`. Start it with:

```bash
make webui
```

Or:

```bash
docker compose up --build -d webui
```

Open `https://127.0.0.1:8443` by default. The host address and port come from `WEBUI_BIND` and `WEBUI_PORT` in `.env` (see [Web UI Settings](#web-ui-settings)). `WEBUI_BIND` must be `127.0.0.1`. After changing either value, recreate the container so Docker republishes the port:

```bash
docker compose up --build -d webui
```

Stop the UI with:

```bash
make webui-down
```

On startup the UI creates its own self-signed HTTPS certificate in `ui-ssl/`. Accept that certificate in the browser to open the UI. To trust certificates you generate, install the Root CA from `./certs/<ROOT_CA_NAME>/`.

Generated files still land in `./certs/<ROOT_CA_NAME>/` because the web UI bind-mounts the project directory at `/project`, the same way the `ssl-gen` service does. The dashboard lists Root CAs and certificates that are expired or within 30 days of `notAfter`.

Screen recordings and screenshots — TAR export and import, hierarchy, presets, Trust Guide, and search — are in [docs/media](docs/media/).

### Downloads

On the Certificates page, or from a node on Hierarchy, download the files that exist for a Root CA or a signed certificate:

- `.crt` — the public certificate
- **Server bundle** — `<name>-server.pem`, containing the leaf and its intermediate if configured.
- **Full chain** — `<name>-fullchain.pem`, when the generator wrote one
- `.p12` — the PKCS#12 bundle, when `EXPORT_P12` produced one
- `.key` — the private key, after you confirm the prompt

The `.key` button is marked secret. The prompt tells you that anyone with the file can impersonate the certificate. The detail dialog also copies the path under `./certs/<ROOT_CA_NAME>/` and the public PEM.

### Export and import

Dashboard and Certificates offer **Import**, **Export selected**, and **Export All**. Check a Root CA, a certificate, or both, then **Export selected**. If nothing is checked, **Export selected** stays disabled. A checked Root CA can be the full store or only the public Root CA. A checked certificate exports that certificate (and the public Root CA a relying party needs) without the rest of the project. Each Root CA card still has **Export TAR**, with the same full-store or Root-CA-only choice. On the Certificates page, each signed certificate still has **Export TAR**.

| Scope | Default contents | File name |
|-------|------------------|-----------|
| Full chain / store | Public files in `./certs/<ROOT_CA_NAME>/` | `ssl-gen-<ROOT_CA_NAME>.tar.gz` |
| Root CA only | That store's public Root CA `.crt` | `ssl-gen-<ROOT_CA_NAME>-root.tar.gz` |
| This certificate | That certificate's public files, plus the public Root CA `.crt` from the same store | `ssl-gen-<ROOT_CA_NAME>-<CERT_NAME>.tar.gz` |
| Selected | The stores and certificates you checked. One item uses that item's file name | `ssl-gen-selected.tar.gz` when more than one item is selected |
| All stores | Public files from every store under `./certs` | `ssl-gen-certs.tar.gz` |

Public files are the `.crt`, `.csr`, `.pem`, full chain, and extensions file when they are on disk. **Root CA only** is just the public Root `.crt`. Check **Include private keys** and confirm to add `.key` and `.p12` for the certificates in that scope, including Root CA keys on a store or all-stores export. On a Root-CA-only export, that option adds the Root CA `.key` and not the other keys in the store. A certificate export adds the key files for the selected certificate and still includes the store's public Root CA `.crt`. Exports stay public-only unless you opt in. Read [Private keys in a TAR](#private-keys-in-a-tar) before you move an archive that contains keys.

Exports include `manifest.json` at the top of the archive. It records `exportedAt`, the scope (`store`, `root`, `certificate`, `selection`, or `all`), the store and certificate name when those apply, and one entry per name with its file paths and `notAfter`. A selection also lists each chosen item. Passphrases and PKCS#12 passwords stay out of it. When an imported archive contains `manifest.json`, import uses it for names and expiry and leaves that file out of `./certs`.

**Encrypt with AES-256-GCM** is optional. The download is then named `.tar.gz.enc`, and import asks for that passphrase. The passphrase is used for that download only. Earlier OpenSSL-encrypted backups can still be imported.

**Import** takes a `.tar`, `.tar.gz`, or encrypted archive from this UI. Pick the file you want. Preview it first. Extraction stays inside `./certs/<store>/`. When a file is already there, choose:

- **Skip** — keep the existing certificate set. This is the default.
- **Rename** — write incoming leaf artifacts with a shared `-imported` suffix. Existing Root CA artifacts stay in place.
- **Overwrite** — replace the supplied artifacts. Confirm **Replace existing files in ./certs** before the import runs.

### Hierarchy

Open **Hierarchy** and select a Root CA. The page draws that CA above the certificates stored in `./certs/<ROOT_CA_NAME>/`. A solid line means the certificate signature verifies against the selected Root CA. A dashed line means the relationship could not be verified. Click a node for the same details and downloads as the Certificates page.

### Generate presets and Trust Guide

**Generate** can start from a preset. Presets fill the certificate name and SAN list and leave the Root CA fields unchanged. Artifacts are still written to `./certs/<ROOT_CA_NAME>/`.

- **localhost** — `localhost`, `*.localhost`, `127.0.0.1`, and `::1`
- **\*.local / LAN IP** — `host.local` and `*.local`, plus an optional LAN address as an IP SAN
- **Wildcard** — `*.<apex>` and the apex name. The field starts at `dev.local`.

Root CA, certificate, and advanced settings stay in collapsible sections. Collapsed sections are still included when you generate. The Root CA and Certificate sections each have a **Key Type** and a **Key Size** dropdown, and Advanced has a **Signature Digest** dropdown. The key sizes are labelled: P-384 and RSA 3072 are marked recommended, P-256 is marked not recommended for CAs, and RSA 2048 is marked legacy. A note under the fields warns about a P-256 or RSA 2048 Root CA. When the Root CA name matches a store that already exists, the note shows that store's real key instead, because the Root CA key settings are ignored for an existing CA. **Reset to default values** loads P-384 from `.env.example`.

The Certificates page, the dashboard, and the Hierarchy view show each Root CA and certificate key (for example `ECDSA P-384 (secp384r1)`) and its signature algorithm. A Root CA with a P-256 or RSA 2048 key gets a **Replace CA** badge with the reason. **Reuse this RootCA** keeps the Root CA key as it is, offers a P-384 (or RSA 3072) key for the new certificate, and shows the warning.

**Trust Guide** lists only Root CAs that exist under `./certs/`. It copies the macOS, Linux, and Windows install commands for the one you select. A name that is only in `.env` or `.env.example`, or a Root CA you already deleted, is not listed. When nothing is on disk, the page says so and hides the install commands and download. **Download Root .crt** saves only the public certificate at `./certs/<ROOT_CA_NAME>/<ROOT_CA_NAME>.crt` for a store that is actually there.

The Certificates page filters the list by name, subject, or SAN.

### Certificate info, conversion, and passwords

From a certificate on the Certificates page, the dashboard, or the detail dialog:

- **Info** shows OpenSSL-style fields for the `.crt` and, when `<name>-fullchain.pem` is present, each certificate in that file: subject, issuer, SANs, validity, serial, SHA-1 and SHA-256 fingerprints, key type, curve or size, signature algorithm, and basic constraints, key usage, and extended key usage. The chain is marked incomplete when the last certificate is not self-signed, and the order is marked wrong when a signature does not verify against the next issuer or the file does not start with this certificate.
- **Convert** turns one X.509 certificate between PEM and DER. An unencrypted PEM or DER private key can be converted as well. Download the result, save it in the same store (`name.der` / `name.pem`, or `name-key.der` / `name-key.pem` for a key), or both. An existing file is kept until you confirm overwrite. PKCS#12 and encrypted keys are refused here; change those passwords instead.
- **Change password** rewrites a private key or `.p12` that is already in the store. The current password is required when one is set. An unencrypted key, or a file with an empty password, can take a new password with the current field left blank. Type the new password twice. An empty password cannot replace an empty password.

These actions stay inside `./certs`. Password changes and private-key conversion rewrite secret material. The UI remains localhost-only.

---

## 8. Using the Certificates

### nginx

```nginx
server {
    listen 443 ssl;
    server_name localhost;

    ssl_certificate     /path/to/ssl-gen/certs/my-root-ca/my-local-cert-server.pem;
    ssl_certificate_key /path/to/ssl-gen/certs/my-root-ca/my-local-cert.key;
}
```

### Traefik (file provider)

```yaml
tls:
  certificates:
    - certFile: /path/to/ssl-gen/certs/my-root-ca/my-local-cert.crt
      keyFile: /path/to/ssl-gen/certs/my-root-ca/my-local-cert.key
```

### Node.js (HTTPS)

```javascript
import { readFileSync } from "fs";
import { createServer } from "https";

createServer(
  {
    key: readFileSync("./certs/my-root-ca/my-local-cert.key"),
    cert: readFileSync("./certs/my-root-ca/my-local-cert-server.pem"),
  },
  (req, res) => res.end("ok"),
).listen(443);
```

### Python (HTTPS)

```python
import ssl
from http.server import HTTPServer, SimpleHTTPRequestHandler

httpd = HTTPServer(("localhost", 443), SimpleHTTPRequestHandler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(
    certfile="./certs/my-root-ca/my-local-cert-server.pem",
    keyfile="./certs/my-root-ca/my-local-cert.key",
)
httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
```

Use the `-server.pem` file to serve the leaf and its intermediate, if present. Install the Root CA on clients separately.

---

## 9. Trusting the Root CA Locally

Browsers and tools will not trust self-signed certificates until you install the Root CA. The generator prints exact commands after each run; these are the defaults:

**macOS:**

```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ./certs/my-root-ca/my-root-ca.crt
```

**Linux (Debian/Ubuntu):**

```bash
sudo cp ./certs/my-root-ca/my-root-ca.crt /usr/local/share/ca-certificates/my-root-ca.crt
sudo update-ca-certificates
```

**Windows:** Import `my-root-ca.crt` into *Trusted Root Certification Authorities* via `certmgr.msc`.

The web UI [Trust Guide](#generate-presets-and-trust-guide) copies these commands for a Root CA that exists under `./certs/` and downloads the public `.crt` only.

---

## 10. Security Notes

Private keys (`.key`) and `.p12` files are created with `chmod 600`.

### Private keys in a TAR

A TAR that includes private keys is a secrets backup. Treat it like a password-vault dump: anyone who has the file can impersonate those certificates. Prefer the default public-only export unless you need the keys to restore a machine. Do not email the archive, paste it into chat, commit it, or leave it in a shared folder. An encrypted archive is still that backup; keep its passphrase apart from the file. `manifest.json` lists certificate names, file names, `notAfter`, and `exportedAt`. Import refuses paths that leave `./certs`.

- Root CA and server keys are stored in plain files on disk. Restrict filesystem access to `./certs/<ROOT_CA_NAME>/`.
- Set `ROOT_CA_PASSPHRASE` to encrypt the Root CA private key. You will need it when signing new certificates.
- Self-signed certificates are intended for **local development and testing**, not production use.
- Do not commit `.env`, generated keys, or certificate archives to version control. The web UI listens on localhost (`WEBUI_BIND` must stay `127.0.0.1`) and requires a local browser session for private downloads and changes.
- PEM/DER conversion and password changes stay inside `./certs` and refuse paths or symlinks that leave it. Passphrases go to OpenSSL through the environment, not command-line arguments. API responses and toasts report success or failure only. Converting a private key, or changing a `.key` or `.p12` password, rewrites secret material on disk. PKCS#12 bundles and encrypted keys are outside the converter.

---

## 11. Testing

Run the automated test suite locally:

```bash
make test
```

Tests build the Docker image, generate certificates using an isolated `.env.test`, verify the chain with `openssl verify`, confirm IP SAN entries, and check skip-on-existing behavior. They also generate Root CA and certificate pairs for P-256, P-384, P-521, and RSA, check the curve and signature algorithm with `openssl x509 -text`, check that an older `.env` and an existing P-256 Root CA still work, and check that invalid key settings are rejected.

CI runs the same tests on push and pull requests via GitHub Actions (`.github/workflows/test.yml`).

---

## 12. Troubleshooting

| Issue | Solution |
|-------|----------|
| `.env file not found` | Run `make setup` or `cp .env.example .env` |
| `required variable 'X' is not set` | Add the missing variable to `.env` |
| `CERT_COMMON_NAME must appear in CERT_DNS_NAMES` | Add the CN to `CERT_DNS_NAMES` |
| `At least one SAN entry is required` | Provide DNS or IP entries in `CERT_DNS_NAMES` or `CERT_IP_ADDRESSES` |
| `Certificate already exists` | Change `CERT_NAME` or set `FORCE_REGENERATE=yes` |
| `ROOT_CA_KEY_SIZE for ec must be 256, 384, or 521` | The size must match `ROOT_CA_KEY_TYPE` (or `KEY_TYPE` when that is empty) |
| `Warning: the Root CA '...' uses an ECDSA P-256 key` | The Root CA was created with P-256. It still signs, but create a new Root CA with P-384 |
| `Could not unlock existing Root CA key` | Set the correct `ROOT_CA_PASSPHRASE` for an encrypted CA |
| Permission errors on output folder | Ensure the project directory is writable by Docker |
| Browser still shows untrusted cert | Install the Root CA certificate in your system trust store |
## Local PKI operations

### Renewal and deployment verification

Run the maintenance CLI from the repository root with Node.js 20+ and OpenSSL installed. `check` reports expiry for all stores by default and exits with status 1 when a check fails or a certificate is due within the configured window. To check a deployed certificate, pass its DNS name or IP and optionally its port.

```sh
node webui/certctl.js check --days 45
node webui/certctl.js check my-root-ca my-local-cert --host app.example.test --port 443
node webui/certctl.js renew my-root-ca my-local-cert
node webui/certctl.js renew my-root-ca my-local-cert --apply
```

Select the target CA in `.env` before renewal. The first renewal command previews the existing SANs and the configured validity period. Applying generates and verifies the replacement before publishing it, then prints the location of the previous artifacts. Deploy the new certificate and matching key as a pair, reload the service, and run the deployment check. To roll back the service, redeploy the previous certificate and matching key from the reported `.previous.*` directory and reload. Keep that directory private.

Use `<name>-server.pem` for the TLS server's certificate file. It contains the leaf and its intermediate when one is used. Install the Root CA separately on clients. Existing `<name>-fullchain.pem` consumers can continue to use that artifact, which includes the root.

### Issuing with an offline root

Keep the Root CA key on the offline machine. Copy the public Root CA certificate to `certs/<store>/<store>.crt`. Install one directly signed intermediate's PEM certificate and private key at `certs/<store>/.issuer/cert.pem` and `certs/<store>/.issuer/key.pem`. Restrict access to the private key. The intermediate must be a CA permitted to sign certificates, and the generator checks it against the public root. Back up the intermediate separately in your offline recovery procedure. Standard UI archive exports omit the hidden issuer directory.

Set `ROOT_CA_NAME` to the store name. For an encrypted intermediate, enter its passphrase at the CLI prompt or in the signing passphrase field on the Generate form. For a scripted run, supply `SSL_GEN_CA_PASSPHRASE` from your secret manager. The UI can use a saved passphrase when the field is left blank. In Configuration, select **Remove saved password** and save to clear a stored value.

To sign a service-owned key, have the service operator supply a PEM CSR. Review the requested identities with `openssl req -in service.csr -noout -verify -text`. Set the approved subject and SANs in `.env`, choose a dedicated `CERT_NAME`, and set `EXPORT_P12=no`. The generator verifies the CSR signature, uses the approved configuration for subject and SANs, and retains the service's public key in the issued certificate.

```sh
SSL_GEN_CSR=/path/to/service.csr sh scripts/generate-certs.sh
```

Return the server bundle to the service operator. The corresponding private key stays with the service. When using Docker, place the CSR in the mounted project directory and pass its container path with `docker compose run --rm -e SSL_GEN_CSR=/project/service.csr ssl-gen generate`.

### Rotating a Root CA

1. Create a separate store for the successor Root CA. Record its SHA-256 fingerprint and distribute the public root to clients through your existing trust installation channel.
2. Keep both roots trusted during the transition. Reissue each service certificate from the successor CA or its intermediate. Deploy the new certificate and matching key as a pair.
3. Check each deployed service and representative clients. Keep the retiring store and previous deployed artifacts through the rollback window.
4. Remove the retiring root from each client trust store after dependencies migrate. Archive the old CA material offline according to your retention needs.

### Recovering an interrupted write

An abrupt process kill can leave a hidden `.write-lock`. Stop all writers and back up the store, including hidden files, before recovering it. If the published artifacts verify together, retain them. To revert an incomplete issuance, inspect the store's `.issuance.*` directory. For each file marked under `publishing/`, restore its counterpart from `old/` if present. A marked file with no counterpart under `old/` was newly created and can be removed. Import stages files in `.write-lock` and uses the equivalent `publishing-` and `old-` prefixes. Recheck the certificate, chain, and matching key before removing the stale lock. Use a known-good backup if verification fails.
