const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { parseKeyInfo, rootCaKeyWarning, leafKeyWarning, recommendedLeafSize } = require("./keys");

function certificateText(keyArgs, digest) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ssl-gen-keys-"));
  const key = path.join(dir, "k.pem");
  const crt = path.join(dir, "c.pem");
  execFileSync("openssl", ["genpkey", ...keyArgs, "-out", key], { stdio: "ignore" });
  execFileSync(
    "openssl",
    ["req", "-x509", "-new", "-nodes", "-key", key, `-${digest}`, "-subj", "/CN=keys-test", "-out", crt],
    { stdio: "ignore" },
  );
  return execFileSync("openssl", ["x509", "-in", crt, "-noout", "-text"], { encoding: "utf8" });
}

test("parseKeyInfo reads the curve, size, and signature digest of EC certificates", () => {
  const cases = [
    ["prime256v1", 256, "P-256", "sha256"],
    ["secp384r1", 384, "P-384", "sha384"],
    ["secp521r1", 521, "P-521", "sha512"],
  ];
  for (const [curve, bits, nist, digest] of cases) {
    const info = parseKeyInfo(
      certificateText(["-algorithm", "EC", "-pkeyopt", `ec_paramgen_curve:${curve}`], digest),
    );
    assert.equal(info.type, "ec");
    assert.equal(info.bits, bits);
    assert.equal(info.curve, curve);
    assert.equal(info.curveLabel, nist);
    assert.equal(info.digest, digest);
    assert.match(info.signatureAlgorithm, new RegExp(`SHA${digest.slice(3)}`, "i"));
    assert.match(info.summary, new RegExp(`^ECDSA ${nist}`));
  }
});

test("parseKeyInfo reads RSA certificates", () => {
  const info = parseKeyInfo(
    certificateText(["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"], "sha384"),
  );
  assert.equal(info.type, "rsa");
  assert.equal(info.bits, 3072);
  assert.equal(info.digest, "sha384");
  assert.equal(info.summary, "RSA 3072-bit");
  assert.equal(parseKeyInfo("").type, "other");
});

test("Root CA warnings flag P-256 and small RSA keys only", () => {
  assert.match(rootCaKeyWarning({ type: "ec", bits: 256 }), /2027-03-15/);
  assert.match(rootCaKeyWarning({ type: "ec", bits: 256 }), /P-384/);
  assert.equal(rootCaKeyWarning({ type: "ec", bits: 384 }), "");
  assert.equal(rootCaKeyWarning({ type: "ec", bits: 521 }), "");
  assert.match(rootCaKeyWarning({ type: "rsa", bits: 2048 }), /legacy/);
  assert.equal(rootCaKeyWarning({ type: "rsa", bits: 3072 }), "");
  assert.equal(rootCaKeyWarning({ type: "rsa", bits: 4096 }), "");
  assert.equal(rootCaKeyWarning(null), "");
});

test("certificate warnings do not penalize P-256 and recommend P-384", () => {
  assert.equal(leafKeyWarning({ type: "ec", bits: 256 }), "");
  assert.equal(leafKeyWarning({ type: "ec", bits: 384 }), "");
  assert.match(leafKeyWarning({ type: "ec", bits: 521 }), /Chrome/);
  assert.match(leafKeyWarning({ type: "rsa", bits: 2048 }), /legacy/);
  assert.equal(recommendedLeafSize("ec"), "384");
  assert.equal(recommendedLeafSize("rsa"), "3072");
});
