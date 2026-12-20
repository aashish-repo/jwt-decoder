/**
 * Backend (Node) smoke tests for JwtTools — no browser / Playwright.
 * Run: node test-scenarios.js
 */
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { createHmac, webcrypto } = require("crypto");

const ctx = {
  atob: (s) => Buffer.from(s, "base64").toString("binary"),
  btoa: (s) => Buffer.from(s, "binary").toString("base64"),
  TextEncoder,
  TextDecoder,
  Uint8Array,
  ArrayBuffer,
  Math,
  Date,
  Number,
  Array,
  Object,
  String,
  Boolean,
  Set,
  JSON,
  console,
  crypto: webcrypto,
};
vm.createContext(ctx);
vm.runInContext(
  fs.readFileSync(path.join(__dirname, "jwt-tools.js"), "utf8"),
  ctx
);
const JwtTools = ctx.JwtTools;

let passed = 0;
let failed = 0;

function test(name, fn) {
  const run = async () => {
    try {
      await fn();
      passed += 1;
      console.log(`PASS  ${name}`);
    } catch (error) {
      failed += 1;
      console.error(`FAIL  ${name}`);
      console.error(`      ${error.message}`);
    }
  };
  return run();
}

function b64url(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function signHS256(header, payload, secret) {
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(payload));
  const data = `${h}.${p}`;
  const sig = createHmac("sha256", secret).update(data).digest();
  return `${data}.${b64url(sig)}`;
}

const secret = "your-256-bit-secret";
const now = Math.floor(Date.now() / 1000);

async function main() {
  await test("decode classic HS256 payload", () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "1234567890", name: "John Doe", iat: 1516239022 },
      secret
    );
    const d = JwtTools.decodeJwt(token);
    assert.equal(d.header.json.alg, "HS256");
    assert.equal(d.payload.json.name, "John Doe");
    assert.equal(d.signature.present, true);
    assert.ok(d.segments.header);
    assert.ok(d.stats.includes("HS256"));
  });

  await test("strip Bearer prefix", () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "bearer-user", scope: "read", iat: now, exp: now + 300 },
      secret
    );
    const d = JwtTools.decodeJwt(`Bearer ${token}`);
    assert.equal(d.payload.json.sub, "bearer-user");
    assert.equal(d.token.includes("Bearer"), false);
  });

  await test("verify HS256 with correct secret", async () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "ok", iat: now, exp: now + 60 },
      secret
    );
    const result = await JwtTools.verifyJwt(token, secret);
    assert.equal(result.ok, true);
    assert.equal(result.alg, "HS256");
  });

  await test("verify HS256 rejects wrong secret", async () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "ok", iat: now, exp: now + 60 },
      secret
    );
    const result = await JwtTools.verifyJwt(token, "wrong-secret");
    assert.equal(result.ok, false);
    assert.match(result.message, /invalid/i);
  });

  await test("expired token: decode + time invalid + sig still ok", async () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "u1", role: "admin", iat: now - 7200, exp: now - 3600 },
      secret
    );
    const d = JwtTools.decodeJwt(token);
    assert.equal(d.validity.valid, false);
    assert.ok(d.insights.some((i) => i.claim === "exp" && i.expired));
    assert.ok(d.lifetime);
    const v = await JwtTools.verifyJwt(token, secret);
    assert.equal(v.ok, true);
  });

  await test("nbf future: not yet valid", () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "u2", iat: now, nbf: now + 3600, exp: now + 7200 },
      secret
    );
    const d = JwtTools.decodeJwt(token);
    assert.equal(d.validity.valid, false);
    assert.ok(d.insights.some((i) => i.claim === "nbf" && i.notYetValid));
  });

  await test("valid-at simulator: future time makes nbf valid", () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "u2", iat: now, nbf: now + 3600, exp: now + 7200 },
      secret
    );
    const later = JwtTools.decodeJwt(token, { atSec: now + 4000 });
    assert.equal(later.validity.valid, true);
  });

  await test("security audit: long-lived token", () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "u3", iat: now - 10, exp: now + 86400 * 90 },
      secret
    );
    const d = JwtTools.decodeJwt(token);
    assert.ok(d.findings.some((f) => f.code === "long_lived"));
  });

  await test("security audit: sensitive claim names", () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      {
        sub: "u4",
        password: "hunter2",
        api_key: "sk-test",
        iat: now,
        exp: now + 600,
      },
      secret
    );
    const d = JwtTools.decodeJwt(token);
    assert.ok(d.findings.some((f) => f.code === "sensitive_claim"));
  });

  await test("security audit: alg=none critical", () => {
    const token = `${b64url(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64url(
      JSON.stringify({ sub: "anon", role: "guest" })
    )}.`;
    const d = JwtTools.decodeJwt(token);
    assert.ok(d.findings.some((f) => f.code === "alg_none" && f.level === "critical"));
    assert.equal(d.signature.present, false);
  });

  await test("verify refuses alg=none", async () => {
    const token = `${b64url(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64url(
      JSON.stringify({ sub: "anon" })
    )}.`;
    const result = await JwtTools.verifyJwt(token, secret);
    assert.equal(result.ok, false);
    assert.match(result.message, /unsigned|none/i);
  });

  await test("missing exp warned", () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "noexp", iat: now },
      secret
    );
    const d = JwtTools.decodeJwt(token);
    assert.ok(d.findings.some((f) => f.code === "no_exp"));
  });

  await test("invalid JWT format errors", () => {
    assert.throws(() => JwtTools.decodeJwt("not-a-jwt"), /Invalid JWT/);
    assert.throws(() => JwtTools.decodeJwt(""), /Paste a JWT/);
  });

  await test("share hash round-trip", () => {
    const token = signHS256(
      { alg: "HS256", typ: "JWT" },
      { sub: "share", iat: now, exp: now + 60 },
      secret
    );
    const hash = JwtTools.buildShareHash(token);
    assert.ok(hash.startsWith("#jwt="));
    assert.equal(JwtTools.readShareHash(hash), token);
  });

  await test("verify RS256 with PEM public key", async () => {
    const { privateKey, publicKey } = await webcrypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"]
    );

    const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
    const payload = b64url(
      JSON.stringify({ sub: "rsa-user", iat: now, exp: now + 120 })
    );
    const signingInput = `${header}.${payload}`;
    const sigBuf = await webcrypto.subtle.sign(
      { name: "RSASSA-PKCS1-v1_5" },
      privateKey,
      new TextEncoder().encode(signingInput)
    );
    const token = `${signingInput}.${b64url(Buffer.from(sigBuf))}`;

    const spki = await webcrypto.subtle.exportKey("spki", publicKey);
    const pem =
      "-----BEGIN PUBLIC KEY-----\n" +
      Buffer.from(spki).toString("base64").match(/.{1,64}/g).join("\n") +
      "\n-----END PUBLIC KEY-----";

    const decoded = JwtTools.decodeJwt(token);
    assert.equal(decoded.header.json.alg, "RS256");
    assert.equal(decoded.payload.json.sub, "rsa-user");

    const good = await JwtTools.verifyJwt(token, pem);
    assert.equal(good.ok, true, good.message);

    // Wrong key should fail
    const other = await webcrypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"]
    );
    const otherSpki = await webcrypto.subtle.exportKey("spki", other.publicKey);
    const otherPem =
      "-----BEGIN PUBLIC KEY-----\n" +
      Buffer.from(otherSpki).toString("base64").match(/.{1,64}/g).join("\n") +
      "\n-----END PUBLIC KEY-----";
    const bad = await JwtTools.verifyJwt(token, otherPem);
    assert.equal(bad.ok, false);
  });

  console.log("");
  console.log(`${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
