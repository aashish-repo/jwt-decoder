(function (global) {
  "use strict";

  function formatError(error) {
    if (!error) return "Something went wrong.";
    if (typeof error === "string") return error;
    return error.message || String(error);
  }

  function base64UrlToBytes(segment) {
    if (typeof segment !== "string" || !segment.length) {
      throw new Error("Empty JWT segment.");
    }

    let base64 = segment.replace(/-/g, "+").replace(/_/g, "/");
    const pad = base64.length % 4;
    if (pad === 1) {
      throw new Error("Invalid base64url padding.");
    }
    if (pad) {
      base64 += "=".repeat(4 - pad);
    }

    try {
      const binary = atob(base64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes;
    } catch {
      throw new Error("Invalid base64url encoding.");
    }
  }

  function bytesToBase64Url(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function bytesToUtf8(bytes) {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      throw new Error("Segment is not valid UTF-8 JSON.");
    }
  }

  function parseJsonSegment(segment, label) {
    const text = bytesToUtf8(base64UrlToBytes(segment));
    try {
      const json = JSON.parse(text);
      return {
        raw: text,
        json,
        pretty: JSON.stringify(json, null, 2),
      };
    } catch {
      throw new Error(`Invalid JSON in JWT ${label}.`);
    }
  }

  function splitToken(token) {
    const trimmed = String(token || "").trim();
    if (!trimmed) {
      throw new Error("Paste a JWT to decode.");
    }

    const cleaned = trimmed.replace(/^Bearer\s+/i, "").trim();
    const parts = cleaned.split(".");

    if (parts.length < 2 || parts.length > 3) {
      throw new Error(
        "Invalid JWT format. Expected header.payload.signature (3 parts)."
      );
    }

    if (!parts[0] || !parts[1]) {
      throw new Error("JWT header and payload cannot be empty.");
    }

    return {
      token: cleaned,
      headerSegment: parts[0],
      payloadSegment: parts[1],
      signatureSegment: parts[2] || "",
      partsCount: parts.length,
      signingInput: `${parts[0]}.${parts[1]}`,
    };
  }

  const TIME_CLAIMS = new Set(["exp", "iat", "nbf", "auth_time"]);

  function looksLikeEpochSeconds(value) {
    return (
      typeof value === "number" &&
      Number.isFinite(value) &&
      value > 1_000_000_000 &&
      value < 10_000_000_000
    );
  }

  function formatClaimTime(seconds) {
    const date = new Date(seconds * 1000);
    if (Number.isNaN(date.getTime())) return null;
    return {
      iso: date.toISOString(),
      local: date.toLocaleString(undefined, {
        dateStyle: "medium",
        timeStyle: "medium",
      }),
    };
  }

  function humanDelta(fromSec, toSec) {
    const delta = toSec - fromSec;
    const abs = Math.abs(delta);
    const mins = Math.round(abs / 60);
    const hours = Math.round(abs / 3600);
    const days = Math.round(abs / 86400);
    let human;
    if (abs < 60) human = `${abs}s`;
    else if (mins < 90) human = `${mins}m`;
    else if (hours < 48) human = `${hours}h`;
    else human = `${days}d`;
    return { delta, human, past: delta <= 0 };
  }

  function buildClaimInsights(payload, atSec) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return [];
    }

    const now = typeof atSec === "number" ? atSec : Math.floor(Date.now() / 1000);
    const insights = [];

    for (const key of Object.keys(payload)) {
      const value = payload[key];
      if (!TIME_CLAIMS.has(key) && !looksLikeEpochSeconds(value)) continue;
      if (!looksLikeEpochSeconds(value)) continue;

      const formatted = formatClaimTime(value);
      if (!formatted) continue;

      const { delta, human } = humanDelta(now, value);
      let relative = "";

      if (key === "exp") {
        relative = delta > 0 ? `expires in ${human}` : `expired ${human} ago`;
      } else if (key === "iat" || key === "auth_time") {
        relative = delta <= 0 ? `issued ${human} ago` : `in ${human}`;
      } else if (key === "nbf") {
        relative =
          delta > 0 ? `valid in ${human}` : `valid since ${human} ago`;
      } else {
        relative = delta <= 0 ? `${human} ago` : `in ${human}`;
      }

      insights.push({
        claim: key,
        value,
        iso: formatted.iso,
        local: formatted.local,
        relative,
        expired: key === "exp" && delta <= 0,
        notYetValid: key === "nbf" && delta > 0,
      });
    }

    return insights;
  }

  function getTokenStats(token, header, payload) {
    const parts = [];
    parts.push(`${token.length.toLocaleString()} chars`);

    if (header && typeof header === "object" && header.alg) {
      parts.push(`alg ${header.alg}`);
    }
    if (header && typeof header === "object" && header.typ) {
      parts.push(`typ ${header.typ}`);
    }

    if (payload && typeof payload === "object" && !Array.isArray(payload)) {
      const keys = Object.keys(payload).length;
      parts.push(`${keys} claim${keys === 1 ? "" : "s"}`);
    }

    return parts.join(" · ");
  }

  const SENSITIVE_CLAIM_HINTS = [
    { re: /password|passwd|pwd/i, label: "password-like" },
    { re: /secret|api[_-]?key|private/i, label: "secret-like" },
    { re: /ssn|credit|card|cvv|pan/i, label: "PII-like" },
    { re: /refresh[_-]?token|access[_-]?token/i, label: "token-in-token" },
  ];

  function auditToken(header, payload, signaturePresent) {
    const findings = [];
    const alg = header && header.alg != null ? String(header.alg) : "";

    if (!alg || alg.toUpperCase() === "NONE") {
      findings.push({
        level: "critical",
        code: "alg_none",
        title: "Unsigned token (alg none)",
        detail:
          "Anyone can forge this JWT. Reject alg=none in production verifiers.",
      });
    }

    if (!signaturePresent && alg && alg.toUpperCase() !== "NONE") {
      findings.push({
        level: "critical",
        code: "missing_sig",
        title: "Signature segment missing",
        detail: `Header says alg=${alg} but the token has no signature part.`,
      });
    }

    if (header && header.alg && typeof header.alg !== "string") {
      findings.push({
        level: "warn",
        code: "alg_type",
        title: "Unusual alg type",
        detail: "alg should be a string (e.g. HS256, RS256).",
      });
    }

    if (payload && typeof payload === "object" && !Array.isArray(payload)) {
      if (!("exp" in payload)) {
        findings.push({
          level: "warn",
          code: "no_exp",
          title: "No exp claim",
          detail:
            "Without expiry, stolen tokens stay valid forever unless you revoke them another way.",
        });
      } else if (looksLikeEpochSeconds(payload.exp) && looksLikeEpochSeconds(payload.iat)) {
        const life = payload.exp - payload.iat;
        if (life > 60 * 60 * 24 * 30) {
          findings.push({
            level: "warn",
            code: "long_lived",
            title: "Very long-lived token",
            detail: `Lifetime is about ${Math.round(life / 86400)} days (iat→exp). Prefer short-lived access tokens.`,
          });
        }
      }

      if (looksLikeEpochSeconds(payload.exp) && looksLikeEpochSeconds(payload.nbf)) {
        if (payload.nbf > payload.exp) {
          findings.push({
            level: "critical",
            code: "nbf_after_exp",
            title: "nbf is after exp",
            detail: "This token can never be valid: not-before is past expiration.",
          });
        }
      }

      for (const key of Object.keys(payload)) {
        for (const hint of SENSITIVE_CLAIM_HINTS) {
          if (hint.re.test(key)) {
            findings.push({
              level: "warn",
              code: "sensitive_claim",
              title: `Sensitive-looking claim: ${key}`,
              detail: `Claim name looks ${hint.label}. JWTs are often logged or stored client-side — avoid secrets in the payload.`,
            });
            break;
          }
        }
      }

      if (typeof payload.jti === "string" && !payload.jti.length) {
        findings.push({
          level: "info",
          code: "empty_jti",
          title: "Empty jti",
          detail: "jti is present but empty — not useful for replay protection.",
        });
      }
    }

    if (header && header.kid === "") {
      findings.push({
        level: "info",
        code: "empty_kid",
        title: "Empty kid",
        detail: "kid is empty; key lookup by kid will fail or fall back unexpectedly.",
      });
    }

    if (!findings.length) {
      findings.push({
        level: "ok",
        code: "clean",
        title: "No obvious red flags",
        detail:
          "Still verify the signature and trust the issuer before accepting this token.",
      });
    }

    return findings;
  }

  function buildLifetime(payload, atSec) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return null;
    }

    const now = typeof atSec === "number" ? atSec : Math.floor(Date.now() / 1000);
    const iat = looksLikeEpochSeconds(payload.iat) ? payload.iat : null;
    const nbf = looksLikeEpochSeconds(payload.nbf) ? payload.nbf : null;
    const exp = looksLikeEpochSeconds(payload.exp) ? payload.exp : null;

    if (iat == null && nbf == null && exp == null) return null;

    const start = iat != null ? iat : nbf != null ? nbf : now - 3600;
    const end = exp != null ? exp : now + 3600;
    const span = Math.max(end - start, 1);
    const clamp = (t) => Math.min(100, Math.max(0, ((t - start) / span) * 100));

    const validNow =
      (nbf == null || now >= nbf) && (exp == null || now < exp);

    return {
      start,
      end,
      now,
      iat,
      nbf,
      exp,
      validNow,
      markers: {
        startPct: 0,
        endPct: 100,
        nowPct: clamp(now),
        nbfPct: nbf != null ? clamp(nbf) : null,
        iatPct: iat != null ? clamp(iat) : null,
        expPct: exp != null ? clamp(exp) : null,
      },
      labels: {
        start: formatClaimTime(start)?.local,
        end: formatClaimTime(end)?.local,
        now: formatClaimTime(now)?.local,
      },
    };
  }

  function evaluateValidity(payload, atSec) {
    const now = typeof atSec === "number" ? atSec : Math.floor(Date.now() / 1000);
    const reasons = [];

    if (payload && typeof payload === "object" && !Array.isArray(payload)) {
      if (looksLikeEpochSeconds(payload.nbf) && now < payload.nbf) {
        reasons.push(`nbf not reached (${humanDelta(now, payload.nbf).human} left)`);
      }
      if (looksLikeEpochSeconds(payload.exp) && now >= payload.exp) {
        reasons.push(`expired (${humanDelta(payload.exp, now).human} ago)`);
      }
    }

    return {
      at: now,
      valid: reasons.length === 0,
      reasons,
    };
  }

  const ALG_MAP = {
    HS256: { type: "hmac", hash: "SHA-256" },
    HS384: { type: "hmac", hash: "SHA-384" },
    HS512: { type: "hmac", hash: "SHA-512" },
    RS256: { type: "rsa", hash: "SHA-256" },
    RS384: { type: "rsa", hash: "SHA-384" },
    RS512: { type: "rsa", hash: "SHA-512" },
    PS256: { type: "rsa-pss", hash: "SHA-256", saltLength: 32 },
    PS384: { type: "rsa-pss", hash: "SHA-384", saltLength: 48 },
    PS512: { type: "rsa-pss", hash: "SHA-512", saltLength: 64 },
    ES256: { type: "ec", hash: "SHA-256", namedCurve: "P-256" },
    ES384: { type: "ec", hash: "SHA-384", namedCurve: "P-384" },
    ES512: { type: "ec", hash: "SHA-512", namedCurve: "P-521" },
  };

  function pemToArrayBuffer(pem) {
    const cleaned = String(pem)
      .replace(/-----BEGIN [^-]+-----/g, "")
      .replace(/-----END [^-]+-----/g, "")
      .replace(/\s+/g, "");
    if (!cleaned) throw new Error("Empty PEM / key material.");
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function secretToBytes(secret) {
    const text = String(secret ?? "");
    if (!text) throw new Error("Enter a secret or public key to verify.");

    // Support base64: / base64url: prefixes for binary secrets
    if (/^base64url:/i.test(text)) {
      return base64UrlToBytes(text.slice(10).trim());
    }
    if (/^base64:/i.test(text)) {
      const raw = text.slice(7).trim().replace(/-/g, "+").replace(/_/g, "/");
      const pad = raw.length % 4 === 0 ? raw : raw + "=".repeat(4 - (raw.length % 4));
      const binary = atob(pad);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
      return bytes;
    }

    return new TextEncoder().encode(text);
  }

  function looksLikePem(value) {
    return /-----BEGIN [\w\s]+-----/.test(String(value || ""));
  }

  async function importVerifyKey(alg, keyMaterial) {
    const conf = ALG_MAP[alg];
    if (!conf) {
      throw new Error(
        `Algorithm ${alg || "(missing)"} is not supported for in-browser verify. Supported: ${Object.keys(ALG_MAP).join(", ")}.`
      );
    }

    if (conf.type === "hmac") {
      const bytes = looksLikePem(keyMaterial)
        ? new Uint8Array(pemToArrayBuffer(keyMaterial))
        : secretToBytes(keyMaterial);
      return crypto.subtle.importKey(
        "raw",
        bytes,
        { name: "HMAC", hash: conf.hash },
        false,
        ["verify"]
      );
    }

    if (!looksLikePem(keyMaterial)) {
      throw new Error(
        `${alg} needs a PEM public key (-----BEGIN PUBLIC KEY----- or -----BEGIN CERTIFICATE-----).`
      );
    }

    const spki = pemToArrayBuffer(keyMaterial);
    const isCert = /BEGIN CERTIFICATE/i.test(keyMaterial);

    if (isCert) {
      throw new Error(
        "Paste the public key PEM (SPKI), not the full certificate. Convert with: openssl x509 -pubkey -noout -in cert.pem"
      );
    }

    if (conf.type === "rsa") {
      return crypto.subtle.importKey(
        "spki",
        spki,
        { name: "RSASSA-PKCS1-v1_5", hash: conf.hash },
        false,
        ["verify"]
      );
    }

    if (conf.type === "rsa-pss") {
      return crypto.subtle.importKey(
        "spki",
        spki,
        { name: "RSA-PSS", hash: conf.hash },
        false,
        ["verify"]
      );
    }

    if (conf.type === "ec") {
      return crypto.subtle.importKey(
        "spki",
        spki,
        { name: "ECDSA", namedCurve: conf.namedCurve },
        false,
        ["verify"]
      );
    }

    throw new Error(`Unsupported algorithm type for ${alg}.`);
  }

  async function verifyJwt(tokenInput, keyMaterial) {
    if (!global.crypto || !global.crypto.subtle) {
      throw new Error("Web Crypto is not available in this browser.");
    }

    const split = splitToken(tokenInput);
    const header = parseJsonSegment(split.headerSegment, "header");
    const alg = header.json && header.json.alg;

    if (!alg || String(alg).toUpperCase() === "NONE") {
      return {
        ok: false,
        alg: alg || "none",
        message: "Cannot verify — token is unsigned (alg none).",
      };
    }

    if (!split.signatureSegment) {
      return {
        ok: false,
        alg,
        message: "Cannot verify — signature segment is missing.",
      };
    }

    const conf = ALG_MAP[alg];
    if (!conf) {
      return {
        ok: false,
        alg,
        message: `alg ${alg} is not supported here. Supported: ${Object.keys(ALG_MAP).join(", ")}.`,
      };
    }

    const key = await importVerifyKey(alg, keyMaterial);
    const data = new TextEncoder().encode(split.signingInput);
    const signature = base64UrlToBytes(split.signatureSegment);

    let algorithm;
    if (conf.type === "hmac") {
      algorithm = { name: "HMAC", hash: conf.hash };
    } else if (conf.type === "rsa") {
      algorithm = { name: "RSASSA-PKCS1-v1_5" };
    } else if (conf.type === "rsa-pss") {
      algorithm = { name: "RSA-PSS", saltLength: conf.saltLength };
    } else {
      algorithm = { name: "ECDSA", hash: conf.hash };
    }

    let ok = false;
    try {
      ok = await crypto.subtle.verify(algorithm, key, signature, data);
    } catch (error) {
      throw new Error(
        `Verify failed while checking signature: ${formatError(error)}. Check key type matches alg ${alg}.`
      );
    }

    return {
      ok,
      alg,
      message: ok
        ? `Signature valid (${alg}).`
        : `Signature invalid (${alg}) — wrong key/secret, or token was tampered with.`,
    };
  }

  function decodeJwt(tokenInput, options) {
    const atSec =
      options && typeof options.atSec === "number" ? options.atSec : undefined;
    const split = splitToken(tokenInput);
    const header = parseJsonSegment(split.headerSegment, "header");
    const payload = parseJsonSegment(split.payloadSegment, "payload");
    const insights = buildClaimInsights(payload.json, atSec);
    const signaturePresent = Boolean(split.signatureSegment);
    const findings = auditToken(header.json, payload.json, signaturePresent);
    const lifetime = buildLifetime(payload.json, atSec);
    const validity = evaluateValidity(payload.json, atSec);

    return {
      token: split.token,
      partsCount: split.partsCount,
      segments: {
        header: split.headerSegment,
        payload: split.payloadSegment,
        signature: split.signatureSegment,
      },
      header: {
        segment: split.headerSegment,
        json: header.json,
        pretty: header.pretty,
      },
      payload: {
        segment: split.payloadSegment,
        json: payload.json,
        pretty: payload.pretty,
      },
      signature: {
        segment: split.signatureSegment,
        present: signaturePresent,
      },
      insights,
      findings,
      lifetime,
      validity,
      stats: getTokenStats(split.token, header.json, payload.json),
      supportedVerifyAlgs: Object.keys(ALG_MAP),
    };
  }

  function buildShareHash(token) {
    return `#jwt=${encodeURIComponent(token)}`;
  }

  function readShareHash(hash) {
    const raw = String(hash || "");
    const match = raw.match(/[#&?]jwt=([^&]+)/i);
    if (!match) return "";
    try {
      return decodeURIComponent(match[1]);
    } catch {
      return "";
    }
  }

  global.JwtTools = {
    formatError,
    decodeJwt,
    verifyJwt,
    buildClaimInsights,
    getTokenStats,
    auditToken,
    buildLifetime,
    evaluateValidity,
    buildShareHash,
    readShareHash,
    ALG_MAP,
  };
})(typeof window !== "undefined" ? window : globalThis);
