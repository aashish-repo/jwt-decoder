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
      return {
        raw: text,
        json: JSON.parse(text),
        pretty: JSON.stringify(JSON.parse(text), null, 2),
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

    // Strip common "Bearer " prefix from Authorization headers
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

  function buildClaimInsights(payload) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return [];
    }

    const now = Math.floor(Date.now() / 1000);
    const insights = [];

    for (const key of Object.keys(payload)) {
      const value = payload[key];
      if (!TIME_CLAIMS.has(key) && !looksLikeEpochSeconds(value)) continue;
      if (!looksLikeEpochSeconds(value)) continue;

      const formatted = formatClaimTime(value);
      if (!formatted) continue;

      let relative = "";
      const delta = value - now;
      const abs = Math.abs(delta);
      const mins = Math.round(abs / 60);
      const hours = Math.round(abs / 3600);
      const days = Math.round(abs / 86400);

      let human;
      if (abs < 60) human = `${abs}s`;
      else if (mins < 90) human = `${mins}m`;
      else if (hours < 48) human = `${hours}h`;
      else human = `${days}d`;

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

  function decodeJwt(tokenInput) {
    const split = splitToken(tokenInput);
    const header = parseJsonSegment(split.headerSegment, "header");
    const payload = parseJsonSegment(split.payloadSegment, "payload");
    const insights = buildClaimInsights(payload.json);

    return {
      token: split.token,
      partsCount: split.partsCount,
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
        present: Boolean(split.signatureSegment),
      },
      insights,
      stats: getTokenStats(split.token, header.json, payload.json),
      note:
        "Signature is shown as-is. This tool does not verify signatures — decoding only.",
    };
  }

  global.JwtTools = {
    formatError,
    decodeJwt,
    buildClaimInsights,
    getTokenStats,
  };
})(typeof window !== "undefined" ? window : globalThis);
