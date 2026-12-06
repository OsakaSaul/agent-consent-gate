// Identity: checks a person's sign-in token from any OpenID Connect provider (the provider's public keys are passed in).
// It accepts only signed tokens (never "alg none"), for this audience and issuer, not expired, with the scope we ask for.
import { jwtVerify } from "jose";

export class GateError extends Error {
  constructor(code, message, status = 401) { super(message); this.code = code; this.status = status; }
}

/** keys: a jose key set function (createRemoteJWKSet for a real provider, createLocalJWKSet in tests). */
export function createIdentity({ issuer, audience, keys, scope = "consent:approve", now = () => new Date() }) {
  return async function verifyPerson(authorization) {
    const m = /^Bearer\s+([\w-]+\.[\w-]+\.[\w-]*)$/.exec(String(authorization || ""));
    if (!m) throw new GateError("no_token", "Sign in first: a bearer token is required.");
    let payload;
    try {
      ({ payload } = await jwtVerify(m[1], keys, { issuer, audience, algorithms: ["RS256", "ES256", "PS256"], currentDate: now() }));
    } catch (e) {
      const code = e?.code === "ERR_JWT_EXPIRED" ? "expired" : "invalid_token";
      throw new GateError(code, code === "expired" ? "Your sign-in has expired. Sign in again." : "That sign-in token is not valid.");
    }
    const scopes = String(payload.scope || payload.scp || "").split(/\s+/).filter(Boolean);
    if (!scopes.includes(scope)) throw new GateError("scope", `Your sign-in does not allow approving requests (needs ${scope}).`, 403);
    if (!payload.sub) throw new GateError("invalid_token", "That sign-in token has no subject.");
    return { sub: String(payload.sub), name: payload.name ? String(payload.name) : null };
  };
}
