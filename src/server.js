// The demo service. Three calls:
//   POST /ask      {action, resource}    from the asking agent  -> a card (nothing happens yet)
//   POST /decide   {id, decision}        from the signed-in person (Bearer sign-in token) -> a single-use token on allow
//   POST /records  {name}                from the asking agent with Authorization: Bearer <single-use token> -> public records under the exact name
//   GET  /audit                          what was asked, decided and used
// The asking agent's origin comes from the Origin header, not from the body.
import http from "node:http";
import { createRemoteJWKSet } from "jose";
import { fileURLToPath } from "node:url";
import { createIdentity, GateError } from "./gate.js";
import { createConsent } from "./consent.js";
import { checkCompany } from "./records.js";

export function createApp({ verifyPerson, consent = createConsent(), check = (n) => checkCompany(n) }) {
  const body = (req) => new Promise((resolve, reject) => {
    let raw = ""; req.on("data", (c) => { raw += c; if (raw.length > 10_000) { reject(new GateError("too_big", "Too large.", 413)); req.destroy(); } });
    req.on("end", () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new GateError("bad_json", "Body must be JSON.", 400)); } });
  });
  const send = (res, status, obj) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); };
  return http.createServer(async (req, res) => {
    try {
      if (req.method === "GET" && req.url === "/audit") return send(res, 200, consent.audit);
      if (req.method !== "POST") return send(res, 404, { error: "not_found" });
      const b = await body(req);
      if (req.url === "/ask") return send(res, 202, consent.request({ agentOrigin: req.headers.origin, action: b.action, resource: b.resource }));
      if (req.url === "/decide") { const person = await verifyPerson(req.headers.authorization); return send(res, 200, consent.decide(String(b.id || ""), b.decision, person)); }
      if (req.url === "/records") {
        const token = /^Bearer (.+)$/.exec(req.headers.authorization || "")?.[1];
        consent.redeem(token, { action: "read public records", resource: b.name, origin: req.headers.origin });
        const result = await check(String(b.name));
        return send(res, 200, result);
      }
      return send(res, 404, { error: "not_found" });
    } catch (e) {
      if (e instanceof GateError) return send(res, e.status, { error: e.code, message: e.message });
      return send(res, 500, { error: "server", message: "Something went wrong." });
    }
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const { ISSUER, AUDIENCE, JWKS_URL } = process.env;
  if (!ISSUER || !AUDIENCE || !JWKS_URL) { console.error("Set ISSUER, AUDIENCE and JWKS_URL (your OpenID Connect provider)."); process.exit(1); }
  const verifyPerson = createIdentity({ issuer: ISSUER, audience: AUDIENCE, keys: createRemoteJWKSet(new URL(JWKS_URL)) });
  createApp({ verifyPerson }).listen(Number(process.env.PORT || 8787), () => console.log("consent gate listening"));
}
