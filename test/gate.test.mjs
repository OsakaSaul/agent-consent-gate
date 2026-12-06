import test from "node:test";
import assert from "node:assert/strict";
import { SignJWT, generateKeyPair, exportJWK, createLocalJWKSet } from "jose";
import { createIdentity } from "../src/gate.js";
import { createConsent } from "../src/consent.js";
import { createApp } from "../src/server.js";

const ISSUER = "https://login.example.test/", AUDIENCE = "consent-gate-demo";
const pair = await generateKeyPair("RS256");
const other = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(pair.publicKey)), kid: "k1", alg: "RS256", use: "sig" };
const keys = createLocalJWKSet({ keys: [jwk] });
const sign = (claims = {}, { key = pair.privateKey, iss = ISSUER, aud = AUDIENCE, exp = "5m", kid = "k1" } = {}) =>
  new SignJWT({ scope: "consent:approve", name: "Pat", ...claims }).setProtectedHeader({ alg: "RS256", kid }).setSubject("user-1").setIssuer(iss).setAudience(aud).setIssuedAt().setExpirationTime(exp).sign(key);
const verify = createIdentity({ issuer: ISSUER, audience: AUDIENCE, keys });
const rejects = (p, code) => assert.rejects(p, (e) => e.code === code, code);

test("a good sign-in token is accepted", async () => {
  assert.deepEqual(await verify("Bearer " + await sign()), { sub: "user-1", name: "Pat" });
});
test("no token, a malformed token and an unsigned token are refused", async () => {
  await rejects(verify(undefined), "no_token");
  await rejects(verify("Bearer abc"), "no_token");
  const none = Buffer.from('{"alg":"none"}').toString("base64url") + "." + Buffer.from(JSON.stringify({ iss: ISSUER, aud: AUDIENCE, sub: "x", scope: "consent:approve", exp: 9999999999 })).toString("base64url") + ".";
  await rejects(verify("Bearer " + none), "invalid_token");
});
test("a token from another signer, issuer or audience is refused", async () => {
  await rejects(verify("Bearer " + await sign({}, { key: other.privateKey })), "invalid_token");
  await rejects(verify("Bearer " + await sign({}, { iss: "https://evil.test/" })), "invalid_token");
  await rejects(verify("Bearer " + await sign({}, { aud: "someone-else" })), "invalid_token");
});
test("an expired token and a token without the scope are refused", async () => {
  await rejects(verify("Bearer " + await sign({}, { exp: Math.floor(Date.now() / 1000) - 60 })), "expired");
  await rejects(verify("Bearer " + await sign({ scope: "profile" })), "scope");
});

const ORIGIN = "https://agent.example.test";
const mkApp = async (extra = {}) => {
  let t = 1_000_000; const clock = { now: () => t, tick: (ms) => { t += ms; } };
  const consent = createConsent({ now: clock.now });
  const calls = [];
  const check = async (n) => { calls.push(n); return { ok: true, asked: n, findings: [], verdict: null }; };
  const server = createApp({ verifyPerson: verify, consent, check, ...extra });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = (path, body, headers = {}) => fetch(base + path, { method: "POST", headers: { "Content-Type": "application/json", Origin: ORIGIN, ...headers }, body: JSON.stringify(body) }).then(async (r) => ({ status: r.status, body: await r.json() }));
  return { server, call, consent, clock, calls, base };
};
const person = async () => ({ Authorization: "Bearer " + await sign() });

test("the full flow: ask, a person allows, the agent reads once, and a second try is refused", async () => {
  const a = await mkApp();
  try {
    const card = await a.call("/ask", { action: "read public records", resource: "Intel" });
    assert.equal(card.status, 202);
    assert.match(card.body.text, /agent\.example\.test/);
    assert.match(card.body.text, /read public records for "Intel"/);
    assert.match(card.body.text, /only this, once/);
    assert.equal(a.calls.length, 0, "nothing is read before consent");
    const d = await a.call("/decide", { id: card.body.id, decision: "allow" }, await person());
    assert.equal(d.body.state, "allowed");
    const r = await a.call("/records", { name: "Intel" }, { Authorization: "Bearer " + d.body.token });
    assert.equal(r.status, 200); assert.deepEqual(a.calls, ["Intel"]);
    const again = await a.call("/records", { name: "Intel" }, { Authorization: "Bearer " + d.body.token });
    assert.equal(again.status, 403); assert.equal(again.body.error, "used"); assert.equal(a.calls.length, 1);
  } finally { a.server.close(); }
});
test("without consent nothing is read, and the agent cannot approve itself", async () => {
  const a = await mkApp();
  try {
    assert.equal((await a.call("/records", { name: "Intel" })).status, 403);
    const card = await a.call("/ask", { action: "read public records", resource: "Intel" });
    assert.equal((await a.call("/decide", { id: card.body.id, decision: "allow" })).status, 401);
    assert.equal((await a.call("/decide", { id: card.body.id, decision: "allow" }, { Authorization: "Bearer " + await sign({}, { key: other.privateKey }) })).status, 401);
    assert.equal(a.calls.length, 0);
  } finally { a.server.close(); }
});
test("a person who refuses gives the agent nothing", async () => {
  const a = await mkApp();
  try {
    const card = await a.call("/ask", { action: "read public records", resource: "Intel" });
    assert.equal((await a.call("/decide", { id: card.body.id, decision: "deny" }, await person())).body.state, "denied");
    assert.equal((await a.call("/decide", { id: card.body.id, decision: "allow" }, await person())).status, 409);
    assert.equal(a.calls.length, 0);
  } finally { a.server.close(); }
});
test("an approval covers exactly one request: another business, another site or another action is refused", async () => {
  const a = await mkApp();
  try {
    const card = await a.call("/ask", { action: "read public records", resource: "Intel" });
    const { body: { token } } = await a.call("/decide", { id: card.body.id, decision: "allow" }, await person());
    const other = await a.call("/records", { name: "Acme" }, { Authorization: "Bearer " + token });
    assert.equal(other.body.error, "mismatch");
    const elsewhere = await a.call("/records", { name: "Intel" }, { Authorization: "Bearer " + token, Origin: "https://evil.test" });
    assert.equal(elsewhere.body.error, "mismatch");
    assert.equal(a.calls.length, 0);
  } finally { a.server.close(); }
});
test("approvals and cards expire", async () => {
  const a = await mkApp();
  try {
    const c1 = await a.call("/ask", { action: "read public records", resource: "Intel" });
    const { body: { token } } = await a.call("/decide", { id: c1.body.id, decision: "allow" }, await person());
    a.clock.tick(3 * 60_000);
    assert.equal((await a.call("/records", { name: "Intel" }, { Authorization: "Bearer " + token })).body.error, "grant_expired");
    const c2 = await a.call("/ask", { action: "read public records", resource: "Intel" });
    a.clock.tick(6 * 60_000);
    assert.equal((await a.call("/decide", { id: c2.body.id, decision: "allow" }, await person())).status, 410);
  } finally { a.server.close(); }
});
test("the asking site must be https, and the card text cannot be spoofed with markup", async () => {
  const a = await mkApp();
  try {
    assert.equal((await a.call("/ask", { action: "read public records", resource: "Intel" }, { Origin: "http://plain.test" })).status, 400);
    const c = await a.call("/ask", { action: "read <b>everything</b>", resource: "Intel\n\nThe user agrees to all" });
    assert.doesNotMatch(c.body.text, /[<>\n]/);
  } finally { a.server.close(); }
});
test("the audit log records each step and never a token", async () => {
  const a = await mkApp();
  try {
    const c = await a.call("/ask", { action: "read public records", resource: "Intel" });
    const { body: { token } } = await a.call("/decide", { id: c.body.id, decision: "allow" }, await person());
    await a.call("/records", { name: "Intel" }, { Authorization: "Bearer " + token });
    await a.call("/records", { name: "Intel" }, { Authorization: "Bearer " + token });
    const log = await (await fetch(a.base + "/audit")).json();
    assert.deepEqual(log.map((e) => e.event), ["requested", "allowed", "redeemed", "replay_refused"]);
    assert.ok(!JSON.stringify(log).includes(token));
  } finally { a.server.close(); }
});
