// Consent: one named request, shown to a person in words, approved or refused by them. Approval makes a single-use token
// that works for exactly that action on exactly that resource, for a short time. Nothing else.
import crypto from "node:crypto";
import { GateError } from "./gate.js";

const id = () => crypto.randomBytes(12).toString("base64url");
const clean = (s, max) => String(s ?? "").replace(/[^\p{L}\p{N} .,&'()/-]/gu, "").trim().slice(0, max);

export function createConsent({ now = Date.now, ttlMs = 2 * 60_000, cardTtlMs = 5 * 60_000, audit = [] } = {}) {
  const cards = new Map();
  const grants = new Map();
  const log = (event, data) => audit.push({ at: new Date(now()).toISOString(), event, ...data });

  return {
    audit,
    /** An agent from another site asks to do one thing. Returns the card text a person will read. */
    request({ agentOrigin, action, resource }) {
      const origin = (() => { try { const u = new URL(agentOrigin); return u.protocol === "https:" || u.hostname === "localhost" ? u.origin : null; } catch { return null; } })();
      if (!origin) throw new GateError("bad_origin", "The asking site must be given as an https address.", 400);
      const what = clean(action, 40), target = clean(resource, 80);
      if (!what || !target) throw new GateError("bad_request", "An action and a resource are required.", 400);
      const card = { id: id(), origin, action: what, resource: target, created: now(), state: "pending" };
      card.text = `${origin} asks to ${what} for "${target}". It can do only this, once, within ${Math.round(ttlMs / 60000)} minutes. It cannot see anything else from you.`;
      cards.set(card.id, card);
      log("requested", { card: card.id, origin, action: what, resource: target });
      return { id: card.id, text: card.text, origin, action: what, resource: target };
    },
    /** A signed-in person decides. Only a pending, unexpired card can be decided, once. */
    decide(cardId, decision, person) {
      const c = cards.get(cardId);
      if (!c) throw new GateError("unknown_card", "No such request.", 404);
      if (c.state !== "pending") throw new GateError("already_decided", "That request was already decided.", 409);
      if (now() - c.created > cardTtlMs) { c.state = "expired"; log("card_expired", { card: c.id }); throw new GateError("card_expired", "That request has expired. Ask again.", 410); }
      if (decision === "deny") { c.state = "denied"; log("denied", { card: c.id, by: person.sub }); return { state: "denied" }; }
      if (decision !== "allow") throw new GateError("bad_request", "Decision must be allow or deny.", 400);
      c.state = "allowed";
      const token = crypto.randomBytes(24).toString("base64url");
      grants.set(token, { card: c.id, origin: c.origin, action: c.action, resource: c.resource, expires: now() + ttlMs, used: false });
      log("allowed", { card: c.id, by: person.sub, expires: new Date(now() + ttlMs).toISOString() });
      return { state: "allowed", token, expires_in: Math.round(ttlMs / 1000) };
    },
    /** The agent presents its token for one action. The token is spent even if the work later fails. */
    redeem(token, { action, resource, origin }) {
      const g = grants.get(String(token || ""));
      if (!g) throw new GateError("no_grant", "No approval for this request.", 403);
      if (g.used) { log("replay_refused", { card: g.card }); throw new GateError("used", "That approval was already used.", 403); }
      if (now() > g.expires) throw new GateError("grant_expired", "That approval has expired.", 403);
      if (g.action !== clean(action, 40) || g.resource !== clean(resource, 80) || (origin && g.origin !== origin)) {
        log("mismatch_refused", { card: g.card });
        throw new GateError("mismatch", "That approval is for a different request.", 403);
      }
      g.used = true;
      log("redeemed", { card: g.card, action: g.action, resource: g.resource });
      return g;
    },
  };
}
