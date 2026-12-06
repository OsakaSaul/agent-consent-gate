# Agent consent gate

When one site's agent wants to call another service on a person's behalf, the person should see exactly what is asked, say yes or no, and the agent should get permission for that one thing only.

This is a small, tested gate that does that:

1. The asking agent calls `POST /ask` with an action and a resource. Its origin comes from the `Origin` header, not from the body. Nothing is done yet; the reply is a card in plain words: *"https://agent.example asks to read public records for "Intel". It can do only this, once, within 2 minutes. It cannot see anything else from you."*
2. The person, signed in with any OpenID Connect provider, calls `POST /decide`. The sign-in token is checked: signed (never `alg: none`), the right issuer and audience, not expired, with the scope `consent:approve`. An allow returns a single-use token.
3. The agent calls `POST /records` with that token. It works for exactly that action, on exactly that resource, from exactly that origin, once, before it expires. Another business name, another origin, a replay or an old token is refused. Only then is the public-record lookup run (the free Counterparty Check record rules: exact name, no verdict).
4. `GET /audit` lists what was asked, allowed, redeemed and refused. Tokens are never logged.

The identity provider is a parameter: `ISSUER`, `AUDIENCE` and `JWKS_URL`. Any provider that issues signed OIDC tokens works.

## Run the tests

```
npm install
npm test        # 11 tests, no network, no account: a local signing key stands in for the provider
```

They cover: bad, unsigned, wrongly signed, wrong-issuer, wrong-audience, expired and wrong-scope sign-in tokens; the full flow; no records read before consent; the agent cannot approve itself; refusal; one approval for one request only; expiry of cards and approvals; replay; https-only origins and card text that cannot be spoofed with markup; the audit log.

## Run it

```
ISSUER=https://your-provider/ AUDIENCE=your-app-id JWKS_URL=https://your-provider/.well-known/jwks.json npm start
```

## What this is not

The approval screen itself (the page that shows the card and lets the person press Allow) is not included: any page that signs the person in and calls `/decide` will do. The approval and the one-use token live in memory, so this is a demonstrator, not a production service: restart loses open approvals, and there is one process only.

MIT licence. The record lookups use the Counterparty Check rules (https://github.com/OsakaSaul/counterparty-check).
