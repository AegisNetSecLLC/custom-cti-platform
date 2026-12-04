# Security Hardening

This is a checklist of what the reference implementation already does, and what you should verify or extend before treating a deployment as production-ready.

## Already built in

- **Password hashing.** User accounts are stored with bcrypt-hashed passwords (`bcryptjs`), never plaintext. Passwords are never returned by any API response, including to the account's own owner.
- **Output escaping for externally-sourced content.** Anything pulled from an RSS feed (titles, summaries, source names) is HTML-escaped before being rendered, closing off a straightforward stored-XSS path that's easy to miss when a feature is first built ("it's just a news title") and easy to regret later.
- **Link validation.** External links rendered from feed data are checked to actually be `http(s)://` URLs before being used as an `href`, closing off `javascript:`-URL-style injection through feed content.
- **No plaintext credentials in the UI.** Editing a user account never pre-fills their real password into a form field, and the account list never reveals password length or content — a fixed placeholder is shown regardless of the real password.
- **Scrubbing before external AI calls.** Tool results are sanitized before being sent to an external AI provider, so internal identifiers don't leak into a third party's API by accident. See [AI Assistant](AI_ASSISTANT.md).
- **Audit logging.** Every AI assistant call and every outbound email attempt is logged with enough detail to answer "did this happen, and what did it do" after the fact — not just app logs that happen to mention it.
- **Zero inbound ports.** The Cloudflare Tunnel approach (see [DNS & Tunnel](DNS_AND_TUNNEL.md)) means there is no open port on your firewall for an attacker to find in the first place.
- **TLS and DDoS protection at the edge.** Cloudflare terminates TLS with a properly, publicly trusted certificate, and sits in front of your origin as a CDN/WAF layer.
- **No same-origin assumption violated.** The backend doesn't set permissive CORS headers, so the API only works when called from the same origin that served the page — a browser on a different site can't make authenticated-looking calls against your API just because a user happens to be logged in elsewhere.

## Verify or extend before going live

- **Run the Node process as an unprivileged user**, not root (see [Server Setup](SERVER_SETUP.md)'s service account section).
- **Keep the database file out of any web-served directory.** It should never be reachable by a direct HTTP request, ever.
- **Rotate the AI provider and email API keys periodically**, and immediately if you ever suspect a leak (e.g. an accidental commit).
- **Review your real account list for weak/default/reused passwords** before relying on this for anything beyond an internal demo — a shared "admin"/"admin" style account is fine for an early internal pilot, not for anything production-facing.
- **Decide on a backup cadence for the SQLite database file.** It's a single file — back it up the same way you'd back up any other important file (a nightly `cp` to another disk/off-box location is sufficient for most small deployments).
- **Keep dependencies patched.** Run `npm audit` periodically and address high-severity findings — particularly in anything that touches outbound network requests (the email library, the RSS parser) since those process untrusted external content. The `nodemailer` version pinned in [package.json.example](../config-templates/package.json.example) is already the patched major version as of this writing — don't downgrade it without checking current advisories first.
- **Think about who gets to approve Threat Memos** if you build out the approval workflow further — the reviewer landing page is deliberately no-login (by design, so it can't be pre-fetched and silently "clicked" by an email security scanner), which means the single-use token itself is the entire security boundary for that one decision. Treat the token generation as security-sensitive code.
- **If you add a TLP-style sensitivity classification** (Traffic Light Protocol or similar) as the platform's data model grows more connected — e.g. once you start correlating threat articles against internal asset inventories — treat it as a real access-control concern, not just a label.

## What's intentionally out of scope for a small deployment

- **Single sign-on (SSO).** The reference account system is a real, shared, backend-verified login — but it's not SSO/SAML/OIDC. Add that layer yourself if your organization requires it; the login endpoint is a small, isolated piece of the backend specifically so this is a contained change.
- **Multi-tenancy.** This architecture assumes one team/organization per deployment, not multiple isolated customers sharing one instance.
