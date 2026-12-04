# Changelog

This tracks what capability set each version of this installer/reference-architecture reflects. See [Ownership & Maintenance](README.md#ownership--maintenance) for what this changelog does and doesn't promise.

Format loosely follows [Keep a Changelog](https://keepachangelog.com/). Versions are the **installer's own version**, not tied to any particular deployment's internal app version — your fork will diverge from this the moment you start customizing it, and that's expected.

## [1.1.0]

### Added
- **The actual code now ships in this repo** — `server.js`, `package.json`, `index.html`, and `review.html` are the real, current, working platform (generically rebranded — no company name or real domain baked in), not just a spec to build from scratch. See [What's Actually In This Repo](README.md#whats-actually-in-this-repo).
- Blast Radius / Attack Path simulations (portal and shared links alike) always start at step 1, instead of occasionally opening mid-chain.
- Zero Day Demo now auto-drafts a real Threat Memo for its simulated incident, so Share Simulation's "include the Threat Memo" option has real content to show immediately.

## [1.0.0] — Baseline Release

The starting capability set this installer is built around.

### Core platform
- Single-file frontend (no build step, no separate `.js` files — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md))
- Node/Express backend with SQLite (WAL mode) — no separate database server required
- NGINX as static file server + reverse proxy to the backend
- Real CVE ingestion (NIST NVD API 2.0 + FIRST.org EPSS) and public RSS feed monitoring — no fabricated "live" data
- Alert correlation and triage views, with remediation status and investigator assignment tracking
- Pagination across all list views (configurable page size, persisted per device)

### Threat Memo workflow
- Memo generation from real alert/CVE data, with risk-rating classification
- Direct send (via the platform's own outbound mail) or local email client handoff
- Full ordered-reviewer approval chain: Approve / Revise / Reject, with a no-login reviewer landing page (single-use signed token)
- Sender-side cancel for an in-progress approval chain
- Always renders the memo's **current** content at review time, never a frozen snapshot

### Accounts
- Real, shared user accounts stored server-side with bcrypt-hashed passwords — not per-browser `localStorage`
- Graceful local fallback if the backend is briefly unreachable

### AI assistant
- Tool-calling research assistant over the platform's own data, via any OpenAI-compatible reasoning model (see [docs/AI_ASSISTANT.md](docs/AI_ASSISTANT.md))
- Optional, independently-configurable web search tool for genuinely external questions
- Full audit log of every assistant call

### Public exposure & security
- Cloudflare Tunnel setup for zero-open-port public exposure (see [docs/DNS_AND_TUNNEL.md](docs/DNS_AND_TUNNEL.md))
- Output escaping on all externally-sourced content (RSS titles/summaries), link validation on rendered external URLs
- Outbound-AI-call data scrubbing, outbound email audit logging
- Full hardening checklist in [docs/SECURITY.md](docs/SECURITY.md)

---

Future versions will be added here as this installer's documented capability set grows. See [Ownership & Maintenance](README.md#ownership--maintenance) for what that does and doesn't mean for anything you've already deployed.
