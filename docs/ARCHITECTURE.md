# Architecture

## Components

| Component | Technology | Purpose |
|---|---|---|
| Frontend | Single self-contained HTML file (vanilla JS, Tailwind via CDN) | The entire UI — dashboard, triage, memo builder, settings. No build step, no bundler. |
| Reviewer landing page | A second, separate static HTML file (`review.html`) | No-login page emailed to Threat Memo reviewers; reads a one-time token from the URL. |
| Backend API | Node.js + Express | REST API: alerts, connectors, memos, approval workflow, user accounts, AI assistant. |
| Database | SQLite via `better-sqlite3`, WAL mode | Single-file database. No separate DB server to run or patch. |
| Web server | NGINX | Serves the two static HTML files, reverse-proxies `/api/*` to the Node backend, terminates local TLS. |
| Process manager | systemd | Keeps the Node backend and the Cloudflare tunnel running, restarts them on crash or reboot. |
| Public exposure | Cloudflare Tunnel (`cloudflared`) | Makes the server reachable from the public internet with zero open inbound ports. |
| Scheduled jobs | `node-cron` (in-process) | Polls connectors on their configured interval, sends digest emails, checks for pending approvals. |
| Outbound email | Any SMTP-compatible relay (e.g. Resend) via `nodemailer` | Digest emails, memo sends, approval-chain notifications, assignment notifications. |
| AI assistant | Any OpenAI-compatible chat completions API | Natural-language Q&A over the platform's own data, with tool-calling. |
| Real threat data | NIST NVD CVE API 2.0, FIRST.org EPSS, public RSS feeds | No fabricated data — everything the platform treats as "live" actually comes from a real source. |

## Why this stack

- **No build step for the frontend.** A single HTML file with inline `<script>` blocks means there's nothing to compile, bundle, or version-mismatch. Deploying an update is copying one file.
- **SQLite instead of Postgres/MySQL.** At the scale this platform runs at (one team, thousands of alerts, not millions), a single-file database with WAL mode removes an entire category of operational burden — no separate service to run, patch, back up, or tune. Back up the whole database with `cp`.
- **Cloudflare Tunnel instead of port-forwarding.** The server never needs an open inbound port. This matters most when the server lives somewhere without a static public IP, or behind a firewall you don't want to touch — which is the common case for a small team's self-hosted tool.
- **An OpenAI-compatible interface for the AI assistant**, rather than hard-coding one vendor. Every major provider (OpenAI, Azure OpenAI, Google Gemini, Groq, OpenRouter) and self-hosted options (Ollama) speak this same API shape, so switching providers is a config change, not a code change.

## Data flow: a typical request

1. A browser requests `https://cti.your-domain.com/`.
2. Cloudflare's edge receives it, terminates TLS, and forwards it through the tunnel to your server.
3. `cloudflared` (running locally) hands it to NGINX on localhost.
4. NGINX serves the static `index.html` directly from disk for page loads, or proxies anything under `/api/` to the Node backend on `127.0.0.1:4000`.
5. The Node backend reads/writes SQLite and returns JSON.
6. The frontend's own JavaScript (already loaded in the browser) renders the response — there is no server-side templating.

## Data flow: a Threat Memo approval

1. An analyst builds a memo in the frontend from real alert data, picks an ordered list of reviewers, and sends it.
2. The backend creates an approval chain record and emails only the **first** reviewer a single-use link to the reviewer landing page.
3. That reviewer opens the link (no login required — the link itself is the authentication), reads the memo's **live** content (not a frozen snapshot), and clicks Approve, Revise, or Reject.
4. Approve advances the chain to the next reviewer (or finishes it); Revise pauses it at the same reviewer; Reject ends it entirely.
5. The original sender gets an email after every decision.

## Honesty-by-design principle

A platform like this is only useful if a user can trust that anything labeled "live" really is. Two conventions run through the whole codebase:

- **Real data sources are never backfilled with fabricated detail.** If a CVE comes from NVD and has no internal correlation yet, the UI says so explicitly rather than inventing a plausible-looking narrative.
- **Decorative/demo features are visually distinct from backend-wired ones**, and default to an "off" or empty state rather than looking active when they aren't. A feature that hasn't been connected to anything real should never look, at a glance, like it has been.

This isn't a technical requirement — it's a design principle worth carrying into your own fork, since it's what keeps a demo honest as it grows into something people rely on for real decisions.
