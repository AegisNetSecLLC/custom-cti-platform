# Custom CTI Platform — Installer & Architecture Guide

**Installer version: 1.1.0** — see [CHANGELOG.md](CHANGELOG.md) for what that version number covers, and [Ownership & Maintenance](#ownership--maintenance) below for what it doesn't promise.

A self-hosted Cyber Threat Intelligence (CTI) correlation and triage platform: real CVE/KEV ingestion, RSS threat-news monitoring, alert correlation, threat memo generation with a multi-reviewer approval workflow, and an AI research assistant — all running on infrastructure you own, with no vendor lock-in and no recurring per-seat licensing.

This repo is a **deployment guide and reference architecture**, not a packaged one-click installer. It documents, in full, everything a sysadmin or small security team needs to stand up their own instance on a server of their choosing — any cloud VM, a home lab box, a company-owned server — and connect it to their own domain.

**This is a template.** Nothing in here is tied to a specific company. Wherever you see `your-domain.com`, `YourCTI`, `your-ci-user`, etc., replace it with your own values. See [Renaming This Project](#renaming-this-project) below.

---

## What You're Building

A single Node.js backend serves a REST API backed by SQLite, and NGINX serves the frontend (a single self-contained HTML file) and reverse-proxies API calls to that backend. The whole thing sits behind Cloudflare, which terminates public TLS and tunnels traffic back to your server **without exposing any port on your firewall or router**.

```
                          ┌─────────────────────────────┐
  Visitor (anywhere) ───▶ │     Cloudflare Edge         │
                          │  (public DNS, TLS, CDN,     │
                          │   DDoS protection)          │
                          └──────────────┬──────────────┘
                                          │ outbound-only encrypted tunnel
                                          │ (cloudflared, no inbound ports)
                          ┌──────────────▼──────────────┐
                          │   Your Server (any host)     │
                          │                              │
                          │  NGINX (443/local)           │
                          │   ├─ serves index.html       │
                          │   ├─ serves review.html      │
                          │   └─ proxies /api/* ─────┐    │
                          │                          ▼    │
                          │         Node/Express backend  │
                          │          (127.0.0.1:4000)     │
                          │                   │            │
                          │            SQLite (WAL mode)  │
                          └──────────────┬─────┬──────────┘
                                         │     │
                         ┌───────────────┘     └──────────────┐
                         ▼                                    ▼
                 Outbound email                      Outbound AI + data APIs
              (SMTP relay provider)              (CVE feeds, RSS feeds, AI provider)
```

Nothing is exposed inbound except the Cloudflare tunnel's own outbound connection. There is no port-forwarding, no public IP requirement, and no firewall rule to maintain.

---

## Table of Contents

- [Architecture](docs/ARCHITECTURE.md) — full component breakdown, data flow, and design rationale
- [Server Setup](docs/SERVER_SETUP.md) — OS, recommended specs, base provisioning
- [DNS & Public Exposure (Cloudflare Tunnel)](docs/DNS_AND_TUNNEL.md) — how the site becomes reachable from anywhere with zero open ports
- [Email](docs/EMAIL.md) — outbound mail for digests, memos, and the approval workflow
- [AI Assistant](docs/AI_ASSISTANT.md) — the research-assistant/tool-calling layer, provider options, and web search
- [Environment Variables](docs/ENVIRONMENT_VARIABLES.md) — every config value the backend reads, with safe defaults
- [Security Hardening](docs/SECURITY.md) — what's already built in, and what to review before going live
- [Deployment Checklist](docs/DEPLOYMENT_CHECKLIST.md) — the exact order of operations, start to finish
- [config-templates/](config-templates/) — copy-paste starting points for NGINX, systemd, and the tunnel config
- [CHANGELOG.md](CHANGELOG.md) — what capability set each installer version covers
- [Ownership & Maintenance](#ownership--maintenance) — what you're responsible for once you deploy this

---

## Renaming This Project

This repo is intentionally generic. To make it yours:

1. Search the repo for these placeholder tokens and replace every occurrence:
   | Placeholder | Replace with |
   |---|---|
   | `YourCTI` | Your platform's display name (e.g. "Acme Threat Intel") |
   | `your-domain.com` | The domain you're deploying to |
   | `cti.your-domain.com` | The subdomain the platform will live at |
   | `your-ci-user` | The SSH/service account username on your server |
   | `alerts@your-domain.com` | The sending address for outbound mail |
2. Rename the systemd service (`your-cti-backend.service`) and the install directory (`/opt/your-cti-backend`) to whatever you prefer — just keep them consistent across every config file that references them.
3. Pick your own favicon, color palette, and typography in the frontend file — none of that is covered here since it's purely cosmetic.
4. Update the copyright holder name in [LICENSE](LICENSE) (MIT by default — swap it for whatever license your organization prefers).

---

## Ownership & Maintenance

Read this before you deploy.

**This repo is a starting point, not a managed product.** It's published publicly, under the MIT license, specifically so anyone can take it and build on it — but once you clone it and deploy it, **it's entirely yours to run and maintain.** There is no update channel, no support contract, and no ongoing relationship with whoever wrote this. We will not be patching, monitoring, or updating any instance anyone else has deployed from this repo.

Concretely, that means:

- **Dependency updates are on you.** Node packages, the OS, NGINX, `cloudflared` — all of it. Run `npm audit`, watch for security advisories, and patch on your own schedule. See [Security Hardening](docs/SECURITY.md).
- **New capabilities added to this reference architecture in the future *may* show up here as new versions** (tracked in [CHANGELOG.md](CHANGELOG.md)) — but nothing pushes those updates to a deployment that already exists. If a new version is published and you want it, that's a manual pull/merge into your own fork, the same as adopting any other open-source project's new release. Expect real conflicts if you've customized the frontend or backend, since this isn't designed as an auto-updating system.
- **Your data, your backups, your responsibility.** The SQLite database, your email provider account, your AI provider account, your Cloudflare account — all of these are things you create and control. Nothing here phones home to us, and we have no access to, or visibility into, anything you deploy.
- **If you find a bug in this reference architecture itself** (not your own deployment's configuration), feel free to open an issue or a pull request against this repo — contributions that benefit everyone using this as a starting point are welcome. That's different from requesting support for your specific running instance, which isn't something this project provides.

In short: this hands you a complete, working design and a real starting codebase. From the moment you deploy it, keeping it running, secure, and up to date is in the builder's hands — yours.

---

## What's Actually In This Repo

This isn't just documentation — the real, current, working code ships here too:

| File | What it is |
|---|---|
| `server.js` + `package.json` | The full Node/Express backend — real CVE/RSS ingestion, accounts, memos, the approval workflow, Share Simulation, the AI assistant endpoint. Same code this guide was written from, generically rebranded (no company name, no real domain baked in). |
| `index.html` | The complete frontend — every view, fully functional, seeded with placeholder/example data instead of anyone's real alerts or accounts. |
| `review.html` | The no-login Threat Memo reviewer landing page. |

Copy these three files (plus `package.json`) straight into the paths described in [Server Setup](docs/SERVER_SETUP.md) and [Deployment Checklist](docs/DEPLOYMENT_CHECKLIST.md) — there's a real, running platform under the hood, not just a spec to build from scratch.

## Quick Start

If you just want the short version:

1. Provision a Linux server (see [Server Setup](docs/SERVER_SETUP.md) for specs).
2. Install Node.js, NGINX, and `cloudflared` (see [Deployment Checklist](docs/DEPLOYMENT_CHECKLIST.md)).
3. Deploy `server.js` + `package.json` from this repo and point NGINX at it.
4. Delegate your domain's DNS to Cloudflare and stand up a tunnel (see [DNS & Tunnel](docs/DNS_AND_TUNNEL.md)) — no router/firewall changes needed.
5. Configure an email relay (see [Email](docs/EMAIL.md)) and an AI provider (see [AI Assistant](docs/AI_ASSISTANT.md)).
6. Deploy `index.html` and `review.html` from this repo as static files served by NGINX alongside the API proxy.

Full detail on every one of those steps is in the linked docs above.
