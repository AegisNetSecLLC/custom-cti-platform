# Custom CTI Platform — Installer & Architecture Guide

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

## Quick Start

If you just want the short version:

1. Provision a Linux server (see [Server Setup](docs/SERVER_SETUP.md) for specs).
2. Install Node.js, NGINX, and `cloudflared` (see [Deployment Checklist](docs/DEPLOYMENT_CHECKLIST.md)).
3. Deploy the backend (Express + better-sqlite3) and point NGINX at it.
4. Delegate your domain's DNS to Cloudflare and stand up a tunnel (see [DNS & Tunnel](docs/DNS_AND_TUNNEL.md)) — no router/firewall changes needed.
5. Configure an email relay (see [Email](docs/EMAIL.md)) and an AI provider (see [AI Assistant](docs/AI_ASSISTANT.md)).
6. Deploy the frontend as a static file served by NGINX alongside the API proxy.

Full detail on every one of those steps is in the linked docs above.
