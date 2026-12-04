# Server Setup

## Recommended Specs

This platform is deliberately light. A single Node process, SQLite, and NGINX don't need much — the numbers below have real headroom built in, not bare minimums.

| Tier | vCPU | RAM | Disk | Good for |
|---|---|---|---|---|
| **Minimum** | 2 | 4 GB | 40 GB SSD | One team, a handful of connectors (NVD CVE + a few RSS feeds), light usage |
| **Recommended** | 2–4 | 8 GB | 80 GB SSD | Multiple teams, many connectors, daily digest emails, AI assistant via a hosted API (OpenAI/Gemini/etc.) |
| **If self-hosting the AI model** | 4–8 | 16–32 GB | 100+ GB SSD | Running a local LLM (e.g. via Ollama) for the AI assistant instead of a hosted API — see the [AI Assistant](AI_ASSISTANT.md) doc for why this trade-off exists |

**No GPU is required** for the platform itself. A GPU only becomes relevant if you choose to self-host a larger local AI model for the assistant feature and want faster responses than CPU-only inference provides — and even then, it's optional, not required.

Disk usage is dominated by the SQLite database and log files, both of which grow slowly. 40 GB is comfortably more than this platform will use in normal operation for a long time.

## Operating System

- **Debian 12 (bookworm)** or **Ubuntu 22.04/24.04 LTS** — both are supported by Node.js's official distribution and `cloudflared`'s official package repo (used in this guide). Any reasonably current Debian-family distro will work with minor adjustments.
- A non-root user with `sudo` access for day-to-day administration. Avoid running the Node backend itself as root (see [Security Hardening](SECURITY.md)).

## Base Packages

```bash
sudo apt-get update
sudo apt-get install -y curl git nginx sqlite3
```

(`sqlite3` here is just the CLI tool for occasionally inspecting the database by hand — the backend itself uses `better-sqlite3`, a Node library, and doesn't depend on this package.)

## Node.js

Install Node 20.x LTS via NodeSource's official repo:

```bash
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs
node --version   # should print v20.x.x
```

## Directory Layout

A reasonable convention (adjust paths to your own naming — see [Renaming This Project](../README.md#renaming-this-project)):

```
/opt/your-cti-backend/
  server.js            # the Express app
  package.json
  node_modules/
  data/
    aegis.db            # SQLite database file (WAL mode creates aegis.db-wal / aegis.db-shm alongside it)

/var/www/your-cti/
  index.html             # the frontend
  review.html            # the reviewer landing page
```

Keep the database directory (`data/`) **out of** the web-served directory — it should never be reachable by a direct HTTP request.

## Service Account

Run the backend as a dedicated, unprivileged system user rather than your own login account or root:

```bash
sudo useradd --system --create-home --shell /usr/sbin/nologin your-cti-svc
sudo chown -R your-cti-svc:your-cti-svc /opt/your-cti-backend
```

The systemd unit in [config-templates/your-cti-backend.service](../config-templates/your-cti-backend.service) runs as this user.
