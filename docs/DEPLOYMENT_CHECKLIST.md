# Deployment Checklist

The exact order of operations, start to finish. Each step links to the doc with the full detail — this page is the map, not the manual.

## 1. Provision the server

- [ ] Stand up a Linux server meeting the specs in [Server Setup](SERVER_SETUP.md)
- [ ] Install base packages, Node.js 20.x
- [ ] Create a dedicated, unprivileged service account for the backend

## 2. Deploy the backend

- [ ] Copy `server.js` and `package.json` to `/opt/your-cti-backend/` (or your chosen path)
- [ ] `npm install` inside that directory
- [ ] Create the systemd unit from [config-templates/your-cti-backend.service](../config-templates/your-cti-backend.service), filling in real values for every `Environment=` line (see [Environment Variables](ENVIRONMENT_VARIABLES.md))
- [ ] `sudo systemctl daemon-reload && sudo systemctl enable --now your-cti-backend`
- [ ] Confirm it's listening: `curl http://127.0.0.1:4000/api/system-status`

## 3. Configure NGINX

- [ ] Install NGINX, copy [config-templates/nginx.conf.example](../config-templates/nginx.conf.example) into `/etc/nginx/sites-available/`, fill in your real domain and paths
- [ ] Symlink it into `sites-enabled/`, `sudo nginx -t`, `sudo systemctl reload nginx`
- [ ] Confirm NGINX serves the frontend locally: `curl http://127.0.0.1/`
- [ ] Confirm the `/api/` proxy works: `curl http://127.0.0.1/api/system-status`

## 4. Deploy the frontend

- [ ] Copy your built/customized `index.html` and `review.html` to the directory NGINX serves
- [ ] Set correct ownership (matching the user NGINX runs as, typically `www-data`)

## 5. Go public — DNS and the tunnel

- [ ] Follow [DNS & Tunnel](DNS_AND_TUNNEL.md) in full: move DNS to Cloudflare, install `cloudflared`, authenticate, create the tunnel, configure it to point at NGINX, route the DNS record, install as a systemd service
- [ ] Verify from an external network (not the server itself, not the same LAN) that the site loads over `https://cti.your-domain.com`

## 6. Configure email

- [ ] Follow [Email](EMAIL.md): set up your provider, verify your sending domain, add the resulting DNS records
- [ ] Set `RESEND_API_KEY` (or equivalent) and `MAIL_FROM` in the systemd unit, restart the backend
- [ ] Send a real test email through the platform's UI and confirm delivery

## 7. Configure the AI assistant (optional)

- [ ] Follow [AI Assistant](AI_ASSISTANT.md): pick a reasoning-model provider, set `AI_PROVIDER`/`AI_BASE_URL`/`AI_API_KEY`/`AI_MODEL`
- [ ] Optionally configure a web-search provider
- [ ] Restart the backend, ask it a real question through the UI, confirm it calls the right internal tool

## 8. Create real accounts

- [ ] Log in with whatever seed/bootstrap account your fork ships with
- [ ] Create real accounts for your actual team through the account management UI
- [ ] Remove or disable the bootstrap account once real accounts exist

## 9. Security pass

- [ ] Work through every item in [Security Hardening](SECURITY.md) that applies to your deployment
- [ ] Decide and document a backup cadence for the SQLite database file

## 10. Final verification

- [ ] Load the site from a network that has nothing to do with the server (e.g. your phone on cellular data) — not your office wifi, not a VPN that might route internally
- [ ] Confirm the TLS certificate is valid and trusted with no warnings
- [ ] Log in, create a test alert/memo, send a real test email, ask the AI assistant a real question — touch every major feature once, for real, before calling it done
