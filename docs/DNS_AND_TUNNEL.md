# DNS & Public Exposure (Cloudflare Tunnel)

This is the piece that lets the platform be reachable from anywhere — your phone on cellular, a work laptop on VPN, anywhere on the public internet — **without forwarding a single port** on your router or firewall, and without needing a static public IP at all.

## Why a tunnel instead of port-forwarding

A traditional setup forwards port 443 on your router to your server's local IP, and points a public DNS record at your public IP. That works, but:

- It exposes your server's real IP and an open port directly to the internet.
- It breaks if your ISP changes your public IP (common on residential/small-business connections) unless you also run dynamic DNS.
- There's no DDoS protection or WAF in front of it.

A tunnel flips this: your server makes an **outbound-only** encrypted connection to Cloudflare's edge network. Cloudflare's edge is what actually holds the public IP and the DNS record. Visitors hit Cloudflare first; Cloudflare relays the request back through the tunnel to your server. Your server's real location and IP are never exposed, and there is nothing to open on your firewall — ever.

## Step 1 — Move DNS to Cloudflare

Cloudflare needs to be the authoritative DNS host for your domain (your registrar stays the same — you're not transferring ownership, just delegating DNS).

1. Create a free Cloudflare account.
2. "Add a Site" → enter `your-domain.com` → pick the **Free** plan. Cloudflare scans your existing DNS records and shows them to you for review — **don't change anything here**, just confirm and continue (this step just imports what you already have, like mail records, so nothing breaks).
3. Cloudflare gives you two nameservers (e.g. `xxx.ns.cloudflare.com` / `yyy.ns.cloudflare.com`).
4. At your registrar, replace your existing nameservers with **exactly** those two — not in addition to the old ones, as a full replacement.
5. Wait for Cloudflare to show the zone as **Active** (minutes to a few hours).

## Step 2 — Install `cloudflared` on your server

```bash
sudo mkdir -p --mode=0755 /usr/share/keyrings
curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | sudo tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared bookworm main' | sudo tee /etc/apt/sources.list.d/cloudflared.list
sudo apt-get update
sudo apt-get install -y cloudflared
```

(Replace `bookworm` with your distro's codename if different.)

## Step 3 — Authenticate and create the tunnel

```bash
cloudflared tunnel login
```

This prints a URL. Open it in a browser where you're logged into your Cloudflare account, and approve it for your domain. This saves a certificate locally — it never requires typing your Cloudflare password into the terminal.

```bash
cloudflared tunnel create your-cti-tunnel
```

Note the tunnel ID it prints — you'll need it in the next step.

## Step 4 — Configure the tunnel

Create `/etc/cloudflared/config.yml` (a starting template is at [config-templates/cloudflared-config.yml](../config-templates/cloudflared-config.yml)):

```yaml
tunnel: YOUR-TUNNEL-ID
credentials-file: /etc/cloudflared/YOUR-TUNNEL-ID.json

ingress:
  - hostname: cti.your-domain.com
    service: https://localhost:443
    originRequest:
      originServerName: cti.your-domain.com
  - service: http_status:404
```

Move the credentials file cloudflared generated into place:

```bash
sudo mkdir -p /etc/cloudflared
sudo cp ~/.cloudflared/YOUR-TUNNEL-ID.json /etc/cloudflared/
sudo chmod 600 /etc/cloudflared/YOUR-TUNNEL-ID.json
```

## Step 5 — Route DNS and install as a service

```bash
cloudflared tunnel route dns your-cti-tunnel cti.your-domain.com
sudo cloudflared service install
sudo systemctl enable --now cloudflared
```

The first command automatically creates the public DNS record in Cloudflare, pointed at your tunnel. The last two make the tunnel a permanent background service that reconnects automatically on reboot or crash.

## Verifying it worked

```bash
dig +short cti.your-domain.com @1.1.1.1
curl -s https://cti.your-domain.com/api/system-status
```

The `dig` should return Cloudflare IP ranges (not your server's real IP). The `curl` should return real JSON from your backend, proving the full path — Cloudflare → tunnel → NGINX → Node — works end-to-end.

## One cosmetic caveat

Any device that tries to reach your server by its **raw IP address** instead of the domain name will get a browser certificate warning (the cert is issued for the domain, not the IP) — this is expected and not a misconfiguration. If this matters to you, add a canonical-host redirect in NGINX so raw-IP or wrong-hostname requests get bounced to the real domain instead of served directly (see the commented example in [config-templates/nginx.conf.example](../config-templates/nginx.conf.example)).
