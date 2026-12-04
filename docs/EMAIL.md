# Email

The platform sends real outbound email for several things:

- Scheduled CVE/news digest emails
- Threat Memo delivery ("Send via Platform")
- Threat Memo approval-chain notifications (review requests and decision notifications)
- Alert/article assignment notifications
- Status-change notifications

All of it goes through a single library — [`nodemailer`](https://nodemailer.com/) — configured to talk to whatever SMTP-compatible relay you choose. The backend code itself doesn't care which provider is behind it.

## Recommended provider: Resend

This guide was built and tested against [Resend](https://resend.com), which is a good fit for this use case:

- Free tier is generous enough for a small team's digest/notification volume
- SMTP relay (no provider-specific SDK required — plain `nodemailer` + SMTP)
- Straightforward domain verification (SPF + DKIM) that doesn't interfere with existing mail (e.g. Google Workspace/M365) on the same domain — see below
- A test/sandbox sending address (`onboarding@resend.dev`) that works immediately, before you've verified your own domain, so you can confirm the whole pipeline works before DNS changes propagate

Any other transactional email provider that offers SMTP credentials (Postmark, SendGrid, Mailgun, Amazon SES, etc.) will work the same way — just swap the `host`/`port`/`auth` values.

## Setting it up

1. Create an account with your chosen provider and verify a sending domain (or subdomain, e.g. `mail.your-domain.com`, if you'd rather keep it separate from your primary mail).
2. The provider gives you DNS records to add for verification — typically an SPF `TXT` record and a DKIM `TXT` record. **These coexist safely with existing mail infrastructure** (e.g. Google Workspace) as long as you don't overwrite an existing SPF record — append the new include, don't replace the whole thing. If you're using Cloudflare for DNS (see [DNS & Tunnel](DNS_AND_TUNNEL.md)), add these as new DNS records there.
3. Generate an SMTP API key/credential from the provider's dashboard.
4. Set these two environment variables for the backend (see [Environment Variables](ENVIRONMENT_VARIABLES.md)):
   - `RESEND_API_KEY` (or your provider's equivalent — the backend's mailer setup is a small block of code, easy to adapt to a different provider's exact SMTP settings)
   - `MAIL_FROM` — the from-address, e.g. `"YourCTI Alerts <alerts@your-domain.com>"`

## What happens if it's not configured

If no API key is set, the backend's mailer is simply `null`, and every email-sending endpoint returns a clear `502` error ("mailer not configured") instead of silently failing or pretending to send. Nothing in the UI will claim an email was sent if it wasn't — this is intentional (see the honesty-by-design note in [Architecture](ARCHITECTURE.md)).

## Audit trail

Every real send attempt — successful or failed — is logged to a `send_log` table with the type, recipient, subject, and either the provider's message ID or the error. This is worth keeping even after things are working; it's the fastest way to answer "did this actually go out, and when" without grepping web server logs.
