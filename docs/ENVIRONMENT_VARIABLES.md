# Environment Variables

The backend reads all of its configuration from environment variables, set via the systemd unit (see [config-templates/your-cti-backend.service](../config-templates/your-cti-backend.service)) rather than hard-coded. None of these have safe default values that should be used in production — the lists below show the shape to fill in, not real values.

## Required

| Variable | Example | Purpose |
|---|---|---|
| `PORT` | `4000` | Local port the Node backend listens on (NGINX proxies to this). |
| `RESEND_API_KEY` | `re_xxx...` | SMTP credential for outbound email. See [Email](EMAIL.md). Leave unset to disable email entirely (endpoints will 502 cleanly rather than silently failing). |
| `MAIL_FROM` | `"YourCTI Alerts <alerts@your-domain.com>"` | From-address used on every outbound email. |
| `ALERT_TO` | `secops@your-domain.com` | Default recipient for the scheduled CVE digest. |

## AI Assistant

See [AI Assistant](AI_ASSISTANT.md) for the full explanation of each of these.

| Variable | Example | Purpose |
|---|---|---|
| `AI_PROVIDER` | `openai_compatible` | Which code path to use. `none` disables the assistant entirely. |
| `AI_BASE_URL` | `https://api.openai.com/v1` | Base URL of your chosen provider's OpenAI-compatible endpoint. |
| `AI_API_KEY` | `sk-...` | API key for that provider. |
| `AI_MODEL` | `gpt-4o-mini` | Model name, exactly as your provider expects it. |
| `WEB_SEARCH_PROVIDER` | `tavily` or `none` | Optional. Leave as `none` to disable web search entirely. |
| `WEB_SEARCH_API_KEY` | `tvly-...` | Only needed if `WEB_SEARCH_PROVIDER` is set. |

## Optional / tuning

| Variable | Default if unset | Purpose |
|---|---|---|
| `NODE_ENV` | (unset) | Set to `production` in the systemd unit. |

## A note on secrets

None of these values belong in version control. The systemd service file in this repo deliberately shows `Environment=KEY=REPLACE_ME` placeholders — fill in real values directly in the deployed copy on your server (`/etc/systemd/system/your-cti-backend.service`), which is not tracked by git. For anything beyond a single-server deployment, consider a proper secrets manager instead of plaintext environment variables in a unit file.
