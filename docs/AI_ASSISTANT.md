# AI Assistant

The platform includes a natural-language research assistant that can answer questions about the platform's own data — alert counts, CVE correlation, connector status — by calling internal tools (`count_alerts`, `search_alerts`, `correlate_cve`, etc.) rather than guessing. It can optionally also reach out to the public internet for things that genuinely require it, via a separate, pluggable web-search tool.

These are **two independent, swappable pieces** — don't conflate them:

| Piece | Job | Config axis |
|---|---|---|
| **Reasoning model** | Understands the question, decides which internal tool(s) to call, writes the answer | `AI_PROVIDER`, `AI_BASE_URL`, `AI_MODEL` |
| **Web search tool** | Only invoked when a question genuinely needs something outside the platform's own data | `WEB_SEARCH_PROVIDER` (e.g. Tavily), its own API key |

A web-search provider has no reasoning ability of its own — it just returns search results for the reasoning model to read. Swapping the reasoning model never requires swapping the web search provider, and vice versa.

## Reasoning model: any OpenAI-compatible provider

The backend talks to the reasoning model over the OpenAI **chat completions** API shape — the same request/response format OpenAI's API uses. This is deliberate: every major provider below speaks this exact shape, so switching is a configuration change, never a code change.

| Provider | `AI_BASE_URL` | Notes |
|---|---|---|
| OpenAI | `https://api.openai.com/v1` | The reference implementation of this API shape |
| Azure OpenAI | your Azure endpoint | Same shape, different auth header convention — check your deployment's docs |
| Google Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` | Gemini exposes an OpenAI-compatible endpoint specifically for this |
| Groq | `https://api.groq.com/openai/v1` | Fast inference, OpenAI-compatible |
| OpenRouter | `https://openrouter.ai/api/v1` | Proxies many models behind one OpenAI-compatible endpoint |
| Self-hosted Ollama | `http://localhost:11434/v1` (or wherever it runs) | See trade-offs below |

### Choosing a provider: the real trade-off

**A hosted API (OpenAI, Gemini, Groq, etc.) is the right default for most deployments.** The reasoning model's core job — reliably picking the correct tool and formatting arguments as valid JSON every single time — is something small/local open-weight models are measurably worse at than the frontier hosted models. A flaky tool-call is a visibly broken assistant, which matters most exactly when you're demoing or relying on this day-to-day.

**Self-hosting via Ollama becomes the right call when:**
- "No question ever leaves our infrastructure" is an actual, stated requirement (a genuinely common bar in security-conscious organizations) — not just a nice-to-have.
- Your server has real spare capacity (see the higher spec tier in [Server Setup](SERVER_SETUP.md)) that isn't fighting the Node backend and NGINX for CPU during a request.
- You've accepted that tool-calling reliability will be somewhat worse, and you've tested it against your own real usage patterns before depending on it.

If you go this route, the code change is zero — just point `AI_BASE_URL` at your Ollama instance and set `AI_MODEL` to whatever model you've pulled.

## Web search: optional, separate

If you want the assistant to be able to answer things that require current public information (a new CVE writeup, a vendor advisory, general research), configure a web-search provider separately. This guide was built using [Tavily](https://tavily.com), which is purpose-built for LLM tool-calling use cases, but the integration point is a single tool definition — swapping providers means rewriting one function, not the surrounding architecture.

If you don't configure a web-search provider, the assistant simply never calls that tool and answers only from the platform's own data — which is a perfectly reasonable, more conservative default for a security tool.

## What gets logged

Every call to the assistant — question, which tools it used, whether web search was invoked, how long the answer was, and any error — is logged to an `ask_log` table. This answers "did anything leave the platform" as a database query, not a guess, which matters a great deal once an AI assistant has a web-search tool available to it.

## Before sending anything to an external AI provider

If your deployment handles genuinely sensitive data, scrub or redact internal identifiers, hostnames, and other sensitive strings from tool results **before** they're sent to the reasoning model's API — especially if you're using a hosted provider rather than a self-hosted one. This platform's reference implementation does this via a shared sanitization step applied to every tool result right before it leaves the process boundary. Treat this as a required step, not optional hardening, for any real (non-demo) data.
