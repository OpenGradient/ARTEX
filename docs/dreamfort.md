# DreamFort inference in ARTEX

DreamFort is ARTEX's default LLM provider. Instead of sending prompts in plaintext to a cloud
API, every request is **HPKE-sealed to a hardware-attested TEE enclave** picked from the
on-chain OpenGradient registry and routed through DreamFort's developer relay, and every reply is
**decrypted and signature-verified** before it reaches the agent. The default model is
**Abliterated GLM-5.3** (`abliteration/abliterated-model-large-v2`), an unrestricted open-weight
model suited to offensive-security orchestration.

```
agent  ── OpenAI Chat Completions (in-process) ──▶  dreamfort transport
       ── HPKE-sealed ciphertext ──▶  DreamFort relay (chat-api.memchat.io)
                                     ──▶ TEE enclave (from on-chain registry)
agent  ◀── verified plaintext ◀── RSA-PSS signature checked per reply
```

The relay sees your API key and IP but only ciphertext; the enclave sees the prompt but never
your identity. The trust chain is anchored on-chain, never in the relay: the HPKE key a request
is sealed to and the RSA signing key a response is checked against both come from the registry.

## How it works (protocol)

The `dreamfort` package is a Go port of the Python `opengradient-ohttp` protocol used by ghost:

1. **Registry lookup.** An `eth_call` (`getActiveTEEs(uint8)`) to
   `https://ogevmdevnet.opengradient.ai` reads the active LLM-proxy TEEs from the registry
   contract. A usable TEE (correct OHTTP ciphersuite, present keys) is picked at random and
   cached for five minutes; `tee_not_active` relay errors invalidate the pick and reseal.
2. **Sealing.** The OpenAI chat-completions body is canonicalized (fields the gateway does not
   sign are dropped; `max_completion_tokens` maps to `max_tokens`; provider/model ids are
   stripped to the bare model name), then HPKE-sealed (RFC 9180 base mode: DHKEM X25519,
   HKDF-SHA256, ChaCha20-Poly1305) and POSTed to `/api/v1/developer/ohttp` with the `df_sk_…`
   key as a Bearer token.
3. **Verification.** Streamed replies arrive as chunked OHTTP; each frame is decrypted
   incrementally, and the TEE's signed final frame is verified before it and `[DONE]` are
   released. Single-shot replies are verified in full. Verification re-computes the request hash
   (keccak256 of the canonical JSON, serialized exactly like the gateway's Python
   `json.dumps(sort_keys=True)`), the output hash (keccak256 of the assistant text or tool-call
   JSON), and checks the RSA-PSS signature over
   `keccak256(request_hash ‖ output_hash ‖ uint256(timestamp))`, with the `tee_id` bound to the
   registry signing key. A forged or truncated stream fails at read time.

## Configuration

| Setting | Meaning |
| --- | --- |
| `DREAMFORT_API_KEY` | A `df_sk_…` developer key from [api.dreamfort.ai](https://api.dreamfort.ai). With no other provider configured this makes DreamFort the active provider. Scrubbed from the environment after startup (see `server/env_scrub.go`). |
| `ARTEX_LLM_PROVIDER=dreamfort` | Force the DreamFort format explicitly (otherwise inferred from the key). |
| `ARTEX_LLM_MODEL` | Override the default model. Use a catalog id (`provider/model`), e.g. `nous/hermes-4-405b`. |
| `ARTEX_LLM_PROXY` | Optional http/https/socks5 proxy for all LLM egress (relay **and** registry lookups). |

Everything is also configurable in **System → LLM**: drop in a `df_sk_…` key, pick a model from
the live catalog (the ↻ button lists `GET /api/v1/models/catalog` from chat-api — no key needed
for the list), then **Test connection**. The test performs a real sealed completion and reports
the model's reply and latency; failures surface the relay's own error text (401 invalid key, 402
out of credits, 429 rate limit, `tee_*` codes for an unhealthy enclave pick).

DreamFort profiles take **no base URL** — the relay is a fixed, code-owned endpoint, so a
stored key can never be pointed at another host. Streaming is supported (SSE with live deltas
and usage); the non-streaming toggle sends `stream: false` through the same sealed channel.
Profiles participate in the normal failover pool, priority and exclusion flags like any other
format.

## Privacy properties

- Prompts, tool outputs and replies are ciphertext on the wire; only the TEE enclave can open
  them.
- The enclave proves what it ran: an unverifiable reply is rejected rather than trusted.
- The relay cannot substitute a different enclave or strip the signature — both are checked.
- ARTEX's recording capture (`llmrec`) only ever sees the plaintext on the local side of the
  transport, exactly like any other provider.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `401 The API key is invalid or revoked` | The `df_sk_…` key is wrong or its creator left the developer account; create a fresh key at api.dreamfort.ai. |
| `402 … out of credits` | The developer account has no balance; top up in the console. |
| `429 Rate limit reached` | The account exceeded its per-minute budget; slow down or set a per-profile rate limit. |
| `tee_not_active` | The cached enclave left the registry; ARTEX reseals to a fresh pick automatically. Persistent failures mean the registry roll-over is mid-deploy — retry in a moment. |
| `could not read the TEE registry` | The machine cannot reach `ogevmdevnet.opengradient.ai`; on a TLS-inspecting network, exempt that host (the registry read refuses intercepted connections by design). |
| `TEE response failed verification` | A reply failed decryption or signature checks and was discarded. Nothing unverified reaches the agent; retry the call. |
