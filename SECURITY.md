# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities in `paymos-lazarus` (`PaymosSDK`) privately to **security@paymos.io**.

Do not open public GitHub issues for suspected security defects. Include reproduction steps, affected unit names, and FreePascal / Lazarus version details.

## Security Architecture

- **Single locked API host:** All Production and Sandbox Merchant API traffic is pinned to `https://api.paymos.io` (`AllowLoopbackHttp` defaults to `False` and is restricted strictly to `127.0.0.1`, `localhost`, and `[::1]` with an explicit port for local tests).
- **Strict credential role & environment separation:** Validates `pk_live_*`/`pk_test_*` (Payment) and `rk_live_*`/`rk_test_*` (Payout) against matching `sk_live_*`/`sk_test_*` secrets across both raw and multi-pass percent-decoded routes, rejects `wgt_*` everywhere, and refuses signing anonymous `GET /v1/time`.
- **Constant-time webhook verification:** Enforces canonical `X-Webhook-Signature` with RFC 9110 header name checks, rejects duplicate headers and non-canonical aliases, and evaluates every `(secret, v1)` pair in constant time without early exit across primary and rotated previous `whsec_*` secrets (`0..86400s` replay window).
- **Hosted Checkout URL allowlist:** Strictly permits `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` only.
- **Fail-closed `O(N)` secret redaction & RFC 9457 `ProblemDetails`:** Redacts raw, JSON-escaped, percent-encoded, and Unicode-escaped credentials and signatures before truncation, failing closed to `[REDACTED]` if any secret survives post-verification.
- **Transport hardening:** `TPaymosClient` sets `AllowRedirect := False`, enforces bounded stream reads (`MaxResponseBytes`) and monotonic deadlines, and redacts credentials from transport errors.

## Maintainer

Paymos Labs — Alex Volkov `<alex@paymos.io>` / `security@paymos.io`
