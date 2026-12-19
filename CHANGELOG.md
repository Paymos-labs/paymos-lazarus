# Changelog

All notable changes to `paymos-lazarus` (`PaymosSDK`) are documented in this file.

## [0.1.0] - 2026-12-19

### Added
- Zero-dependency FreePascal / Lazarus runtime package (`paymos_sdk.lpk`, Version 5, `RunTimeOnly`) and Online Package Manager (OPM) manifest (`opm/update_paymos_sdk.json`).
- `PaymosCrypto`: Pure Object Pascal RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, lowercase hex, constant-time equality, strict UTF-8 validation, and RFC 3986 percent-encoding.
- `PaymosCatalog`: Canonical Paymos catalog covering 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimals) separated from gold-backed `XAUT` (6 decimals), 13 mainnet deposit networks vs. 11 Payment Channel & withdrawal networks (`NEAR` and `SUI` deposit-only), 45 ISO 4217 fiat currencies, 9 invoice lifecycle statuses, and 18 webhook event types.
- `PaymosRedactor`: Strictly linear `O(N)` fail-closed secret redactor and RFC 9457 `ProblemDetails` builder/parser (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
- `PaymosAuth`: Canonical HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp`), raw + multi-pass percent-decoded route-vs-role/env enforcement, unsigned `/v1/time` headers/parser, and strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
- `PaymosWebhook`: Constant-time `X-Webhook-Signature` verification with dual-secret rotation (`whsec_*`), replay window enforcement (`0..86400s`), RFC 9110 header name validation, and envelope decoding.
- `PaymosPayloads`: Validated JSON payload builders for invoices, cancellations, payment channels, server-calculated refunds, and full-decimal withdrawals.
- `PaymosClient`: Thin `TFPHTTPClient` transport wrapper (`AllowRedirect := False`, bounded response streaming, monotonic timeout, `Cache-Control: no-store`, response `payment_url` check, contract retries, cursor pagination, and injectable transport callback).
- Full conformance & security test suite pinning all 20/20 vectors from `contract.json` plus live loopback HTTP socket verification.
