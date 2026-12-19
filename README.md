# PaymosSDK (`paymos-lazarus`) — FreePascal & Lazarus SDK

Zero-dependency **FreePascal (`{$mode objfpc}{$H+}`)** and **Lazarus Online Package Manager (OPM)** SDK for the [Paymos](https://paymos.io) Merchant API v1.

Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.

- **Supported assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places).
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 Payment Channel & withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Pricing currencies:** 45 ISO 4217 fiat currencies (`JPY`, `KRW`, `VND`, `CLP` with 0 decimals; `BHD`, `KWD` with 3 decimals; 39 currencies with 2 decimals) plus all 5 supported crypto assets.
- **Fees:** `1.0%` standard incoming processing fee (`0.3%` on request for high-volume merchants) and `0%` Paymos withdrawal commission (disclosed subsidised network fee only). See [Pricing](https://paymos.io/pricing).

## Architecture & Units

`paymos_sdk.lpk` depends solely on the standard FreePascal RTL / FCL (`SysUtils`, `Classes`, `DateUtils`, `fpjson`, `jsonparser`, `fphttpclient`, `opensslsockets`):

| Unit | Responsibility |
| --- | --- |
| `PaymosCrypto` | RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, lowercase hex, constant-time equality, strict UTF-8 & RFC 3986 encoding |
| `PaymosCatalog` | Canonical assets, networks, 45 ISO 4217 fiats, 9 invoice statuses, 18 webhook event types, HTTP error categories |
| `PaymosRedactor` | Strictly linear `O(N)` fail-closed secret redactor and RFC 9457 `ProblemDetails` model/parser/serializer |
| `PaymosAuth` | Canonical request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp`), route-vs-role/env guards, unsigned `/v1/time`, strict Hosted Checkout URL allowlist |
| `PaymosWebhook` | Constant-time `X-Webhook-Signature` verifier supporting primary + rotated previous `whsec_*` secret, RFC 9110 header checks, and envelope parsing |
| `PaymosPayloads` | Validated canonical JSON builders for invoices, cancellations, payment channels, refunds, and full-decimal withdrawals |
| `PaymosClient` | Thin `TFPHTTPClient` transport wrapper (`AllowRedirect := False`, bounded reads, monotonic timeout, retries, pagination, injectable test transport) |

## Installation

### Lazarus Online Package Manager (OPM)

1. Open Lazarus IDE -> **Package** -> **Online Package Manager**.
2. Search for **PaymosSDK** (`paymos_sdk.lpk`) and click **Install** (runtime-only package; no IDE rebuild required).
3. Add `paymos_sdk` to your project's **Required Packages** in the Project Inspector.

### Manual / FreePascal CLI

```sh
git clone https://github.com/Paymos-labs/paymos-lazarus.git
fpc -Mobjfpc -Sh -Fusrc your_app.lpr
```

## Quick Start

### 1. Create a Hosted Checkout Invoice (`pk_*` Payment key)

Both Production and Sandbox share the single host `https://api.paymos.io` — the API key prefix (`pk_live_*` / `rk_live_*` vs. `pk_test_*` / `rk_test_*`) selects the environment.

```pascal
program CreateInvoiceExample;

{$mode objfpc}{$H+}

uses
  SysUtils, PaymosCatalog, PaymosPayloads, PaymosClient;

var
  Opts: TPaymosClientOptions;
  Client: TPaymosClient;
  Req: TPaymosCreateInvoiceRequest;
  RespJson: RawByteString;
begin
  Opts := PaymosDefaultClientOptions(
    GetEnvironmentVariable('PAYMOS_API_KEY'),
    GetEnvironmentVariable('PAYMOS_API_SECRET')
  );
  Client := TPaymosClient.Create(Opts);
  try
    Req := PaymosNewCreateInvoiceRequest('prj_1', '47.00', 'USD', 'order-1001');
    RespJson := Client.CreateInvoice(Req);
    WriteLn(RespJson);
  finally
    Client.Free;
  end;
end.
```

### 2. Verify an Incoming Webhook (`X-Webhook-Signature`)

```pascal
uses
  SysUtils, PaymosCrypto, PaymosWebhook;

var
  Verifier: TPaymosWebhookVerifier;
  Event: TPaymosWebhookEvent;
begin
  Verifier := PaymosNewWebhookVerifier(GetEnvironmentVariable('PAYMOS_WEBHOOK_SECRET'));
  { Optional zero-downtime secret rotation: }
  { Verifier := PaymosWebhookWithPreviousSecret(Verifier, OldSecret); }
  Event := PaymosParseWebhookEventStrict(
    Verifier,
    SignatureHeaderValue,
    PaymosStringToBytes(RawUtf8Body),
    CurrentUnixSeconds
  );
  WriteLn('Verified ', Event.EventType, ' (', Event.EventId, ')');
end;
```

### 3. Check Merchant Balances (`rk_*` Payout key)

```pascal
var
  Balances: TPaymosBalanceArray;
  I: Integer;
begin
  Balances := PayoutClient.GetBalances;
  for I := 0 to High(Balances) do
    WriteLn(Balances[I].Currency, ': ', Balances[I].Available);
end;
```

## Building & Running Tests

```sh
mkdir -p build
fpc -Mobjfpc -Sh -vewnh -Sew -Fusrc -FUbuild -obuild/paymos_tests tests/paymos_tests.lpr
./build/paymos_tests tests/fixtures/contract.json
```

The test suite pins all **20/20** official conformance vectors from `tests/fixtures/contract.json` along with route-vs-role/environment isolation, Hosted Checkout URL bypass checks, dual-secret webhook rotation, fail-closed `O(N)` redaction adversarial benchmarks, payload builders, and live loopback `TFPHTTPClient` socket tests.

## Documentation & Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks) & [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing) | [Terms](https://paymos.io/terms) | [Privacy](https://paymos.io/privacy)

## License

MIT License — Copyright (c) 2026 Paymos Labs (`support@paymos.io`).
