{
  SPDX-License-Identifier: MIT
  Copyright (c) 2026 Paymos Labs

  Canonical Paymos platform constants, supported crypto assets (4 stablecoins
  strictly separated from gold-backed XAUT), 13 deposit networks vs 11 Payment
  Channel & withdrawal networks, 45 ISO 4217 fiat currencies, 9 invoice
  statuses, 18 webhook event types, and HTTP status error categories.
}
unit PaymosCatalog;

{$mode objfpc}{$H+}

interface

uses
  SysUtils;

const
  { Single shared Paymos Merchant API host for both Production and Sandbox.
    Production vs. Sandbox is selected solely by the API key prefix
    (pk_live_* / rk_live_* vs. pk_test_* / rk_test_*). }
  PAYMOS_API_BASE_URL = 'https://api.paymos.io';
  PAYMOS_DASHBOARD_URL = 'https://app.paymos.io';
  PAYMOS_CHECKOUT_HOST = 'checkout.paymos.io';
  PAYMOS_SHORT_CHECKOUT_HOST = 'pay.paymos.io';

  PAYMOS_AUTH_SCHEME = 'HMAC-SHA256';
  PAYMOS_AUTHORIZATION_HEADER = 'Authorization';
  PAYMOS_TIMESTAMP_HEADER = 'X-Request-Timestamp';
  PAYMOS_WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';
  PAYMOS_IDEMPOTENCY_KEY_HEADER = 'Idempotency-Key';

  PAYMOS_PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#';
  PAYMOS_PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8';
  PAYMOS_USER_AGENT = 'paymos-lazarus/0.1.0';

  PAYMOS_STANDARD_PROCESSING_FEE = '1.0%';
  PAYMOS_HIGH_VOLUME_FEE_FLOOR = '0.3% on request';
  PAYMOS_WITHDRAWAL_COMMISSION_NOTE =
    '0% Paymos withdrawal commission (disclosed subsidised network fee only)';
  PAYMOS_CUSTODY_MODEL =
    'Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger)';
  PAYMOS_ONBOARDING_MODEL =
    'Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up';

  PAYMOS_DEFAULT_MAX_RETRIES = 2;
  PAYMOS_DEFAULT_BASE_DELAY_MS = 150;
  PAYMOS_DEFAULT_MAX_PAGES = 100;

type
  TPaymosStringArray = array of string;

  TPaymosHeader = record
    Name: string;
    Value: string;
  end;
  TPaymosHeaderArray = array of TPaymosHeader;

  TPaymosAssetKind = (
    pakStablecoin,
    pakGoldBacked
  );

  TPaymosCryptoAsset = record
    Code: string;
    Name: string;
    Kind: TPaymosAssetKind;
    InvoiceDecimals: Integer;
  end;
  TPaymosCryptoAssetArray = array of TPaymosCryptoAsset;

  TPaymosAddressGroup = (
    pagTron,
    pagEvm,
    pagTon,
    pagSolana,
    pagNear,
    pagSui
  );

  TPaymosNetworkInfo = record
    Code: string;
    Name: string;
    SupportsDeposit: Boolean;
    SupportsPaymentChannel: Boolean;
    SupportsWithdrawal: Boolean;
    AddressGroup: TPaymosAddressGroup;
  end;
  TPaymosNetworkInfoArray = array of TPaymosNetworkInfo;

  TPaymosFiatCurrency = record
    Code: string;
    MinorUnits: Integer;
  end;
  TPaymosFiatCurrencyArray = array of TPaymosFiatCurrency;

  { All 9 canonical Paymos invoice lifecycle statuses. }
  TPaymosInvoiceStatus = (
    pisAwaitingClient,
    pisAwaitingPayment,
    pisConfirming,
    pisUnderpaidWaiting,
    pisPaid,
    pisPaidOver,
    pisUnderpaid,
    pisExpired,
    pisCancelled
  );
  TPaymosInvoiceStatusArray = array of TPaymosInvoiceStatus;

  { All 18 canonical Paymos webhook event types (9 invoice + 6 withdrawal + 3 payment channel).
    Refund lifecycle webhooks are emitted as withdrawal.* events. }
  TPaymosWebhookEventType = (
    pweInvoiceAwaitingPayment,
    pweInvoiceConfirming,
    pweInvoiceUnderpaidWaiting,
    pweInvoicePaid,
    pweInvoicePaidOver,
    pweInvoiceUnderpaid,
    pweInvoiceExpired,
    pweInvoiceCancelled,
    pweInvoicePaidLate,
    pweWithdrawalCreated,
    pweWithdrawalProcessing,
    pweWithdrawalCompleted,
    pweWithdrawalFailed,
    pweWithdrawalCancelled,
    pweWithdrawalCompletionRewound,
    pwePaymentChannelDepositConfirming,
    pwePaymentChannelDepositReorged,
    pwePaymentChannelDepositConfirmed
  );
  TPaymosWebhookEventTypeArray = array of TPaymosWebhookEventType;

function PaymosStablecoins: TPaymosStringArray;
function PaymosGoldBackedAssets: TPaymosStringArray;
function PaymosCryptoAssets: TPaymosCryptoAssetArray;
function PaymosTryGetCryptoAsset(const Code: string; out Asset: TPaymosCryptoAsset): Boolean;
function PaymosIsStablecoin(const Code: string): Boolean;
function PaymosIsGoldBackedAsset(const Code: string): Boolean;
function PaymosIsCryptoAsset(const Code: string): Boolean;
function PaymosAssetDecimals(const Code: string): Integer;

function PaymosDepositNetworks: TPaymosStringArray;
function PaymosPaymentChannelNetworks: TPaymosStringArray;
function PaymosWithdrawalNetworks: TPaymosStringArray;
function PaymosDepositOnlyNetworks: TPaymosStringArray;
function PaymosNetworks: TPaymosNetworkInfoArray;
function PaymosTryGetNetworkInfo(const Code: string; out Info: TPaymosNetworkInfo): Boolean;
function PaymosIsDepositNetwork(const Code: string): Boolean;
function PaymosIsPaymentChannelNetwork(const Code: string): Boolean;
function PaymosIsWithdrawalNetwork(const Code: string): Boolean;
function PaymosIsDepositOnlyNetwork(const Code: string): Boolean;

function PaymosFiatCurrencies: TPaymosFiatCurrencyArray;
function PaymosFiatMinorUnits(const Code: string): Integer;
function PaymosIsFiatCurrency(const Code: string): Boolean;
function PaymosIsSupportedInvoiceCurrency(const Code: string): Boolean;

function PaymosAllInvoiceStatuses: TPaymosInvoiceStatusArray;
function PaymosInvoiceStatusToWire(Status: TPaymosInvoiceStatus): string;
function PaymosTryParseInvoiceStatus(const Wire: string; out Status: TPaymosInvoiceStatus): Boolean;
function PaymosInvoiceStatusIsFinal(Status: TPaymosInvoiceStatus): Boolean;

function PaymosAllWebhookEventTypes: TPaymosWebhookEventTypeArray;
function PaymosWebhookEventToWire(EventType: TPaymosWebhookEventType): string;
function PaymosTryParseWebhookEvent(const Wire: string; out EventType: TPaymosWebhookEventType): Boolean;

function PaymosErrorCategoryForStatus(StatusCode: Integer): string;

implementation

const
  CRYPTO_ASSET_COUNT = 5;
  CRYPTO_ASSETS: array[0..CRYPTO_ASSET_COUNT - 1] of TPaymosCryptoAsset = (
    (Code: 'USDT'; Name: 'Tether USD'; Kind: pakStablecoin; InvoiceDecimals: 2),
    (Code: 'USDC'; Name: 'USD Coin'; Kind: pakStablecoin; InvoiceDecimals: 2),
    (Code: 'USD1'; Name: 'World Liberty Financial USD'; Kind: pakStablecoin; InvoiceDecimals: 2),
    (Code: 'DAI';  Name: 'Dai'; Kind: pakStablecoin; InvoiceDecimals: 2),
    (Code: 'XAUT'; Name: 'Tether Gold'; Kind: pakGoldBacked; InvoiceDecimals: 6)
  );

  NETWORK_COUNT = 13;
  NETWORKS: array[0..NETWORK_COUNT - 1] of TPaymosNetworkInfo = (
    (Code: 'TRC20';    Name: 'Tron';            SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagTron),
    (Code: 'ERC20';    Name: 'Ethereum';        SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagEvm),
    (Code: 'BEP20';    Name: 'BNB Smart Chain'; SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagEvm),
    (Code: 'POLYGON';  Name: 'Polygon';         SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagEvm),
    (Code: 'ARBITRUM'; Name: 'Arbitrum';        SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagEvm),
    (Code: 'OPTIMISM'; Name: 'Optimism';        SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagEvm),
    (Code: 'BASE';     Name: 'Base';            SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagEvm),
    (Code: 'TON';      Name: 'TON';             SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagTon),
    (Code: 'AVAX';     Name: 'Avalanche';       SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagEvm),
    (Code: 'SOL';      Name: 'Solana';          SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagSolana),
    (Code: 'NEAR';     Name: 'NEAR';            SupportsDeposit: True; SupportsPaymentChannel: False; SupportsWithdrawal: False; AddressGroup: pagNear),
    (Code: 'SUI';      Name: 'Sui';             SupportsDeposit: True; SupportsPaymentChannel: False; SupportsWithdrawal: False; AddressGroup: pagSui),
    (Code: 'PLASMA';   Name: 'Plasma';          SupportsDeposit: True; SupportsPaymentChannel: True;  SupportsWithdrawal: True;  AddressGroup: pagEvm)
  );

  FIAT_COUNT = 45;
  FIATS: array[0..FIAT_COUNT - 1] of TPaymosFiatCurrency = (
    (Code: 'USD'; MinorUnits: 2),
    (Code: 'EUR'; MinorUnits: 2),
    (Code: 'GBP'; MinorUnits: 2),
    (Code: 'CHF'; MinorUnits: 2),
    (Code: 'CAD'; MinorUnits: 2),
    (Code: 'AUD'; MinorUnits: 2),
    (Code: 'NZD'; MinorUnits: 2),
    (Code: 'JPY'; MinorUnits: 0),
    (Code: 'PLN'; MinorUnits: 2),
    (Code: 'CZK'; MinorUnits: 2),
    (Code: 'DKK'; MinorUnits: 2),
    (Code: 'SEK'; MinorUnits: 2),
    (Code: 'NOK'; MinorUnits: 2),
    (Code: 'HUF'; MinorUnits: 2),
    (Code: 'RUB'; MinorUnits: 2),
    (Code: 'UAH'; MinorUnits: 2),
    (Code: 'GEL'; MinorUnits: 2),
    (Code: 'CNY'; MinorUnits: 2),
    (Code: 'HKD'; MinorUnits: 2),
    (Code: 'KRW'; MinorUnits: 0),
    (Code: 'INR'; MinorUnits: 2),
    (Code: 'IDR'; MinorUnits: 2),
    (Code: 'MYR'; MinorUnits: 2),
    (Code: 'PHP'; MinorUnits: 2),
    (Code: 'THB'; MinorUnits: 2),
    (Code: 'VND'; MinorUnits: 0),
    (Code: 'PKR'; MinorUnits: 2),
    (Code: 'SGD'; MinorUnits: 2),
    (Code: 'BRL'; MinorUnits: 2),
    (Code: 'MXN'; MinorUnits: 2),
    (Code: 'ARS'; MinorUnits: 2),
    (Code: 'CLP'; MinorUnits: 0),
    (Code: 'TRY'; MinorUnits: 2),
    (Code: 'AED'; MinorUnits: 2),
    (Code: 'ILS'; MinorUnits: 2),
    (Code: 'NGN'; MinorUnits: 2),
    (Code: 'ZAR'; MinorUnits: 2),
    (Code: 'BDT'; MinorUnits: 2),
    (Code: 'BHD'; MinorUnits: 3),
    (Code: 'BMD'; MinorUnits: 2),
    (Code: 'KWD'; MinorUnits: 3),
    (Code: 'LKR'; MinorUnits: 2),
    (Code: 'MMK'; MinorUnits: 2),
    (Code: 'SAR'; MinorUnits: 2),
    (Code: 'TWD'; MinorUnits: 2)
  );

function PaymosStablecoins: TPaymosStringArray;
begin
  Result := nil;
  SetLength(Result, 4);
  Result[0] := 'USDT';
  Result[1] := 'USDC';
  Result[2] := 'USD1';
  Result[3] := 'DAI';
end;

function PaymosGoldBackedAssets: TPaymosStringArray;
begin
  Result := nil;
  SetLength(Result, 1);
  Result[0] := 'XAUT';
end;

function PaymosCryptoAssets: TPaymosCryptoAssetArray;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, CRYPTO_ASSET_COUNT);
  for I := 0 to CRYPTO_ASSET_COUNT - 1 do
    Result[I] := CRYPTO_ASSETS[I];
end;

function PaymosTryGetCryptoAsset(const Code: string; out Asset: TPaymosCryptoAsset): Boolean;
var
  I: Integer;
begin
  Asset := Default(TPaymosCryptoAsset);
  for I := 0 to CRYPTO_ASSET_COUNT - 1 do
  begin
    if CRYPTO_ASSETS[I].Code = Code then
    begin
      Asset := CRYPTO_ASSETS[I];
      Result := True;
      Exit;
    end;
  end;
  Result := False;
end;

function PaymosIsStablecoin(const Code: string): Boolean;
begin
  Result := (Code = 'USDT') or (Code = 'USDC') or (Code = 'USD1') or (Code = 'DAI');
end;

function PaymosIsGoldBackedAsset(const Code: string): Boolean;
begin
  Result := Code = 'XAUT';
end;

function PaymosIsCryptoAsset(const Code: string): Boolean;
var
  A: TPaymosCryptoAsset;
begin
  Result := PaymosTryGetCryptoAsset(Code, A);
end;

function PaymosAssetDecimals(const Code: string): Integer;
var
  A: TPaymosCryptoAsset;
begin
  if PaymosTryGetCryptoAsset(Code, A) then
    Result := A.InvoiceDecimals
  else
    Result := -1;
end;

function PaymosDepositNetworks: TPaymosStringArray;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, NETWORK_COUNT);
  for I := 0 to NETWORK_COUNT - 1 do
    Result[I] := NETWORKS[I].Code;
end;

function PaymosPaymentChannelNetworks: TPaymosStringArray;
var
  I, K: Integer;
begin
  Result := nil;
  SetLength(Result, 11);
  K := 0;
  for I := 0 to NETWORK_COUNT - 1 do
  begin
    if NETWORKS[I].SupportsPaymentChannel then
    begin
      Result[K] := NETWORKS[I].Code;
      Inc(K);
    end;
  end;
end;

function PaymosWithdrawalNetworks: TPaymosStringArray;
var
  I, K: Integer;
begin
  Result := nil;
  SetLength(Result, 11);
  K := 0;
  for I := 0 to NETWORK_COUNT - 1 do
  begin
    if NETWORKS[I].SupportsWithdrawal then
    begin
      Result[K] := NETWORKS[I].Code;
      Inc(K);
    end;
  end;
end;

function PaymosDepositOnlyNetworks: TPaymosStringArray;
begin
  Result := nil;
  SetLength(Result, 2);
  Result[0] := 'NEAR';
  Result[1] := 'SUI';
end;

function PaymosNetworks: TPaymosNetworkInfoArray;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, NETWORK_COUNT);
  for I := 0 to NETWORK_COUNT - 1 do
    Result[I] := NETWORKS[I];
end;

function PaymosTryGetNetworkInfo(const Code: string; out Info: TPaymosNetworkInfo): Boolean;
var
  I: Integer;
begin
  Info := Default(TPaymosNetworkInfo);
  for I := 0 to NETWORK_COUNT - 1 do
  begin
    if NETWORKS[I].Code = Code then
    begin
      Info := NETWORKS[I];
      Result := True;
      Exit;
    end;
  end;
  Result := False;
end;

function PaymosIsDepositNetwork(const Code: string): Boolean;
var
  Info: TPaymosNetworkInfo;
begin
  Result := PaymosTryGetNetworkInfo(Code, Info) and Info.SupportsDeposit;
end;

function PaymosIsPaymentChannelNetwork(const Code: string): Boolean;
var
  Info: TPaymosNetworkInfo;
begin
  Result := PaymosTryGetNetworkInfo(Code, Info) and Info.SupportsPaymentChannel;
end;

function PaymosIsWithdrawalNetwork(const Code: string): Boolean;
var
  Info: TPaymosNetworkInfo;
begin
  Result := PaymosTryGetNetworkInfo(Code, Info) and Info.SupportsWithdrawal;
end;

function PaymosIsDepositOnlyNetwork(const Code: string): Boolean;
begin
  Result := (Code = 'NEAR') or (Code = 'SUI');
end;

function PaymosFiatCurrencies: TPaymosFiatCurrencyArray;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, FIAT_COUNT);
  for I := 0 to FIAT_COUNT - 1 do
    Result[I] := FIATS[I];
end;

function PaymosFiatMinorUnits(const Code: string): Integer;
var
  I: Integer;
begin
  for I := 0 to FIAT_COUNT - 1 do
  begin
    if FIATS[I].Code = Code then
    begin
      Result := FIATS[I].MinorUnits;
      Exit;
    end;
  end;
  Result := -1;
end;

function PaymosIsFiatCurrency(const Code: string): Boolean;
begin
  Result := PaymosFiatMinorUnits(Code) >= 0;
end;

function PaymosIsSupportedInvoiceCurrency(const Code: string): Boolean;
begin
  Result := PaymosIsCryptoAsset(Code) or PaymosIsFiatCurrency(Code);
end;

function PaymosAllInvoiceStatuses: TPaymosInvoiceStatusArray;
var
  S: TPaymosInvoiceStatus;
  I: Integer;
begin
  Result := nil;
  SetLength(Result, Ord(High(TPaymosInvoiceStatus)) + 1);
  I := 0;
  for S := Low(TPaymosInvoiceStatus) to High(TPaymosInvoiceStatus) do
  begin
    Result[I] := S;
    Inc(I);
  end;
end;

function PaymosInvoiceStatusToWire(Status: TPaymosInvoiceStatus): string;
begin
  case Status of
    pisAwaitingClient:   Result := 'awaiting_client';
    pisAwaitingPayment:  Result := 'awaiting_payment';
    pisConfirming:       Result := 'confirming';
    pisUnderpaidWaiting: Result := 'underpaid_waiting';
    pisPaid:             Result := 'paid';
    pisPaidOver:         Result := 'paid_over';
    pisUnderpaid:        Result := 'underpaid';
    pisExpired:          Result := 'expired';
    pisCancelled:        Result := 'cancelled';
  else
    Result := '';
  end;
end;

function PaymosTryParseInvoiceStatus(const Wire: string; out Status: TPaymosInvoiceStatus): Boolean;
var
  S: TPaymosInvoiceStatus;
begin
  Status := pisAwaitingClient;
  for S := Low(TPaymosInvoiceStatus) to High(TPaymosInvoiceStatus) do
  begin
    if PaymosInvoiceStatusToWire(S) = Wire then
    begin
      Status := S;
      Result := True;
      Exit;
    end;
  end;
  Result := False;
end;

function PaymosInvoiceStatusIsFinal(Status: TPaymosInvoiceStatus): Boolean;
begin
  Result := Status in [pisPaid, pisPaidOver, pisUnderpaid, pisExpired, pisCancelled];
end;

function PaymosAllWebhookEventTypes: TPaymosWebhookEventTypeArray;
var
  E: TPaymosWebhookEventType;
  I: Integer;
begin
  Result := nil;
  SetLength(Result, Ord(High(TPaymosWebhookEventType)) + 1);
  I := 0;
  for E := Low(TPaymosWebhookEventType) to High(TPaymosWebhookEventType) do
  begin
    Result[I] := E;
    Inc(I);
  end;
end;

function PaymosWebhookEventToWire(EventType: TPaymosWebhookEventType): string;
begin
  case EventType of
    pweInvoiceAwaitingPayment:          Result := 'invoice.awaiting_payment';
    pweInvoiceConfirming:               Result := 'invoice.confirming';
    pweInvoiceUnderpaidWaiting:         Result := 'invoice.underpaid_waiting';
    pweInvoicePaid:                     Result := 'invoice.paid';
    pweInvoicePaidOver:                 Result := 'invoice.paid_over';
    pweInvoiceUnderpaid:                Result := 'invoice.underpaid';
    pweInvoiceExpired:                  Result := 'invoice.expired';
    pweInvoiceCancelled:                Result := 'invoice.cancelled';
    pweInvoicePaidLate:                 Result := 'invoice.paid_late';
    pweWithdrawalCreated:               Result := 'withdrawal.created';
    pweWithdrawalProcessing:            Result := 'withdrawal.processing';
    pweWithdrawalCompleted:             Result := 'withdrawal.completed';
    pweWithdrawalFailed:                Result := 'withdrawal.failed';
    pweWithdrawalCancelled:             Result := 'withdrawal.cancelled';
    pweWithdrawalCompletionRewound:     Result := 'withdrawal.completion_rewound';
    pwePaymentChannelDepositConfirming: Result := 'payment_channel.deposit.confirming';
    pwePaymentChannelDepositReorged:    Result := 'payment_channel.deposit.reorged';
    pwePaymentChannelDepositConfirmed:  Result := 'payment_channel.deposit.confirmed';
  else
    Result := '';
  end;
end;

function PaymosTryParseWebhookEvent(const Wire: string; out EventType: TPaymosWebhookEventType): Boolean;
var
  E: TPaymosWebhookEventType;
begin
  EventType := pweInvoiceAwaitingPayment;
  for E := Low(TPaymosWebhookEventType) to High(TPaymosWebhookEventType) do
  begin
    if PaymosWebhookEventToWire(E) = Wire then
    begin
      EventType := E;
      Result := True;
      Exit;
    end;
  end;
  Result := False;
end;

function PaymosErrorCategoryForStatus(StatusCode: Integer): string;
begin
  case StatusCode of
    400: Result := 'validation';
    401: Result := 'authentication';
    403: Result := 'permission';
    404: Result := 'not_found';
    409: Result := 'conflict';
    410: Result := 'gone';
    429: Result := 'rate_limit';
    500: Result := 'server';
    503: Result := 'unavailable';
  else
    if (StatusCode >= 501) and (StatusCode <= 599) then
      Result := 'server'
    else if (StatusCode >= 400) and (StatusCode <= 499) then
      Result := 'client'
    else
      Result := 'unknown';
  end;
end;

end.
