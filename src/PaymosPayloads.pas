(*
  SPDX-License-Identifier: MIT
  Copyright (c) 2026 Paymos Labs

  Validated canonical JSON payload builders for Paymos Merchant API v1:
  - CreateInvoice (strict 8-field allowlist, no description/callback_url)
  - CancelInvoice (requires {"reason":"..."}, 1..500 Unicode codepoints)
  - CreatePaymentChannel (strictly project_id + external_id ONLY, no network)
  - CreateRefund (server-calculated full | overpayment ONLY)
  - CreateWithdrawal (full token decimals >2dp allowed; rejects NEAR and SUI)
  - ConfirmPayment & Sandbox simulation helpers
*)
unit PaymosPayloads;

{$mode objfpc}{$H+}

interface

uses
  SysUtils, PaymosCrypto, PaymosCatalog, PaymosAuth;

type
  EPaymosPayloadError = class(EPaymosError)
  private
    FFieldName: string;
  public
    constructor CreateField(const AField, ACode, AMsg: string);
    property FieldName: string read FFieldName;
  end;

  TPaymosInvoiceProductItem = record
    Title: RawByteString;
    Description: RawByteString;
    HasDescription: Boolean;
    Quantity: LongInt;
    UnitAmount: string;
  end;
  TPaymosInvoiceProductItemArray = array of TPaymosInvoiceProductItem;

  TPaymosProductsMode = (
    ppmOmit,
    ppmNull,
    ppmItems
  );

  { Strict 8-field allowlist for POST /v1/invoices (NO description / callback_url). }
  TPaymosCreateInvoiceRequest = record
    ProjectId: string;
    Amount: string;
    Currency: string;
    ExternalOrderId: RawByteString;
    Network: string;
    HasNetwork: Boolean;
    CustomerFeePercent: Integer;
    HasCustomerFeePercent: Boolean;
    ClientId: RawByteString;
    HasClientId: Boolean;
    ProductsMode: TPaymosProductsMode;
    Products: TPaymosInvoiceProductItemArray;
  end;

  TPaymosCancelInvoiceRequest = record
    Reason: RawByteString;
  end;

  { Strictly project_id + external_id ONLY for POST /v1/payment-channels (NO network). }
  TPaymosCreatePaymentChannelRequest = record
    ProjectId: string;
    ExternalId: RawByteString;
  end;

  TPaymosRefundMode = (
    prmFull,
    prmOverpayment
  );

  { Server-calculated refund for POST /v1/refunds. }
  TPaymosCreateRefundRequest = record
    InvoiceId: string;
    Mode: TPaymosRefundMode;
    ExternalOrderId: RawByteString;
  end;

  { Payout withdrawal for POST /v1/withdrawals (allows full token decimals >2dp; rejects NEAR/SUI). }
  TPaymosCreateWithdrawalRequest = record
    DestinationAddress: string;
    Currency: string;
    Network: string;
    Amount: string;
    ExternalOrderId: RawByteString;
    Memo: RawByteString;
    HasMemo: Boolean;
  end;

function PaymosRefundModeToWire(Mode: TPaymosRefundMode): string;

function PaymosNewCreateInvoiceRequest(const ProjectId, Amount, Currency: string;
  const ExternalOrderId: RawByteString): TPaymosCreateInvoiceRequest;
function PaymosNewInvoiceProductItem(const Title: RawByteString; Quantity: LongInt;
  const UnitAmount: string; const Description: RawByteString = ''): TPaymosInvoiceProductItem;
function PaymosCreateInvoiceToJson(const Req: TPaymosCreateInvoiceRequest): string;

function PaymosNewCancelInvoiceRequest(const Reason: RawByteString): TPaymosCancelInvoiceRequest;
function PaymosCancelInvoiceToJson(const Req: TPaymosCancelInvoiceRequest): string;

function PaymosNewCreatePaymentChannelRequest(const ProjectId: string;
  const ExternalId: RawByteString): TPaymosCreatePaymentChannelRequest;
function PaymosCreatePaymentChannelToJson(const Req: TPaymosCreatePaymentChannelRequest): string;

function PaymosNewCreateRefundRequest(const InvoiceId: string; Mode: TPaymosRefundMode;
  const ExternalOrderId: RawByteString): TPaymosCreateRefundRequest;
function PaymosCreateRefundToJson(const Req: TPaymosCreateRefundRequest): string;

function PaymosNewCreateWithdrawalRequest(const DestinationAddress, Currency, Network, Amount: string;
  const ExternalOrderId: RawByteString; const Memo: RawByteString = ''): TPaymosCreateWithdrawalRequest;
function PaymosCreateWithdrawalToJson(const Req: TPaymosCreateWithdrawalRequest): string;

function PaymosConfirmPaymentToJson(const Currency, Network: string): string;
function PaymosSimulateInvoicePaymentToJson(const Stage: string): string;
function PaymosSimulateRefundToJson(const Status: string): string;
function PaymosSimulateChannelDepositToJson(const Amount, Currency, Network: string;
  const Stage: string = ''): string;

function PaymosValidateProjectId(const Val: string): string;
function PaymosValidatePathIdSegment(const Val, FieldName: string): string;

implementation

{ EPaymosPayloadError }

constructor EPaymosPayloadError.CreateField(const AField, ACode, AMsg: string);
begin
  inherited CreateCode(ACode, AMsg);
  FFieldName := AField;
end;

function TrimAsciiSpaces(const S: RawByteString): RawByteString;
var
  FirstIdx, LastIdx: SizeInt;
begin
  FirstIdx := 1;
  LastIdx := Length(S);
  while (FirstIdx <= LastIdx) and (Byte(S[FirstIdx]) in [$20, $09, $0A, $0D]) do
    Inc(FirstIdx);
  while (LastIdx >= FirstIdx) and (Byte(S[LastIdx]) in [$20, $09, $0A, $0D]) do
    Dec(LastIdx);
  if FirstIdx > LastIdx then
    Result := ''
  else
    Result := Copy(S, FirstIdx, LastIdx - FirstIdx + 1);
end;

function ValidateNonBlankText(const Val: RawByteString; const FieldName: string;
  MaxChars: SizeInt): RawByteString;
var
  Trimmed: RawByteString;
  CpCount: SizeInt;
begin
  if not PaymosIsValidUtf8Str(Val) then
    raise EPaymosPayloadError.CreateField(FieldName, 'invalid_utf8',
      FieldName + ' must be valid UTF-8.');
  if PaymosHasControlChars(Val) then
    raise EPaymosPayloadError.CreateField(FieldName, 'control_chars',
      FieldName + ' must not contain control characters.');
  Trimmed := TrimAsciiSpaces(Val);
  if Length(Trimmed) = 0 then
    raise EPaymosPayloadError.CreateField(FieldName, 'field_required',
      FieldName + ' is required.');
  if (not PaymosUtf8CodepointCount(Trimmed, CpCount)) or (CpCount > MaxChars) then
    raise EPaymosPayloadError.CreateField(FieldName, 'too_long',
      FieldName + ' exceeds maximum length of ' + IntToStr(MaxChars) + ' characters.');
  Result := Trimmed;
end;

function PaymosValidateProjectId(const Val: string): string;
var
  Trimmed, Suffix: string;
  I: SizeInt;
  B: Byte;
begin
  Trimmed := ValidateNonBlankText(Val, 'project_id', 128);
  if PaymosContainsEmbeddedKeyPrefix(Trimmed) then
    raise EPaymosPayloadError.CreateField('project_id', 'embedded_secret_rejected',
      'project_id must not contain Paymos credential prefixes.');
  if (Length(Trimmed) <= 4) or (Copy(Trimmed, 1, 4) <> 'prj_') then
    raise EPaymosPayloadError.CreateField('project_id', 'invalid_project_id',
      'project_id must start with ''prj_'' followed by ASCII letters, digits, underscores, or hyphens.');
  Suffix := Copy(Trimmed, 5, Length(Trimmed) - 4);
  for I := 1 to Length(Suffix) do
  begin
    B := Byte(Suffix[I]);
    if (not PaymosIsAsciiAlnum(B)) and (B <> $5F) and (B <> $2D) then
      raise EPaymosPayloadError.CreateField('project_id', 'invalid_project_id',
        'project_id must contain only ASCII letters, digits, underscores, or hyphens after ''prj_''.');
  end;
  Result := Trimmed;
end;

function PaymosValidatePathIdSegment(const Val, FieldName: string): string;
var
  Trimmed: string;
  I: SizeInt;
  B: Byte;
begin
  Trimmed := ValidateNonBlankText(Val, FieldName, 128);
  if (Pos('..', Trimmed) > 0) or PaymosContainsEmbeddedKeyPrefix(Trimmed) then
    raise EPaymosPayloadError.CreateField(FieldName, 'invalid_resource_id',
      FieldName + ' is invalid.');
  for I := 1 to Length(Trimmed) do
  begin
    B := Byte(Trimmed[I]);
    if (not PaymosIsAsciiAlnum(B)) and (B <> $5F) and (B <> $2D) then
      raise EPaymosPayloadError.CreateField(FieldName, 'invalid_resource_id',
        FieldName + ' must contain only ASCII letters, digits, underscores, or hyphens.');
  end;
  Result := Trimmed;
end;

function ValidateExternalId(const Val: RawByteString; const FieldName: string;
  MaxChars: SizeInt = 128): RawByteString;
var
  Trimmed: RawByteString;
begin
  Trimmed := ValidateNonBlankText(Val, FieldName, MaxChars);
  if PaymosContainsEmbeddedKeyPrefix(Trimmed) then
    raise EPaymosPayloadError.CreateField(FieldName, 'embedded_secret_rejected',
      FieldName + ' must not contain Paymos credential or widget key prefixes.');
  Result := Trimmed;
end;

function ParseDecimalParts(const Val: string; MaxFracDigits: Integer;
  out IsPositive: Boolean): Boolean;
var
  DotPos, I: SizeInt;
  IntPart, FracPart: string;
  HasNonZero: Boolean;
begin
  IsPositive := False;
  Result := False;
  if (Length(Val) = 0) or (Length(Val) > 40) then
    Exit;

  DotPos := Pos('.', Val);
  if DotPos > 0 then
  begin
    IntPart := Copy(Val, 1, DotPos - 1);
    FracPart := Copy(Val, DotPos + 1, Length(Val) - DotPos);
    if (Length(IntPart) = 0) or (Length(FracPart) < 1) or
       (Length(FracPart) > MaxFracDigits) or (Pos('.', FracPart) > 0) then
      Exit;
  end
  else
  begin
    IntPart := Val;
    FracPart := '';
  end;

  if (Length(IntPart) = 0) or (Length(IntPart) > 20) then
    Exit;
  if (Length(IntPart) > 1) and (IntPart[1] = '0') then
    Exit;

  HasNonZero := False;
  for I := 1 to Length(IntPart) do
  begin
    if not PaymosIsAsciiDigit(Byte(IntPart[I])) then
      Exit;
    if IntPart[I] <> '0' then
      HasNonZero := True;
  end;
  for I := 1 to Length(FracPart) do
  begin
    if not PaymosIsAsciiDigit(Byte(FracPart[I])) then
      Exit;
    if FracPart[I] <> '0' then
      HasNonZero := True;
  end;

  IsPositive := HasNonZero;
  Result := True;
end;

function PaymosRefundModeToWire(Mode: TPaymosRefundMode): string;
begin
  case Mode of
    prmFull:        Result := 'full';
    prmOverpayment: Result := 'overpayment';
  else
    Result := '';
  end;
end;

function PaymosNewCreateInvoiceRequest(const ProjectId, Amount, Currency: string;
  const ExternalOrderId: RawByteString): TPaymosCreateInvoiceRequest;
begin
  Result := Default(TPaymosCreateInvoiceRequest);
  Result.ProjectId := ProjectId;
  Result.Amount := Amount;
  Result.Currency := Currency;
  Result.ExternalOrderId := ExternalOrderId;
  Result.ProductsMode := ppmOmit;
end;

function PaymosNewInvoiceProductItem(const Title: RawByteString; Quantity: LongInt;
  const UnitAmount: string; const Description: RawByteString): TPaymosInvoiceProductItem;
begin
  Result := Default(TPaymosInvoiceProductItem);
  Result.Title := Title;
  Result.Quantity := Quantity;
  Result.UnitAmount := UnitAmount;
  if Length(Description) > 0 then
  begin
    Result.Description := Description;
    Result.HasDescription := True;
  end;
end;

function PaymosCreateInvoiceToJson(const Req: TPaymosCreateInvoiceRequest): string;
var
  ProjectId, Currency, Net: string;
  ExtOrderId, ClientId, Title, TrimmedDesc: RawByteString;
  MaxDp, MinorUnits, AssetDp: Integer;
  IsPos: Boolean;
  I, DescChars: SizeInt;
begin
  ProjectId := PaymosValidateProjectId(Req.ProjectId);

  Currency := PaymosAsciiUpper(ValidateNonBlankText(Req.Currency, 'currency', 16));
  if not PaymosIsSupportedInvoiceCurrency(Currency) then
    raise EPaymosPayloadError.CreateField('currency', 'unsupported_currency',
      'currency must be one of Paymos''s 5 crypto assets or 45 supported ISO 4217 fiat currencies.');

  MinorUnits := PaymosFiatMinorUnits(Currency);
  if MinorUnits >= 0 then
    MaxDp := MinorUnits
  else
  begin
    AssetDp := PaymosAssetDecimals(Currency);
    MaxDp := AssetDp;
  end;

  if (not ParseDecimalParts(Req.Amount, MaxDp, IsPos)) or (not IsPos) then
    raise EPaymosPayloadError.CreateField('amount', 'invalid_amount',
      'amount must be a positive canonical decimal string within allowed precision for ' + Currency + '.');

  ExtOrderId := ValidateExternalId(Req.ExternalOrderId, 'external_order_id', 128);

  Net := '';
  if Req.HasNetwork then
  begin
    Net := ValidateNonBlankText(Req.Network, 'network', 32);
    if PaymosIsFiatCurrency(Currency) then
      raise EPaymosPayloadError.CreateField('network', 'network_with_fiat_currency',
        'network cannot be specified when currency is a fiat currency.');
    if not PaymosIsDepositNetwork(Net) then
      raise EPaymosPayloadError.CreateField('network', 'unsupported_network',
        'network must be one of the 13 supported Paymos deposit networks.');
  end;

  if Req.HasCustomerFeePercent then
  begin
    if (Req.CustomerFeePercent < 0) or (Req.CustomerFeePercent > 100) then
      raise EPaymosPayloadError.CreateField('customer_fee_percent', 'invalid_customer_fee_percent',
        'customer_fee_percent must be an integer between 0 and 100.');
  end;

  ClientId := '';
  if Req.HasClientId then
  begin
    ClientId := ValidateNonBlankText(Req.ClientId, 'client_id', 200);
    if PaymosContainsEmbeddedKeyPrefix(ClientId) then
      raise EPaymosPayloadError.CreateField('client_id', 'embedded_secret_rejected',
        'client_id must not contain Paymos credential prefixes.');
  end;

  Result := '{"project_id":' + PaymosJsonEscapeString(ProjectId) +
            ',"amount":' + PaymosJsonEscapeString(Req.Amount) +
            ',"currency":' + PaymosJsonEscapeString(Currency) +
            ',"external_order_id":' + PaymosJsonEscapeString(ExtOrderId);

  if Req.HasNetwork then
    Result := Result + ',"network":' + PaymosJsonEscapeString(Net);
  if Req.HasCustomerFeePercent then
    Result := Result + ',"customer_fee_percent":' + IntToStr(Req.CustomerFeePercent);
  if Req.HasClientId then
    Result := Result + ',"client_id":' + PaymosJsonEscapeString(ClientId);

  case Req.ProductsMode of
    ppmOmit:
      ;
    ppmNull:
      Result := Result + ',"products":null';
    ppmItems:
      begin
        if (Length(Req.Products) < 1) or (Length(Req.Products) > 50) then
          raise EPaymosPayloadError.CreateField('products', 'invalid_products',
            'products must contain between 1 and 50 items.');
        Result := Result + ',"products":[';
        for I := 0 to Length(Req.Products) - 1 do
        begin
          Title := ValidateNonBlankText(Req.Products[I].Title, 'products.title', 200);
          if Req.Products[I].Quantity < 1 then
            raise EPaymosPayloadError.CreateField('products.quantity', 'invalid_product_quantity',
              'Product quantity must be an integer >= 1.');
          if not ParseDecimalParts(Req.Products[I].UnitAmount, 18, IsPos) then
            raise EPaymosPayloadError.CreateField('products.unit_amount', 'invalid_product_unit_amount',
              'Product unit_amount must be a canonical non-negative decimal string.');

          if I > 0 then
            Result := Result + ',';
          Result := Result + '{"title":' + PaymosJsonEscapeString(Title);

          if Req.Products[I].HasDescription then
          begin
            if (not PaymosIsValidUtf8Str(Req.Products[I].Description)) or
               PaymosHasControlChars(Req.Products[I].Description) then
              raise EPaymosPayloadError.CreateField('products.description', 'invalid_product_description',
                'Product description must be valid UTF-8 without control characters.');
            TrimmedDesc := TrimAsciiSpaces(Req.Products[I].Description);
            if Length(TrimmedDesc) > 0 then
            begin
              if (not PaymosUtf8CodepointCount(TrimmedDesc, DescChars)) or (DescChars > 2000) then
                raise EPaymosPayloadError.CreateField('products.description', 'invalid_product_description',
                  'Product description exceeds maximum length of 2000 characters.');
              Result := Result + ',"description":' + PaymosJsonEscapeString(TrimmedDesc);
            end;
          end;

          Result := Result +
            ',"quantity":' + IntToStr(Req.Products[I].Quantity) +
            ',"unit_amount":' + PaymosJsonEscapeString(Req.Products[I].UnitAmount) + '}';
        end;
        Result := Result + ']';
      end;
  end;

  Result := Result + '}';
end;

function PaymosNewCancelInvoiceRequest(const Reason: RawByteString): TPaymosCancelInvoiceRequest;
var
  CpCount: SizeInt;
begin
  if not PaymosIsValidUtf8Str(Reason) then
    raise EPaymosPayloadError.CreateField('reason', 'invalid_utf8',
      'Cancellation reason must be valid UTF-8.');
  if PaymosHasControlChars(Reason) then
    raise EPaymosPayloadError.CreateField('reason', 'control_chars',
      'Cancellation reason must not contain control characters.');
  if (not PaymosUtf8CodepointCount(Reason, CpCount)) or
     (Length(TrimAsciiSpaces(Reason)) = 0) or
     (CpCount < 1) or (CpCount > 500) then
    raise EPaymosPayloadError.CreateField('reason', 'invalid_reason',
      'Cancellation reason must contain 1 to 500 non-whitespace Unicode codepoints.');
  Result.Reason := Reason;
end;

function PaymosCancelInvoiceToJson(const Req: TPaymosCancelInvoiceRequest): string;
var
  Valid: TPaymosCancelInvoiceRequest;
begin
  Valid := PaymosNewCancelInvoiceRequest(Req.Reason);
  Result := '{"reason":' + PaymosJsonEscapeString(Valid.Reason) + '}';
end;

function PaymosNewCreatePaymentChannelRequest(const ProjectId: string;
  const ExternalId: RawByteString): TPaymosCreatePaymentChannelRequest;
begin
  Result.ProjectId := PaymosValidateProjectId(ProjectId);
  Result.ExternalId := ValidateExternalId(ExternalId, 'external_id', 128);
end;

function PaymosCreatePaymentChannelToJson(const Req: TPaymosCreatePaymentChannelRequest): string;
var
  Valid: TPaymosCreatePaymentChannelRequest;
begin
  Valid := PaymosNewCreatePaymentChannelRequest(Req.ProjectId, Req.ExternalId);
  Result := '{"project_id":' + PaymosJsonEscapeString(Valid.ProjectId) +
            ',"external_id":' + PaymosJsonEscapeString(Valid.ExternalId) + '}';
end;

function PaymosNewCreateRefundRequest(const InvoiceId: string; Mode: TPaymosRefundMode;
  const ExternalOrderId: RawByteString): TPaymosCreateRefundRequest;
var
  CleanInv: string;
begin
  CleanInv := ValidateNonBlankText(InvoiceId, 'invoice_id', 128);
  try
    CleanInv := PaymosValidateInvoiceId(CleanInv);
  except
    on EPaymosCheckoutUrlError do
      raise EPaymosPayloadError.CreateField('invoice_id', 'invalid_invoice_id',
        'invoice_id must be a valid Paymos invoice identifier (inv_*).');
  end;
  if (Length(CleanInv) <= 4) or (Copy(CleanInv, 1, 4) <> 'inv_') then
    raise EPaymosPayloadError.CreateField('invoice_id', 'invalid_invoice_id',
      'invoice_id must start with ''inv_'' followed by a non-empty identifier.');

  Result.InvoiceId := CleanInv;
  Result.Mode := Mode;
  Result.ExternalOrderId := ValidateExternalId(ExternalOrderId, 'external_order_id', 128);
end;

function PaymosCreateRefundToJson(const Req: TPaymosCreateRefundRequest): string;
var
  Valid: TPaymosCreateRefundRequest;
begin
  Valid := PaymosNewCreateRefundRequest(Req.InvoiceId, Req.Mode, Req.ExternalOrderId);
  Result := '{"invoice_id":' + PaymosJsonEscapeString(Valid.InvoiceId) +
            ',"mode":' + PaymosJsonEscapeString(PaymosRefundModeToWire(Valid.Mode)) +
            ',"external_order_id":' + PaymosJsonEscapeString(Valid.ExternalOrderId) + '}';
end;

function PaymosNewCreateWithdrawalRequest(const DestinationAddress, Currency, Network, Amount: string;
  const ExternalOrderId: RawByteString; const Memo: RawByteString): TPaymosCreateWithdrawalRequest;
var
  CleanAddr, CleanCur, CleanNet: string;
  CleanExt, CleanMemo: RawByteString;
  IsPos: Boolean;
begin
  CleanAddr := ValidateNonBlankText(DestinationAddress, 'destination_address', 256);
  CleanCur := PaymosAsciiUpper(ValidateNonBlankText(Currency, 'currency', 16));
  if not PaymosIsCryptoAsset(CleanCur) then
    raise EPaymosPayloadError.CreateField('currency', 'unsupported_asset',
      'Withdrawal currency must be one of the 5 supported Paymos assets (USDT, USDC, USD1, DAI, or XAUT).');

  CleanNet := ValidateNonBlankText(Network, 'network', 32);
  if not PaymosIsWithdrawalNetwork(CleanNet) then
    raise EPaymosPayloadError.CreateField('network', 'unsupported_withdrawal_network',
      'Withdrawal network must be one of the 11 supported payout networks (NEAR and SUI are deposit-only).');

  { Withdrawals allow full token decimals (>2dp, up to 18 decimal places) }
  if (not ParseDecimalParts(Amount, 18, IsPos)) or (not IsPos) then
    raise EPaymosPayloadError.CreateField('amount', 'invalid_amount',
      'Withdrawal amount must be a positive canonical decimal string (up to 18 decimal places).');

  CleanExt := ValidateExternalId(ExternalOrderId, 'external_order_id', 200);

  Result := Default(TPaymosCreateWithdrawalRequest);
  Result.DestinationAddress := CleanAddr;
  Result.Currency := CleanCur;
  Result.Network := CleanNet;
  Result.Amount := Amount;
  Result.ExternalOrderId := CleanExt;

  if Length(Memo) > 0 then
  begin
    CleanMemo := ValidateNonBlankText(Memo, 'memo', 256);
    Result.Memo := CleanMemo;
    Result.HasMemo := True;
  end;
end;

function PaymosCreateWithdrawalToJson(const Req: TPaymosCreateWithdrawalRequest): string;
var
  Valid: TPaymosCreateWithdrawalRequest;
begin
  if Req.HasMemo then
    Valid := PaymosNewCreateWithdrawalRequest(
      Req.DestinationAddress, Req.Currency, Req.Network, Req.Amount,
      Req.ExternalOrderId, Req.Memo)
  else
    Valid := PaymosNewCreateWithdrawalRequest(
      Req.DestinationAddress, Req.Currency, Req.Network, Req.Amount,
      Req.ExternalOrderId);

  Result := '{"destination_address":' + PaymosJsonEscapeString(Valid.DestinationAddress) +
            ',"currency":' + PaymosJsonEscapeString(Valid.Currency) +
            ',"network":' + PaymosJsonEscapeString(Valid.Network) +
            ',"amount":' + PaymosJsonEscapeString(Valid.Amount) +
            ',"external_order_id":' + PaymosJsonEscapeString(Valid.ExternalOrderId);
  if Valid.HasMemo then
    Result := Result + ',"memo":' + PaymosJsonEscapeString(Valid.Memo);
  Result := Result + '}';
end;

function PaymosConfirmPaymentToJson(const Currency, Network: string): string;
var
  CleanCur, CleanNet: string;
begin
  CleanCur := PaymosAsciiUpper(ValidateNonBlankText(Currency, 'currency', 16));
  if not PaymosIsCryptoAsset(CleanCur) then
    raise EPaymosPayloadError.CreateField('currency', 'unsupported_asset',
      'currency must be one of the 5 supported Paymos crypto assets (USDT, USDC, USD1, DAI, or XAUT).');
  CleanNet := ValidateNonBlankText(Network, 'network', 32);
  if not PaymosIsDepositNetwork(CleanNet) then
    raise EPaymosPayloadError.CreateField('network', 'unsupported_network',
      'network must be one of the 13 supported Paymos deposit networks.');
  Result := '{"currency":' + PaymosJsonEscapeString(CleanCur) +
            ',"network":' + PaymosJsonEscapeString(CleanNet) + '}';
end;

function PaymosSimulateInvoicePaymentToJson(const Stage: string): string;
begin
  if (Stage <> 'paid') and (Stage <> 'overpaid') and
     (Stage <> 'underpay') and (Stage <> 'cancel') then
    raise EPaymosPayloadError.CreateField('stage', 'invalid_simulation_stage',
      'stage must be one of: paid, overpaid, underpay, cancel.');
  Result := '{"stage":' + PaymosJsonEscapeString(Stage) + '}';
end;

function PaymosSimulateRefundToJson(const Status: string): string;
begin
  if (Status <> 'completed') and (Status <> 'failed') and (Status <> 'cancelled') then
    raise EPaymosPayloadError.CreateField('status', 'invalid_refund_simulation_status',
      'status must be one of: completed, failed, cancelled.');
  Result := '{"status":' + PaymosJsonEscapeString(Status) + '}';
end;

function PaymosSimulateChannelDepositToJson(const Amount, Currency, Network: string;
  const Stage: string): string;
var
  CleanCur, CleanNet: string;
  AssetDp: Integer;
  IsPos: Boolean;
begin
  CleanCur := PaymosAsciiUpper(ValidateNonBlankText(Currency, 'currency', 16));
  if not PaymosIsCryptoAsset(CleanCur) then
    raise EPaymosPayloadError.CreateField('currency', 'unsupported_asset',
      'currency must be one of USDT, USDC, USD1, DAI, or XAUT.');
  CleanNet := ValidateNonBlankText(Network, 'network', 32);
  if not PaymosIsPaymentChannelNetwork(CleanNet) then
    raise EPaymosPayloadError.CreateField('network', 'unsupported_payment_channel_network',
      'network must be one of the 11 supported Paymos Payment Channel networks (NEAR and SUI are deposit-only).');
  AssetDp := PaymosAssetDecimals(CleanCur);
  if (not ParseDecimalParts(Amount, AssetDp, IsPos)) or (not IsPos) then
    raise EPaymosPayloadError.CreateField('amount', 'invalid_amount',
      'amount must be a positive canonical decimal string for ' + CleanCur + '.');

  Result := '{"amount":' + PaymosJsonEscapeString(Amount) +
            ',"currency":' + PaymosJsonEscapeString(CleanCur) +
            ',"network":' + PaymosJsonEscapeString(CleanNet);
  if Length(Stage) > 0 then
  begin
    if (Stage <> 'confirming') and (Stage <> 'reorged') and (Stage <> 'confirmed') then
      raise EPaymosPayloadError.CreateField('stage', 'invalid_deposit_stage',
        'stage must be one of: confirming, reorged, confirmed.');
    Result := Result + ',"stage":' + PaymosJsonEscapeString(Stage);
  end;
  Result := Result + '}';
end;

end.
