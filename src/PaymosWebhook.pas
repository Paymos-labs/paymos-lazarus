{
  SPDX-License-Identifier: MIT
  Copyright (c) 2026 Paymos Labs

  Constant-time Paymos X-Webhook-Signature verification, RFC 9110 header name
  validation, dual-secret rotation support, replay window enforcement, and
  canonical webhook event envelope decoding.
}
unit PaymosWebhook;

{$mode objfpc}{$H+}

interface

uses
  SysUtils, fpjson, jsonparser, PaymosCrypto, PaymosCatalog, PaymosRedactor, PaymosAuth;

const
  PAYMOS_DEFAULT_TOLERANCE_SECONDS: Int64 = 300;
  PAYMOS_MAX_TOLERANCE_SECONDS: Int64 = 86400;
  PAYMOS_DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1048576;   { 1 MiB }
  PAYMOS_MAX_ALLOWED_WEBHOOK_BODY_BYTES = 10485760;  { 10 MiB }

type
  EPaymosWebhookError = class(EPaymosError);

  TPaymosParsedSignatureHeader = record
    Timestamp: Int64;
    Signatures: TPaymosStringArray;
  end;

  TPaymosVerifiedSignature = record
    Timestamp: Int64;
    MatchedSignatureIndex: Integer;
    MatchedPreviousSecret: Boolean;
    SignatureCount: Integer;
    SkewSeconds: Int64;
  end;

  TPaymosWebhookEvent = record
    EventId: string;
    EventType: string;
    HasKnownEventType: Boolean;
    KnownEventType: TPaymosWebhookEventType;
    Version: Integer;
    OccurredAt: Int64;
    DataJson: RawByteString;
  end;

  TPaymosWebhookVerifier = record
    PrimarySecret: string;
    PreviousSecret: string;
    HasPreviousSecret: Boolean;
    ToleranceSeconds: Int64;
    MaxBodyBytes: SizeInt;
  end;

function PaymosIsValidRfc9110HeaderName(const Name: string): Boolean;
function PaymosExtractWebhookSignatureHeader(const Headers: TPaymosHeaderArray): string;
function PaymosParseSignatureHeader(const Header: string): TPaymosParsedSignatureHeader;

function PaymosSignWebhookPayload(const Secret: string; Timestamp: Int64;
  const RawBody: TBytes): string;
function PaymosBuildWebhookSignatureHeader(const PrimarySecret: string; Timestamp: Int64;
  const RawBody: TBytes; const SecondarySecret: string = ''): string;

function PaymosNewWebhookVerifier(const PrimarySecret: string): TPaymosWebhookVerifier;
function PaymosWebhookWithPreviousSecret(const Verifier: TPaymosWebhookVerifier;
  const PreviousSecret: string): TPaymosWebhookVerifier;
function PaymosWebhookWithToleranceSeconds(const Verifier: TPaymosWebhookVerifier;
  ToleranceSeconds: Int64): TPaymosWebhookVerifier;
function PaymosWebhookWithMaxBodyBytes(const Verifier: TPaymosWebhookVerifier;
  MaxBodyBytes: SizeInt): TPaymosWebhookVerifier;
function PaymosWebhookVerifierToSafeString(const Verifier: TPaymosWebhookVerifier): string;

function PaymosVerifyWebhookAt(const Verifier: TPaymosWebhookVerifier;
  const SignatureHeader: string; const RawBody: TBytes;
  NowUnix: Int64): TPaymosVerifiedSignature;
function PaymosVerifyWebhookHeadersAt(const Verifier: TPaymosWebhookVerifier;
  const Headers: TPaymosHeaderArray; const RawBody: TBytes;
  NowUnix: Int64): TPaymosVerifiedSignature;

function PaymosParseWebhookEvent(const Verifier: TPaymosWebhookVerifier;
  const SignatureHeader: string; const RawBody: TBytes;
  NowUnix: Int64): TPaymosWebhookEvent;
function PaymosParseWebhookEventStrict(const Verifier: TPaymosWebhookVerifier;
  const SignatureHeader: string; const RawBody: TBytes;
  NowUnix: Int64): TPaymosWebhookEvent;
function PaymosParseWebhookHeadersStrict(const Verifier: TPaymosWebhookVerifier;
  const Headers: TPaymosHeaderArray; const RawBody: TBytes;
  NowUnix: Int64): TPaymosWebhookEvent;

implementation

const
  MAX_WEBHOOK_HEADER_LENGTH = 8192;
  MAX_WEBHOOK_SIGNATURES = 16;
  MAX_WEBHOOK_SECRET_LENGTH = 512;

function PaymosIsValidRfc9110HeaderName(const Name: string): Boolean;
var
  I: SizeInt;
  B: Byte;
begin
  if Length(Name) = 0 then
  begin
    Result := False;
    Exit;
  end;
  for I := 1 to Length(Name) do
  begin
    B := Byte(Name[I]);
    if not (PaymosIsAsciiAlnum(B) or
            (B = $21) or (B = $23) or (B = $24) or (B = $25) or (B = $26) or
            (B = $27) or (B = $2A) or (B = $2B) or (B = $2D) or (B = $2E) or
            (B = $5E) or (B = $5F) or (B = $60) or (B = $7C) or (B = $7E)) then
    begin
      Result := False;
      Exit;
    end;
  end;
  Result := True;
end;

function IsForbiddenSignatureAlias(const LowerName: string): Boolean;
begin
  if LowerName = 'x-webhook-signature' then
  begin
    Result := False;
    Exit;
  end;
  if (Pos('webhook-signature', LowerName) > 0) or
     (LowerName = 'x-signature') or
     (LowerName = 'webhook-sig') then
  begin
    Result := True;
    Exit;
  end;
  Result := (Pos('paymos', LowerName) > 0) and
            ((Pos('signature', LowerName) > 0) or (Pos('webhook', LowerName) > 0));
end;

function PaymosExtractWebhookSignatureHeader(const Headers: TPaymosHeaderArray): string;
var
  I: SizeInt;
  LowerName: string;
  Found: Boolean;
begin
  Result := '';
  Found := False;
  for I := 0 to Length(Headers) - 1 do
  begin
    if not PaymosIsValidRfc9110HeaderName(Headers[I].Name) then
      raise EPaymosWebhookError.CreateCode('invalid_header_name',
        'HTTP header name violates RFC 9110 token syntax.');

    LowerName := PaymosAsciiLower(Headers[I].Name);
    if IsForbiddenSignatureAlias(LowerName) then
      raise EPaymosWebhookError.CreateCode('forbidden_header_alias',
        'Non-canonical webhook signature header alias rejected; only X-Webhook-Signature is accepted.');

    if LowerName = 'x-webhook-signature' then
    begin
      if Found then
        raise EPaymosWebhookError.CreateCode('malformed_header',
          'Duplicate X-Webhook-Signature headers are not permitted.');
      Result := Headers[I].Value;
      Found := True;
    end;
  end;

  if not Found then
    raise EPaymosWebhookError.CreateCode('malformed_header',
      'Required header X-Webhook-Signature is missing.');
end;

procedure ValidateWebhookSecret(const Secret: string);
var
  I: SizeInt;
  B: Byte;
begin
  if (Length(Secret) <= 6) or (Copy(Secret, 1, 6) <> 'whsec_') then
    raise EPaymosWebhookError.CreateCode('configuration_error',
      'Webhook secret must start with ''whsec_'' followed by a non-empty suffix.');
  if Length(Secret) > MAX_WEBHOOK_SECRET_LENGTH then
    raise EPaymosWebhookError.CreateCode('configuration_error',
      'Webhook secret exceeds maximum allowed length of 512 bytes.');
  for I := 1 to Length(Secret) do
  begin
    B := Byte(Secret[I]);
    if (B < $21) or (B > $7E) then
      raise EPaymosWebhookError.CreateCode('configuration_error',
        'Webhook secret must contain only printable non-whitespace ASCII characters.');
  end;
end;

function IsLowerHex64(const S: string): Boolean;
var
  I: SizeInt;
  B: Byte;
begin
  if Length(S) <> 64 then
  begin
    Result := False;
    Exit;
  end;
  for I := 1 to 64 do
  begin
    B := Byte(S[I]);
    if not (((B >= $30) and (B <= $39)) or ((B >= $61) and (B <= $66))) then
    begin
      Result := False;
      Exit;
    end;
  end;
  Result := True;
end;

function TryParsePositiveTimestamp(const S: string; out Ts: Int64): Boolean;
var
  I: SizeInt;
  B: Byte;
  Acc: Int64;
begin
  Ts := 0;
  Result := False;
  if (Length(S) = 0) or (Length(S) > 16) then
    Exit;
  B := Byte(S[1]);
  if (B < $31) or (B > $39) then
    Exit;
  Acc := 0;
  for I := 1 to Length(S) do
  begin
    B := Byte(S[I]);
    if (B < $30) or (B > $39) then
      Exit;
    Acc := Acc * 10 + Int64(B - $30);
  end;
  if Acc <= 0 then
    Exit;
  Ts := Acc;
  Result := True;
end;

function PaymosParseSignatureHeader(const Header: string): TPaymosParsedSignatureHeader;
var
  I, SegStart, EqPos, SigCount: SizeInt;
  B: Byte;
  Seg, Key, Val: string;
  HasTs: Boolean;
  TsVal: Int64;
begin
  Result := Default(TPaymosParsedSignatureHeader);
  if Length(Header) = 0 then
    raise EPaymosWebhookError.CreateCode('malformed_header',
      'X-Webhook-Signature header is missing or empty.');
  if Length(Header) > MAX_WEBHOOK_HEADER_LENGTH then
    raise EPaymosWebhookError.CreateCode('malformed_header',
      'X-Webhook-Signature header exceeds maximum length.');

  for I := 1 to Length(Header) do
  begin
    B := Byte(Header[I]);
    if (B < $21) or (B > $7E) then
      raise EPaymosWebhookError.CreateCode('malformed_header',
        'X-Webhook-Signature header contains whitespace, control chars, or non-ASCII bytes.');
  end;

  HasTs := False;
  TsVal := 0;
  SigCount := 0;
  SegStart := 1;

  for I := 1 to Length(Header) + 1 do
  begin
    if (I > Length(Header)) or (Header[I] = ',') then
    begin
      Seg := Copy(Header, SegStart, I - SegStart);
      if Length(Seg) = 0 then
        raise EPaymosWebhookError.CreateCode('malformed_header',
          'X-Webhook-Signature contains an empty segment.');

      EqPos := Pos('=', Seg);
      if EqPos <= 1 then
        raise EPaymosWebhookError.CreateCode('malformed_header',
          'X-Webhook-Signature segment is missing ''=''.');

      Key := Copy(Seg, 1, EqPos - 1);
      Val := Copy(Seg, EqPos + 1, Length(Seg) - EqPos);
      if (Length(Val) = 0) or (Pos('=', Val) > 0) then
        raise EPaymosWebhookError.CreateCode('malformed_header',
          'X-Webhook-Signature segment is malformed.');

      if Key = 't' then
      begin
        if HasTs then
          raise EPaymosWebhookError.CreateCode('malformed_header',
            'X-Webhook-Signature must contain exactly one ''t='' timestamp.');
        if not TryParsePositiveTimestamp(Val, TsVal) then
          raise EPaymosWebhookError.CreateCode('malformed_header',
            'X-Webhook-Signature ''t='' must be a strictly positive canonical Unix timestamp.');
        HasTs := True;
      end
      else if Key = 'v1' then
      begin
        if not IsLowerHex64(Val) then
          raise EPaymosWebhookError.CreateCode('malformed_header',
            'X-Webhook-Signature ''v1='' must be 64 lowercase hexadecimal characters.');
        if SigCount >= MAX_WEBHOOK_SIGNATURES then
          raise EPaymosWebhookError.CreateCode('malformed_header',
            'X-Webhook-Signature exceeds maximum allowed ''v1='' entries.');
        Inc(SigCount);
        SetLength(Result.Signatures, SigCount);
        Result.Signatures[SigCount - 1] := Val;
      end
      else
        raise EPaymosWebhookError.CreateCode('malformed_header',
          'X-Webhook-Signature contains an unsupported key.');

      SegStart := I + 1;
    end;
  end;

  if not HasTs then
    raise EPaymosWebhookError.CreateCode('malformed_header',
      'X-Webhook-Signature is missing ''t=''.');
  if SigCount = 0 then
    raise EPaymosWebhookError.CreateCode('malformed_header',
      'X-Webhook-Signature is missing at least one ''v1='' signature.');

  Result.Timestamp := TsVal;
end;

function BuildSignedWebhookBytes(Timestamp: Int64; const RawBody: TBytes): TBytes;
var
  PrefixBytes: TBytes;
  PLen, BLen: SizeInt;
begin
  PrefixBytes := PaymosStringToBytes(IntToStr(Timestamp) + '.');
  PLen := Length(PrefixBytes);
  BLen := Length(RawBody);
  Result := nil;
  SetLength(Result, PLen + BLen);
  if PLen > 0 then
    Move(PrefixBytes[0], Result[0], PLen);
  if BLen > 0 then
    Move(RawBody[0], Result[PLen], BLen);
end;

function PaymosSignWebhookPayload(const Secret: string; Timestamp: Int64;
  const RawBody: TBytes): string;
var
  Payload: TBytes;
begin
  ValidateWebhookSecret(Secret);
  if Timestamp <= 0 then
    raise EPaymosWebhookError.CreateCode('configuration_error',
      'Webhook signing timestamp must be strictly positive.');
  Payload := BuildSignedWebhookBytes(Timestamp, RawBody);
  Result := PaymosHmacSha256Hex(PaymosStringToBytes(Secret), Payload);
end;

function PaymosBuildWebhookSignatureHeader(const PrimarySecret: string; Timestamp: Int64;
  const RawBody: TBytes; const SecondarySecret: string): string;
var
  PrimarySig, SecondarySig: string;
begin
  PrimarySig := PaymosSignWebhookPayload(PrimarySecret, Timestamp, RawBody);
  if Length(SecondarySecret) > 0 then
  begin
    SecondarySig := PaymosSignWebhookPayload(SecondarySecret, Timestamp, RawBody);
    Result := 't=' + IntToStr(Timestamp) + ',v1=' + PrimarySig + ',v1=' + SecondarySig;
  end
  else
    Result := 't=' + IntToStr(Timestamp) + ',v1=' + PrimarySig;
end;

function PaymosNewWebhookVerifier(const PrimarySecret: string): TPaymosWebhookVerifier;
begin
  ValidateWebhookSecret(PrimarySecret);
  Result := Default(TPaymosWebhookVerifier);
  Result.PrimarySecret := PrimarySecret;
  Result.PreviousSecret := '';
  Result.HasPreviousSecret := False;
  Result.ToleranceSeconds := PAYMOS_DEFAULT_TOLERANCE_SECONDS;
  Result.MaxBodyBytes := PAYMOS_DEFAULT_MAX_WEBHOOK_BODY_BYTES;
end;

function PaymosWebhookWithPreviousSecret(const Verifier: TPaymosWebhookVerifier;
  const PreviousSecret: string): TPaymosWebhookVerifier;
begin
  ValidateWebhookSecret(PreviousSecret);
  Result := Verifier;
  Result.PreviousSecret := PreviousSecret;
  Result.HasPreviousSecret := True;
end;

function PaymosWebhookWithToleranceSeconds(const Verifier: TPaymosWebhookVerifier;
  ToleranceSeconds: Int64): TPaymosWebhookVerifier;
begin
  if (ToleranceSeconds < 0) or (ToleranceSeconds > PAYMOS_MAX_TOLERANCE_SECONDS) then
    raise EPaymosWebhookError.CreateCode('configuration_error',
      'Replay tolerance must be between 0 and 86400 seconds.');
  Result := Verifier;
  Result.ToleranceSeconds := ToleranceSeconds;
end;

function PaymosWebhookWithMaxBodyBytes(const Verifier: TPaymosWebhookVerifier;
  MaxBodyBytes: SizeInt): TPaymosWebhookVerifier;
begin
  if (MaxBodyBytes <= 0) or (MaxBodyBytes > PAYMOS_MAX_ALLOWED_WEBHOOK_BODY_BYTES) then
    raise EPaymosWebhookError.CreateCode('configuration_error',
      'max_body_bytes must be between 1 and 10485760.');
  Result := Verifier;
  Result.MaxBodyBytes := MaxBodyBytes;
end;

function PaymosWebhookVerifierToSafeString(const Verifier: TPaymosWebhookVerifier): string;
var
  PrevStr: string;
begin
  if Verifier.HasPreviousSecret then
    PrevStr := PAYMOS_REDACTED
  else
    PrevStr := 'none';
  Result := 'TPaymosWebhookVerifier(primary_secret=' + PAYMOS_REDACTED +
            ', previous_secret=' + PrevStr +
            ', tolerance_seconds=' + IntToStr(Verifier.ToleranceSeconds) +
            ', max_body_bytes=' + IntToStr(Verifier.MaxBodyBytes) + ')';
end;

function AbsDiffInt64(A, B: Int64): Int64; inline;
begin
  if A >= B then
    Result := A - B
  else
    Result := B - A;
end;

function PaymosVerifyWebhookAt(const Verifier: TPaymosWebhookVerifier;
  const SignatureHeader: string; const RawBody: TBytes;
  NowUnix: Int64): TPaymosVerifiedSignature;
var
  Parsed: TPaymosParsedSignatureHeader;
  Skew: Int64;
  SignedPayload, PrimaryExpected, PrevExpected: TBytes;
  Idx: Integer;
  AnyMatched, MatchedIdx, MatchedPrev, EqBit, IsFirst, Mask: LongInt;
begin
  ValidateWebhookSecret(Verifier.PrimarySecret);
  if Verifier.HasPreviousSecret then
    ValidateWebhookSecret(Verifier.PreviousSecret);
  if (Verifier.ToleranceSeconds < 0) or (Verifier.ToleranceSeconds > PAYMOS_MAX_TOLERANCE_SECONDS) then
    raise EPaymosWebhookError.CreateCode('configuration_error',
      'Replay tolerance must be between 0 and 86400 seconds.');
  if (Verifier.MaxBodyBytes <= 0) or (Verifier.MaxBodyBytes > PAYMOS_MAX_ALLOWED_WEBHOOK_BODY_BYTES) then
    raise EPaymosWebhookError.CreateCode('configuration_error',
      'max_body_bytes must be between 1 and 10485760.');

  if Length(RawBody) > Verifier.MaxBodyBytes then
    raise EPaymosWebhookError.CreateCode('payload_too_large',
      'Webhook payload exceeds configured max_body_bytes.');
  if NowUnix < 0 then
    raise EPaymosWebhookError.CreateCode('invalid_clock',
      'Clock timestamp must be non-negative.');

  Parsed := PaymosParseSignatureHeader(SignatureHeader);
  Skew := AbsDiffInt64(NowUnix, Parsed.Timestamp);
  if Skew > Verifier.ToleranceSeconds then
    raise EPaymosWebhookError.CreateCode('timestamp_outside_tolerance',
      'Webhook timestamp is outside configured replay tolerance window.');

  SignedPayload := BuildSignedWebhookBytes(Parsed.Timestamp, RawBody);

  { Evaluate EVERY (secret, v1) pair with zero short-circuiting and branchless first-match tracking }
  AnyMatched := 0;
  MatchedIdx := -1;
  MatchedPrev := 0;

  PrimaryExpected := PaymosStringToBytes(
    PaymosHmacSha256Hex(PaymosStringToBytes(Verifier.PrimarySecret), SignedPayload));

  for Idx := 0 to Length(Parsed.Signatures) - 1 do
  begin
    EqBit := PaymosConstantTimeEqualsBit(
      PaymosStringToBytes(Parsed.Signatures[Idx]), PrimaryExpected);
    IsFirst := EqBit and (1 - AnyMatched);
    Mask := -IsFirst;
    MatchedIdx := (MatchedIdx and (not Mask)) or (LongInt(Idx) and Mask);
    MatchedPrev := MatchedPrev and (not Mask);
    AnyMatched := AnyMatched or EqBit;
  end;

  if Verifier.HasPreviousSecret then
  begin
    PrevExpected := PaymosStringToBytes(
      PaymosHmacSha256Hex(PaymosStringToBytes(Verifier.PreviousSecret), SignedPayload));

    for Idx := 0 to Length(Parsed.Signatures) - 1 do
    begin
      EqBit := PaymosConstantTimeEqualsBit(
        PaymosStringToBytes(Parsed.Signatures[Idx]), PrevExpected);
      IsFirst := EqBit and (1 - AnyMatched);
      Mask := -IsFirst;
      MatchedIdx := (MatchedIdx and (not Mask)) or (LongInt(Idx) and Mask);
      MatchedPrev := (MatchedPrev and (not Mask)) or (1 and Mask);
      AnyMatched := AnyMatched or EqBit;
    end;
  end;

  if AnyMatched = 0 then
    raise EPaymosWebhookError.CreateCode('signature_mismatch',
      'Webhook HMAC-SHA256 signature verification failed.');

  Result.Timestamp := Parsed.Timestamp;
  Result.MatchedSignatureIndex := Integer(MatchedIdx);
  Result.MatchedPreviousSecret := MatchedPrev <> 0;
  Result.SignatureCount := Length(Parsed.Signatures);
  Result.SkewSeconds := Skew;
end;

function PaymosVerifyWebhookHeadersAt(const Verifier: TPaymosWebhookVerifier;
  const Headers: TPaymosHeaderArray; const RawBody: TBytes;
  NowUnix: Int64): TPaymosVerifiedSignature;
var
  HeaderVal: string;
begin
  HeaderVal := PaymosExtractWebhookSignatureHeader(Headers);
  Result := PaymosVerifyWebhookAt(Verifier, HeaderVal, RawBody, NowUnix);
end;

function DecodeVerifiedEvent(const RawBody: TBytes; StrictTypes: Boolean): TPaymosWebhookEvent;
var
  RawStr: RawByteString;
  Parsed, FieldData: TJSONData;
  Obj: TJSONObject;
  Num: TJSONNumber;
  VerInt, OccInt: Int64;
begin
  Result := Default(TPaymosWebhookEvent);
  if not PaymosIsValidUtf8(RawBody) then
    raise EPaymosWebhookError.CreateCode('invalid_payload',
      'Webhook payload must be valid UTF-8.');

  RawStr := PaymosBytesToString(RawBody);
  Parsed := nil;
  try
    try
      Parsed := GetJSON(RawStr);
    except
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook payload is not valid JSON.');
    end;
    if (Parsed = nil) or (Parsed.JSONType <> jtObject) then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook payload root must be a JSON object.');

    Obj := TJSONObject(Parsed);

    FieldData := Obj.Find('event_id');
    if (FieldData = nil) or (FieldData.JSONType <> jtString) or
       (Length(Trim(FieldData.AsString)) = 0) or PaymosHasControlChars(FieldData.AsString) then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook envelope missing valid string ''event_id''.');
    Result.EventId := FieldData.AsString;

    FieldData := Obj.Find('event_type');
    if (FieldData = nil) or (FieldData.JSONType <> jtString) or
       (Length(Trim(FieldData.AsString)) = 0) or PaymosHasControlChars(FieldData.AsString) then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook envelope missing valid string ''event_type''.');
    Result.EventType := FieldData.AsString;
    Result.HasKnownEventType := PaymosTryParseWebhookEvent(Result.EventType, Result.KnownEventType);
    if StrictTypes and (not Result.HasKnownEventType) then
      raise EPaymosWebhookError.CreateCode('unknown_event_type',
        'Webhook event_type is not one of the 18 canonical Paymos webhook event types.');

    FieldData := Obj.Find('version');
    if (FieldData = nil) or (FieldData.JSONType <> jtNumber) then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook envelope missing positive integer ''version''.');
    Num := TJSONNumber(FieldData);
    if not (Num.NumberType in [ntInteger, ntInt64]) then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook envelope ''version'' must be an exact integer.');
    VerInt := Num.AsInt64;
    if (VerInt < 1) or (VerInt > 2147483647) then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook envelope ''version'' must be a positive 32-bit integer.');
    Result.Version := Integer(VerInt);

    FieldData := Obj.Find('occurred_at');
    if (FieldData = nil) or (FieldData.JSONType <> jtNumber) then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook envelope missing non-negative integer ''occurred_at''.');
    Num := TJSONNumber(FieldData);
    if not (Num.NumberType in [ntInteger, ntInt64]) then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook envelope ''occurred_at'' must be an exact 64-bit integer.');
    OccInt := Num.AsInt64;
    if OccInt < 0 then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook envelope ''occurred_at'' must be non-negative.');
    Result.OccurredAt := OccInt;

    FieldData := Obj.Find('data');
    if (FieldData = nil) or (FieldData.JSONType <> jtObject) then
      raise EPaymosWebhookError.CreateCode('invalid_payload',
        'Webhook envelope missing JSON object ''data''.');
    Result.DataJson := FieldData.AsJSON;
  finally
    Parsed.Free;
  end;
end;

function PaymosParseWebhookEvent(const Verifier: TPaymosWebhookVerifier;
  const SignatureHeader: string; const RawBody: TBytes;
  NowUnix: Int64): TPaymosWebhookEvent;
begin
  PaymosVerifyWebhookAt(Verifier, SignatureHeader, RawBody, NowUnix);
  Result := DecodeVerifiedEvent(RawBody, False);
end;

function PaymosParseWebhookEventStrict(const Verifier: TPaymosWebhookVerifier;
  const SignatureHeader: string; const RawBody: TBytes;
  NowUnix: Int64): TPaymosWebhookEvent;
begin
  PaymosVerifyWebhookAt(Verifier, SignatureHeader, RawBody, NowUnix);
  Result := DecodeVerifiedEvent(RawBody, True);
end;

function PaymosParseWebhookHeadersStrict(const Verifier: TPaymosWebhookVerifier;
  const Headers: TPaymosHeaderArray; const RawBody: TBytes;
  NowUnix: Int64): TPaymosWebhookEvent;
var
  Sig: string;
begin
  Sig := PaymosExtractWebhookSignatureHeader(Headers);
  Result := PaymosParseWebhookEventStrict(Verifier, Sig, RawBody, NowUnix);
end;

end.
