{
  SPDX-License-Identifier: MIT
  Copyright (c) 2026 Paymos Labs

  Canonical Paymos Merchant API v1 request signing, RFC 3986 query
  canonicalization, raw + multi-pass percent-decoded route-vs-role/env
  enforcement, unsigned GET /v1/time headers & parser, and strict Hosted
  Checkout & API Base URL validation.
}
unit PaymosAuth;

{$mode objfpc}{$H+}

interface

uses
  SysUtils, fpjson, jsonparser, PaymosCrypto, PaymosCatalog, PaymosRedactor;

const
  PAYMOS_MIN_SERVER_TIME_SECONDS: Int64 = 1;
  PAYMOS_MAX_SERVER_TIME_SECONDS: Int64 = 4102444800;
  PAYMOS_MAX_REQUEST_TIMESTAMP_SECONDS: Int64 = 253402300799;

type
  EPaymosError = class(Exception)
  private
    FErrorCode: string;
    FHttpStatus: Integer;
    FProblem: TPaymosProblemDetails;
    FHasProblem: Boolean;
  public
    constructor CreateCode(const ACode, AMsg: string; AHttpStatus: Integer = 0);
    constructor CreateProblem(const ACode, AMsg: string; AHttpStatus: Integer;
      const AProblem: TPaymosProblemDetails);
    property ErrorCode: string read FErrorCode;
    property HttpStatus: Integer read FHttpStatus;
    property Problem: TPaymosProblemDetails read FProblem;
    property HasProblem: Boolean read FHasProblem;
  end;

  EPaymosAuthError = class(EPaymosError);
  EPaymosCheckoutUrlError = class(EPaymosError);

  TPaymosKeyRole = (
    pkrPayment,
    pkrPayout
  );

  TPaymosKeyEnvironment = (
    pkeLive,
    pkeTest
  );

  TPaymosApiKeyInfo = record
    Role: TPaymosKeyRole;
    Environment: TPaymosKeyEnvironment;
  end;

  TPaymosEndpointAuth = (
    peaUnsigned,
    peaPayment,
    peaPayout
  );

  TPaymosCredentials = record
    ApiKey: string;
    ApiSecret: string;
    Info: TPaymosApiKeyInfo;
  end;

  TPaymosQueryParam = record
    Key: string;
    Value: string;
  end;
  TPaymosQueryParamArray = array of TPaymosQueryParam;

  TPaymosSignedRequest = record
    Method: string;
    Path: string;
    Query: string;
    Timestamp: string;
    BodyHash: string;
    StringToSign: string;
    Signature: string;
    Authorization: string;
  end;

  TPaymosValidatedCheckoutUrl = record
    Url: string;
    Host: string;
    Path: string;
    InvoiceId: string;
  end;

function PaymosContainsEmbeddedKeyPrefix(const Input: string): Boolean;

function PaymosValidateApiKey(const ApiKey: string): TPaymosApiKeyInfo;
function PaymosValidateApiSecret(const ApiSecret: string): TPaymosKeyEnvironment;
function PaymosNewCredentials(const ApiKey, ApiSecret: string): TPaymosCredentials;
function PaymosCredentialsToSafeString(const Creds: TPaymosCredentials): string;

function PaymosBuildCanonicalQuery(const Pairs: TPaymosQueryParamArray): string;
function PaymosNormalizeRawQuery(const Query: string): string;
function PaymosEndpointAuthForPath(const Method, Path: string;
  out IsSandbox: Boolean): TPaymosEndpointAuth;

function PaymosSignRequestBytes(const Creds: TPaymosCredentials;
  const Method, Path, Query: string; const Body: TBytes;
  TimestampUnix: Int64): TPaymosSignedRequest;
function PaymosSignRequest(const Creds: TPaymosCredentials;
  const Method, Path, Query: string; const Body: RawByteString;
  TimestampUnix: Int64): TPaymosSignedRequest;
function PaymosSignedRequestAuthHeaders(const Signed: TPaymosSignedRequest): TPaymosHeaderArray;
function PaymosSignedRequestToSafeString(const Signed: TPaymosSignedRequest): string;

function PaymosUnsignedTimeHeaders(const UserAgent: string = PAYMOS_USER_AGENT): TPaymosHeaderArray;
function PaymosParseServerTime(const JsonBody: RawByteString): Int64;

function PaymosValidateInvoiceId(const InvoiceId: string): string;
function PaymosBuildCheckoutUrl(const InvoiceId: string): string;
function PaymosBuildShortCheckoutUrl(const InvoiceId: string): string;
function PaymosValidateCheckoutUrl(const Url: string): TPaymosValidatedCheckoutUrl;
function PaymosIsSafeCheckoutUrl(const Url: string): Boolean;
function PaymosValidateApiBaseUrl(const Url: string;
  AllowLoopbackHttp: Boolean = False): string;

implementation

const
  MAX_CREDENTIAL_LENGTH = 256;
  MAX_API_PATH_LENGTH = 2048;
  MAX_PATH_DECODE_PASSES = 6;
  MAX_CHECKOUT_URL_LENGTH = 2048;
  MIN_INVOICE_ID_LENGTH = 1;
  MAX_INVOICE_ID_LENGTH = 128;

  CHECKOUT_PREFIX = 'https://checkout.paymos.io/invoice/';
  SHORT_CHECKOUT_PREFIX = 'https://pay.paymos.io/i/';

  FORBIDDEN_KEY_PREFIX_COUNT = 6;
  FORBIDDEN_KEY_PREFIXES: array[0..FORBIDDEN_KEY_PREFIX_COUNT - 1] of string = (
    'sk_', 'rs_', 'pk_', 'rk_', 'whsec_', 'wgt_'
  );

{ EPaymosError }

constructor EPaymosError.CreateCode(const ACode, AMsg: string; AHttpStatus: Integer);
begin
  inherited Create(AMsg);
  FErrorCode := ACode;
  FHttpStatus := AHttpStatus;
  FProblem := Default(TPaymosProblemDetails);
  FHasProblem := False;
end;

constructor EPaymosError.CreateProblem(const ACode, AMsg: string; AHttpStatus: Integer;
  const AProblem: TPaymosProblemDetails);
begin
  inherited Create(AMsg);
  FErrorCode := ACode;
  FHttpStatus := AHttpStatus;
  FProblem := AProblem;
  FHasProblem := True;
end;

function StartsWithExact(const S, Prefix: string): Boolean; inline;
begin
  Result := (Length(S) >= Length(Prefix)) and (Copy(S, 1, Length(Prefix)) = Prefix);
end;

function EndsWithExact(const S, Suffix: string): Boolean; inline;
begin
  Result := (Length(S) >= Length(Suffix)) and
            (Copy(S, Length(S) - Length(Suffix) + 1, Length(Suffix)) = Suffix);
end;

function PaymosContainsEmbeddedKeyPrefix(const Input: string): Boolean;
var
  Lower, Prefix: string;
  I, K, PLen, Len: SizeInt;
  AtBoundary: Boolean;
begin
  Lower := PaymosAsciiLower(Input);
  Len := Length(Lower);
  AtBoundary := True;
  for I := 1 to Len do
  begin
    if AtBoundary then
    begin
      for K := 0 to FORBIDDEN_KEY_PREFIX_COUNT - 1 do
      begin
        Prefix := FORBIDDEN_KEY_PREFIXES[K];
        PLen := Length(Prefix);
        if (I + PLen - 1 <= Len) and (Copy(Lower, I, PLen) = Prefix) then
        begin
          Result := True;
          Exit;
        end;
      end;
    end;
    AtBoundary := not PaymosIsAsciiAlnum(Byte(Lower[I]));
  end;
  Result := False;
end;

function PaymosValidateApiKey(const ApiKey: string): TPaymosApiKeyInfo;
var
  I: SizeInt;
  B: Byte;
begin
  Result := Default(TPaymosApiKeyInfo);
  if Length(ApiKey) = 0 then
    raise EPaymosAuthError.CreateCode('invalid_api_key', 'api_key must be non-empty.');
  if Length(ApiKey) > MAX_CREDENTIAL_LENGTH then
    raise EPaymosAuthError.CreateCode('invalid_api_key', 'api_key exceeds maximum allowed length.');

  for I := 1 to Length(ApiKey) do
  begin
    B := Byte(ApiKey[I]);
    if (B < $21) or (B > $7E) or (B = $3A) then
      raise EPaymosAuthError.CreateCode('invalid_api_key',
        'api_key must be printable ASCII without whitespace, control characters, or '':''.');
  end;

  if StartsWithExact(PaymosAsciiLower(ApiKey), 'wgt_') then
    raise EPaymosAuthError.CreateCode('invalid_api_key',
      'Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.');

  if StartsWithExact(ApiKey, 'pk_live_') and (Length(ApiKey) > 8) then
  begin
    Result.Role := pkrPayment;
    Result.Environment := pkeLive;
    Exit;
  end;
  if StartsWithExact(ApiKey, 'pk_test_') and (Length(ApiKey) > 8) then
  begin
    Result.Role := pkrPayment;
    Result.Environment := pkeTest;
    Exit;
  end;
  if StartsWithExact(ApiKey, 'rk_live_') and (Length(ApiKey) > 8) then
  begin
    Result.Role := pkrPayout;
    Result.Environment := pkeLive;
    Exit;
  end;
  if StartsWithExact(ApiKey, 'rk_test_') and (Length(ApiKey) > 8) then
  begin
    Result.Role := pkrPayout;
    Result.Environment := pkeTest;
    Exit;
  end;

  raise EPaymosAuthError.CreateCode('invalid_api_key',
    'api_key must start with pk_live_, pk_test_, rk_live_, or rk_test_ followed by a non-empty suffix.');
end;

function PaymosValidateApiSecret(const ApiSecret: string): TPaymosKeyEnvironment;
var
  I: SizeInt;
  B: Byte;
begin
  if Length(ApiSecret) = 0 then
    raise EPaymosAuthError.CreateCode('invalid_api_secret', 'api_secret must be non-empty.');
  if Length(ApiSecret) > MAX_CREDENTIAL_LENGTH then
    raise EPaymosAuthError.CreateCode('invalid_api_secret', 'api_secret exceeds maximum allowed length.');

  for I := 1 to Length(ApiSecret) do
  begin
    B := Byte(ApiSecret[I]);
    if (B < $21) or (B > $7E) then
      raise EPaymosAuthError.CreateCode('invalid_api_secret',
        'api_secret must be printable non-whitespace ASCII without control characters.');
  end;

  if StartsWithExact(ApiSecret, 'sk_live_') and (Length(ApiSecret) > 8) then
  begin
    Result := pkeLive;
    Exit;
  end;
  if StartsWithExact(ApiSecret, 'sk_test_') and (Length(ApiSecret) > 8) then
  begin
    Result := pkeTest;
    Exit;
  end;

  raise EPaymosAuthError.CreateCode('invalid_api_secret',
    'api_secret must start with sk_live_ or sk_test_ followed by a non-empty suffix.');
end;

function PaymosNewCredentials(const ApiKey, ApiSecret: string): TPaymosCredentials;
var
  KeyInfo: TPaymosApiKeyInfo;
  SecretEnv: TPaymosKeyEnvironment;
begin
  KeyInfo := PaymosValidateApiKey(ApiKey);
  SecretEnv := PaymosValidateApiSecret(ApiSecret);
  if KeyInfo.Environment <> SecretEnv then
    raise EPaymosAuthError.CreateCode('environment_mismatch',
      'api_secret environment (live/test) does not match api_key environment.');

  Result.ApiKey := ApiKey;
  Result.ApiSecret := ApiSecret;
  Result.Info := KeyInfo;
end;

function PaymosCredentialsToSafeString(const Creds: TPaymosCredentials): string;
var
  RoleStr, EnvStr: string;
begin
  if Creds.Info.Role = pkrPayment then RoleStr := 'Payment' else RoleStr := 'Payout';
  if Creds.Info.Environment = pkeLive then EnvStr := 'Live' else EnvStr := 'Test';
  Result := 'TPaymosCredentials(api_key=' + PAYMOS_REDACTED +
            ', api_secret=' + PAYMOS_REDACTED +
            ', role=' + RoleStr +
            ', environment=' + EnvStr + ')';
end;

procedure SortQueryParams(var Arr: TPaymosQueryParamArray);
var
  I, J: SizeInt;
  Cur: TPaymosQueryParam;
begin
  for I := 1 to Length(Arr) - 1 do
  begin
    Cur := Arr[I];
    J := I;
    while (J > 0) and
          ((Arr[J - 1].Key > Cur.Key) or
           ((Arr[J - 1].Key = Cur.Key) and (Arr[J - 1].Value > Cur.Value))) do
    begin
      Arr[J] := Arr[J - 1];
      Dec(J);
    end;
    Arr[J] := Cur;
  end;
end;

function PaymosBuildCanonicalQuery(const Pairs: TPaymosQueryParamArray): string;
var
  Encoded: TPaymosQueryParamArray;
  I: SizeInt;
begin
  if Length(Pairs) = 0 then
  begin
    Result := '';
    Exit;
  end;

  Encoded := nil;
  SetLength(Encoded, Length(Pairs));
  for I := 0 to Length(Pairs) - 1 do
  begin
    if (Length(Pairs[I].Key) = 0) or PaymosHasControlChars(Pairs[I].Key) then
      raise EPaymosAuthError.CreateCode('invalid_query',
        'Query parameter keys must be non-empty valid UTF-8 without control characters.');
    if (Length(Pairs[I].Value) = 0) or PaymosHasControlChars(Pairs[I].Value) then
      raise EPaymosAuthError.CreateCode('invalid_query',
        'Query parameter values must be non-empty valid UTF-8 without control characters.');
    if PaymosContainsEmbeddedKeyPrefix(Pairs[I].Key) or
       PaymosContainsEmbeddedKeyPrefix(Pairs[I].Value) then
      raise EPaymosAuthError.CreateCode('invalid_query',
        'Query parameters must not contain Paymos credential prefixes.');

    Encoded[I].Key := PaymosRfc3986Encode(Pairs[I].Key);
    Encoded[I].Value := PaymosRfc3986Encode(Pairs[I].Value);
  end;

  SortQueryParams(Encoded);

  Result := '?';
  for I := 0 to Length(Encoded) - 1 do
  begin
    if I > 0 then
      Result := Result + '&';
    Result := Result + Encoded[I].Key + '=' + Encoded[I].Value;
  end;
end;

function PercentDecodeBestEffortOnce(const S: RawByteString; out Decoded: RawByteString): Boolean;
var
  Raw, OutBuf: TBytes;
  Len, I, OutLen: SizeInt;
  Hi, Lo: SmallInt;
begin
  Raw := PaymosStringToBytes(S);
  Len := Length(Raw);
  OutBuf := nil;
  SetLength(OutBuf, Len);
  OutLen := 0;
  Result := False;
  I := 0;
  while I < Len do
  begin
    if (Raw[I] = $25) and (I + 2 < Len) then
    begin
      Hi := PaymosHexNibble(Raw[I + 1]);
      Lo := PaymosHexNibble(Raw[I + 2]);
      if (Hi >= 0) and (Lo >= 0) then
      begin
        OutBuf[OutLen] := Byte((Hi shl 4) or Lo);
        Inc(OutLen);
        Result := True;
        Inc(I, 3);
        Continue;
      end;
    end;
    OutBuf[OutLen] := Raw[I];
    Inc(OutLen);
    Inc(I);
  end;
  if not Result then
    Decoded := S
  else
  begin
    SetLength(OutBuf, OutLen);
    Decoded := PaymosBytesToString(OutBuf);
  end;
end;

function PaymosNormalizeRawQuery(const Query: string): string;
var
  Body, Cur, Decoded: RawByteString;
  I: SizeInt;
  P: Integer;
  B: Byte;
begin
  if (Length(Query) = 0) or (Query = '?') then
  begin
    Result := '';
    Exit;
  end;
  if Query[1] = '?' then
    Body := Copy(Query, 2, Length(Query) - 1)
  else
    Body := Query;

  if Length(Body) = 0 then
  begin
    Result := '';
    Exit;
  end;
  if Body[1] = '?' then
    raise EPaymosAuthError.CreateCode('invalid_query', 'Query must not start with ''??''.');

  for I := 1 to Length(Body) do
  begin
    B := Byte(Body[I]);
    if (B < $21) or (B > $7E) or (B = $23) then
      raise EPaymosAuthError.CreateCode('invalid_query',
        'Query must contain only printable non-whitespace ASCII without ''#''.');
  end;

  if PaymosContainsEmbeddedKeyPrefix(Body) then
    raise EPaymosAuthError.CreateCode('invalid_query',
      'Query must not contain Paymos credential prefixes.');

  Cur := Body;
  for P := 1 to MAX_PATH_DECODE_PASSES do
  begin
    if Pos('%', Cur) = 0 then
      Break;
    if not PercentDecodeBestEffortOnce(Cur, Decoded) then
      Break;
    if PaymosHasControlChars(Decoded) then
      raise EPaymosAuthError.CreateCode('invalid_query',
        'Query must not contain percent-encoded control characters.');
    if PaymosContainsEmbeddedKeyPrefix(Decoded) then
      raise EPaymosAuthError.CreateCode('invalid_query',
        'Query must not contain percent-encoded Paymos credential prefixes.');
    Cur := Decoded;
  end;

  if PercentDecodeBestEffortOnce(Cur, Decoded) then
    raise EPaymosAuthError.CreateCode('invalid_query',
      'Query contains deeply nested percent-encoding.');

  Result := '?' + Body;
end;

function HasMalformedOrForbiddenPathPercent(const S: string): Boolean;
var
  Len, I: SizeInt;
  Hi, Lo: SmallInt;
  B: Byte;
begin
  Result := False;
  Len := Length(S);
  for I := 1 to Len do
  begin
    if S[I] = '%' then
    begin
      if I + 2 > Len then
      begin
        Result := True;
        Exit;
      end;
      Hi := PaymosHexNibble(Byte(S[I + 1]));
      Lo := PaymosHexNibble(Byte(S[I + 2]));
      if (Hi < 0) or (Lo < 0) then
      begin
        Result := True;
        Exit;
      end;
      B := Byte((Hi shl 4) or Lo);
      { Reject percent-encoded '.', '/', '%', ';', '\', '?', '#', C0 controls, and DEL }
      if (B = $2E) or (B = $2F) or (B = $25) or (B = $3B) or
         (B = $5C) or (B = $3F) or (B = $23) or (B <= $1F) or (B = $7F) then
      begin
        Result := True;
        Exit;
      end;
    end;
  end;
end;

function PercentDecodePathOnce(const S: string; out Decoded: string): Boolean;
var
  Raw, OutBuf: TBytes;
  Len, I, OutLen: SizeInt;
  Hi, Lo: SmallInt;
begin
  Raw := PaymosStringToBytes(S);
  Len := Length(Raw);
  OutBuf := nil;
  SetLength(OutBuf, Len);
  OutLen := 0;
  Result := False;
  I := 0;
  while I < Len do
  begin
    if Raw[I] = $25 then
    begin
      if I + 2 >= Len then
        raise EPaymosAuthError.CreateCode('invalid_path', 'Malformed percent-escape in path.');
      Hi := PaymosHexNibble(Raw[I + 1]);
      Lo := PaymosHexNibble(Raw[I + 2]);
      if (Hi < 0) or (Lo < 0) then
        raise EPaymosAuthError.CreateCode('invalid_path', 'Malformed percent-escape in path.');
      OutBuf[OutLen] := Byte((Hi shl 4) or Lo);
      Inc(OutLen);
      Result := True;
      Inc(I, 3);
    end
    else
    begin
      OutBuf[OutLen] := Raw[I];
      Inc(OutLen);
      Inc(I);
    end;
  end;
  if not Result then
  begin
    Decoded := S;
    Exit;
  end;
  SetLength(OutBuf, OutLen);
  if not PaymosIsValidUtf8(OutBuf) then
    raise EPaymosAuthError.CreateCode('invalid_path', 'Invalid UTF-8 percent-escape in path.');
  Decoded := PaymosBytesToString(OutBuf);
end;

procedure CheckSinglePathForm(const Candidate: string);
var
  I, SegStart: SizeInt;
  B: Byte;
  Seg, Lower: string;
begin
  if (Length(Candidate) = 0) or (Length(Candidate) > MAX_API_PATH_LENGTH) or
     (Candidate[1] <> '/') or (Candidate[Length(Candidate)] = '/') or
     (Pos('//', Candidate) > 0) then
    raise EPaymosAuthError.CreateCode('invalid_path',
      'Request path must be a canonical /v1/... route without trailing ''/'' or ''//''.');

  for I := 1 to Length(Candidate) do
  begin
    B := Byte(Candidate[I]);
    if (B <= $20) or (B >= $7F) or (B = $3B) or (B = $3F) or (B = $23) or
       (B = $5C) or (B = $3C) or (B = $3E) or (B = $22) or (B = $27) or (B = $60) then
      raise EPaymosAuthError.CreateCode('invalid_path',
        'Request path contains disallowed characters.');
  end;

  SegStart := 2;
  for I := 2 to Length(Candidate) + 1 do
  begin
    if (I > Length(Candidate)) or (Candidate[I] = '/') then
    begin
      Seg := Copy(Candidate, SegStart, I - SegStart);
      if (Seg = '.') or (Seg = '..') then
        raise EPaymosAuthError.CreateCode('invalid_path',
          'Request path must not contain ''.'' or ''..'' segments.');
      SegStart := I + 1;
    end;
  end;

  if PaymosContainsEmbeddedKeyPrefix(Candidate) then
    raise EPaymosAuthError.CreateCode('invalid_path',
      'Request path must not contain embedded Paymos credential prefixes.');

  Lower := PaymosAsciiLower(Candidate);
  if (not StartsWithExact(Lower, '/v1/')) or (Length(Lower) <= 4) then
    raise EPaymosAuthError.CreateCode('invalid_path', 'Request path must start with /v1/.');
end;

function ValidateAndDecodeApiPathPasses(const Path: string): TPaymosStringArray;
var
  Cur, Decoded: string;
  P, Count: Integer;
begin
  if (not PaymosIsValidUtf8Str(Path)) or HasMalformedOrForbiddenPathPercent(Path) then
    raise EPaymosAuthError.CreateCode('invalid_path',
      'Request path contains disallowed or malformed percent-encoding.');

  CheckSinglePathForm(Path);

  Result := nil;
  SetLength(Result, 1);
  Result[0] := Path;
  Count := 1;
  Cur := Path;

  for P := 1 to MAX_PATH_DECODE_PASSES do
  begin
    if Pos('%', Cur) = 0 then
      Break;
    if HasMalformedOrForbiddenPathPercent(Cur) then
      raise EPaymosAuthError.CreateCode('invalid_path',
        'Request path contains disallowed or malformed percent-encoding.');
    if not PercentDecodePathOnce(Cur, Decoded) then
      Break;
    CheckSinglePathForm(Decoded);
    Inc(Count);
    SetLength(Result, Count);
    Result[Count - 1] := Decoded;
    Cur := Decoded;
  end;

  if Pos('%', Cur) > 0 then
    raise EPaymosAuthError.CreateCode('invalid_path',
      'Request path contains deeply nested percent-encoding.');
end;

function MatchesRoutePrefix(const LowerPath, Prefix: string): Boolean; inline;
begin
  Result := (LowerPath = Prefix) or StartsWithExact(LowerPath, Prefix + '/');
end;

function StripMatrixParamsFromPath(const Path: string): string;
var
  I, SegStart, SemiPos: SizeInt;
  Seg: string;
begin
  if Pos(';', Path) = 0 then
  begin
    Result := Path;
    Exit;
  end;
  Result := '';
  SegStart := 1;
  for I := 1 to Length(Path) + 1 do
  begin
    if (I > Length(Path)) or (Path[I] = '/') then
    begin
      if SegStart > 1 then
        Result := Result + '/';
      Seg := Copy(Path, SegStart, I - SegStart);
      SemiPos := Pos(';', Seg);
      if SemiPos > 0 then
        Result := Result + Copy(Seg, 1, SemiPos - 1)
      else
        Result := Result + Seg;
      SegStart := I + 1;
    end;
  end;
end;

function ClassifySinglePath(const Path: string; out IsSandbox: Boolean): TPaymosEndpointAuth;
var
  Trimmed, Lower: string;
begin
  Trimmed := StripMatrixParamsFromPath(Path);
  while (Length(Trimmed) > 1) and (Trimmed[Length(Trimmed)] = '/') do
    SetLength(Trimmed, Length(Trimmed) - 1);
  Lower := PaymosAsciiLower(Trimmed);

  IsSandbox := False;
  if MatchesRoutePrefix(Lower, '/v1/time') then
  begin
    Result := peaUnsigned;
    Exit;
  end;
  if MatchesRoutePrefix(Lower, '/v1/balances') or MatchesRoutePrefix(Lower, '/v1/withdrawals') then
  begin
    Result := peaPayout;
    Exit;
  end;
  if MatchesRoutePrefix(Lower, '/v1/sandbox/withdrawals') then
  begin
    IsSandbox := True;
    Result := peaPayout;
    Exit;
  end;
  if MatchesRoutePrefix(Lower, '/v1/sandbox') then
  begin
    IsSandbox := True;
    Result := peaPayment;
    Exit;
  end;
  Result := peaPayment;
end;

function MergeEndpointAuth(A, B: TPaymosEndpointAuth): TPaymosEndpointAuth;
begin
  if (A = peaUnsigned) or (B = peaUnsigned) then
    Result := peaUnsigned
  else if (A = peaPayout) or (B = peaPayout) then
    Result := peaPayout
  else
    Result := peaPayment;
end;

procedure RejectDisallowedEndpointPathChars(const Candidate: string);
var
  I, SegStart: SizeInt;
  B: Byte;
  Seg, Lower: string;
begin
  if (Length(Candidate) = 0) or (Length(Candidate) > MAX_API_PATH_LENGTH) or
     (Candidate[1] <> '/') or (Pos('//', Candidate) > 0) then
    raise EPaymosAuthError.CreateCode('invalid_path',
      'Endpoint path must be a canonical /v1/... route without ''//''.');

  for I := 1 to Length(Candidate) do
  begin
    B := Byte(Candidate[I]);
    if (B <= $20) or (B >= $7F) or (B = $3B) or (B = $5C) or (B = $3F) or (B = $23) then
      raise EPaymosAuthError.CreateCode('invalid_path',
        'Endpoint path contains disallowed characters ('';'', ''\'', ''?'', ''#'', or controls).');
  end;

  SegStart := 2;
  for I := 2 to Length(Candidate) + 1 do
  begin
    if (I > Length(Candidate)) or (Candidate[I] = '/') then
    begin
      Seg := Copy(Candidate, SegStart, I - SegStart);
      if (Seg = '.') or (Seg = '..') then
        raise EPaymosAuthError.CreateCode('invalid_path',
          'Endpoint path must not contain ''.'' or ''..'' segments.');
      SegStart := I + 1;
    end;
  end;

  Lower := PaymosAsciiLower(Candidate);
  if (not StartsWithExact(Lower, '/v1/')) or (Length(Lower) <= 4) then
    raise EPaymosAuthError.CreateCode('invalid_path', 'Endpoint path must start with /v1/.');
end;

function PaymosEndpointAuthForPath(const Method, Path: string;
  out IsSandbox: Boolean): TPaymosEndpointAuth;
var
  MergedAuth, PassAuth: TPaymosEndpointAuth;
  MergedSandbox, PassSandbox: Boolean;
  Cur, Decoded: RawByteString;
  P: Integer;
begin
  if Length(Method) = 0 then
    { Method is accepted for symmetry; /v1/time and role scopes are route-bound regardless of verb. };

  RejectDisallowedEndpointPathChars(Path);
  MergedAuth := ClassifySinglePath(Path, MergedSandbox);
  Cur := Path;
  for P := 1 to MAX_PATH_DECODE_PASSES do
  begin
    if Pos('%', Cur) = 0 then
      Break;
    if not PercentDecodeBestEffortOnce(Cur, Decoded) then
      Break;
    RejectDisallowedEndpointPathChars(Decoded);
    PassAuth := ClassifySinglePath(Decoded, PassSandbox);
    MergedAuth := MergeEndpointAuth(MergedAuth, PassAuth);
    if PassSandbox then
      MergedSandbox := True;
    Cur := Decoded;
  end;
  if PercentDecodeBestEffortOnce(Cur, Decoded) then
    raise EPaymosAuthError.CreateCode('invalid_path',
      'Endpoint path exceeds maximum percent-decoding depth.');

  IsSandbox := MergedSandbox;
  Result := MergedAuth;
end;

procedure EnforceEndpointScopeOnPasses(const Creds: TPaymosCredentials;
  const UpperMethod: string; const Passes: TPaymosStringArray);
var
  I: SizeInt;
  ReqAuth: TPaymosEndpointAuth;
  IsSandbox: Boolean;
begin
  for I := 0 to Length(Passes) - 1 do
  begin
    ReqAuth := PaymosEndpointAuthForPath(UpperMethod, Passes[I], IsSandbox);
    case ReqAuth of
      peaUnsigned:
        raise EPaymosAuthError.CreateCode('unsigned_endpoint',
          'Endpoint /v1/time is an anonymous unsigned probe and must not be signed.');
      peaPayment:
        if Creds.Info.Role <> pkrPayment then
          raise EPaymosAuthError.CreateCode('invalid_key_role',
            'Route requires a Paymos Payment key (pk_live_* / pk_test_*).');
      peaPayout:
        if Creds.Info.Role <> pkrPayout then
          raise EPaymosAuthError.CreateCode('invalid_key_role',
            'Route requires a Paymos Payout key (rk_live_* / rk_test_*).');
    end;
    if IsSandbox and (Creds.Info.Environment <> pkeTest) then
      raise EPaymosAuthError.CreateCode('sandbox_requires_test_key',
        'Sandbox routes (/v1/sandbox/*) require *_test_* credentials.');
  end;
end;

function PaymosSignRequestBytes(const Creds: TPaymosCredentials;
  const Method, Path, Query: string; const Body: TBytes;
  TimestampUnix: Int64): TPaymosSignedRequest;
var
  ValidCreds: TPaymosCredentials;
  I: SizeInt;
  Passes: TPaymosStringArray;
  UpperMethod, NormQuery, TsStr, BodyHash, StringToSign, Sig: string;
begin
  { Re-derive validated Role/Environment from raw credentials; never trust caller Creds.Info }
  ValidCreds := PaymosNewCredentials(Creds.ApiKey, Creds.ApiSecret);

  if Length(Method) = 0 then
    raise EPaymosAuthError.CreateCode('invalid_method', 'HTTP method must be non-empty ASCII letters.');
  for I := 1 to Length(Method) do
  begin
    if not PaymosIsAsciiAlpha(Byte(Method[I])) then
      raise EPaymosAuthError.CreateCode('invalid_method', 'HTTP method must contain only ASCII letters.');
  end;

  Passes := ValidateAndDecodeApiPathPasses(Path);

  if (TimestampUnix <= 0) or (TimestampUnix > PAYMOS_MAX_REQUEST_TIMESTAMP_SECONDS) then
    raise EPaymosAuthError.CreateCode('invalid_timestamp',
      'Request timestamp must be between 1 and 253402300799 Unix seconds.');

  UpperMethod := PaymosAsciiUpper(Method);
  EnforceEndpointScopeOnPasses(ValidCreds, UpperMethod, Passes);

  NormQuery := PaymosNormalizeRawQuery(Query);
  TsStr := IntToStr(TimestampUnix);
  BodyHash := PaymosSha256BodyHash(Body);
  StringToSign := TsStr + #10 + UpperMethod + #10 + Path + #10 + NormQuery + #10 + BodyHash;
  Sig := PaymosHmacSha256Base64(PaymosStringToBytes(ValidCreds.ApiSecret),
                                PaymosStringToBytes(StringToSign));

  Result.Method := UpperMethod;
  Result.Path := Path;
  Result.Query := NormQuery;
  Result.Timestamp := TsStr;
  Result.BodyHash := BodyHash;
  Result.StringToSign := StringToSign;
  Result.Signature := Sig;
  Result.Authorization := PAYMOS_AUTH_SCHEME + ' ' + ValidCreds.ApiKey + ':' + Sig;
end;

function PaymosSignRequest(const Creds: TPaymosCredentials;
  const Method, Path, Query: string; const Body: RawByteString;
  TimestampUnix: Int64): TPaymosSignedRequest;
begin
  if (Length(Body) > 0) and (not PaymosIsValidUtf8Str(Body)) then
    raise EPaymosAuthError.CreateCode('invalid_body',
      'Request body must be valid UTF-8 bytes.');
  Result := PaymosSignRequestBytes(Creds, Method, Path, Query,
                                   PaymosStringToBytes(Body), TimestampUnix);
end;

function PaymosSignedRequestAuthHeaders(const Signed: TPaymosSignedRequest): TPaymosHeaderArray;
begin
  Result := nil;
  SetLength(Result, 2);
  Result[0].Name := PAYMOS_AUTHORIZATION_HEADER;
  Result[0].Value := Signed.Authorization;
  Result[1].Name := PAYMOS_TIMESTAMP_HEADER;
  Result[1].Value := Signed.Timestamp;
end;

function PaymosSignedRequestToSafeString(const Signed: TPaymosSignedRequest): string;
begin
  Result := 'TPaymosSignedRequest(method=' + Signed.Method +
            ', path=' + Signed.Path +
            ', query=' + PaymosRedactSecrets(Signed.Query) +
            ', timestamp=' + Signed.Timestamp +
            ', body_hash=' + Signed.BodyHash +
            ', authorization=' + PAYMOS_REDACTED + ')';
end;

function PaymosUnsignedTimeHeaders(const UserAgent: string): TPaymosHeaderArray;
var
  UA: string;
begin
  UA := UserAgent;
  if (Length(UA) = 0) or PaymosHasControlChars(UA) then
    UA := PAYMOS_USER_AGENT;
  Result := nil;
  SetLength(Result, 2);
  Result[0].Name := 'Accept';
  Result[0].Value := 'application/json';
  Result[1].Name := 'User-Agent';
  Result[1].Value := UA;
end;

function PaymosParseServerTime(const JsonBody: RawByteString): Int64;
var
  Parsed, ValData: TJSONData;
  Obj: TJSONObject;
  Num: TJSONNumber;
  Ts: Int64;
begin
  Parsed := nil;
  try
    try
      Parsed := GetJSON(JsonBody);
    except
      raise EPaymosAuthError.CreateCode('invalid_server_time',
        'GET /v1/time returned invalid JSON.');
    end;
    if (Parsed = nil) or (Parsed.JSONType <> jtObject) then
      raise EPaymosAuthError.CreateCode('invalid_server_time',
        'GET /v1/time payload must be a JSON object.');

    Obj := TJSONObject(Parsed);
    ValData := Obj.Find('server_time');
    if (ValData = nil) or (ValData.JSONType <> jtNumber) then
      raise EPaymosAuthError.CreateCode('invalid_server_time',
        'GET /v1/time payload missing integer server_time.');

    Num := TJSONNumber(ValData);
    if not (Num.NumberType in [ntInteger, ntInt64]) then
      raise EPaymosAuthError.CreateCode('invalid_server_time',
        'GET /v1/time server_time must be an exact 64-bit integer.');

    Ts := Num.AsInt64;
    if (Ts < PAYMOS_MIN_SERVER_TIME_SECONDS) or (Ts > PAYMOS_MAX_SERVER_TIME_SECONDS) then
      raise EPaymosAuthError.CreateCode('invalid_server_time',
        'GET /v1/time server_time is outside canonical Unix bounds (1..4102444800).');
    Result := Ts;
  finally
    Parsed.Free;
  end;
end;

function PaymosValidateInvoiceId(const InvoiceId: string): string;
var
  I: SizeInt;
  B: Byte;
begin
  if (Length(InvoiceId) < MIN_INVOICE_ID_LENGTH) or
     (Length(InvoiceId) > MAX_INVOICE_ID_LENGTH) then
    raise EPaymosCheckoutUrlError.CreateCode('invalid_invoice_id',
      'invoice_id must be between 1 and 128 ASCII characters.');
  if Pos('..', InvoiceId) > 0 then
    raise EPaymosCheckoutUrlError.CreateCode('invalid_invoice_id',
      'invoice_id must not contain ''..''.');

  for I := 1 to Length(InvoiceId) do
  begin
    B := Byte(InvoiceId[I]);
    if (not PaymosIsAsciiAlnum(B)) and (B <> $5F) and (B <> $2D) then
      raise EPaymosCheckoutUrlError.CreateCode('invalid_invoice_id',
        'invoice_id must contain only ASCII letters, digits, underscores, or hyphens.');
  end;

  if PaymosContainsEmbeddedKeyPrefix(InvoiceId) then
    raise EPaymosCheckoutUrlError.CreateCode('embedded_secret_rejected',
      'invoice_id must not contain Paymos credential prefixes.');

  Result := InvoiceId;
end;

function PaymosBuildCheckoutUrl(const InvoiceId: string): string;
begin
  Result := CHECKOUT_PREFIX + PaymosValidateInvoiceId(InvoiceId);
end;

function PaymosBuildShortCheckoutUrl(const InvoiceId: string): string;
begin
  Result := SHORT_CHECKOUT_PREFIX + PaymosValidateInvoiceId(InvoiceId);
end;

procedure ValidateStrictAsciiUrlChars(const Url: string);
var
  I: SizeInt;
  B: Byte;
begin
  if (Length(Url) = 0) or (Length(Url) > MAX_CHECKOUT_URL_LENGTH) then
    raise EPaymosCheckoutUrlError.CreateCode('invalid_length',
      'URL must be between 1 and 2048 bytes.');
  for I := 1 to Length(Url) do
  begin
    B := Byte(Url[I]);
    if (B <= $20) or (B >= $7F) or (B = $5C) or (B = $3C) or (B = $3E) or
       (B = $22) or (B = $27) or (B = $60) then
      raise EPaymosCheckoutUrlError.CreateCode('disallowed_characters',
        'URL contains whitespace, control characters, quotes, backslashes, or non-ASCII bytes.');
  end;
  if Pos('%', Url) > 0 then
    raise EPaymosCheckoutUrlError.CreateCode('disallowed_url_component',
      'Percent-encoding (%) is not allowed in Paymos checkout or base URLs.');
  if Pos('..', Url) > 0 then
    raise EPaymosCheckoutUrlError.CreateCode('disallowed_url_component',
      'Path traversal sequences (..) are not allowed in URLs.');
  if Pos('?', Url) > 0 then
    raise EPaymosCheckoutUrlError.CreateCode('disallowed_url_component',
      'Query strings (?) are not allowed in Paymos checkout or base URLs.');
  if Pos('#', Url) > 0 then
    raise EPaymosCheckoutUrlError.CreateCode('disallowed_url_component',
      'URL fragments (#) are not allowed in Paymos checkout or base URLs.');
  if Pos('@', Url) > 0 then
    raise EPaymosCheckoutUrlError.CreateCode('disallowed_authority',
      'Userinfo (@) is not allowed in Paymos checkout or base URLs.');
  if PaymosContainsEmbeddedKeyPrefix(Url) then
    raise EPaymosCheckoutUrlError.CreateCode('embedded_secret_rejected',
      'URL must not contain embedded Paymos credential prefixes.');
end;

function PaymosValidateCheckoutUrl(const Url: string): TPaymosValidatedCheckoutUrl;
var
  RawId: string;
begin
  ValidateStrictAsciiUrlChars(Url);

  { Strictly exact lowercase scheme and allowlisted host + path prefix }
  if StartsWithExact(Url, CHECKOUT_PREFIX) then
  begin
    RawId := Copy(Url, Length(CHECKOUT_PREFIX) + 1, Length(Url) - Length(CHECKOUT_PREFIX));
    if Pos('/', RawId) > 0 then
      raise EPaymosCheckoutUrlError.CreateCode('invalid_path',
        'Hosted Checkout URL must not contain extra path segments or trailing slashes.');
    Result.InvoiceId := PaymosValidateInvoiceId(RawId);
    Result.Host := PAYMOS_CHECKOUT_HOST;
    Result.Path := '/invoice/' + Result.InvoiceId;
    Result.Url := CHECKOUT_PREFIX + Result.InvoiceId;
    Exit;
  end;

  if StartsWithExact(Url, SHORT_CHECKOUT_PREFIX) then
  begin
    RawId := Copy(Url, Length(SHORT_CHECKOUT_PREFIX) + 1, Length(Url) - Length(SHORT_CHECKOUT_PREFIX));
    if Pos('/', RawId) > 0 then
      raise EPaymosCheckoutUrlError.CreateCode('invalid_path',
        'Hosted Checkout URL must not contain extra path segments or trailing slashes.');
    Result.InvoiceId := PaymosValidateInvoiceId(RawId);
    Result.Host := PAYMOS_SHORT_CHECKOUT_HOST;
    Result.Path := '/i/' + Result.InvoiceId;
    Result.Url := SHORT_CHECKOUT_PREFIX + Result.InvoiceId;
    Exit;
  end;

  raise EPaymosCheckoutUrlError.CreateCode('disallowed_host',
    'Hosted Checkout URL must strictly match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.');
end;

function PaymosIsSafeCheckoutUrl(const Url: string): Boolean;
begin
  try
    PaymosValidateCheckoutUrl(Url);
    Result := True;
  except
    on EPaymosCheckoutUrlError do
      Result := False;
  end;
end;

function ParseStrictPort(const PortStr: string; out Port: Integer): Boolean;
var
  I: SizeInt;
  Val: Int64;
begin
  Port := 0;
  Result := False;
  if (Length(PortStr) = 0) or (Length(PortStr) > 5) then
    Exit;
  if PortStr[1] = '0' then
    Exit;
  Val := 0;
  for I := 1 to Length(PortStr) do
  begin
    if not PaymosIsAsciiDigit(Byte(PortStr[I])) then
      Exit;
    Val := Val * 10 + (Ord(PortStr[I]) - Ord('0'));
  end;
  if (Val < 1) or (Val > 65535) then
    Exit;
  Port := Integer(Val);
  Result := True;
end;

function PaymosValidateApiBaseUrl(const Url: string; AllowLoopbackHttp: Boolean): string;
var
  Normalized, Rest, PortStr: string;
  Port: Integer;
begin
  ValidateStrictAsciiUrlChars(Url);

  Normalized := Url;
  if EndsWithExact(Normalized, '/') then
    SetLength(Normalized, Length(Normalized) - 1);

  if Normalized = PAYMOS_API_BASE_URL then
  begin
    Result := PAYMOS_API_BASE_URL;
    Exit;
  end;

  if AllowLoopbackHttp then
  begin
    if StartsWithExact(Normalized, 'http://127.0.0.1:') then
    begin
      Rest := Copy(Normalized, Length('http://127.0.0.1:') + 1, Length(Normalized));
      if (Pos('/', Rest) = 0) and ParseStrictPort(Rest, Port) then
      begin
        Result := 'http://127.0.0.1:' + IntToStr(Port);
        Exit;
      end;
    end
    else if StartsWithExact(Normalized, 'http://localhost:') then
    begin
      Rest := Copy(Normalized, Length('http://localhost:') + 1, Length(Normalized));
      if (Pos('/', Rest) = 0) and ParseStrictPort(Rest, Port) then
      begin
        Result := 'http://localhost:' + IntToStr(Port);
        Exit;
      end;
    end
    else if StartsWithExact(Normalized, 'http://[::1]:') then
    begin
      PortStr := Copy(Normalized, Length('http://[::1]:') + 1, Length(Normalized));
      if (Pos('/', PortStr) = 0) and ParseStrictPort(PortStr, Port) then
      begin
        Result := 'http://[::1]:' + IntToStr(Port);
        Exit;
      end;
    end;
  end;

  raise EPaymosCheckoutUrlError.CreateCode('disallowed_host',
    'Paymos Merchant API host is locked to https://api.paymos.io (Production and Sandbox share this host).');
end;

end.
