{
  SPDX-License-Identifier: MIT
  Copyright (c) 2026 Paymos Labs

  Comprehensive FreePascal conformance, security, redactor O(N), payload,
  and live loopback TFPHTTPClient test runner for PaymosSDK.
}
program paymos_tests;

{$mode objfpc}{$H+}

uses
  {$IFDEF UNIX}cthreads, BaseUnix,{$ENDIF}
  SysUtils, Classes, Sockets, ssockets, sslbase, sslsockets, opensslsockets,
  fpjson, jsonparser, httpdefs, fphttpserver,
  PaymosCrypto, PaymosCatalog, PaymosRedactor, PaymosAuth,
  PaymosWebhook, PaymosPayloads, PaymosClient;

var
  GTotalTests: Integer = 0;
  GPassedTests: Integer = 0;
  GFailedTests: Integer = 0;
  GCurrentTest: string = '';

procedure FailTest(const Msg: string);
begin
  raise Exception.Create('ASSERT FAILED [' + GCurrentTest + ']: ' + Msg);
end;

procedure AssertTrue(Cond: Boolean; const Msg: string);
begin
  if not Cond then
    FailTest(Msg);
end;

procedure AssertFalse(Cond: Boolean; const Msg: string);
begin
  if Cond then
    FailTest(Msg);
end;

procedure AssertEqStr(const Actual, Expected, Msg: string);
begin
  if Actual <> Expected then
    FailTest(Msg + ' (expected="' + Expected + '", actual="' + Actual + '")');
end;

procedure AssertEqInt(Actual, Expected: Int64; const Msg: string);
begin
  if Actual <> Expected then
    FailTest(Msg + ' (expected=' + IntToStr(Expected) + ', actual=' + IntToStr(Actual) + ')');
end;

type
  TTestProc = procedure;

procedure RunTest(const Name: string; Proc: TTestProc);
begin
  Inc(GTotalTests);
  GCurrentTest := Name;
  try
    Proc();
    Inc(GPassedTests);
    WriteLn('[PASS] ', Name);
    Flush(Output);
  except
    on E: Exception do
    begin
      Inc(GFailedTests);
      WriteLn('[FAIL] ', Name, ' -> ', E.ClassName, ': ', E.Message);
      Flush(Output);
    end;
  end;
end;

function LoadFileToRawString(const Path: string): RawByteString;
var
  FS: TFileStream;
begin
  Result := '';
  FS := TFileStream.Create(Path, fmOpenRead or fmShareDenyNone);
  try
    if FS.Size > 0 then
    begin
      SetLength(Result, FS.Size);
      FS.ReadBuffer(Result[1], FS.Size);
    end;
  finally
    FS.Free;
  end;
end;

function ResolveContractPath: string;
begin
  if (ParamCount >= 1) and FileExists(ParamStr(1)) then
    Result := ParamStr(1)
  else if FileExists('tests/fixtures/contract.json') then
    Result := 'tests/fixtures/contract.json'
  else if FileExists('fixtures/contract.json') then
    Result := 'fixtures/contract.json'
  else
    raise Exception.Create('Could not locate contract.json fixture.');
end;

function MakeRepeatedStr(const Piece: string; Count: Integer): string;
var
  I, PLen, Offset: SizeInt;
begin
  PLen := Length(Piece);
  Result := '';
  if (PLen = 0) or (Count <= 0) then
    Exit;
  SetLength(Result, PLen * Count);
  Offset := 1;
  for I := 1 to Count do
  begin
    Move(Piece[1], Result[Offset], PLen);
    Inc(Offset, PLen);
  end;
end;

function MakeBytesFill(Count: SizeInt; B: Byte): TBytes;
begin
  Result := nil;
  SetLength(Result, Count);
  if Count > 0 then
    FillChar(Result[0], Count, B);
end;

{ ============================================================================
  1. Cryptographic & Encoding Primitives
  ============================================================================ }
procedure TestCryptoPrimitives;
var
  LongKey, Msg: TBytes;
  Q: TPaymosQueryParamArray;
begin
  AssertEqStr(PaymosSha256HexStr(''),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'sha256("")');
  AssertEqStr(PaymosSha256HexStr('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'sha256("abc")');
  AssertEqStr(PaymosSha256HexStr('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1', 'sha256(56B)');
  AssertEqStr(PaymosSha256Hex(MakeBytesFill(55, Ord('a'))),
    '9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318', 'sha256(55B)');
  AssertEqStr(PaymosSha256Hex(MakeBytesFill(64, Ord('a'))),
    'ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb', 'sha256(64B)');
  AssertEqStr(PaymosSha256Hex(MakeBytesFill(128, Ord('a'))),
    '6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e', 'sha256(128B)');
  AssertEqStr(PaymosSha256BodyHash(nil), '', 'empty body hash must be empty string');

  { Multibyte UTF-8 SHA-256 ("café" and "€ 🌙") }
  AssertEqStr(PaymosSha256HexStr('caf' + #$C3#$A9),
    '850f7dc43910ff890f8879c0ed26fe697c93a067ad93a7d50f466a7028a9bf4e', 'sha256(café)');
  AssertEqStr(PaymosSha256HexStr(#$E2#$82#$AC + ' ' + #$F0#$9F#$8C#$99),
    'b638b143ce51b0a2ffb9bde82e95033df24b2fff133731fc92683d0c5618b146', 'sha256(€ 🌙)');

  { RFC 4231 Test Case 6 (131-byte key > SHA-256 block size) }
  LongKey := MakeBytesFill(131, $AA);
  Msg := PaymosStringToBytes('Test Using Larger Than Block-Size Key - Hash Key First');
  AssertEqStr(PaymosHmacSha256Hex(LongKey, Msg),
    '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54', 'RFC 4231 TC6');

  AssertEqStr(PaymosBase64Encode(PaymosStringToBytes('')), '', 'base64("")');
  AssertEqStr(PaymosBase64Encode(PaymosStringToBytes('f')), 'Zg==', 'base64("f")');
  AssertEqStr(PaymosBase64Encode(PaymosStringToBytes('fo')), 'Zm8=', 'base64("fo")');
  AssertEqStr(PaymosBase64Encode(PaymosStringToBytes('foo')), 'Zm9v', 'base64("foo")');
  AssertEqStr(PaymosBase64Encode(PaymosStringToBytes('foobar')), 'Zm9vYmFy', 'base64("foobar")');

  AssertTrue(PaymosConstantTimeEqualsStr('abcdef', 'abcdef'), 'ct eq match');
  AssertFalse(PaymosConstantTimeEqualsStr('abcdef', 'abcdeg'), 'ct eq mismatch');
  AssertFalse(PaymosConstantTimeEqualsStr('abcdef', 'abcde'), 'ct eq len mismatch');

  AssertEqStr(PaymosRfc3986Encode('prj/a'), 'prj%2Fa', 'rfc3986 slash');
  AssertEqStr(PaymosRfc3986Encode('AZaz09-._~'), 'AZaz09-._~', 'rfc3986 unreserved');
  AssertEqStr(PaymosRfc3986Encode('a b+c'), 'a%20b%2Bc', 'rfc3986 space/plus');

  { RFC 3986 encode BEFORE sort: "a%20" < "a%2F" < "a-" }
  Q := nil;
  SetLength(Q, 3);
  Q[0].Key := 'k'; Q[0].Value := 'a-';
  Q[1].Key := 'k'; Q[1].Value := 'a/';
  Q[2].Key := 'k'; Q[2].Value := 'a ';
  AssertEqStr(PaymosBuildCanonicalQuery(Q), '?k=a%20&k=a%2F&k=a-', 'encode before sort');

  SetLength(Q, 2);
  Q[0].Key := 'note'; Q[0].Value := #$E2#$82#$AC + ' ' + #$F0#$9F#$8C#$99;
  Q[1].Key := 'city'; Q[1].Value := 'caf' + #$C3#$A9;
  AssertEqStr(PaymosBuildCanonicalQuery(Q), '?city=caf%C3%A9&note=%E2%82%AC%20%F0%9F%8C%99', 'utf8 query');
end;

{ ============================================================================
  2. Canonical Catalog Truths
  ============================================================================ }
procedure TestCanonicalCatalog;
var
  Stable, Gold, DepNets, ChanNets, WdrNets, DepOnly: TPaymosStringArray;
  Fiats: TPaymosFiatCurrencyArray;
  Statuses: TPaymosInvoiceStatusArray;
  Events: TPaymosWebhookEventTypeArray;
  ParsedSt: TPaymosInvoiceStatus;
  ParsedEv: TPaymosWebhookEventType;
  I, ZeroDp, TwoDp, ThreeDp, FinalCount, InvN, WdrN, PcN: Integer;
  Wire: string;
begin
  AssertEqStr(PAYMOS_API_BASE_URL, 'https://api.paymos.io', 'single api host');
  AssertEqStr(PAYMOS_STANDARD_PROCESSING_FEE, '1.0%', 'standard fee');
  AssertEqStr(PAYMOS_HIGH_VOLUME_FEE_FLOOR, '0.3% on request', 'high volume fee');

  Stable := PaymosStablecoins;
  Gold := PaymosGoldBackedAssets;
  AssertEqInt(Length(Stable), 4, '4 stablecoins');
  AssertEqInt(Length(Gold), 1, '1 gold-backed asset');
  AssertEqInt(Length(PaymosCryptoAssets), 5, '5 total crypto assets');

  for I := 0 to High(Stable) do
  begin
    AssertTrue(PaymosIsStablecoin(Stable[I]), 'is stablecoin ' + Stable[I]);
    AssertFalse(PaymosIsGoldBackedAsset(Stable[I]), 'not gold ' + Stable[I]);
    AssertEqInt(PaymosAssetDecimals(Stable[I]), 2, 'stablecoin 2dp');
  end;
  Wire := 'XAUT';
  AssertFalse(PaymosIsStablecoin(Wire), 'gold asset excluded from USD-pegged set');
  AssertTrue(PaymosIsGoldBackedAsset(Wire), 'XAUT is gold-backed');
  AssertEqInt(PaymosAssetDecimals(Wire), 6, 'XAUT 6dp');

  DepNets := PaymosDepositNetworks;
  ChanNets := PaymosPaymentChannelNetworks;
  WdrNets := PaymosWithdrawalNetworks;
  DepOnly := PaymosDepositOnlyNetworks;
  AssertEqInt(Length(DepNets), 13, '13 deposit networks');
  AssertEqInt(Length(ChanNets), 11, '11 payment channel networks');
  AssertEqInt(Length(WdrNets), 11, '11 withdrawal networks');
  AssertEqInt(Length(DepOnly), 2, '2 deposit-only networks');
  AssertEqInt(Length(PaymosNetworks), 13, '13 network metadata entries');

  for I := 0 to High(DepOnly) do
  begin
    AssertTrue(PaymosIsDepositNetwork(DepOnly[I]), 'dep-only is deposit net');
    AssertTrue(PaymosIsDepositOnlyNetwork(DepOnly[I]), 'is deposit-only');
    AssertFalse(PaymosIsPaymentChannelNetwork(DepOnly[I]), 'dep-only not payment channel');
    AssertFalse(PaymosIsWithdrawalNetwork(DepOnly[I]), 'dep-only not withdrawal');
  end;
  for I := 0 to High(WdrNets) do
  begin
    AssertTrue(PaymosIsWithdrawalNetwork(WdrNets[I]), 'withdrawal net');
    AssertTrue(PaymosIsPaymentChannelNetwork(WdrNets[I]), 'channel net');
    AssertFalse(PaymosIsDepositOnlyNetwork(WdrNets[I]), 'not dep-only');
  end;

  Fiats := PaymosFiatCurrencies;
  AssertEqInt(Length(Fiats), 45, '45 ISO 4217 fiats');
  ZeroDp := 0; TwoDp := 0; ThreeDp := 0;
  for I := 0 to High(Fiats) do
  begin
    if Fiats[I].MinorUnits = 0 then Inc(ZeroDp)
    else if Fiats[I].MinorUnits = 2 then Inc(TwoDp)
    else if Fiats[I].MinorUnits = 3 then Inc(ThreeDp)
    else FailTest('unexpected minor units');
  end;
  AssertEqInt(ZeroDp, 4, '4 zero-dp fiats');
  AssertEqInt(ThreeDp, 2, '2 three-dp fiats');
  AssertEqInt(TwoDp, 39, '39 two-dp fiats');
  AssertEqInt(PaymosFiatMinorUnits('JPY'), 0, 'JPY 0dp');
  AssertEqInt(PaymosFiatMinorUnits('KRW'), 0, 'KRW 0dp');
  AssertEqInt(PaymosFiatMinorUnits('VND'), 0, 'VND 0dp');
  AssertEqInt(PaymosFiatMinorUnits('CLP'), 0, 'CLP 0dp');
  AssertEqInt(PaymosFiatMinorUnits('BHD'), 3, 'BHD 3dp');
  AssertEqInt(PaymosFiatMinorUnits('KWD'), 3, 'KWD 3dp');
  AssertEqInt(PaymosFiatMinorUnits('USD'), 2, 'USD 2dp');

  Statuses := PaymosAllInvoiceStatuses;
  AssertEqInt(Length(Statuses), 9, '9 invoice statuses');
  FinalCount := 0;
  for I := 0 to High(Statuses) do
  begin
    if PaymosInvoiceStatusIsFinal(Statuses[I]) then Inc(FinalCount);
    Wire := PaymosInvoiceStatusToWire(Statuses[I]);
    AssertTrue(PaymosTryParseInvoiceStatus(Wire, ParsedSt), 'parse status ' + Wire);
    AssertEqInt(Ord(ParsedSt), Ord(Statuses[I]), 'roundtrip status');
  end;
  AssertEqInt(FinalCount, 5, '5 terminal invoice statuses');

  Events := PaymosAllWebhookEventTypes;
  AssertEqInt(Length(Events), 18, '18 webhook event types');
  InvN := 0; WdrN := 0; PcN := 0;
  for I := 0 to High(Events) do
  begin
    Wire := PaymosWebhookEventToWire(Events[I]);
    if Copy(Wire, 1, 8) = 'invoice.' then Inc(InvN)
    else if Copy(Wire, 1, 11) = 'withdrawal.' then Inc(WdrN)
    else if Copy(Wire, 1, 16) = 'payment_channel.' then Inc(PcN);
    AssertTrue(PaymosTryParseWebhookEvent(Wire, ParsedEv), 'parse event ' + Wire);
    AssertEqInt(Ord(ParsedEv), Ord(Events[I]), 'roundtrip event');
  end;
  AssertEqInt(InvN, 9, '9 invoice webhook events');
  AssertEqInt(WdrN, 6, '6 withdrawal webhook events');
  AssertEqInt(PcN, 3, '3 payment channel webhook events');
end;

{ ============================================================================
  3. All 20/20 Conformance Vectors from tests/fixtures/contract.json
  ============================================================================ }
function ResolveJsonPath(Root: TJSONData; PathArr: TJSONArray): TJSONData;
var
  Cur: TJSONData;
  I: Integer;
begin
  Cur := Root;
  for I := 0 to PathArr.Count - 1 do
  begin
    if (Cur = nil) or (Cur.JSONType <> jtObject) then
    begin
      Result := nil;
      Exit;
    end;
    Cur := TJSONObject(Cur).Find(PathArr.Strings[I]);
  end;
  Result := Cur;
end;

procedure TestContractConformanceVectors;
var
  RawContract: RawByteString;
  Root, Vectors, PostVec, EmptyVec, GetVec, WhVec, TonWh, TonVecs,
  ProbVec, FlatProb, MultiProb, InvVecs, RefVecs, ErrsMap: TJSONObject;
  ParsedRoot, DataRoot, ActualVal, ExpectedVal: TJSONData;
  VecArr, ExpectArr, PathArr: TJSONArray;
  VecObj, ExpObj: TJSONObject;
  Creds: TPaymosCredentials;
  Signed: TPaymosSignedRequest;
  QParams: TPaymosQueryParamArray;
  Verifier: TPaymosWebhookVerifier;
  VerRes: TPaymosVerifiedSignature;
  Event: TPaymosWebhookEvent;
  PFlat, PMulti: TPaymosProblemDetails;
  FirstErr: TPaymosProblemFieldError;
  InvReq: TPaymosCreateInvoiceRequest;
  RefReq: TPaymosCreateRefundRequest;
  I, J, VectorCount: Integer;
  TonSecret, Hdr, RawBody, ExpEventId, ExpEventType, VecName: string;
  TonNow: Int64;
  ExpVersion: Integer;
begin
  RawContract := LoadFileToRawString(ResolveContractPath);
  ParsedRoot := GetJSON(RawContract);
  try
    Root := TJSONObject(ParsedRoot);
    Vectors := Root.Objects['vectors'];
    VectorCount := 0;

    { Vector 1: post_signing }
    PostVec := Vectors.Objects['post_signing'];
    Creds := PaymosNewCredentials(PostVec.Strings['api_key'], PostVec.Strings['api_secret']);
    Signed := PaymosSignRequest(Creds, PostVec.Strings['method'], PostVec.Strings['path'],
      PostVec.Strings['query'], PostVec.Strings['body'], StrToInt64(PostVec.Strings['timestamp']));
    AssertEqStr(Signed.BodyHash, PostVec.Strings['body_sha256'], 'post_signing body_sha256');
    AssertEqStr(Signed.Signature, 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', 'post_signing pinned sig');
    AssertEqStr(Signed.Signature, PostVec.Strings['signature'], 'post_signing fixture sig');
    AssertEqStr(Signed.Authorization, PostVec.Strings['authorization'], 'post_signing auth');
    Inc(VectorCount);

    { Vector 2: post_empty_body_signing }
    EmptyVec := Vectors.Objects['post_empty_body_signing'];
    Creds := PaymosNewCredentials(EmptyVec.Strings['api_key'], EmptyVec.Strings['api_secret']);
    Signed := PaymosSignRequest(Creds, EmptyVec.Strings['method'], EmptyVec.Strings['path'],
      EmptyVec.Strings['query'], EmptyVec.Strings['body'], StrToInt64(EmptyVec.Strings['timestamp']));
    AssertEqStr(Signed.BodyHash, '', 'post_empty_body_signing empty bodyHash');
    AssertEqStr(Signed.Signature, '3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', 'post_empty_body pinned sig');
    AssertEqStr(Signed.Signature, EmptyVec.Strings['signature'], 'post_empty_body fixture sig');
    AssertEqStr(Signed.Authorization, EmptyVec.Strings['authorization'], 'post_empty_body auth');
    Inc(VectorCount);

    { Vector 3: get_query_signing }
    GetVec := Vectors.Objects['get_query_signing'];
    Creds := PaymosNewCredentials(GetVec.Strings['api_key'], GetVec.Strings['api_secret']);
    QParams := nil;
    SetLength(QParams, 4);
    QParams[0].Key := 'status';     QParams[0].Value := 'paid_over';
    QParams[1].Key := 'project_id'; QParams[1].Value := 'prj/a';
    QParams[2].Key := 'limit';      QParams[2].Value := '50';
    QParams[3].Key := 'status';     QParams[3].Value := 'paid';
    AssertEqStr(PaymosBuildCanonicalQuery(QParams), GetVec.Strings['query'], 'canonical query match');
    Signed := PaymosSignRequest(Creds, GetVec.Strings['method'], GetVec.Strings['path'],
      PaymosBuildCanonicalQuery(QParams), GetVec.Strings['body'], StrToInt64(GetVec.Strings['timestamp']));
    AssertEqStr(Signed.Signature, 'O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', 'get_query pinned sig');
    AssertEqStr(Signed.Signature, GetVec.Strings['signature'], 'get_query fixture sig');
    Inc(VectorCount);

    { Vector 4: webhook multi-v1 }
    WhVec := Vectors.Objects['webhook'];
    AssertEqStr(WhVec.Strings['signature'],
      '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', 'webhook pinned sig');
    Verifier := PaymosWebhookWithToleranceSeconds(
      PaymosNewWebhookVerifier(WhVec.Strings['secret']), WhVec.Int64s['tolerance_seconds']);
    VerRes := PaymosVerifyWebhookAt(Verifier, WhVec.Strings['header'],
      PaymosStringToBytes(WhVec.Strings['raw_body']), WhVec.Int64s['now']);
    AssertEqInt(VerRes.Timestamp, WhVec.Int64s['timestamp'], 'webhook timestamp');
    AssertEqInt(VerRes.MatchedSignatureIndex, 1, 'webhook matched 2nd v1');
    AssertEqInt(VerRes.SignatureCount, 2, 'webhook signature count');
    AssertFalse(VerRes.MatchedPreviousSecret, 'webhook matched primary');
    Event := PaymosParseWebhookEventStrict(Verifier, WhVec.Strings['header'],
      PaymosStringToBytes(WhVec.Strings['raw_body']), WhVec.Int64s['now']);
    AssertEqStr(Event.EventId, 'evt_123', 'webhook event_id');
    AssertEqStr(Event.EventType, 'invoice.paid', 'webhook event_type');
    AssertTrue(Event.HasKnownEventType and (Event.KnownEventType = pweInvoicePaid), 'known event');
    Inc(VectorCount);

    { Vectors 5..20: all 16 ton_webhooks vectors }
    TonWh := Vectors.Objects['ton_webhooks'];
    TonSecret := TonWh.Strings['secret'];
    TonNow := TonWh.Int64s['now'];
    TonVecs := TonWh;
    VecArr := TonVecs.Arrays['vectors'];
    AssertEqInt(VecArr.Count, 16, '16 TON webhook vectors in contract.json');
    Verifier := PaymosNewWebhookVerifier(TonSecret);

    for I := 0 to VecArr.Count - 1 do
    begin
      VecObj := VecArr.Objects[I];
      VecName := VecObj.Strings['name'];
      Hdr := VecObj.Strings['header'];
      RawBody := VecObj.Strings['raw_body'];
      ExpEventId := VecObj.Strings['event_id'];
      ExpEventType := VecObj.Strings['event_type'];
      ExpVersion := VecObj.Integers['version'];

      Event := PaymosParseWebhookEventStrict(Verifier, Hdr, PaymosStringToBytes(RawBody), TonNow);
      AssertEqStr(Event.EventId, ExpEventId, 'ton ' + VecName + ' event_id');
      AssertEqStr(Event.EventType, ExpEventType, 'ton ' + VecName + ' event_type');
      AssertEqInt(Event.Version, ExpVersion, 'ton ' + VecName + ' version');

      DataRoot := GetJSON(Event.DataJson);
      try
        ExpectArr := VecObj.Arrays['expect'];
        for J := 0 to ExpectArr.Count - 1 do
        begin
          ExpObj := ExpectArr.Objects[J];
          PathArr := ExpObj.Arrays['path'];
          ExpectedVal := ExpObj.Find('value');
          ActualVal := ResolveJsonPath(DataRoot, PathArr);
          AssertTrue(ActualVal <> nil, 'ton ' + VecName + ' path exists');
          AssertEqStr(ActualVal.AsJSON, ExpectedVal.AsJSON, 'ton ' + VecName + ' expect[' + IntToStr(J) + ']');
        end;
      finally
        DataRoot.Free;
      end;
      Inc(VectorCount);
    end;

    AssertEqInt(VectorCount, 20, '20/20 cryptographic conformance vectors verified');

    { ProblemDetails flat & multi vectors }
    ProbVec := Vectors.Objects['problem_details'];
    FlatProb := ProbVec.Objects['flat'];
    MultiProb := ProbVec.Objects['multi'];
    PFlat := PaymosParseProblemDetails(FlatProb.AsJSON, 409);
    AssertEqInt(PFlat.Status, 409, 'flat problem status');
    AssertEqStr(PFlat.Title, 'Conflict', 'flat problem title');
    AssertEqStr(PFlat.Detail, 'Conflict.', 'flat problem detail');
    AssertEqStr(PFlat.Code, 'conflict', 'flat problem code');
    AssertEqStr(PFlat.Field, 'client_request_id', 'flat problem field');
    AssertEqStr(PaymosProblemCategory(PFlat), 'conflict', 'flat problem category');

    PMulti := PaymosParseProblemDetails(MultiProb.AsJSON, 400);
    AssertEqInt(PMulti.Status, 400, 'multi problem status');
    AssertEqStr(PMulti.Code, 'validation_failed', 'multi problem code');
    AssertTrue(PaymosProblemFirstFieldError(PMulti, FirstErr), 'multi has first field error');
    AssertEqStr(FirstErr.Code, 'field_required', 'multi field error code');
    AssertEqStr(FirstErr.Field, 'address', 'multi field error field');
    AssertEqStr(FirstErr.Message, 'Required.', 'multi field error message');

    { Invoice wire vectors (single, multi, legacy, null products) }
    InvVecs := Vectors.Objects['invoices'];
    InvReq := PaymosNewCreateInvoiceRequest('prj_1', '47.00', 'USD', 'order-product-single');
    InvReq.ProductsMode := ppmItems;
    SetLength(InvReq.Products, 1);
    InvReq.Products[0] := PaymosNewInvoiceProductItem('Studio Pro', 2, '24.50', 'One-month access');
    AssertEqStr(PaymosCreateInvoiceToJson(InvReq),
      '{"project_id":"prj_1","amount":"47.00","currency":"USD","external_order_id":"order-product-single",' +
      '"products":[{"title":"Studio Pro","description":"One-month access","quantity":2,"unit_amount":"24.50"}]}',
      'create_single_product json');
    AssertTrue(PaymosIsSafeCheckoutUrl(InvVecs.Objects['create_single_product'].Objects['response'].Strings['payment_url']),
      'single product response payment_url safe');

    InvReq := PaymosNewCreateInvoiceRequest('prj_1', '59.00', 'USD', 'order-product-multi');
    InvReq.ProductsMode := ppmItems;
    SetLength(InvReq.Products, 2);
    InvReq.Products[0] := PaymosNewInvoiceProductItem('Studio Pro', 2, '24.50', 'One-month access');
    InvReq.Products[1] := PaymosNewInvoiceProductItem('Priority Support', 1, '12.00');
    AssertEqStr(PaymosCreateInvoiceToJson(InvReq),
      '{"project_id":"prj_1","amount":"59.00","currency":"USD","external_order_id":"order-product-multi",' +
      '"products":[{"title":"Studio Pro","description":"One-month access","quantity":2,"unit_amount":"24.50"},' +
      '{"title":"Priority Support","quantity":1,"unit_amount":"12.00"}]}',
      'create_multi_product json');

    InvReq := PaymosNewCreateInvoiceRequest('prj_1', '30.00', 'USD', 'order-legacy-1');
    AssertEqStr(PaymosCreateInvoiceToJson(InvReq),
      '{"project_id":"prj_1","amount":"30.00","currency":"USD","external_order_id":"order-legacy-1"}',
      'legacy_without_products json');

    InvReq := PaymosNewCreateInvoiceRequest('prj_1', '30.00', 'USD', 'order-null-products-1');
    InvReq.ProductsMode := ppmNull;
    AssertEqStr(PaymosCreateInvoiceToJson(InvReq),
      '{"project_id":"prj_1","amount":"30.00","currency":"USD","external_order_id":"order-null-products-1","products":null}',
      'null_products json');

    { Refund wire vectors }
    RefVecs := Vectors.Objects['refunds'];
    RefReq := PaymosNewCreateRefundRequest('inv_74BPZFhr9qy9Uz2fbRkdJX', prmFull, 'refund-order-1');
    AssertEqStr(PaymosCreateRefundToJson(RefReq),
      '{"invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","mode":"full","external_order_id":"refund-order-1"}',
      'refund create full');
    RefReq := PaymosNewCreateRefundRequest('inv_74BPZFhr9qy9Uz2fbRkdJX', prmOverpayment, 'refund-order-2');
    AssertEqStr(PaymosCreateRefundToJson(RefReq),
      '{"invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","mode":"overpayment","external_order_id":"refund-order-2"}',
      'refund create overpayment');
    AssertEqStr(PaymosSimulateRefundToJson(RefVecs.Objects['simulate'].Objects['body'].Strings['status']),
      '{"status":"completed"}', 'refund simulate');

    { Error status categories from contract.json }
    ErrsMap := Root.Objects['errors'];
    for I := 0 to ErrsMap.Count - 1 do
      AssertEqStr(PaymosErrorCategoryForStatus(StrToInt(ErrsMap.Names[I])),
        ErrsMap.Items[I].AsString, 'status category ' + ErrsMap.Names[I]);
  finally
    ParsedRoot.Free;
  end;
end;

{ ============================================================================
  4. Auth, Credential Pairing, Route-vs-Role/Env, & /v1/time
  ============================================================================ }
function AuthSignFailsWithCode(const Creds: TPaymosCredentials;
  const Method, Path, Query, Body: string; Ts: Int64; const ExpectedCode: string): Boolean;
begin
  Result := False;
  try
    PaymosSignRequest(Creds, Method, Path, Query, Body, Ts);
  except
    on E: EPaymosAuthError do
      Result := (ExpectedCode = '') or (E.ErrorCode = ExpectedCode);
  end;
end;

procedure TestAuthAndRouteGuards;
var
  LiveSec, SafeCred, SafeSigned: string;
  PkLive, PkTest, RkLive, RkTest: TPaymosCredentials;
  Signed: TPaymosSignedRequest;
  IsSandbox: Boolean;
  AuthKind: TPaymosEndpointAuth;
  TimeHdrs: TPaymosHeaderArray;
  I: Integer;
  Raised: Boolean;
  BadPaths: array[0..15] of string;
  BadQueries: array[0..5] of string;
begin
  LiveSec := 'sk_live_' + 'sec';
  PkLive := PaymosNewCredentials('pk_live_abc', LiveSec);
  PkTest := PaymosNewCredentials('pk_test_abc', 'sk_test_sec');
  RkLive := PaymosNewCredentials('rk_live_abc', LiveSec);
  RkTest := PaymosNewCredentials('rk_test_abc', 'sk_test_sec');

  AssertTrue((PkLive.Info.Role = pkrPayment) and (PkLive.Info.Environment = pkeLive), 'pk_live info');
  AssertTrue((RkTest.Info.Role = pkrPayout) and (RkTest.Info.Environment = pkeTest), 'rk_test info');

  SafeCred := PaymosCredentialsToSafeString(PkLive);
  AssertFalse(Pos('pk_live_abc', SafeCred) > 0, 'safe cred hides key');
  AssertFalse(Pos(LiveSec, SafeCred) > 0, 'safe cred hides secret');
  AssertTrue(Pos(PAYMOS_REDACTED, SafeCred) > 0, 'safe cred has REDACTED');

  { Environment mismatch & bad key prefixes rejected }
  Raised := False;
  try PaymosNewCredentials('pk_live_abc', 'sk_test_sec'); except on E: EPaymosAuthError do Raised := E.ErrorCode = 'environment_mismatch'; end;
  AssertTrue(Raised, 'pk_live + sk_test rejected');

  Raised := False;
  try PaymosNewCredentials('rk_test_abc', LiveSec); except on E: EPaymosAuthError do Raised := E.ErrorCode = 'environment_mismatch'; end;
  AssertTrue(Raised, 'rk_test + sk_live rejected');

  Raised := False;
  try PaymosNewCredentials('wgt_public_123', LiveSec); except on EPaymosAuthError do Raised := True; end;
  AssertTrue(Raised, 'wgt_ rejected');

  Raised := False;
  try PaymosNewCredentials('pm_' + 'live_123', LiveSec); except on EPaymosAuthError do Raised := True; end;
  AssertTrue(Raised, 'non-canonical prefix rejected');

  Raised := False;
  try PaymosNewCredentials('PK_LIVE_abc', LiveSec); except on EPaymosAuthError do Raised := True; end;
  AssertTrue(Raised, 'uppercase key prefix rejected');

  Raised := False;
  try PaymosNewCredentials('pk_live_a:b', LiveSec); except on EPaymosAuthError do Raised := True; end;
  AssertTrue(Raised, 'colon in apiKey rejected');

  Raised := False;
  try PaymosNewCredentials('pk_live_', LiveSec); except on EPaymosAuthError do Raised := True; end;
  AssertTrue(Raised, 'empty key suffix rejected');

  Raised := False;
  try PaymosNewCredentials('pk_live_abc', 'sk_live_'); except on EPaymosAuthError do Raised := True; end;
  AssertTrue(Raised, 'empty secret suffix rejected');

  { Payout-only routes reject pk_* (raw & percent-encoded) }
  AssertTrue(AuthSignFailsWithCode(PkLive, 'GET', '/v1/balances', '', '', 1700000000, 'invalid_key_role'), 'pk on /v1/balances');
  AssertTrue(AuthSignFailsWithCode(PkLive, 'GET', '/v1/%62alances', '', '', 1700000000, 'invalid_key_role'), 'pk on /v1/%62alances');
  AssertTrue(AuthSignFailsWithCode(PkLive, 'GET', '/v1/withdrawals', '', '', 1700000000, 'invalid_key_role'), 'pk on /v1/withdrawals');
  AssertTrue(AuthSignFailsWithCode(PkTest, 'POST', '/v1/sandbox/withdrawals', '', '{}', 1700000000, 'invalid_key_role'), 'pk on /v1/sandbox/withdrawals');
  AssertTrue(AuthSignFailsWithCode(RkLive, 'POST', '/v1/sandbox/withdrawals/wdr_1/simulate-completion', '', '{}', 1700000000, 'sandbox_requires_test_key'), 'rk_live on sandbox withdrawal');

  Signed := PaymosSignRequest(RkLive, 'GET', '/v1/balances', '', '', 1700000000);
  AssertTrue(Copy(Signed.Authorization, 1, 24) = 'HMAC-SHA256 rk_live_abc:', 'rk_live on /v1/balances succeeds');
  PaymosSignRequest(RkTest, 'POST', '/v1/sandbox/withdrawals/wdr_1/simulate-completion', '', '', 1700000000);

  { Payment-only routes reject rk_* }
  AssertTrue(AuthSignFailsWithCode(RkLive, 'GET', '/v1/invoices', '', '', 1700000000, 'invalid_key_role'), 'rk on /v1/invoices');
  AssertTrue(AuthSignFailsWithCode(RkLive, 'GET', '/v1/%69nvoices', '', '', 1700000000, 'invalid_key_role'), 'rk on /v1/%69nvoices');
  AssertTrue(AuthSignFailsWithCode(RkLive, 'GET', '/v1/payment-channels', '', '', 1700000000, 'invalid_key_role'), 'rk on /v1/payment-channels');
  AssertTrue(AuthSignFailsWithCode(RkLive, 'GET', '/v1/payment-channel-deposits', '', '', 1700000000, 'invalid_key_role'), 'rk on /v1/payment-channel-deposits');
  AssertTrue(AuthSignFailsWithCode(RkLive, 'GET', '/v1/refunds', '', '', 1700000000, 'invalid_key_role'), 'rk on /v1/refunds');

  { Sandbox requires *_test_* (raw & percent-encoded) }
  AssertTrue(AuthSignFailsWithCode(PkLive, 'POST', '/v1/sandbox/invoices/inv_1/simulate-payment', '', '{}', 1700000000, 'sandbox_requires_test_key'), 'pk_live on sandbox');
  AssertTrue(AuthSignFailsWithCode(PkLive, 'POST', '/v1/%73andbox/invoices/inv_1/simulate-payment', '', '{}', 1700000000, 'sandbox_requires_test_key'), 'pk_live on %73andbox');
  PaymosSignRequest(PkTest, 'POST', '/v1/sandbox/invoices/inv_1/simulate-payment', '', '{}', 1700000000);

  { /v1/time refused regardless of method, casing, or encoding }
  AssertTrue(AuthSignFailsWithCode(PkTest, 'GET', '/v1/time', '', '', 1700000000, 'unsigned_endpoint'), 'GET /v1/time');
  AssertTrue(AuthSignFailsWithCode(PkTest, 'POST', '/v1/time', '', '', 1700000000, 'unsigned_endpoint'), 'POST /v1/time');
  AssertTrue(AuthSignFailsWithCode(PkTest, 'GET', '/V1/TIME', '', '', 1700000000, 'unsigned_endpoint'), 'GET /V1/TIME');
  AssertTrue(AuthSignFailsWithCode(PkTest, 'GET', '/v1/%74ime', '', '', 1700000000, 'unsigned_endpoint'), 'GET /v1/%74ime');

  { Multi-pass endpoint classifier & L2 disallowed path rejection }
  AuthKind := PaymosEndpointAuthForPath('GET', '/v1/%2574ime', IsSandbox);
  AssertTrue((AuthKind = peaUnsigned) and (not IsSandbox), 'double-encoded /v1/time');
  AuthKind := PaymosEndpointAuthForPath('POST', '/v1/%2573andbox/%2577ithdrawals/wdr_1', IsSandbox);
  AssertTrue((AuthKind = peaPayout) and IsSandbox, 'double-encoded sandbox withdrawals');

  for I := 0 to 6 do
  begin
    Raised := False;
    try
      case I of
        0: PaymosEndpointAuthForPath('GET', '/v1/time;foo', IsSandbox);
        1: PaymosEndpointAuthForPath('GET', '/v1/balances;x=1', IsSandbox);
        2: PaymosEndpointAuthForPath('GET', '/v1/balances%3Bx=1', IsSandbox);
        3: PaymosEndpointAuthForPath('GET', '/v1/invoices/../balances', IsSandbox);
        4: PaymosEndpointAuthForPath('GET', '/v1//balances', IsSandbox);
        5: PaymosEndpointAuthForPath('GET', '/v1\balances', IsSandbox);
        6: PaymosEndpointAuthForPath('GET', '/v1/%2525252525252574ime', IsSandbox);
      end;
    except
      on E: EPaymosAuthError do Raised := E.ErrorCode = 'invalid_path';
    end;
    AssertTrue(Raised, 'L2 PaymosEndpointAuthForPath rejected invalid path case ' + IntToStr(I));
  end;

  BadPaths[0] := '/v1/invoices/../balances';
  BadPaths[1] := '/v1/./invoices';
  BadPaths[2] := '/v1//invoices';
  BadPaths[3] := '/v1/invoices/%2e%2e/balances';
  BadPaths[4] := '/v1/invoices%2f1';
  BadPaths[5] := '/v1/balances/';
  BadPaths[6] := '/v2/invoices';
  BadPaths[7] := '/v1/time;foo';
  BadPaths[8] := '/v1/balances;x=1';
  BadPaths[9] := '/v1/balances%3Bx=1';
  BadPaths[10] := '/v1/time%3Bfoo';
  BadPaths[11] := '/' + 'api/v1/invoices';
  BadPaths[12] := '/v1';
  BadPaths[13] := '/v1/';
  BadPaths[14] := '/v1/invoices/' + 'sk_live_' + 'abc';
  BadPaths[15] := '/v1/%25252525252574ime';
  for I := 0 to High(BadPaths) do
    AssertTrue(AuthSignFailsWithCode(PkTest, 'GET', BadPaths[I], '', '', 1700000000, 'invalid_path'),
      'bad path rejected: ' + BadPaths[I]);

  { Timestamp bounds }
  AssertTrue(AuthSignFailsWithCode(PkTest, 'GET', '/v1/invoices', '', '', 0, 'invalid_timestamp'), 'ts=0');
  AssertTrue(AuthSignFailsWithCode(PkTest, 'GET', '/v1/invoices', '', '', PAYMOS_MAX_REQUEST_TIMESTAMP_SECONDS + 1, 'invalid_timestamp'), 'ts>max');
  PaymosSignRequest(PkTest, 'GET', '/v1/invoices', '', '', PAYMOS_MAX_REQUEST_TIMESTAMP_SECONDS);

  { Query embedded secret prefixes & >6 depth }
  BadQueries[0] := '?k=' + 'sk_live_' + 'abc';
  BadQueries[1] := '?k=sk%5Flive%5Fabc';
  BadQueries[2] := '?k=sk%255Flive%255Fabc';
  BadQueries[3] := '?k=wgt_pub123';
  BadQueries[4] := '?a=1%0Ab=2';
  BadQueries[5] := '?k=sk%252525252525255Flive_deep';
  for I := 0 to High(BadQueries) do
  begin
    Raised := False;
    try PaymosNormalizeRawQuery(BadQueries[I]); except on E: EPaymosAuthError do Raised := E.ErrorCode = 'invalid_query'; end;
    AssertTrue(Raised, 'bad query rejected: ' + BadQueries[I]);
  end;

  Signed := PaymosSignRequest(PkTest, 'GET', '/v1/invoices', '?note=Bearer+eyJhbGciOiJIUzI1NiJ9', '', 1700000000);
  SafeSigned := PaymosSignedRequestToSafeString(Signed);
  AssertFalse(Pos(Signed.Signature, SafeSigned) > 0, 'safe signed hides sig');
  AssertFalse(Pos('eyJhbGciOiJIUzI1NiJ9', SafeSigned) > 0, 'safe signed redacts query');
  AssertTrue(Pos(PAYMOS_REDACTED, SafeSigned) > 0, 'safe signed has REDACTED');

  { Unsigned /v1/time headers & server_time bounds }
  TimeHdrs := PaymosUnsignedTimeHeaders;
  for I := 0 to High(TimeHdrs) do
  begin
    AssertFalse(PaymosAsciiLower(TimeHdrs[I].Name) = 'authorization', 'no auth on /v1/time');
    AssertFalse(PaymosAsciiLower(TimeHdrs[I].Name) = 'x-request-timestamp', 'no ts on /v1/time');
  end;
  AssertEqInt(PaymosParseServerTime('{"server_time":1700000000}'), 1700000000, 'server_time valid');
  AssertEqInt(PaymosParseServerTime('{"server_time":1}'), PAYMOS_MIN_SERVER_TIME_SECONDS, 'server_time min');
  AssertEqInt(PaymosParseServerTime('{"server_time":4102444800}'), PAYMOS_MAX_SERVER_TIME_SECONDS, 'server_time max');

  for I := 0 to 6 do
  begin
    Raised := False;
    try
      case I of
        0: PaymosParseServerTime('{"server_time":0}');
        1: PaymosParseServerTime('{"server_time":-5}');
        2: PaymosParseServerTime('{"server_time":4102444801}');
        3: PaymosParseServerTime('{"server_time":"1700000000"}');
        4: PaymosParseServerTime('{"server_time":1700000000.5}');
        5: PaymosParseServerTime('{"server_time":9223372036854775808}');
        6: PaymosParseServerTime('{"server_time":-9223372036854775809}');
      end;
    except
      on EPaymosAuthError do Raised := True;
    end;
    AssertTrue(Raised, 'invalid server_time rejected case ' + IntToStr(I));
  end;
end;

{ ============================================================================
  5. Hosted Checkout URL & API Base URL Allowlist
  ============================================================================ }
procedure TestCheckoutAndBaseUrlAllowlist;
var
  V: TPaymosValidatedCheckoutUrl;
  BadUrls: array[0..28] of string;
  I: Integer;
  Raised: Boolean;
begin
  AssertEqStr(PaymosBuildCheckoutUrl('inv_74BPZFhr9qy9Uz2fbRkdJX'),
    'https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX', 'build checkout url');
  AssertEqStr(PaymosBuildShortCheckoutUrl('inv_prod_1'),
    'https://pay.paymos.io/i/inv_prod_1', 'build short checkout url');

  { ID length bounds: 1..128 accepted }
  V := PaymosValidateCheckoutUrl('https://checkout.paymos.io/invoice/a');
  AssertEqStr(V.InvoiceId, 'a', '1-char invoice id accepted');
  V := PaymosValidateCheckoutUrl('https://pay.paymos.io/i/' + MakeRepeatedStr('x', 128));
  AssertEqInt(Length(V.InvoiceId), 128, '128-char invoice id accepted');

  BadUrls[0] := '';
  BadUrls[1] := 'http://checkout.paymos.io/invoice/inv_1234';
  BadUrls[2] := 'HTTPS://checkout.paymos.io/invoice/inv_1234';
  BadUrls[3] := 'https://CHECKOUT.PAYMOS.IO/invoice/inv_1234';
  BadUrls[4] := 'https://PAY.PAYMOS.IO/i/inv_1234';
  BadUrls[5] := 'javascript:alert(1)';
  BadUrls[6] := 'https://checkout.paymos.io/invoice/inv_1234?redirect=https://evil.example';
  BadUrls[7] := 'https://checkout.paymos.io/invoice/inv_1234#frag';
  BadUrls[8] := 'https://checkout.paymos.io/invoice/inv_1234%2fextra';
  BadUrls[9] := 'https://checkout.paymos.io/invoice/inv_12..34';
  BadUrls[10] := 'https://checkout.paymos.io/../invoice/inv_1234';
  BadUrls[11] := 'https://checkout.paymos.io:443/invoice/inv_1234';
  BadUrls[12] := 'https://pay.paymos.io:443/i/inv_1234';
  BadUrls[13] := 'https://checkout.paymos.io./invoice/inv_1234';
  BadUrls[14] := 'https://pay.paymos.io./i/inv_1234';
  BadUrls[15] := 'https://user:pass@checkout.paymos.io/invoice/inv_1234';
  BadUrls[16] := 'https://checkout.paymos.io@evil.example/invoice/inv_1234';
  BadUrls[17] := 'https://evil.paymos.io/invoice/inv_1234';
  BadUrls[18] := 'https://checkout.paymos.io/i/inv_1234';
  BadUrls[19] := 'https://pay.paymos.io/invoice/inv_1234';
  BadUrls[20] := 'https://checkout.paymos.io/invoice/inv_1234/';
  BadUrls[21] := 'https://checkout.paymos.io/invoice/';
  BadUrls[22] := 'https://checkout.paymos.io/invoice/' + MakeRepeatedStr('a', 129);
  BadUrls[23] := 'https://checkout.paymos.io/invoice/wgt_public123';
  BadUrls[24] := 'https://checkout.paymos.io/invoice/' + 'sk_live_' + 'sec1';
  BadUrls[25] := 'https://checkout.paymos.io/invoice/pk_custom1';
  BadUrls[26] := 'https://checkout.paymos.io/invoice/inv_1234' + #10;
  BadUrls[27] := 'https://checkout.paymos.io\invoice\inv_1234';
  BadUrls[28] := 'https://checkout.paymos.io/invoice/inv_' + #$C3#$A9;
  for I := 0 to High(BadUrls) do
    AssertFalse(PaymosIsSafeCheckoutUrl(BadUrls[I]), 'bad checkout URL rejected idx=' + IntToStr(I));

  { API Base URL allowlist + explicit loopback opt-in }
  AssertEqStr(PaymosValidateApiBaseUrl('https://api.paymos.io'), PAYMOS_API_BASE_URL, 'canonical base url');
  AssertEqStr(PaymosValidateApiBaseUrl('https://api.paymos.io/'), PAYMOS_API_BASE_URL, 'trailing slash trimmed');

  { Loopback rejected by default }
  Raised := False;
  try PaymosValidateApiBaseUrl('http://127.0.0.1:8080'); except on EPaymosCheckoutUrlError do Raised := True; end;
  AssertTrue(Raised, 'loopback rejected by default');

  { Loopback accepted ONLY when explicitly opted in }
  AssertEqStr(PaymosValidateApiBaseUrl('http://127.0.0.1:8080', True), 'http://127.0.0.1:8080', 'loopback 127.0.0.1');
  AssertEqStr(PaymosValidateApiBaseUrl('http://localhost:9000/', True), 'http://localhost:9000', 'loopback localhost');
  AssertEqStr(PaymosValidateApiBaseUrl('http://[::1]:8443', True), 'http://[::1]:8443', 'loopback ::1');

  { Fake sandbox host, non-loopback http, ports, trailing dot, path suffix all rejected even with AllowLoopbackHttp=True }
  for I := 0 to 5 do
  begin
    Raised := False;
    try
      case I of
        0: PaymosValidateApiBaseUrl('https://sand' + 'box.paymos.io', True);
        1: PaymosValidateApiBaseUrl('https://api.paymos.io:443', True);
        2: PaymosValidateApiBaseUrl('https://api.paymos.io.', True);
        3: PaymosValidateApiBaseUrl('https://api.paymos.io/v1', True);
        4: PaymosValidateApiBaseUrl('http://127.0.0.1:8080/v1', True);
        5: PaymosValidateApiBaseUrl('http://192.168.1.10:8080', True);
      end;
    except
      on EPaymosCheckoutUrlError do Raised := True;
    end;
    AssertTrue(Raised, 'invalid base url rejected case ' + IntToStr(I));
  end;
end;

{ ============================================================================
  6. Webhook Rotation, Replay Window, RFC 9110 Header Checks
  ============================================================================ }
procedure TestWebhookSecurity;
var
  Primary, Previous, PrevHdr, DualHdr, SafeDesc, ForbiddenAlias: string;
  Body, CtrlBody, OvBody: TBytes;
  Verifier: TPaymosWebhookVerifier;
  Res: TPaymosVerifiedSignature;
  Hdrs: TPaymosHeaderArray;
  Ev: TPaymosWebhookEvent;
  Raised: Boolean;
  I: Integer;
begin
  Primary := 'whsec_primary_key_v2';
  Previous := 'whsec_rotated_key_v1';
  Body := PaymosStringToBytes(
    '{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot"}}');

  Verifier := PaymosWebhookWithToleranceSeconds(
    PaymosWebhookWithPreviousSecret(PaymosNewWebhookVerifier(Primary), Previous), 300);

  SafeDesc := PaymosWebhookVerifierToSafeString(Verifier);
  AssertFalse(Pos(Primary, SafeDesc) > 0, 'safe verifier hides primary');
  AssertFalse(Pos(Previous, SafeDesc) > 0, 'safe verifier hides previous');
  AssertTrue(Pos(PAYMOS_REDACTED, SafeDesc) > 0, 'safe verifier shows REDACTED');

  { Rotated previous secret verified }
  PrevHdr := PaymosBuildWebhookSignatureHeader(Previous, 1700000000, Body);
  Res := PaymosVerifyWebhookAt(Verifier, PrevHdr, Body, 1700000120);
  AssertTrue(Res.MatchedPreviousSecret, 'matched previous secret');
  AssertEqInt(Res.SkewSeconds, 120, 'skew 120s');

  { Dual-v1 header matches primary }
  DualHdr := PaymosBuildWebhookSignatureHeader(Primary, 1700000000, Body, Previous);
  Res := PaymosVerifyWebhookAt(Verifier, DualHdr, Body, 1700000000);
  AssertFalse(Res.MatchedPreviousSecret, 'matched primary');
  AssertEqInt(Res.SignatureCount, 2, '2 signatures');

  { Replay tolerance bounds 0..86400 }
  PaymosWebhookWithToleranceSeconds(PaymosNewWebhookVerifier(Primary), 0);
  PaymosWebhookWithToleranceSeconds(PaymosNewWebhookVerifier(Primary), PAYMOS_MAX_TOLERANCE_SECONDS);
  Raised := False;
  try PaymosWebhookWithToleranceSeconds(PaymosNewWebhookVerifier(Primary), PAYMOS_MAX_TOLERANCE_SECONDS + 1);
  except on EPaymosWebhookError do Raised := True; end;
  AssertTrue(Raised, 'tolerance > 86400 rejected');

  Raised := False;
  try PaymosVerifyWebhookAt(Verifier, PrevHdr, Body, 1700000301);
  except on E: EPaymosWebhookError do Raised := E.ErrorCode = 'timestamp_outside_tolerance'; end;
  AssertTrue(Raised, 'timestamp outside tolerance rejected');

  { Malformed headers }
  for I := 0 to 4 do
  begin
    Raised := False;
    try
      case I of
        0: PaymosParseSignatureHeader('t=0,v1=' + MakeRepeatedStr('a', 64));
        1: PaymosParseSignatureHeader('t=-1,v1=' + MakeRepeatedStr('a', 64));
        2: PaymosParseSignatureHeader('t=1700000000,v1=' + MakeRepeatedStr('A', 64));
        3: PaymosParseSignatureHeader('t=1700000000,t=1700000000,v1=' + MakeRepeatedStr('a', 64));
        4: PaymosParseSignatureHeader('t=01700000000,v1=' + MakeRepeatedStr('a', 64));
      end;
    except
      on EPaymosWebhookError do Raised := True;
    end;
    AssertTrue(Raised, 'malformed signature header rejected case ' + IntToStr(I));
  end;

  { RFC 9110 header validation, forbidden aliases, duplicate headers }
  AssertTrue(PaymosIsValidRfc9110HeaderName('X-Webhook-Signature'), 'valid rfc9110');
  AssertFalse(PaymosIsValidRfc9110HeaderName(''), 'empty header name invalid');
  AssertFalse(PaymosIsValidRfc9110HeaderName('X-Webhook Signature'), 'space in header name invalid');
  AssertFalse(PaymosIsValidRfc9110HeaderName('X-Bad' + #13#10 + 'Header'), 'crlf in header name invalid');

  ForbiddenAlias := 'X-' + 'Paymos' + '-Signature';
  Hdrs := nil;
  SetLength(Hdrs, 1);
  Hdrs[0].Name := ForbiddenAlias; Hdrs[0].Value := PrevHdr;
  Raised := False;
  try PaymosExtractWebhookSignatureHeader(Hdrs);
  except on E: EPaymosWebhookError do Raised := E.ErrorCode = 'forbidden_header_alias'; end;
  AssertTrue(Raised, 'forbidden alias rejected');

  SetLength(Hdrs, 2);
  Hdrs[0].Name := 'X-Webhook-Signature'; Hdrs[0].Value := PrevHdr;
  Hdrs[1].Name := 'x-webhook-signature'; Hdrs[1].Value := DualHdr;
  Raised := False;
  try PaymosExtractWebhookSignatureHeader(Hdrs);
  except on EPaymosWebhookError do Raised := True; end;
  AssertTrue(Raised, 'duplicate X-Webhook-Signature rejected');

  SetLength(Hdrs, 1);
  Hdrs[0].Name := 'x-webhook-signature'; Hdrs[0].Value := PrevHdr;
  Ev := PaymosParseWebhookHeadersStrict(Verifier, Hdrs, Body, 1700000000);
  AssertEqStr(Ev.EventId, 'evt_rot', 'lowercase header accepted');

  { Control chars in event_id & Int64 overflow in occurred_at rejected }
  CtrlBody := PaymosStringToBytes(
    '{"event_id":"evt_\u000a123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}');
  Raised := False;
  try
    PaymosParseWebhookEvent(Verifier,
      PaymosBuildWebhookSignatureHeader(Primary, 1700000000, CtrlBody), CtrlBody, 1700000000);
  except on EPaymosWebhookError do Raised := True; end;
  AssertTrue(Raised, 'control char in event_id rejected');

  OvBody := PaymosStringToBytes(
    '{"event_id":"evt_ov","event_type":"invoice.paid","version":1,"occurred_at":9223372036854775808,"data":{}}');
  Raised := False;
  try
    PaymosParseWebhookEvent(Verifier,
      PaymosBuildWebhookSignatureHeader(Primary, 1700000000, OvBody), OvBody, 1700000000);
  except on EPaymosWebhookError do Raised := True; end;
  AssertTrue(Raised, 'Int64 overflow in occurred_at rejected');
end;

{ ============================================================================
  7. Payload Builders (Invoices, Cancel, Channels, Refunds, Full-Decimal Withdrawals)
  ============================================================================ }
procedure TestPayloadBuilders;
var
  InvReq: TPaymosCreateInvoiceRequest;
  WdrReq: TPaymosCreateWithdrawalRequest;
  Json: string;
  Raised: Boolean;
begin
  { Fiat + network rejected }
  InvReq := PaymosNewCreateInvoiceRequest('prj_1', '10.00', 'USD', 'ord-1');
  InvReq.Network := 'TRC20';
  InvReq.HasNetwork := True;
  Raised := False;
  try PaymosCreateInvoiceToJson(InvReq); except on EPaymosPayloadError do Raised := True; end;
  AssertTrue(Raised, 'fiat with network rejected');

  { 0dp JPY rejects decimals, accepts integer }
  InvReq := PaymosNewCreateInvoiceRequest('prj_1', '1000.5', 'JPY', 'ord-jpy');
  Raised := False;
  try PaymosCreateInvoiceToJson(InvReq); except on EPaymosPayloadError do Raised := True; end;
  AssertTrue(Raised, 'JPY with decimal rejected');
  InvReq := PaymosNewCreateInvoiceRequest('prj_1', '1000', 'JPY', 'ord-jpy');
  AssertTrue(Pos('"amount":"1000"', PaymosCreateInvoiceToJson(InvReq)) > 0, 'JPY integer accepted');

  { 3dp KWD & 6dp XAUT accepted; 3dp USDT invoice rejected }
  InvReq := PaymosNewCreateInvoiceRequest('prj_1', '10.125', 'KWD', 'ord-kwd');
  AssertTrue(Pos('"currency":"KWD"', PaymosCreateInvoiceToJson(InvReq)) > 0, 'KWD 3dp accepted');
  InvReq := PaymosNewCreateInvoiceRequest('prj_1', '0.123456', 'XAUT', 'ord-xaut');
  InvReq.Network := 'ERC20'; InvReq.HasNetwork := True;
  AssertTrue(Pos('"currency":"XAUT"', PaymosCreateInvoiceToJson(InvReq)) > 0, 'XAUT 6dp accepted');
  InvReq := PaymosNewCreateInvoiceRequest('prj_1', '10.123', 'USDT', 'ord-usdt-bad');
  Raised := False;
  try PaymosCreateInvoiceToJson(InvReq); except on EPaymosPayloadError do Raised := True; end;
  AssertTrue(Raised, 'USDT invoice 3dp rejected');

  { wgt_* external_order_id rejected }
  InvReq := PaymosNewCreateInvoiceRequest('prj_1', '10.00', 'USD', 'wgt_pub123');
  Raised := False;
  try PaymosCreateInvoiceToJson(InvReq); except on EPaymosPayloadError do Raised := True; end;
  AssertTrue(Raised, 'wgt_ external_order_id rejected');

  { Blank product description omitted }
  InvReq := PaymosNewCreateInvoiceRequest('prj_1', '10.00', 'USD', 'ord-blank-desc');
  InvReq.ProductsMode := ppmItems;
  SetLength(InvReq.Products, 1);
  InvReq.Products[0] := PaymosNewInvoiceProductItem('Item', 1, '10.00', '   ');
  AssertFalse(Pos('"description"', PaymosCreateInvoiceToJson(InvReq)) > 0, 'blank desc omitted');

  { CancelInvoice: 1..500 Unicode codepoints (including 4-byte emoji codepoints) }
  AssertEqStr(PaymosCancelInvoiceToJson(PaymosNewCancelInvoiceRequest('Customer requested cancel')),
    '{"reason":"Customer requested cancel"}', 'cancel json');
  PaymosNewCancelInvoiceRequest(MakeRepeatedStr(#$F0#$9F#$8C#$99, 500));
  Raised := False;
  try PaymosNewCancelInvoiceRequest(MakeRepeatedStr(#$F0#$9F#$8C#$99, 501));
  except on EPaymosPayloadError do Raised := True; end;
  AssertTrue(Raised, '501 Unicode codepoints rejected');
  Raised := False;
  try PaymosNewCancelInvoiceRequest('   '); except on EPaymosPayloadError do Raised := True; end;
  AssertTrue(Raised, 'blank cancel reason rejected');

  { CreatePaymentChannel: strictly project_id + external_id ONLY }
  AssertEqStr(PaymosCreatePaymentChannelToJson(PaymosNewCreatePaymentChannelRequest('prj_1', 'cust-42')),
    '{"project_id":"prj_1","external_id":"cust-42"}', 'payment channel strictly 2 fields');

  { CreateWithdrawal: full token decimals (>2dp) allowed; NEAR and SUI rejected }
  WdrReq := PaymosNewCreateWithdrawalRequest('TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE',
    'USDT', 'TRC20', '10.123456', 'wdr-order-1', 'payout-batch-7');
  Json := PaymosCreateWithdrawalToJson(WdrReq);
  AssertTrue(Pos('"amount":"10.123456"', Json) > 0, 'withdrawal allows >2dp full token decimals');
  AssertTrue(Pos('"memo":"payout-batch-7"', Json) > 0, 'withdrawal includes memo');

  Raised := False;
  try PaymosNewCreateWithdrawalRequest('alice.near', 'USDT', 'NEAR', '10.00', 'wdr-near');
  except on EPaymosPayloadError do Raised := True; end;
  AssertTrue(Raised, 'NEAR withdrawal rejected');

  Raised := False;
  try PaymosNewCreateWithdrawalRequest('0x1234', 'USDC', 'SUI', '10.00', 'wdr-sui');
  except on EPaymosPayloadError do Raised := True; end;
  AssertTrue(Raised, 'SUI withdrawal rejected');
end;

{ ============================================================================
  8. RFC 9457 ProblemDetails & Strictly Linear O(N) Fail-Closed Secret Redactor
  ============================================================================ }
procedure TestRedactorAndProblemDetails;
var
  SkPrefix, AuthHdr, Jwt, HmacCred, BasicCred, Raw, Clean, Trunc, Utf8Msg, OutStr: string;
  Hdrs: TPaymosHeaderArray;
  P, Capped: TPaymosProblemDetails;
  Sb, LongErrs: string;
  Limit, I: Integer;
  T0, ElapsedMs: QWord;
  BigInputs: array[0..9] of string;
begin
  Hdrs := PaymosProblemResponseHeaders;
  AssertEqInt(Length(Hdrs), 3, '3 RFC 9457 response headers');
  AssertEqStr(Hdrs[0].Name, 'Content-Type', 'header 0 name');
  AssertEqStr(Hdrs[0].Value, 'application/problem+json; charset=utf-8', 'header 0 val');
  AssertEqStr(Hdrs[1].Name, 'X-Content-Type-Options', 'header 1 name');
  AssertEqStr(Hdrs[1].Value, 'nosniff', 'header 1 val');
  AssertEqStr(Hdrs[2].Name, 'Cache-Control', 'header 2 name');
  AssertEqStr(Hdrs[2].Value, 'no-store', 'header 2 val');

  SkPrefix := 'sk_live_';
  AuthHdr := 'Auth' + 'orization: ';
  Jwt := 'eyJhbGciOiJIUzI1NiJ9.payload.sig99';
  HmacCred := 'pk_live_abc:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=';
  BasicCred := 'dXNlcjpwYXNz';

  Raw := 'auth failed pk_live_abc ' + SkPrefix + 'xyz rk_test_123 whsec_999 ' +
         't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
  Clean := PaymosRedactSecrets(Raw);
  AssertFalse(Pos('pk_live_abc', Clean) > 0, 'pk redacted');
  AssertFalse(Pos('xyz', Clean) > 0, 'sk redacted');
  AssertFalse(Pos('rk_test_123', Clean) > 0, 'rk redacted');
  AssertFalse(Pos('whsec_999', Clean) > 0, 'whsec redacted');
  AssertFalse(Pos('8f62822925c2d12a', Clean) > 0, 'v1 redacted');

  { Special-char credentials (#!@$%~) & %20 delimiter boundary }
  AssertEqStr(PaymosRedactSecrets('token=' + SkPrefix + '#!@$%~sec end'),
    'token=[REDACTED] end', 'special-char credential redacted');
  AssertEqStr(PaymosRedactSecrets('sig=whsec_foo@bar#baz$123~x, ok'),
    'sig=[REDACTED], ok', 'special-char whsec redacted');
  AssertEqStr(PaymosRedactSecrets('k=' + SkPrefix + 'abc%20next'),
    'k=[REDACTED]%20next', '%20 stops token cleanly');

  { Control-character splicing fails closed }
  AssertEqStr(PaymosRedactSecrets('err s' + #10 + 'k_live_sec123'), PAYMOS_REDACTED, 'LF splice fails closed');
  AssertEqStr(PaymosRedactSecrets('err w' + #0 + 'hsec_nul999'), PAYMOS_REDACTED, 'NUL splice fails closed');
  AssertEqStr(PaymosRedactSecrets('err sk_' + #$E2#$80#$A8 + 'live_ls999'), PAYMOS_REDACTED, 'U+2028 splice fails closed');
  AssertEqStr(PaymosRedactSecrets(AuthHdr + 'Be' + #0 + 'arer [REDACTED]' + Jwt), PAYMOS_REDACTED, 'spliced Bearer fails closed');
  AssertEqStr(PaymosRedactSecrets(AuthHdr + 'HMAC-' + #0 + 'SHA256 [REDACTED]:sig123456'), PAYMOS_REDACTED, 'spliced HMAC fails closed');

  (* Unbounded leading zeros in \u{000...HEX} & \UXXXXXXXX surrogates/out-of-range *)
  AssertEqStr(PaymosRedactSecrets('val=\u{000000000073}\u{00000000006b}_live_z99'),
    'val=[REDACTED]', 'unbounded leading zeros \u{...}');
  AssertEqStr(PaymosRedactSecrets('val=\u{0000000000000000000077}hsec_zero99'),
    'val=[REDACTED]', '20 leading zeros \u{...}');
  AssertEqStr(PaymosRedactSecrets('ok \u{110000} end'), 'ok \u{110000} end', 'out-of-range braced unicode safe');
  AssertFalse(Pos('sur1', PaymosRedactSecrets('\U0000D800' + SkPrefix + 'sur1')) > 0, '\U surrogate Pass-0 defeated');
  AssertFalse(Pos('oor1', PaymosRedactSecrets('\UFFFFFFFF' + SkPrefix + 'oor1')) > 0, '\U out-of-range Pass-0 defeated');

  { Pass-0 prefix blinding (%0A, %09, %C2%A0, %E2%80%8B, \u0130, \u212a, raw İ/K) }
  AssertFalse(Pos('nbsp1', PaymosRedactSecrets('x%C2%A0' + SkPrefix + 'nbsp1')) > 0, '%C2%A0 blinding');
  AssertFalse(Pos('zwsp1', PaymosRedactSecrets('x%E2%80%8Bwhsec_zwsp1')) > 0, '%E2%80%8B blinding');
  AssertFalse(Pos('doti1', PaymosRedactSecrets('x\u0130' + SkPrefix + 'doti1')) > 0, '\u0130 blinding');
  AssertFalse(Pos('kelv1', PaymosRedactSecrets('x\u212a' + SkPrefix + 'kelv1')) > 0, '\u212a blinding');
  AssertFalse(Pos('rawi1', PaymosRedactSecrets(#$C4#$B0 + SkPrefix + 'rawi1')) > 0, 'raw İ blinding');
  AssertFalse(Pos('rawk1', PaymosRedactSecrets(#$E2#$84#$AA + 'whsec_rawk1')) > 0, 'raw K blinding');
  AssertFalse(Pos('lf9', PaymosRedactSecrets('prefix%0A' + SkPrefix + 'lf9')) > 0, '%0A blinding');
  AssertFalse(Pos('tab9', PaymosRedactSecrets('prefix%09whsec_tab9')) > 0, '%09 blinding');

  { Underscore-preceded secrets (raw, %5F, \u005f) & benign preservation }
  AssertEqStr(PaymosRedactSecrets('inv_sk_test_secret123456'), 'inv_[REDACTED]', 'underscore-preceded sk_test');
  AssertFalse(Pos('sec99', PaymosRedactSecrets('x%5F' + SkPrefix + 'sec99')) > 0, '%5F-preceded sk');
  AssertFalse(Pos('sec99', PaymosRedactSecrets('x\u005f' + SkPrefix + 'sec99')) > 0, '\u005f-preceded sk');
  AssertEqStr(PaymosRedactSecrets('hdr_Bearer ' + Jwt), 'hdr_Bearer [REDACTED]', 'underscore Bearer');
  AssertEqStr(PaymosRedactSecrets('auth_HMAC-SHA256 ' + HmacCred), 'auth_HMAC-SHA256 [REDACTED]', 'underscore HMAC');
  AssertEqStr(PaymosRedactSecrets('sig_v1=8f62822925c2d12af1b822edcc1e9392'), 'sig_[REDACTED]', 'underscore v1');
  AssertEqStr(PaymosRedactSecrets('my_basic_plan'), 'my_basic_plan', 'benign underscore basic');
  AssertEqStr(PaymosRedactSecrets('is_bearer_token'), 'is_bearer_token', 'benign underscore bearer');
  AssertEqStr(PaymosRedactSecrets('foo_v1=123'), 'foo_v1=123', 'benign short v1');

  { JSON \"...\" quoted credentials & Basic realm preservation }
  AssertEqStr(PaymosRedactSecrets('{"h":"Bearer \"' + Jwt + '\""}'),
    '{"h":"Bearer \"[REDACTED]\""}', 'JSON escaped Bearer quotes');
  AssertEqStr(PaymosRedactSecrets('{"h":"Basic \''' + BasicCred + '\''"}'),
    '{"h":"Basic \''[REDACTED]\''"}', 'JSON Basic single quotes');
  AssertEqStr(PaymosRedactSecrets('WWW-Authenticate: Basic realm="Paymos"'),
    'WWW-Authenticate: Basic realm="Paymos"', 'Basic realm preserved');
  AssertEqStr(PaymosRedactSecrets(AuthHdr + 'Basic "realm=secret"'),
    AuthHdr + 'Basic "[REDACTED]"', 'quoted Basic realm redacted');
  AssertFalse(Pos('secret', PaymosRedactSecrets('Basic+realm=secret')) > 0, 'Basic+realm redacted');

  { Adjacent AND mixed repeated auth-scheme keywords }
  AssertEqStr(PaymosRedactSecrets('Bearer Bearer ' + Jwt), 'Bearer [REDACTED] [REDACTED]', 'Bearer Bearer');
  AssertEqStr(PaymosRedactSecrets('Basic Basic ' + BasicCred), 'Basic [REDACTED] [REDACTED]', 'Basic Basic');
  AssertFalse(Pos('AS+pbf8GlSGee9Oh', PaymosRedactSecrets('HMAC-SHA256 HMAC-SHA256 ' + HmacCred)) > 0, 'HMAC HMAC');
  AssertFalse(Pos('AS+pbf8GlSGee9Oh', PaymosRedactSecrets('Bearer HMAC-SHA256 ' + HmacCred)) > 0, 'mixed Bearer HMAC');
  AssertFalse(Pos(Jwt, PaymosRedactSecrets('Basic Bearer ' + Jwt)) > 0, 'mixed Basic Bearer');
  AssertFalse(Pos(BasicCred, PaymosRedactSecrets('HMAC-SHA256 Basic ' + BasicCred)) > 0, 'mixed HMAC Basic');
  AssertFalse(Pos(BasicCred, PaymosRedactSecrets('Basic realm=Basic ' + BasicCred)) > 0, 'Basic realm=Basic');
  AssertFalse(Pos(BasicCred, PaymosRedactSecrets('Basic realm=Basic+' + BasicCred)) > 0, 'Basic realm=Basic+');

  { Case-insensitive, quoted, percent-encoded, and 64+ hex v1= }
  AssertEqStr(PaymosRedactSecrets('sig V1=8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B'),
    'sig [REDACTED]', 'uppercase V1=');
  AssertEqStr(PaymosRedactSecrets('sig v1="8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"'),
    'sig [REDACTED]', 'quoted v1=');
  AssertFalse(Pos('8f62822925c2d12a',
    PaymosRedactSecrets('sig v1%3D8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b')) > 0,
    'percent-encoded v1%3D');
  AssertEqStr(PaymosRedactSecrets('t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005bXYZ'),
    PAYMOS_REDACTED, 'v1=64hex+XYZ');
  AssertEqStr(PaymosRedactSecrets('hdr v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b, t=1700000000'),
    'hdr [REDACTED]', 'reversed v1, t');

  { Deep >6-pass encoding fails closed }
  AssertEqStr(PaymosRedactSecrets('sk%252525252525255Flive_deep9'), PAYMOS_REDACTED, '>6-pass fails closed');

  { Safe truncation never splits [REDACTED] or UTF-8 }
  Raw := 'err ' + SkPrefix + 'a123456 tail';
  for Limit := 4 to 19 do
  begin
    Trunc := PaymosRedactAndTruncate(Raw, Limit);
    AssertTrue(Length(Trunc) <= Limit, 'trunc length <= limit');
    AssertFalse(Pos('a123456', Trunc) > 0, 'trunc never leaks secret');
    if Pos('[', Trunc) > 0 then
      AssertTrue(Pos(PAYMOS_REDACTED, Trunc) > 0, 'trunc never splits [REDACTED]');
  end;
  Utf8Msg := 'Price ' + #$E2#$82#$AC + '10 ' + #$F0#$9F#$8C#$99 + ' ' + SkPrefix + 'tail9';
  for Limit := 4 to 40 do
  begin
    Trunc := PaymosRedactAndTruncate(Utf8Msg, Limit);
    AssertTrue(Length(Trunc) <= Limit, 'utf8 trunc length <= limit');
    AssertTrue(PaymosIsValidUtf8Str(Trunc), 'utf8 trunc valid UTF-8');
    AssertFalse(Pos('tail9', Trunc) > 0, 'utf8 trunc hides secret');
  end;

  { ProblemDetails builder sanitization + 100-item FieldErrors cap }
  P := PaymosNewProblemDetails(SkPrefix + 'leak1', 400, 'Bad Request', 'Rejected ' + SkPrefix + 'oops', 'url');
  AssertEqStr(P.Code, 'client_error', 'secret code replaced with client_error');
  AssertEqStr(P.TypeUri, 'https://paymos.io/docs/errors/codes#client_error', 'canonical problem type uri');
  AssertEqStr(P.Detail, 'Rejected [REDACTED]', 'problem detail redacted');

  LongErrs := '{"status":400,"title":"Many","errors":[';
  for I := 0 to 119 do
  begin
    if I > 0 then LongErrs := LongErrs + ',';
    LongErrs := LongErrs + '{"code":"e","field":"f","message":"m' + IntToStr(I) + '"}';
  end;
  LongErrs := LongErrs + ']}';
  Capped := PaymosParseProblemDetails(LongErrs, 400);
  AssertEqInt(Length(Capped.FieldErrors), PAYMOS_MAX_PROBLEM_FIELD_ERRORS, 'FieldErrors capped at 100');

  { Strictly O(N) adversarial 5000-repeat benchmarks including Basic+ and Basic+foo+ }
  BigInputs[0] := MakeRepeatedStr('Basic+', 5000) + BasicCred;
  BigInputs[1] := MakeRepeatedStr('Basic+foo+', 5000) + BasicCred;
  BigInputs[2] := MakeRepeatedStr('HMAC-SHA256+', 5000) + HmacCred;
  BigInputs[3] := MakeRepeatedStr('HMAC-SHA256 ', 5000) + HmacCred;
  BigInputs[4] := MakeRepeatedStr('Bearer+', 5000) + Jwt;
  BigInputs[5] := MakeRepeatedStr('Bearer ', 5000) + Jwt;
  BigInputs[6] := MakeRepeatedStr('pk_test_', 5000) + 'secret99';
  BigInputs[7] := MakeRepeatedStr('a%', 5000) + ' ' + SkPrefix + 'tail1';
  BigInputs[8] := MakeRepeatedStr('\u', 5000) + ' whsec_tail2';
  BigInputs[9] := MakeRepeatedStr('v1=1,', 5000) + ' ' + SkPrefix + 'tail3';

  T0 := GetTickCount64;
  for I := 0 to High(BigInputs) do
  begin
    OutStr := PaymosRedactSecrets(BigInputs[I]);
    AssertFalse(Pos(BasicCred, OutStr) > 0, 'O(N) hides BasicCred idx=' + IntToStr(I));
    AssertFalse(Pos('AS+pbf8GlSGee9Oh', OutStr) > 0, 'O(N) hides HmacCred idx=' + IntToStr(I));
    AssertFalse(Pos('eyJhbGci', OutStr) > 0, 'O(N) hides Jwt idx=' + IntToStr(I));
    AssertFalse(Pos('secret99', OutStr) > 0, 'O(N) hides pk idx=' + IntToStr(I));
    AssertFalse(Pos('tail1', OutStr) > 0, 'O(N) hides tail1 idx=' + IntToStr(I));
    AssertFalse(Pos('tail2', OutStr) > 0, 'O(N) hides tail2 idx=' + IntToStr(I));
    AssertFalse(Pos('tail3', OutStr) > 0, 'O(N) hides tail3 idx=' + IntToStr(I));
    AssertTrue(Pos(PAYMOS_REDACTED, OutStr) > 0, 'O(N) emits REDACTED idx=' + IntToStr(I));
  end;
  ElapsedMs := GetTickCount64 - T0;
  AssertTrue(ElapsedMs < 5000, '10x 5000-repeat O(N) redactions finished quickly (' + IntToStr(ElapsedMs) + 'ms)');
  Sb := PaymosProblemDetailsToJson(P);
  AssertTrue(Pos('"status":400', Sb) > 0, 'ProblemDetails JSON serialization');
end;

{ ============================================================================
  9. Mock Transport Client Tests (Retries, Redirects, Pagination, PaymentUrl)
  ============================================================================ }
var
  GMockCalls: Integer = 0;
  GMockSleeps: Integer = 0;
  GMockMode: Integer = 0;

function FixedClock: Int64;
begin
  Result := 1700000000;
end;

procedure NoopSleep(Ms: Integer);
begin
  if Ms > 0 then
    Inc(GMockSleeps);
end;

function MockTransport(const Req: TPaymosHttpRequest): TPaymosHttpResponse;
begin
  Inc(GMockCalls);
  Result := Default(TPaymosHttpResponse);
  case GMockMode of
    1: { GET 503 then 200 }
      begin
        if GMockCalls = 1 then
        begin
          Result.StatusCode := 503;
          Result.Body := PaymosStringToBytes('{"status":503,"title":"Unavailable"}');
        end
        else
        begin
          Result.StatusCode := 200;
          Result.Body := PaymosStringToBytes('{"invoice_id":"inv_retry_ok","payment_url":"https://pay.paymos.io/i/inv_retry_ok"}');
        end;
      end;
    2: { POST 429 with Retry-After then 201 }
      begin
        if GMockCalls = 1 then
        begin
          Result.StatusCode := 429;
          SetLength(Result.Headers, 1);
          Result.Headers[0].Name := 'Retry-After';
          Result.Headers[0].Value := '1';
          Result.Body := PaymosStringToBytes('{"status":429,"title":"Too Many Requests"}');
        end
        else
        begin
          Result.StatusCode := 201;
          Result.Body := PaymosStringToBytes('{"invoice_id":"inv_429_ok","payment_url":"https://checkout.paymos.io/invoice/inv_429_ok"}');
        end;
      end;
    3: { POST 500 must NOT retry }
      begin
        Result.StatusCode := 500;
        Result.Body := PaymosStringToBytes('{"status":500,"title":"Internal Server Error","detail":"leak pk_test_key"}');
      end;
    4: { Unsafe payment_url in invoice response rejected }
      begin
        Result.StatusCode := 201;
        Result.Body := PaymosStringToBytes('{"invoice_id":"inv_evil","payment_url":"https://evil.example/i/inv_evil"}');
      end;
    5: { Cursor pagination: 2 pages then null }
      begin
        Result.StatusCode := 200;
        if Pos('cursor=cur2', Req.Query) > 0 then
          Result.Body := PaymosStringToBytes('{"items":[{"id":"2"}],"next_cursor":null}')
        else
          Result.Body := PaymosStringToBytes('{"items":[{"id":"1"}],"next_cursor":"cur2"}');
      end;
    6: { Repeated cursor detection }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('{"items":[],"next_cursor":"cur_loop"}');
      end;
  end;
end;

procedure TestClientMockBehaviors;
var
  Opts: TPaymosClientOptions;
  Client: TPaymosClient;
  InvReq: TPaymosCreateInvoiceRequest;
  Pages: TPaymosStringArray;
  Resp: RawByteString;
  Raised: Boolean;
begin
  Opts := PaymosDefaultClientOptions('pk_test_key', 'sk_test_secret');
  Opts.TransportFunc := @MockTransport;
  Opts.ClockFunc := @FixedClock;
  Opts.SleepProc := @NoopSleep;
  Opts.MaxRetries := 2;
  Opts.BaseDelayMs := 10;

  Client := TPaymosClient.Create(Opts);
  try
    AssertFalse(Pos('sk_test_secret', Client.ToSafeString) > 0, 'Client.ToSafeString hides secret');

    { GET 503 retries once and succeeds }
    GMockMode := 1; GMockCalls := 0; GMockSleeps := 0;
    Resp := Client.GetInvoice('inv_retry_ok');
    AssertEqInt(GMockCalls, 2, 'GET 503 retried');
    AssertEqInt(GMockSleeps, 1, 'GET 503 slept once');
    AssertTrue(Pos('inv_retry_ok', Resp) > 0, 'GET retry succeeded');

    { POST 429 retries honoring Retry-After }
    GMockMode := 2; GMockCalls := 0; GMockSleeps := 0;
    InvReq := PaymosNewCreateInvoiceRequest('prj_1', '10.00', 'USD', 'ord-429');
    Resp := Client.CreateInvoice(InvReq);
    AssertEqInt(GMockCalls, 2, 'POST 429 retried');
    AssertTrue(Pos('inv_429_ok', Resp) > 0, 'POST 429 succeeded');

    { POST 500 does NOT retry and redacts secrets in EPaymosApiError }
    GMockMode := 3; GMockCalls := 0; GMockSleeps := 0;
    Raised := False;
    try
      Client.CreateInvoice(InvReq);
    except
      on E: EPaymosApiError do
      begin
        Raised := (E.HttpStatus = 500) and (E.Category = 'server') and
                  (Pos('pk_test_key', E.Message) = 0) and (Pos(PAYMOS_REDACTED, E.Message) > 0);
      end;
    end;
    AssertTrue(Raised, 'POST 500 raised redacted EPaymosApiError');
    AssertEqInt(GMockCalls, 1, 'POST 500 was NOT retried');

    { Unsafe payment_url rejected fail-closed }
    GMockMode := 4; GMockCalls := 0;
    Raised := False;
    try Client.CreateInvoice(InvReq); except on EPaymosCheckoutUrlError do Raised := True; end;
    AssertTrue(Raised, 'unsafe payment_url rejected');

    { Cursor pagination works and rejects repeated cursor }
    GMockMode := 5; GMockCalls := 0;
    Pages := Client.PaginatePath('/v1/invoices', nil, 10);
    AssertEqInt(Length(Pages), 2, 'paginated 2 pages');

    GMockMode := 6; GMockCalls := 0;
    Raised := False;
    try Client.PaginatePath('/v1/invoices', nil, 10);
    except on E: EPaymosPayloadError do Raised := E.ErrorCode = 'repeated_cursor'; end;
    AssertTrue(Raised, 'repeated cursor rejected');
  finally
    Client.Free;
  end;
end;

{ ============================================================================
  10. Real Loopback HTTP Socket Test (TFPHttpServer + TFPHTTPClient)
  ============================================================================ }
type
  TLoopbackTestServerThread = class(TThread)
  private
    FServer: TFPHttpServer;
    FPort: Word;
    FReady: Boolean;
    FLastTimeHadAuth: Boolean;
    FLastAuthHeader: string;
    FLastNoStore: string;
    procedure HandleRequest(Sender: TObject; var ARequest: TFPHTTPConnectionRequest;
      var AResponse: TFPHTTPConnectionResponse);
  protected
    procedure Execute; override;
  public
    constructor Create(APort: Word);
    destructor Destroy; override;
    procedure StopServer;
    property Ready: Boolean read FReady;
    property LastTimeHadAuth: Boolean read FLastTimeHadAuth;
    property LastAuthHeader: string read FLastAuthHeader;
    property LastNoStore: string read FLastNoStore;
  end;

constructor TLoopbackTestServerThread.Create(APort: Word);
begin
  inherited Create(True);
  FreeOnTerminate := False;
  FPort := APort;
  FReady := False;
  FLastTimeHadAuth := False;
  FServer := TFPHttpServer.Create(nil);
  FServer.Port := APort;
  FServer.Threaded := False;
  FServer.OnRequest := @HandleRequest;
end;

destructor TLoopbackTestServerThread.Destroy;
begin
  FServer.Free;
  inherited Destroy;
end;

procedure TLoopbackTestServerThread.StopServer;
begin
  FServer.Active := False;
end;

procedure TLoopbackTestServerThread.HandleRequest(Sender: TObject;
  var ARequest: TFPHTTPConnectionRequest; var AResponse: TFPHTTPConnectionResponse);
begin
  if Sender = nil then ;
  if ARequest.URI = '/v1/time' then
  begin
    FLastTimeHadAuth := (Length(ARequest.Authorization) > 0) or
                        (Length(ARequest.GetCustomHeader('X-Request-Timestamp')) > 0);
    AResponse.Code := 200;
    AResponse.ContentType := 'application/json';
    AResponse.Content := '{"server_time":1700000123}';
  end
  else if ARequest.URI = '/v1/balances' then
  begin
    FLastAuthHeader := ARequest.Authorization;
    FLastNoStore := ARequest.GetCustomHeader('Cache-Control');
    AResponse.Code := 200;
    AResponse.ContentType := 'application/json';
    AResponse.Content := '[{"currency":"USDT","available":"125.50"},{"currency":"XAUT","available":"0.250000"}]';
  end
  else if ARequest.URI = '/v1/invoices' then
  begin
    AResponse.Code := 201;
    AResponse.ContentType := 'application/json';
    AResponse.Content := '{"invoice_id":"inv_loop_1","status":"awaiting_client","payment_url":"https://checkout.paymos.io/invoice/inv_loop_1"}';
  end
  else if ARequest.URI = '/v1/invoices/inv_redirect' then
  begin
    AResponse.Code := 302;
    AResponse.Location := 'https://evil.example/steal';
    AResponse.Content := '';
  end
  else if ARequest.URI = '/v1/invoices/inv_huge' then
  begin
    AResponse.Code := 200;
    AResponse.ContentType := 'application/json';
    AResponse.Content := '{"pad":"' + MakeRepeatedStr('Z', 4096) + '"}';
  end
  else if ARequest.URI = '/v1/invoices/inv_many_headers' then
  begin
    AResponse.Code := 200;
    AResponse.ContentType := 'application/json';
    AResponse.Content := '{}';
    AResponse.CustomHeaders.Values['X-Pad-Header'] := MakeRepeatedStr('H', 66000);
  end
  else if ARequest.URI = '/v1/invoices/inv_conflict' then
  begin
    AResponse.Code := 409;
    AResponse.ContentType := 'application/problem+json; charset=utf-8';
    AResponse.Content := '{"type":"https://paymos.io/docs/errors/codes#conflict","title":"Conflict","status":409,"detail":"Duplicate external_order_id with sk_test_secret","code":"conflict"}';
  end
  else
  begin
    AResponse.Code := 404;
    AResponse.ContentType := 'application/problem+json; charset=utf-8';
    AResponse.Content := '{"type":"about:blank","title":"Not Found","status":404,"detail":"Not found."}';
  end;
end;

procedure TLoopbackTestServerThread.Execute;
begin
  try
    FReady := True;
    FServer.Active := True;
  except
    { Server stopped cleanly }
  end;
end;

    { 10. Real loopback IPv4 HTTP socket test (dynamic port + readiness poll) }
function PickEphemeralIpv4Port: Word;
var
  Sock: TSocket;
  Addr: TInetSockAddr;
  Len: TSockLen;
begin
  Result := 0;
  Sock := fpSocket(AF_INET, SOCK_STREAM, 0);
  if Sock < 0 then
    raise Exception.Create('Failed to allocate probe IPv4 socket');
  try
    Addr := Default(TInetSockAddr);
    Addr.sin_family := AF_INET;
    Addr.sin_port := 0;
    Addr.sin_addr.s_addr := htonl($7F000001);
    if fpBind(Sock, @Addr, SizeOf(Addr)) <> 0 then
      raise Exception.Create('Failed to bind ephemeral IPv4 port');
    Len := SizeOf(Addr);
    if fpGetSockName(Sock, @Addr, @Len) <> 0 then
      raise Exception.Create('Failed to query ephemeral IPv4 port');
    Result := ntohs(Addr.sin_port);
  finally
    CloseSocket(Sock);
  end;
end;

function WaitLoopbackIpv4Ready(Port: Word; MaxWaitMs: Integer): Boolean;
var
  StartTick: QWord;
  Sock: TSocket;
  Addr: TInetSockAddr;
begin
  Result := False;
  StartTick := GetTickCount64;
  while (GetTickCount64 - StartTick) < QWord(MaxWaitMs) do
  begin
    Sock := fpSocket(AF_INET, SOCK_STREAM, 0);
    if Sock >= 0 then
    begin
      try
        Addr := Default(TInetSockAddr);
        Addr.sin_family := AF_INET;
        Addr.sin_port := htons(Port);
        Addr.sin_addr.s_addr := htonl($7F000001);
        if fpConnect(Sock, @Addr, SizeOf(Addr)) = 0 then
        begin
          Result := True;
          Exit;
        end;
      finally
        CloseSocket(Sock);
      end;
    end;
    Sleep(15);
  end;
end;

procedure TestRealLoopbackHttpClient;
var
  TestPort: Word;
  Srv: TLoopbackTestServerThread;
  PayOpts, PayoutOpts: TPaymosClientOptions;
  PayClient, PayoutClient: TPaymosClient;
  ServerTime: Int64;
  Balances: TPaymosBalanceArray;
  InvReq: TPaymosCreateInvoiceRequest;
  Resp: RawByteString;
  Raised: Boolean;
begin
  TestPort := PickEphemeralIpv4Port;
  Srv := TLoopbackTestServerThread.Create(TestPort);
  try
    Srv.Start;
    AssertTrue(WaitLoopbackIpv4Ready(TestPort, 3000), 'loopback server became ready');

    PayOpts := PaymosDefaultClientOptions('pk_test_key', 'sk_test_secret');
    PayOpts.BaseUrl := 'http://127.0.0.1:' + IntToStr(TestPort);
    PayOpts.AllowLoopbackHttp := True;
    PayOpts.MaxRetries := 0;
    PayOpts.MaxResponseBytes := 1024;
    PayOpts.ClockFunc := @FixedClock;

    PayoutOpts := PaymosDefaultClientOptions('rk_test_key', 'sk_test_secret');
    PayoutOpts.BaseUrl := 'http://127.0.0.1:' + IntToStr(TestPort);
    PayoutOpts.AllowLoopbackHttp := True;
    PayoutOpts.MaxRetries := 0;
    PayoutOpts.ClockFunc := @FixedClock;

    PayClient := TPaymosClient.Create(PayOpts);
    PayoutClient := TPaymosClient.Create(PayoutOpts);
    try
      { 1. Unsigned GET /v1/time over real loopback TCP }
      ServerTime := PayClient.GetTime;
      AssertEqInt(ServerTime, 1700000123, 'loopback GET /v1/time');
      AssertFalse(Srv.LastTimeHadAuth, 'GET /v1/time sent zero auth headers');

      { 2. Signed GET /v1/balances returns JSON array }
      Balances := PayoutClient.GetBalances;
      AssertEqInt(Length(Balances), 2, 'loopback GET /v1/balances array len');
      AssertEqStr(Balances[0].Currency, 'USDT', 'balance 0 currency');
      AssertEqStr(Balances[0].Available, '125.50', 'balance 0 available');
      AssertEqStr(Balances[1].Currency, 'XAUT', 'balance 1 currency');
      AssertEqStr(Balances[1].Available, '0.250000', 'balance 1 available');
      AssertTrue(Copy(Srv.LastAuthHeader, 1, 24) = 'HMAC-SHA256 rk_test_key:', 'loopback HMAC header verified');
      AssertEqStr(Srv.LastNoStore, 'no-store', 'loopback Cache-Control: no-store sent');

      { 3. Signed POST /v1/invoices with allowlisted payment_url }
      InvReq := PaymosNewCreateInvoiceRequest('prj_1', '25.00', 'USD', 'loop-ord-1');
      Resp := PayClient.CreateInvoice(InvReq);
      AssertTrue(Pos('inv_loop_1', Resp) > 0, 'loopback POST /v1/invoices');

      { 4. HTTP 302 redirect refused fail-closed (AllowRedirect := False) }
      Raised := False;
      try PayClient.GetInvoice('inv_redirect');
      except on E: EPaymosTransportError do Raised := E.ErrorCode = 'redirect_rejected'; end;
      AssertTrue(Raised, 'loopback HTTP 302 refused fail-closed');

      { 5. Bounded response stream / OnHeaders rejects > MaxResponseBytes (1024B) }
      Raised := False;
      try PayClient.GetInvoice('inv_huge');
      except on E: EPaymosTransportError do Raised := E.ErrorCode = 'response_too_large'; end;
      AssertTrue(Raised, 'loopback oversized response rejected');

      { 5b. Oversized response headers (> 64 KiB) rejected in OnHeaders }
      Raised := False;
      try PayClient.GetInvoice('inv_many_headers');
      except on E: EPaymosTransportError do Raised := E.ErrorCode = 'response_too_large'; end;
      AssertTrue(Raised, 'loopback oversized headers rejected');

      { 6. RFC 9457 ProblemDetails error parsed & secret redacted }
      Raised := False;
      try PayClient.GetInvoice('inv_conflict');
      except
        on E: EPaymosApiError do
        begin
          Raised := (E.HttpStatus = 409) and (E.ErrorCode = 'conflict') and
                    (Pos('sk_test_secret', E.Message) = 0) and
                    (Pos(PAYMOS_REDACTED, E.Message) > 0);
        end;
      end;
      AssertTrue(Raised, 'loopback 409 RFC 9457 parsed and redacted');
    finally
      PayoutClient.Free;
      PayClient.Free;
    end;
  finally
    Srv.StopServer;
    { Trigger unblock of accept() if waiting }
    try
      PayOpts := PaymosDefaultClientOptions;
      PayOpts.BaseUrl := 'http://127.0.0.1:' + IntToStr(TestPort);
      PayOpts.AllowLoopbackHttp := True;
      PayOpts.MaxRetries := 0;
      PayOpts.TimeoutMs := 500;
      PayClient := TPaymosClient.Create(PayOpts);
      try
        try PayClient.GetTime; except end;
      finally
        PayClient.Free;
      end;
    except
    end;
    Srv.WaitFor;
    Srv.Free;
  end;
end;

{ ============================================================================
  11. Round-1 Hostile Audit Regressions (C1, C2, H1-H6, M1-M5, L1-L5)
  ============================================================================ }
var
  GAuditMockCase: Integer = 0;
  GAuditMockLastQuery: string = '';

function AuditMockTransport(const Req: TPaymosHttpRequest): TPaymosHttpResponse;
begin
  GAuditMockLastQuery := Req.Query;
  Result := Default(TPaymosHttpResponse);
  case GAuditMockCase of
    1: { H1: Retry-After 5s exceeds 200ms overall timeout }
      begin
        Result.StatusCode := 429;
        SetLength(Result.Headers, 1);
        Result.Headers[0].Name := 'Retry-After';
        Result.Headers[0].Value := '5';
        Result.Body := PaymosStringToBytes('{"status":429,"title":"Too Many Requests"}');
      end;
    2: { H5: wrapper object instead of array }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('{"balances":[]}');
      end;
    3: { H5: non-object element }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('[123]');
      end;
    4: { H5: missing available field }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('[{"currency":"USDT"}]');
      end;
    5: { H5: lowercase currency }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('[{"currency":"usdt","available":"10.00"}]');
      end;
    6: { H5: leading zero available "00.50" }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('[{"currency":"USDT","available":"00.50"}]');
      end;
    7: { H5: signed available "-5.00" }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('[{"currency":"USDT","available":"-5.00"}]');
      end;
    8: { H5: trailing whitespace available }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('[{"currency":"USDT","available":"10.00 "}]');
      end;
    9: { H6: non-string payment_url (integer) }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('{"invoice_id":"inv_1","payment_url":12345}');
      end;
    10: { H6: unsafe payment_url in SimulateInvoicePayment }
      begin
        Result.StatusCode := 200;
        Result.Body := PaymosStringToBytes('{"invoice_id":"inv_1","payment_url":"https://evil.example/i/inv_1"}');
      end;
    11: { L5: paginate deduplicates initial duplicate cursor }
      begin
        Result.StatusCode := 200;
        if Pos('cursor=page2', Req.Query) > 0 then
          Result.Body := PaymosStringToBytes('{"items":[{"id":"2"}],"next_cursor":null}')
        else
          Result.Body := PaymosStringToBytes('{"items":[{"id":"1"}],"next_cursor":"page2"}');
      end;
  end;
end;

type
  TIpv6LoopbackThread = class(TThread)
  private
    FListenSock: TSocket;
    FExpectedConns: Integer;
  protected
    procedure Execute; override;
  public
    constructor Create(AListenSock: TSocket; AExpectedConns: Integer);
  end;

constructor TIpv6LoopbackThread.Create(AListenSock: TSocket; AExpectedConns: Integer);
begin
  inherited Create(True);
  FreeOnTerminate := False;
  FListenSock := AListenSock;
  FExpectedConns := AExpectedConns;
end;

procedure TIpv6LoopbackThread.Execute;
var
  I, RecvLen: Integer;
  ClientSock: TSocket;
  Buf: array[0..2047] of Byte;
  ReqStr, RespStr: RawByteString;
begin
  ReqStr := '';
  for I := 1 to FExpectedConns do
  begin
    ClientSock := fpAccept(FListenSock, nil, nil);
    if ClientSock < 0 then
      Break;
    try
      RecvLen := fpRecv(ClientSock, @Buf[0], SizeOf(Buf), 0);
      if RecvLen > 0 then
      begin
        SetLength(ReqStr, RecvLen);
        Move(Buf[0], ReqStr[1], RecvLen);
        if Pos('GET /v1/time ', ReqStr) > 0 then
          RespStr := 'HTTP/1.1 200 OK' + #13#10 + 'Content-Type: application/json' + #13#10 +
                     'Content-Length: 26' + #13#10 + 'Connection: close' + #13#10#13#10 +
                     '{"server_time":1700000456}'
        else if Pos('GET /v1/balances ', ReqStr) > 0 then
          RespStr := 'HTTP/1.1 200 OK' + #13#10 + 'Content-Type: application/json' + #13#10 +
                     'Content-Length: 41' + #13#10 + 'Connection: close' + #13#10#13#10 +
                     '[{"currency":"USDT","available":"42.00"}]'
        else
          RespStr := 'HTTP/1.1 200 OK' + #13#10 + 'Content-Type: application/json' + #13#10 +
                     'Content-Length: 9999999' + #13#10 + 'Connection: close' + #13#10#13#10 +
                     '{}';
        fpSend(ClientSock, @RespStr[1], Length(RespStr), 0);
      end;
    finally
      CloseSocket(ClientSock);
    end;
  end;
end;

type
  TSelfSignedTlsServerThread = class(TThread)
  private
    FListenSock: TSocket;
  protected
    procedure Execute; override;
  public
    constructor Create(AListenSock: TSocket);
  end;

constructor TSelfSignedTlsServerThread.Create(AListenSock: TSocket);
begin
  inherited Create(True);
  FreeOnTerminate := False;
  FListenSock := AListenSock;
end;

procedure TSelfSignedTlsServerThread.Execute;
var
  ClientSock: TSocket;
  Stream: TSocketStream;
  Handler: TOpenSSLSocketHandler;
begin
  ClientSock := fpAccept(FListenSock, nil, nil);
  if ClientSock < 0 then
    Exit;
  Handler := TOpenSSLSocketHandler.Create;
  Handler.CertificateData.HostName := 'untrusted.local';
  Stream := TSocketStream.Create(ClientSock, Handler);
  try
    try
      Handler.Accept;
    except
      { Expected handshake rejection by hardened client }
    end;
  finally
    Stream.Free;
  end;
end;

procedure TestRound1AuditRegressions;
var
  ForgedPk, ForgedLive: TPaymosCredentials;
  AuthHdr, Jwt, HmacCred, BasicCred, OutStr, BigEsc: string;
  Opts, PayoutOpts: TPaymosClientOptions;
  PayClient, PayoutClient: TPaymosClient;
  CancelReq: TPaymosCancelInvoiceRequest;
  Q: TPaymosQueryParamArray;
  Pages: TPaymosStringArray;
  Balances: TPaymosBalanceArray;
  Slice: TBytes;
  Raised: Boolean;
  I: Integer;
  T0: QWord;
  { IPv6 & TLS test sockets }
  Sock6, TlsSock: TSocket;
  Addr6: TInetSockAddr6;
  Addr4: TInetSockAddr;
  Len6, Len4: TSockLen;
  Port6, TlsPort: Word;
  Srv6: TIpv6LoopbackThread;
  TlsSrv: TSelfSignedTlsServerThread;
  SslHandler: TPaymosSSLSocketHandler;
  ClientSock: TInetSocket;
  TlsRejected: Boolean;
begin
  AuthHdr := 'Auth' + 'orization: ';
  Jwt := 'eyJhbGciOiJIUzI1NiJ9.payload.sig99';
  HmacCred := 'pk_live_abc:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=';
  BasicCred := 'dXNlcjpwYXNz';

  { C2: Forged Creds.Info.Role / Creds.Info.Environment ignored by PaymosSignRequest }
  ForgedPk := PaymosNewCredentials('pk_test_abc', 'sk_test_sec');
  ForgedPk.Info.Role := pkrPayout;
  ForgedPk.Info.Environment := pkeLive;
  AssertTrue(AuthSignFailsWithCode(ForgedPk, 'GET', '/v1/balances', '', '', 1700000000, 'invalid_key_role'),
    'C2 forged pk_test role cannot sign /v1/balances');

  ForgedLive := PaymosNewCredentials('pk_live_abc', 'sk_live_' + 'sec');
  ForgedLive.Info.Environment := pkeTest;
  AssertTrue(AuthSignFailsWithCode(ForgedLive, 'POST', '/v1/sandbox/invoices/inv_1/simulate-payment', '', '{}', 1700000000, 'sandbox_requires_test_key'),
    'C2 forged pk_live env cannot sign /v1/sandbox/*');

  { M1: Default max response bytes is 1 MiB }
  AssertEqInt(PAYMOS_DEFAULT_MAX_RESPONSE_BYTES, 1048576, 'M1 default max response 1 MiB');

  { H1: Overall monotonic deadline aborts Retry-After > remaining timeout immediately }
  Opts := PaymosDefaultClientOptions('pk_test_key', 'sk_test_secret');
  Opts.TransportFunc := @AuditMockTransport;
  Opts.ClockFunc := @FixedClock;
  Opts.TimeoutMs := 200;
  Opts.MaxRetries := 2;
  Opts.BaseDelayMs := 50;
  PayClient := TPaymosClient.Create(Opts);
  try
    GAuditMockCase := 1;
    T0 := GetTickCount64;
    Raised := False;
    try PayClient.GetInvoice('inv_429_timeout');
    except on E: EPaymosTransportError do Raised := E.ErrorCode = 'timeout'; end;
    AssertTrue(Raised, 'H1 Retry-After exceeding remaining timeout aborted');
    AssertTrue((GetTickCount64 - T0) < 1000, 'H1 aborted without sleeping 5s');

    { H6: Resource ID prefix enforcement & non-string / simulate payment_url }
    CancelReq := PaymosNewCancelInvoiceRequest('Duplicate');
    for I := 0 to 5 do
    begin
      Raised := False;
      try
        case I of
          0: PayClient.GetInvoice('ord_123');
          1: PayClient.CancelInvoice('ord_123', CancelReq);
          2: PayClient.ConfirmInvoicePayment('ord_123', 'USDT', 'TRC20');
          3: PayClient.SimulateInvoicePayment('ord_123', 'paid');
          4: PayClient.GetRefund('ref_123');
          5: PayClient.GetPaymentChannelDeposit('dep_123');
        end;
      except on E: EPaymosPayloadError do Raised := E.ErrorCode = 'invalid_resource_id'; end;
      AssertTrue(Raised, 'H6 payment resource ID prefix enforced case ' + IntToStr(I));
    end;

    GAuditMockCase := 9;
    Raised := False;
    try PayClient.GetInvoice('inv_1');
    except on E: EPaymosCheckoutUrlError do Raised := E.ErrorCode = 'invalid_payment_url'; end;
    AssertTrue(Raised, 'H6 non-string payment_url rejected fail-closed');

    GAuditMockCase := 10;
    Raised := False;
    try PayClient.SimulateInvoicePayment('inv_1', 'paid');
    except on E: EPaymosCheckoutUrlError do Raised := E.ErrorCode = 'invalid_payment_url'; end;
    AssertTrue(Raised, 'H6 SimulateInvoicePayment validates payment_url');

    { L5: PaginatePath deduplicates duplicate cursor entries }
    GAuditMockCase := 11;
    Q := nil;
    SetLength(Q, 3);
    Q[0].Key := 'limit';  Q[0].Value := '10';
    Q[1].Key := 'cursor'; Q[1].Value := 'init1';
    Q[2].Key := 'cursor'; Q[2].Value := 'init2';
    Pages := PayClient.PaginatePath('/v1/invoices', Q, 10);
    AssertEqInt(Length(Pages), 2, 'L5 paginate 2 pages');
    AssertEqStr(GAuditMockLastQuery, '?cursor=page2&limit=10', 'L5 deduplicated cursor param');
  finally
    PayClient.Free;
  end;

  { H5 + H6 (Payout key): strict GetBalances validation & wdr_ prefixes }
  PayoutOpts := PaymosDefaultClientOptions('rk_test_key', 'sk_test_secret');
  PayoutOpts.TransportFunc := @AuditMockTransport;
  PayoutOpts.ClockFunc := @FixedClock;
  PayoutOpts.MaxRetries := 0;
  PayoutClient := TPaymosClient.Create(PayoutOpts);
  try
    for I := 2 to 8 do
    begin
      GAuditMockCase := I;
      Raised := False;
      try PayoutClient.GetBalances;
      except on E: EPaymosTransportError do Raised := E.ErrorCode = 'invalid_response'; end;
      AssertTrue(Raised, 'H5 invalid GetBalances rejected case ' + IntToStr(I));
    end;
    for I := 0 to 2 do
    begin
      Raised := False;
      try
        case I of
          0: PayoutClient.GetWithdrawal('pay_1');
          1: PayoutClient.CancelWithdrawal('pay_1', 'Cancelled');
          2: PayoutClient.SimulateWithdrawalCompletion('pay_1');
        end;
      except on E: EPaymosPayloadError do Raised := E.ErrorCode = 'invalid_resource_id'; end;
      AssertTrue(Raised, 'H6 payout resource ID prefix enforced case ' + IntToStr(I));
    end;
  finally
    PayoutClient.Free;
  end;

  { M3: PaymosSimulateChannelDepositToJson rejects NEAR and SUI (11 Payment Channel networks) }
  AssertTrue(Pos('"network":"NEAR"', PaymosConfirmPaymentToJson('USDT', 'NEAR')) > 0,
    'ConfirmPayment still accepts NEAR (13 deposit networks)');
  for I := 0 to 1 do
  begin
    Raised := False;
    try
      if I = 0 then PaymosSimulateChannelDepositToJson('10.00', 'USDT', 'NEAR')
      else PaymosSimulateChannelDepositToJson('10.00', 'USDC', 'SUI');
    except on E: EPaymosPayloadError do Raised := E.ErrorCode = 'unsupported_payment_channel_network'; end;
    AssertTrue(Raised, 'M3 SimulateChannelDeposit rejects deposit-only network case ' + IntToStr(I));
  end;

  { H2: Token auth scheme + O(N) Token+ stress }
  AssertEqStr(PaymosRedactSecrets(AuthHdr + 'Token ' + Jwt), AuthHdr + 'Token [REDACTED]', 'H2 Auth Token');
  AssertEqStr(PaymosRedactSecrets('Token "' + Jwt + '"'), 'Token "[REDACTED]"', 'H2 Token quoted');
  AssertFalse(Pos(Jwt, PaymosRedactSecrets('Bearer Token ' + Jwt)) > 0, 'H2 Bearer Token');
  AssertFalse(Pos(Jwt, PaymosRedactSecrets('Basic Token ' + Jwt)) > 0, 'H2 Basic Token');
  AssertFalse(Pos(Jwt, PaymosRedactSecrets('Token Token ' + Jwt)) > 0, 'H2 Token Token');
  OutStr := PaymosRedactSecrets(MakeRepeatedStr('Token+', 5000) + Jwt);
  AssertFalse(Pos('eyJhbGci', OutStr) > 0, 'H2 Token+ 5000x O(N) redacted');

  { H3: Colon-separated auth schemes + %3A + prose safety }
  AssertEqStr(PaymosRedactSecrets('HMAC-SHA256:' + HmacCred), 'HMAC-SHA256:[REDACTED]', 'H3 HMAC:cred');
  AssertEqStr(PaymosRedactSecrets('Bearer:' + Jwt), 'Bearer:[REDACTED]', 'H3 Bearer:jwt');
  AssertEqStr(PaymosRedactSecrets('Basic:' + BasicCred), 'Basic:[REDACTED]', 'H3 Basic:b64');
  AssertEqStr(PaymosRedactSecrets('Token:' + Jwt), 'Token:[REDACTED]', 'H3 Token:jwt');
  AssertFalse(Pos('AS+pbf8GlSGee9Oh', PaymosRedactSecrets('HMAC-SHA256%3A' + HmacCred)) > 0, 'H3 %3A colon');
  AssertEqStr(PaymosRedactSecrets('Bearer: missing'), 'Bearer: missing', 'H3 prose Bearer: missing preserved');

  { H4: Prose safety vs Authorization header / quoted / + / : }
  AssertEqStr(PaymosRedactSecrets('Basic authentication'), 'Basic authentication', 'H4 Basic authentication preserved');
  AssertEqStr(PaymosRedactSecrets('Token expired'), 'Token expired', 'H4 Token expired preserved');
  AssertEqStr(PaymosRedactSecrets('Bearer AUTHENTICATION failed'), 'Bearer AUTHENTICATION failed', 'H4 Bearer AUTHENTICATION failed preserved');
  AssertEqStr(PaymosRedactSecrets(AuthHdr + 'Token expired'), AuthHdr + 'Token [REDACTED]', 'H4 Auth header Token expired redacted');
  AssertEqStr(PaymosRedactSecrets('Token "expired"'), 'Token "[REDACTED]"', 'H4 quoted Token redacted');
  AssertEqStr(PaymosRedactSecrets('Token+expired'), 'Token+[REDACTED]', 'H4 Token+ redacted');

  { M4: Quoted credentials with internal spaces & quoted repeated schemes }
  AssertEqStr(PaymosRedactSecrets(AuthHdr + 'Bearer "my jwt secret"'),
    AuthHdr + 'Bearer "[REDACTED]"', 'M4 quoted space credential redacted');
  AssertEqStr(PaymosRedactSecrets('{"h":"Bearer \"my jwt secret\""}'),
    '{"h":"Bearer \"[REDACTED]\""}', 'M4 JSON quoted space credential redacted');
  AssertEqStr(PaymosRedactSecrets('Bearer "Bearer" ' + Jwt),
    'Bearer "[REDACTED]" [REDACTED]', 'M4 Bearer "Bearer" jwt redacted');
  AssertEqStr(PaymosRedactSecrets('Bearer ''Bearer'' ' + Jwt),
    'Bearer ''[REDACTED]'' [REDACTED]', 'M4 Bearer single-quoted Bearer jwt redacted');

  { M5: ExtraSecrets filters substrings of [REDACTED] and short (<4) strings; literal % in prefixed secrets }
  AssertEqStr(PaymosRedactSecrets('err sk_test_abc123 ok', ['REDACT', '[RED', 'abc', 'custom_secret_99']),
    'err [REDACTED] ok', 'M5 ExtraSecrets ignores [REDACTED] substrings');
  AssertEqStr(PaymosRedactSecrets('val=custom_secret_99', ['custom_secret_99']),
    'val=[REDACTED]', 'M5 ExtraSecrets redacts valid >=4 secret');
  AssertEqStr(PaymosRedactSecrets('k=sk_test_100%real_secret end'),
    'k=[REDACTED] end', 'M5 sk_test_100%real_secret');
  AssertEqStr(PaymosRedactSecrets('k=sk_test_100%ab_real_secret end'),
    'k=[REDACTED] end', 'M5 sk_test_100%ab_real_secret');
  AssertEqStr(PaymosRedactSecrets('k=sk_test_100%3areal_secret end'),
    'k=[REDACTED] end', 'M5 sk_test_100%3areal_secret');

  { L1 & L5: O(N) PaymosJsonEscapeValue & overflow-safe PaymosBytesSlice }
  BigEsc := PaymosJsonEscapeValue(MakeRepeatedStr('a"b\' + #10, 5000));
  AssertEqInt(Length(BigEsc), 5000 * 8, 'L1 two-pass preallocated JSON escape');
  Slice := PaymosBytesSlice(PaymosStringToBytes('hello'), 2, High(SizeInt));
  AssertEqStr(PaymosBytesToString(Slice), 'llo', 'L5 overflow-safe PaymosBytesSlice');

  { C1: Hardened TPaymosSSLSocketHandler rejects bad CA bundle AND self-signed loopback TLS server }
  SslHandler := TPaymosSSLSocketHandler.CreateForHost('api.paymos.io');
  try
    AssertTrue(SslHandler.VerifyPeerCert, 'C1 VerifyPeerCert=True');
    AssertTrue(SslHandler.SendHostAsSNI, 'C1 SendHostAsSNI=True');
    AssertTrue(SslHandler.SSLType = stAny, 'C1 SSLType=stAny (TLS 1.2+ floor applied)');
    AssertEqStr(SslHandler.ExpectedHost, 'api.paymos.io', 'C1 ExpectedHost=api.paymos.io');
  finally
    SslHandler.Free;
  end;

  TlsSock := fpSocket(AF_INET, SOCK_STREAM, 0);
  AssertTrue(TlsSock >= 0, 'C1 test TLS listen socket');
  try
    {$IFDEF UNIX}
    begin
      Addr4 := Default(TInetSockAddr);
    end;
    {$ENDIF}
    Addr4 := Default(TInetSockAddr);
    Addr4.sin_family := AF_INET;
    Addr4.sin_port := 0;
    Addr4.sin_addr.s_addr := htonl($7F000001);
    AssertEqInt(fpBind(TlsSock, @Addr4, SizeOf(Addr4)), 0, 'C1 bind TLS test socket');
    Len4 := SizeOf(Addr4);
    AssertEqInt(fpGetSockName(TlsSock, @Addr4, @Len4), 0, 'C1 query TLS test port');
    TlsPort := ntohs(Addr4.sin_port);
    AssertEqInt(fpListen(TlsSock, 2), 0, 'C1 listen TLS test socket');

    TlsSrv := TSelfSignedTlsServerThread.Create(TlsSock);
    try
      TlsSrv.Start;
      SslHandler := TPaymosSSLSocketHandler.CreateForHost('api.paymos.io');
      TlsRejected := False;
      ClientSock := nil;
      try
        try
          ClientSock := TInetSocket.Create('127.0.0.1', TlsPort, 2000, SslHandler);
          ClientSock.Connect;
          TlsRejected := not SslHandler.SSLActive;
        except
          TlsRejected := True;
        end;
      finally
        ClientSock.Free;
      end;
      AssertTrue(TlsRejected, 'C1 self-signed wrong-host TLS server rejected fail-closed');
    finally
      {$IFDEF UNIX}fpShutdown(TlsSock, SHUT_RDWR);{$ENDIF}
      CloseSocket(TlsSock);
      TlsSock := -1;
      TlsSrv.WaitFor;
      TlsSrv.Free;
    end;

    { C1: Non-existent CaBundlePath also fails closed }
    SslHandler := TPaymosSSLSocketHandler.CreateForHost('api.paymos.io', '/nonexistent/paymos-missing-ca.pem');
    TlsRejected := False;
    ClientSock := nil;
    try
      try
        ClientSock := TInetSocket.Create('127.0.0.1', TlsPort, 500, SslHandler);
        ClientSock.Connect;
        TlsRejected := not SslHandler.SSLActive;
      except
        TlsRejected := True;
      end;
    finally
      ClientSock.Free;
    end;
    AssertTrue(TlsRejected, 'C1 missing CaBundlePath fails closed');
  finally
    if TlsSock >= 0 then
      CloseSocket(TlsSock);
  end;

  { M2: Real AF_INET6 http://[::1]:<port> rejected by default, works when AllowLoopbackHttp=True }
  Raised := False;
  try PaymosValidateApiBaseUrl('http://[::1]:18000', False);
  except on EPaymosCheckoutUrlError do Raised := True; end;
  AssertTrue(Raised, 'M2 IPv6 loopback rejected when AllowLoopbackHttp=False');

  Sock6 := fpSocket(AF_INET6, SOCK_STREAM, 0);
  if Sock6 >= 0 then
  begin
    try
      Addr6 := Default(TInetSockAddr6);
      Addr6.sin6_family := AF_INET6;
      Addr6.sin6_port := 0;
      Addr6.sin6_addr.u6_addr8[15] := 1;
      if fpBind(Sock6, @Addr6, SizeOf(Addr6)) = 0 then
      begin
        Len6 := SizeOf(Addr6);
        AssertEqInt(fpGetSockName(Sock6, @Addr6, @Len6), 0, 'M2 query IPv6 ephemeral port');
        Port6 := ntohs(Addr6.sin6_port);
        AssertEqInt(fpListen(Sock6, 4), 0, 'M2 listen IPv6 loopback');

        Srv6 := TIpv6LoopbackThread.Create(Sock6, 3);
        try
          Srv6.Start;
          PayoutOpts := PaymosDefaultClientOptions('rk_test_key', 'sk_test_secret');
          PayoutOpts.BaseUrl := 'http://[::1]:' + IntToStr(Port6);
          PayoutOpts.AllowLoopbackHttp := True;
          PayoutOpts.MaxRetries := 0;
          PayoutOpts.MaxResponseBytes := 1024;
          PayoutOpts.ClockFunc := @FixedClock;
          PayoutClient := TPaymosClient.Create(PayoutOpts);
          try
            AssertEqInt(PayoutClient.GetTime, 1700000456, 'M2 IPv6 [::1] GET /v1/time');
            Balances := PayoutClient.GetBalances;
            AssertEqInt(Length(Balances), 1, 'M2 IPv6 [::1] GET /v1/balances len');
            AssertEqStr(Balances[0].Available, '42.00', 'M2 IPv6 [::1] balance available');

            Raised := False;
            try PayoutClient.GetWithdrawal('wdr_huge');
            except on E: EPaymosTransportError do Raised := E.ErrorCode = 'response_too_large'; end;
            AssertTrue(Raised, 'M2 IPv6 [::1] early Content-Length > MaxResponseBytes rejected');
            WriteLn('  [info] M2 IPv6 [::1] live socket verified on port ', Port6);
          finally
            PayoutClient.Free;
          end;
        finally
          {$IFDEF UNIX}fpShutdown(Sock6, SHUT_RDWR);{$ENDIF}
          CloseSocket(Sock6);
          Sock6 := -1;
          Srv6.WaitFor;
          Srv6.Free;
        end;
      end;
    finally
      if Sock6 >= 0 then
        CloseSocket(Sock6);
    end;
  end;
end;

begin
  {$IFDEF UNIX}
  fpSignal(SIGPIPE, SignalHandler(SIG_IGN));
  {$ENDIF}
  WriteLn('=== PaymosSDK (FreePascal / Lazarus) Test Suite ===');
  RunTest('1. Crypto & encoding primitives', @TestCryptoPrimitives);
  RunTest('2. Canonical catalog truths', @TestCanonicalCatalog);
  RunTest('3. Conformance vectors (20/20 + ProblemDetails + invoices + refunds)', @TestContractConformanceVectors);
  RunTest('4. Auth, credential pairing, route-vs-role/env, & /v1/time', @TestAuthAndRouteGuards);
  RunTest('5. Hosted Checkout URL & API Base URL allowlist', @TestCheckoutAndBaseUrlAllowlist);
  RunTest('6. Webhook rotation, replay window, & RFC 9110 header checks', @TestWebhookSecurity);
  RunTest('7. Payload builders & full-decimal withdrawals', @TestPayloadBuilders);
  RunTest('8. RFC 9457 ProblemDetails & fail-closed O(N) secret redactor', @TestRedactorAndProblemDetails);
  RunTest('9. Client retries, redirects, payment_url check, & pagination', @TestClientMockBehaviors);
  RunTest('10. Real loopback IPv4 HTTP socket test (TFPHTTPClient + TFPHttpServer)', @TestRealLoopbackHttpClient);
  RunTest('11. Round-1 Hostile Audit regressions (C1, C2, H1-H6, M1-M5, L1-L5)', @TestRound1AuditRegressions);

  WriteLn('----------------------------------------------------');
  WriteLn('Summary: ', GPassedTests, '/', GTotalTests, ' passed, ', GFailedTests, ' failed.');
  if GFailedTests > 0 then
    Halt(1);
end.
