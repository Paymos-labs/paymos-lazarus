{
  SPDX-License-Identifier: MIT
  Copyright (c) 2026 Paymos Labs

  Hardened Paymos Merchant API v1 HTTP client backed by standard FPC
  TFPHTTPClient + TOpenSSLSocketHandler (enforcing TLS 1.2+, system CA trust
  store, SNI, and SSL_set1_host hostname verification), overall monotonic
  GetTickCount64 deadlines across retries and streaming, AllowRedirect := False,
  bounded headers & body reads (1 MiB default), real AF_INET6 loopback support
  for test opt-in, strict resource ID & response validation, RFC 9457
  ProblemDetails decoding, and injectable transport callback.
}
unit PaymosClient;

{$mode objfpc}{$H+}

interface

uses
  SysUtils, Classes, DateUtils, dynlibs,
  {$IFDEF UNIX}BaseUnix,{$ENDIF}
  Sockets, ssockets, sslbase, sslsockets, openssl, fpopenssl, opensslsockets,
  fpjson, jsonparser, fphttpclient,
  PaymosCrypto, PaymosCatalog, PaymosRedactor, PaymosAuth, PaymosPayloads;

const
  PAYMOS_DEFAULT_TIMEOUT_MS = 30000;
  PAYMOS_MAX_TIMEOUT_MS = 2147000;
  PAYMOS_MAX_ALLOWED_RETRIES = 10;
  PAYMOS_MAX_RETRY_DELAY_MS = 60000;
  PAYMOS_DEFAULT_MAX_RESPONSE_BYTES = 1048576;   { 1 MiB }
  PAYMOS_MAX_ALLOWED_RESPONSE_BYTES = 16777216;  { 16 MiB }
  PAYMOS_MAX_RESPONSE_HEADERS = 256;
  PAYMOS_MAX_RESPONSE_HEADER_BYTES = 65536;      { 64 KiB }

type
  EPaymosTransportError = class(EPaymosError);
  EPaymosApiError = class(EPaymosError)
  private
    FCategory: string;
  public
    constructor CreateApi(const ACode, AMsg, ACategory: string; AHttpStatus: Integer;
      const AProblem: TPaymosProblemDetails);
    property Category: string read FCategory;
  end;

  TPaymosTlsErrorNotify = procedure(const ADetail: string) of object;

  { Hardened OpenSSL socket handler enforcing TLS 1.2+, system CA roots,
    SNI, SSL_set1_host hostname verification, and fail-closed peer cert check. }
  TPaymosSSLSocketHandler = class(TOpenSSLSocketHandler)
  private
    FExpectedHost: string;
    FCaBundlePath: string;
    FTlsErrorDetail: string;
    FOnTlsError: TPaymosTlsErrorNotify;
    procedure RecordTlsError(const ADetail: string);
  protected
    function InitContext(NeedCertificate: Boolean): Boolean; override;
    function DoVerifyCert: Boolean; override;
  public
    constructor CreateForHost(const AExpectedHost: string; const ACaBundlePath: string = '';
      AOnTlsError: TPaymosTlsErrorNotify = nil);
    property ExpectedHost: string read FExpectedHost;
    property TlsErrorDetail: string read FTlsErrorDetail;
  end;

  TPaymosHttpRequest = record
    Method: string;
    Url: string;
    Path: string;
    Query: string;
    Headers: TPaymosHeaderArray;
    Body: TBytes;
    TimeoutMs: Integer;
    MaxResponseBytes: SizeInt;
  end;

  TPaymosHttpResponse = record
    StatusCode: Integer;
    Headers: TPaymosHeaderArray;
    Body: TBytes;
  end;

  TPaymosTransportFunc = function(const Req: TPaymosHttpRequest): TPaymosHttpResponse;
  TPaymosTransportMethod = function(const Req: TPaymosHttpRequest): TPaymosHttpResponse of object;
  TPaymosClockFunc = function: Int64;
  TPaymosSleepProc = procedure(Ms: Integer);

  TPaymosBalance = record
    Currency: string;
    Available: string;
  end;
  TPaymosBalanceArray = array of TPaymosBalance;

  TPaymosClientOptions = record
    ApiKey: string;
    ApiSecret: string;
    BaseUrl: string;
    AllowLoopbackHttp: Boolean;
    CaBundlePath: string;
    TimeoutMs: Integer;
    MaxRetries: Integer;
    BaseDelayMs: Integer;
    MaxResponseBytes: SizeInt;
    UserAgent: string;
    TransportFunc: TPaymosTransportFunc;
    TransportMethod: TPaymosTransportMethod;
    ClockFunc: TPaymosClockFunc;
    SleepProc: TPaymosSleepProc;
  end;

  TPaymosClient = class
  private
    FHasCredentials: Boolean;
    FCredentials: TPaymosCredentials;
    FBaseUrl: string;
    FCaBundlePath: string;
    FTimeoutMs: Integer;
    FMaxRetries: Integer;
    FBaseDelayMs: Integer;
    FMaxResponseBytes: SizeInt;
    FUserAgent: string;
    FTransportFunc: TPaymosTransportFunc;
    FTransportMethod: TPaymosTransportMethod;
    FClockFunc: TPaymosClockFunc;
    FSleepProc: TPaymosSleepProc;

    function GetSecrets: TPaymosStringArray;
    function ExtractExpectedHost: string;
    function ExecuteIpv6LoopbackHttp(const Req: TPaymosHttpRequest;
      StartTick: QWord; TotalTimeoutMs: Integer): TPaymosHttpResponse;
    function DefaultTransport(const Req: TPaymosHttpRequest;
      StartTick: QWord; TotalTimeoutMs: Integer): TPaymosHttpResponse;
    function ExecuteTransport(const Req: TPaymosHttpRequest;
      StartTick: QWord; TotalTimeoutMs: Integer): TPaymosHttpResponse;
    procedure RequireCredentials(const Operation: string);
    procedure ValidateInvoiceResponsePaymentUrl(const RawJson: RawByteString);
    function RequestRaw(const Method, Path: string;
      const QueryParams: TPaymosQueryParamArray; const BodyStr: RawByteString;
      const IdempotencyKey: string; Authenticated: Boolean): RawByteString;
  public
    constructor Create(const Options: TPaymosClientOptions);
    function ToSafeString: string;

    { System & Balances }
    function GetTime: Int64;
    function GetBalances: TPaymosBalanceArray;

    { Invoices (requires pk_* Payment key) }
    function CreateInvoice(const Req: TPaymosCreateInvoiceRequest;
      const IdempotencyKey: string = ''): RawByteString;
    function GetInvoice(const InvoiceId: string): RawByteString;
    function ListInvoices(const Query: TPaymosQueryParamArray): RawByteString;
    function CancelInvoice(const InvoiceId: string; const Req: TPaymosCancelInvoiceRequest;
      const IdempotencyKey: string = ''): RawByteString;
    function ConfirmInvoicePayment(const InvoiceId, Currency, Network: string;
      const IdempotencyKey: string = ''): RawByteString;
    function SimulateInvoicePayment(const InvoiceId, Stage: string): RawByteString;

    { Payment Channels & Deposits (requires pk_* Payment key) }
    function CreatePaymentChannel(const Req: TPaymosCreatePaymentChannelRequest;
      const IdempotencyKey: string = ''): RawByteString;
    function GetPaymentChannel(const ChannelId: string): RawByteString;
    function ListPaymentChannels(const Query: TPaymosQueryParamArray): RawByteString;
    function BlockPaymentChannel(const ChannelId: string): RawByteString;
    function UnblockPaymentChannel(const ChannelId: string): RawByteString;
    function SimulatePaymentChannelDeposit(const ChannelId, Amount, Currency, Network: string;
      const Stage: string = ''): RawByteString;
    function ListPaymentChannelDeposits(const Query: TPaymosQueryParamArray): RawByteString;
    function GetPaymentChannelDeposit(const DepositId: string): RawByteString;

    { Refunds (requires pk_* Payment key) }
    function CreateRefund(const Req: TPaymosCreateRefundRequest;
      const IdempotencyKey: string = ''): RawByteString;
    function GetRefund(const RefundId: string): RawByteString;
    function ListRefunds(const Query: TPaymosQueryParamArray): RawByteString;
    function SimulateRefund(const RefundId: string; const Status: string = 'completed'): RawByteString;

    { Withdrawals (requires rk_* Payout key) }
    function CreateWithdrawal(const Req: TPaymosCreateWithdrawalRequest;
      const IdempotencyKey: string = ''): RawByteString;
    function GetWithdrawal(const WithdrawalId: string): RawByteString;
    function ListWithdrawals(const Query: TPaymosQueryParamArray): RawByteString;
    function CancelWithdrawal(const WithdrawalId: string; const Reason: RawByteString;
      const IdempotencyKey: string = ''): RawByteString;
    function SimulateWithdrawalCompletion(const WithdrawalId: string): RawByteString;

    { Cursor pagination helper }
    function PaginatePath(const Path: string; const InitialQuery: TPaymosQueryParamArray;
      MaxPages: Integer = PAYMOS_DEFAULT_MAX_PAGES): TPaymosStringArray;

    property BaseUrl: string read FBaseUrl;
    property HasCredentials: Boolean read FHasCredentials;
  end;

function PaymosDefaultClientOptions(const ApiKey: string = '';
  const ApiSecret: string = ''): TPaymosClientOptions;

implementation

const
  SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
  TLS1_2_VERSION = $0303;

  OS_CA_BUNDLE_COUNT = 5;
  OS_CA_BUNDLE_PATHS: array[0..OS_CA_BUNDLE_COUNT - 1] of string = (
    '/etc/ssl/certs/ca-certificates.crt',
    '/etc/pki/tls/certs/ca-bundle.crt',
    '/etc/ssl/ca-bundle.pem',
    '/etc/ssl/cert.pem',
    '/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem'
  );

type
  TSslGetSslCtxFn = function(s: PSSL): PSSL_CTX; cdecl;
  TSslCtxSetDefaultVerifyPathsFn = function(ctx: PSSL_CTX): cint; cdecl;
  TSslSet1HostFn = function(s: PSSL; hostname: PAnsiChar): cint; cdecl;
  TSslSetVerifyFn = procedure(s: PSSL; mode: cint; cb: TSSLCTXVerifyCallback); cdecl;
  TSslCtxCtrlFn = function(ctx: PSSL_CTX; cmd: cint; larg: clong; parg: Pointer): clong; cdecl;

  EPaymosResponseTooLarge = class(Exception);
  EPaymosMonotonicTimeout = class(Exception);
  EPaymosTlsVerificationFailed = class(Exception);

  TPaymosBoundedStream = class(TMemoryStream)
  private
    FMaxBytes: SizeInt;
    FStartTick: QWord;
    FTotalTimeoutMs: Integer;
  public
    constructor Create(AMaxBytes: SizeInt; AStartTick: QWord; ATotalTimeoutMs: Integer);
    function Write(const Buffer; Count: LongInt): LongInt; override;
  end;

  TPaymosHttpTransferGuard = class(TObject)
  private
    FStartTick: QWord;
    FTotalTimeoutMs: Integer;
    FMaxBytes: SizeInt;
    FExpectedHost: string;
    FCaBundlePath: string;
    FLastTlsError: string;
    procedure HandleTlsError(const ADetail: string);
  public
    constructor Create(AStartTick: QWord; ATotalTimeoutMs: Integer; AMaxBytes: SizeInt;
      const AExpectedHost, ACaBundlePath: string);
    procedure HandleGetSocketHandler(Sender: TObject; const UseSSL: Boolean;
      out AHandler: TSocketHandler);
    procedure HandleHeaders(Sender: TObject);
    procedure HandleDataReceived(Sender: TObject; const ContentLength, CurrentPos: Int64);
    property LastTlsError: string read FLastTlsError;
  end;

function RemainingDeadlineMs(StartTick: QWord; TotalTimeoutMs: Integer): Integer;
var
  Elapsed: QWord;
begin
  if TotalTimeoutMs <= 0 then
  begin
    Result := 0;
    Exit;
  end;
  Elapsed := GetTickCount64 - StartTick;
  if Elapsed >= QWord(TotalTimeoutMs) then
    Result := 0
  else
    Result := TotalTimeoutMs - Integer(Elapsed);
end;

function ClampConnectTimeoutMs(RemainingMs: Integer): Integer; inline;
begin
  { FPC TInetSocket may truncate <1000ms connect timeouts to 0 (infinite wait) }
  if RemainingMs < 1000 then
    Result := 1000
  else
    Result := RemainingMs;
end;

{ EPaymosApiError }

constructor EPaymosApiError.CreateApi(const ACode, AMsg, ACategory: string;
  AHttpStatus: Integer; const AProblem: TPaymosProblemDetails);
begin
  inherited CreateProblem(ACode, AMsg, AHttpStatus, AProblem);
  FCategory := ACategory;
end;

{ TPaymosSSLSocketHandler }

constructor TPaymosSSLSocketHandler.CreateForHost(const AExpectedHost, ACaBundlePath: string;
  AOnTlsError: TPaymosTlsErrorNotify);
begin
  inherited Create;
  SSLType := stAny;
  VerifyPeerCert := True;
  SendHostAsSNI := True;
  FExpectedHost := AExpectedHost;
  FCaBundlePath := ACaBundlePath;
  FTlsErrorDetail := '';
  FOnTlsError := AOnTlsError;
end;

procedure TPaymosSSLSocketHandler.RecordTlsError(const ADetail: string);
begin
  FTlsErrorDetail := ADetail;
  if Assigned(FOnTlsError) then
    FOnTlsError(ADetail);
end;

function TPaymosSSLSocketHandler.InitContext(NeedCertificate: Boolean): Boolean;
var
  FnGetCtx: TSslGetSslCtxFn;
  FnDefaultVerifyPaths: TSslCtxSetDefaultVerifyPathsFn;
  FnSet1Host: TSslSet1HostFn;
  FnSetVerify: TSslSetVerifyFn;
  FnCtxCtrl: TSslCtxCtrlFn;
  PsslPtr: PSSL;
  CtxPtr: PSSL_CTX;
  NoOldOpts: clong;
  TrustLoaded: Boolean;
  I: Integer;
  HostAnsi: AnsiString;
begin
  FTlsErrorDetail := '';
  SSLType := stAny;
  VerifyPeerCert := True;
  SendHostAsSNI := True;

  Result := inherited InitContext(NeedCertificate);
  if not Result then
  begin
    RecordTlsError('Failed to initialize base OpenSSL context.');
    Exit;
  end;

  if (SSL = nil) or (SSL.SSL = nil) or (SSLLibHandle = NilHandle) then
  begin
    RecordTlsError('OpenSSL library handle or SSL object unavailable.');
    DoneContext;
    Result := False;
    Exit;
  end;

  Pointer(FnGetCtx) := GetProcAddress(SSLLibHandle, 'SSL_get_SSL_CTX');
  Pointer(FnDefaultVerifyPaths) := GetProcAddress(SSLLibHandle, 'SSL_CTX_set_default_verify_paths');
  Pointer(FnSet1Host) := GetProcAddress(SSLLibHandle, 'SSL_set1_host');
  Pointer(FnSetVerify) := GetProcAddress(SSLLibHandle, 'SSL_set_verify');
  Pointer(FnCtxCtrl) := GetProcAddress(SSLLibHandle, 'SSL_CTX_ctrl');

  if (not Assigned(FnGetCtx)) or (not Assigned(FnSet1Host)) or
     (not Assigned(FnSetVerify)) or (not Assigned(FnCtxCtrl)) then
  begin
    RecordTlsError('Required OpenSSL TLS verification symbols (SSL_set1_host / SSL_CTX_ctrl) are unavailable.');
    DoneContext;
    Result := False;
    Exit;
  end;

  PsslPtr := SSL.SSL;
  CtxPtr := FnGetCtx(PsslPtr);
  if CtxPtr = nil then
  begin
    RecordTlsError('Failed to obtain SSL_CTX from OpenSSL handle.');
    DoneContext;
    Result := False;
    Exit;
  end;

  { Enforce TLS 1.2+ protocol floor via both option flags and SSL_CTX_set_min_proto_version }
  NoOldOpts := clong(SSL_OP_NO_SSLv2 or SSL_OP_NO_SSLv3 or SSL_OP_NO_TLSv1 or SSL_OP_NO_TLSv1_1);
  FnCtxCtrl(CtxPtr, SSL_CTRL_OPTIONS, NoOldOpts, nil);
  SslCtrl(PsslPtr, SSL_CTRL_OPTIONS, NoOldOpts, nil);
  if (FnCtxCtrl(CtxPtr, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, nil) <> 1) or
     (SslCtrl(PsslPtr, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, nil) <> 1) then
  begin
    RecordTlsError('Failed to enforce minimum TLS 1.2 protocol version.');
    DoneContext;
    Result := False;
    Exit;
  end;

  { Load system CA trust store (or caller-supplied CA bundle), failing closed on error }
  TrustLoaded := False;
  if Length(FCaBundlePath) > 0 then
    TrustLoaded := SslCtxLoadVerifyLocations(CtxPtr, FCaBundlePath, '') = 1
  else
  begin
    if Assigned(FnDefaultVerifyPaths) and (FnDefaultVerifyPaths(CtxPtr) = 1) then
      TrustLoaded := True;
    if not TrustLoaded then
    begin
      for I := 0 to OS_CA_BUNDLE_COUNT - 1 do
      begin
        if FileExists(OS_CA_BUNDLE_PATHS[I]) and
           (SslCtxLoadVerifyLocations(CtxPtr, OS_CA_BUNDLE_PATHS[I], '') = 1) then
        begin
          TrustLoaded := True;
          Break;
        end;
      end;
    end;
  end;

  if not TrustLoaded then
  begin
    RecordTlsError('Failed to initialize TLS CA trust store.');
    DoneContext;
    Result := False;
    Exit;
  end;

  { Enforce peer verification on both CTX and SSL instance }
  SslCtxSetVerify(CtxPtr, SSL_VERIFY_PEER, nil);
  FnSetVerify(PsslPtr, SSL_VERIFY_PEER, nil);

  { Bind expected TLS hostname before FSSL.Connect (SAN/CN verification) }
  if Length(FExpectedHost) = 0 then
  begin
    RecordTlsError('Expected TLS hostname is empty.');
    DoneContext;
    Result := False;
    Exit;
  end;
  HostAnsi := AnsiString(FExpectedHost);
  if FnSet1Host(PsslPtr, PAnsiChar(HostAnsi)) <> 1 then
  begin
    RecordTlsError('Failed to configure OpenSSL hostname verification (SSL_set1_host).');
    DoneContext;
    Result := False;
    Exit;
  end;

  Result := True;
end;

function TPaymosSSLSocketHandler.DoVerifyCert: Boolean;
var
  PeerCert: PX509;
  VerifyCode: Integer;
begin
  Result := False;
  if (SSL = nil) or (SSL.SSL = nil) then
  begin
    RecordTlsError('TLS session unavailable during certificate verification.');
    DoneContext;
    Exit;
  end;

  PeerCert := SSL.PeerCertificate;
  if PeerCert = nil then
  begin
    RecordTlsError('TLS peer presented no certificate.');
    DoneContext;
    Exit;
  end;
  X509Free(PeerCert);

  VerifyCode := SSL.VerifyResult;
  if VerifyCode <> X509_V_OK then
  begin
    RecordTlsError('TLS peer certificate verification failed (X509 verify code ' +
                   IntToStr(VerifyCode) + ').');
    DoneContext;
    Exit;
  end;

  Result := True;
end;

{ TPaymosBoundedStream }

constructor TPaymosBoundedStream.Create(AMaxBytes: SizeInt; AStartTick: QWord;
  ATotalTimeoutMs: Integer);
begin
  inherited Create;
  FMaxBytes := AMaxBytes;
  FStartTick := AStartTick;
  FTotalTimeoutMs := ATotalTimeoutMs;
end;

function TPaymosBoundedStream.Write(const Buffer; Count: LongInt): LongInt;
begin
  if RemainingDeadlineMs(FStartTick, FTotalTimeoutMs) <= 0 then
    raise EPaymosMonotonicTimeout.Create('Response stream exceeded overall monotonic timeout.');
  if (Count < 0) or (Int64(Position) + Int64(Count) > Int64(FMaxBytes)) then
    raise EPaymosResponseTooLarge.Create('Response exceeded maximum allowed byte bound.');
  Result := inherited Write(Buffer, Count);
end;

{ TPaymosHttpTransferGuard }

constructor TPaymosHttpTransferGuard.Create(AStartTick: QWord; ATotalTimeoutMs: Integer;
  AMaxBytes: SizeInt; const AExpectedHost, ACaBundlePath: string);
begin
  inherited Create;
  FStartTick := AStartTick;
  FTotalTimeoutMs := ATotalTimeoutMs;
  FMaxBytes := AMaxBytes;
  FExpectedHost := AExpectedHost;
  FCaBundlePath := ACaBundlePath;
  FLastTlsError := '';
end;

procedure TPaymosHttpTransferGuard.HandleTlsError(const ADetail: string);
begin
  FLastTlsError := ADetail;
end;

procedure TPaymosHttpTransferGuard.HandleGetSocketHandler(Sender: TObject;
  const UseSSL: Boolean; out AHandler: TSocketHandler);
begin
  if Sender = nil then ;
  if UseSSL then
    AHandler := TPaymosSSLSocketHandler.CreateForHost(FExpectedHost, FCaBundlePath, @HandleTlsError)
  else
    AHandler := nil;
end;

procedure TPaymosHttpTransferGuard.HandleHeaders(Sender: TObject);
var
  Http: TFPHTTPClient;
  RemMs: Integer;
  I, ColonPos: Integer;
  TotalHeaderBytes, ContentLenVal: Int64;
  Line, HName, HVal: string;
begin
  RemMs := RemainingDeadlineMs(FStartTick, FTotalTimeoutMs);
  if RemMs <= 0 then
    raise EPaymosMonotonicTimeout.Create('Response headers exceeded overall monotonic timeout.');

  if not (Sender is TFPHTTPClient) then
    Exit;
  Http := TFPHTTPClient(Sender);

  if Http.ResponseHeaders.Count > PAYMOS_MAX_RESPONSE_HEADERS then
    raise EPaymosResponseTooLarge.Create('Response header count exceeded maximum allowed limit.');

  TotalHeaderBytes := 0;
  for I := 0 to Http.ResponseHeaders.Count - 1 do
  begin
    Line := Http.ResponseHeaders[I];
    Inc(TotalHeaderBytes, Int64(Length(Line)) + 2);
    if TotalHeaderBytes > PAYMOS_MAX_RESPONSE_HEADER_BYTES then
      raise EPaymosResponseTooLarge.Create('Response headers exceeded maximum size of 64 KiB.');

    ColonPos := Pos(':', Line);
    if ColonPos > 1 then
    begin
      HName := PaymosAsciiLower(Trim(Copy(Line, 1, ColonPos - 1)));
      if HName = 'content-length' then
      begin
        HVal := Trim(Copy(Line, ColonPos + 1, Length(Line) - ColonPos));
        if TryStrToInt64(HVal, ContentLenVal) and (ContentLenVal > Int64(FMaxBytes)) then
          raise EPaymosResponseTooLarge.Create('Response Content-Length exceeded maximum allowed size.');
      end;
    end;
  end;

  Http.IOTimeout := RemMs;
end;

procedure TPaymosHttpTransferGuard.HandleDataReceived(Sender: TObject;
  const ContentLength, CurrentPos: Int64);
var
  RemMs: Integer;
begin
  RemMs := RemainingDeadlineMs(FStartTick, FTotalTimeoutMs);
  if RemMs <= 0 then
    raise EPaymosMonotonicTimeout.Create('Response download exceeded overall monotonic timeout.');
  if (CurrentPos > Int64(FMaxBytes)) or
     ((ContentLength > 0) and (ContentLength > Int64(FMaxBytes))) then
    raise EPaymosResponseTooLarge.Create('Response body exceeded maximum allowed size.');
  if Sender is TFPHTTPClient then
    TFPHTTPClient(Sender).IOTimeout := RemMs;
end;

function DefaultUtcUnixClock: Int64;
begin
  Result := DateTimeToUnix(LocalTimeToUniversal(Now), False);
end;

procedure DefaultSleepMs(Ms: Integer);
begin
  if Ms > 0 then
    Sleep(Cardinal(Ms));
end;

function PaymosDefaultClientOptions(const ApiKey, ApiSecret: string): TPaymosClientOptions;
begin
  Result := Default(TPaymosClientOptions);
  Result.ApiKey := ApiKey;
  Result.ApiSecret := ApiSecret;
  Result.BaseUrl := PAYMOS_API_BASE_URL;
  Result.AllowLoopbackHttp := False;
  Result.CaBundlePath := '';
  Result.TimeoutMs := PAYMOS_DEFAULT_TIMEOUT_MS;
  Result.MaxRetries := PAYMOS_DEFAULT_MAX_RETRIES;
  Result.BaseDelayMs := PAYMOS_DEFAULT_BASE_DELAY_MS;
  Result.MaxResponseBytes := PAYMOS_DEFAULT_MAX_RESPONSE_BYTES;
  Result.UserAgent := PAYMOS_USER_AGENT;
end;

function IsSafeHttpMethod(const UpperMethod: string): Boolean; inline;
begin
  Result := (UpperMethod = 'GET') or (UpperMethod = 'HEAD') or (UpperMethod = 'OPTIONS');
end;

function ShouldRetryStatus(const UpperMethod: string; StatusCode: Integer): Boolean;
begin
  if UpperMethod = 'POST' then
    Result := StatusCode = 429
  else if IsSafeHttpMethod(UpperMethod) then
    Result := (StatusCode = 429) or ((StatusCode >= 500) and (StatusCode <= 599))
  else
    Result := False;
end;

function ComputeBackoffMs(BaseDelayMs, Attempt: Integer): Integer;
var
  Shifted: Int64;
begin
  if BaseDelayMs <= 0 then
  begin
    Result := 0;
    Exit;
  end;
  if Attempt >= 20 then
  begin
    Result := PAYMOS_MAX_RETRY_DELAY_MS;
    Exit;
  end;
  Shifted := Int64(BaseDelayMs) * (Int64(1) shl Attempt);
  if Shifted > PAYMOS_MAX_RETRY_DELAY_MS then
    Result := PAYMOS_MAX_RETRY_DELAY_MS
  else
    Result := Integer(Shifted);
end;

function ParseRetryAfterMs(const Headers: TPaymosHeaderArray): Integer;
var
  I, J: SizeInt;
  Val, Sig: string;
  FirstNonZero: SizeInt;
  Sec: Int64;
begin
  Result := 0;
  for I := 0 to Length(Headers) - 1 do
  begin
    if PaymosAsciiLower(Headers[I].Name) = 'retry-after' then
    begin
      Val := Trim(Headers[I].Value);
      if Length(Val) = 0 then
        Exit;
      for J := 1 to Length(Val) do
      begin
        if not PaymosIsAsciiDigit(Byte(Val[J])) then
          Exit;
      end;
      FirstNonZero := 1;
      while (FirstNonZero <= Length(Val)) and (Val[FirstNonZero] = '0') do
        Inc(FirstNonZero);
      if FirstNonZero > Length(Val) then
      begin
        Result := 0;
        Exit;
      end;
      Sig := Copy(Val, FirstNonZero, Length(Val) - FirstNonZero + 1);
      if Length(Sig) > 5 then
      begin
        Result := PAYMOS_MAX_RETRY_DELAY_MS;
        Exit;
      end;
      Sec := StrToInt64Def(Sig, 0);
      if Sec * 1000 > PAYMOS_MAX_RETRY_DELAY_MS then
        Result := PAYMOS_MAX_RETRY_DELAY_MS
      else
        Result := Integer(Sec * 1000);
      Exit;
    end;
  end;
end;

function IsValidBalanceCurrency(const Cur: string): Boolean;
var
  I: SizeInt;
  B: Byte;
begin
  if (Length(Cur) < 2) or (Length(Cur) > 16) then
  begin
    Result := False;
    Exit;
  end;
  for I := 1 to Length(Cur) do
  begin
    B := Byte(Cur[I]);
    if not (((B >= $41) and (B <= $5A)) or ((B >= $30) and (B <= $39))) then
    begin
      Result := False;
      Exit;
    end;
  end;
  Result := True;
end;

function IsValidBalanceAmount(const Val: string): Boolean;
var
  DotPos, I: SizeInt;
  IntPart, FracPart: string;
begin
  Result := False;
  if (Length(Val) = 0) or (Length(Val) > 40) then
    Exit;
  DotPos := Pos('.', Val);
  if DotPos > 0 then
  begin
    IntPart := Copy(Val, 1, DotPos - 1);
    FracPart := Copy(Val, DotPos + 1, Length(Val) - DotPos);
    if (Length(IntPart) = 0) or (Length(FracPart) < 1) or
       (Length(FracPart) > 18) or (Pos('.', FracPart) > 0) then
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

  for I := 1 to Length(IntPart) do
    if not PaymosIsAsciiDigit(Byte(IntPart[I])) then
      Exit;
  for I := 1 to Length(FracPart) do
    if not PaymosIsAsciiDigit(Byte(FracPart[I])) then
      Exit;

  Result := True;
end;

procedure SetSocketTimeoutMs(Sock: TSocket; TimeoutMs: Integer);
{$IFDEF UNIX}
var
  TV: TTimeVal;
begin
  if TimeoutMs < 1 then TimeoutMs := 1;
  TV.tv_sec := TimeoutMs div 1000;
  TV.tv_usec := (TimeoutMs mod 1000) * 1000;
  fpSetSockOpt(Sock, SOL_SOCKET, SO_RCVTIMEO, @TV, SizeOf(TV));
  fpSetSockOpt(Sock, SOL_SOCKET, SO_SNDTIMEO, @TV, SizeOf(TV));
end;
{$ELSE}
var
  MsVal: LongInt;
begin
  if TimeoutMs < 1 then TimeoutMs := 1;
  MsVal := TimeoutMs;
  fpSetSockOpt(Sock, SOL_SOCKET, SO_RCVTIMEO, @MsVal, SizeOf(MsVal));
  fpSetSockOpt(Sock, SOL_SOCKET, SO_SNDTIMEO, @MsVal, SizeOf(MsVal));
end;
{$ENDIF}

procedure AppendBytesToDyn(var Dest: TBytes; var DestLen: SizeInt;
  Src: PByte; SrcCount: SizeInt; MaxLimit: SizeInt);
var
  Need, NewCap: SizeInt;
begin
  if SrcCount <= 0 then
    Exit;
  Need := DestLen + SrcCount;
  if Need > MaxLimit then
    raise EPaymosResponseTooLarge.Create('IPv6 loopback response exceeded maximum byte bound.');
  if Need > Length(Dest) then
  begin
    NewCap := Length(Dest);
    if NewCap < 256 then NewCap := 256;
    while NewCap < Need do
      NewCap := NewCap * 2;
    if NewCap > MaxLimit then
      NewCap := MaxLimit;
    SetLength(Dest, NewCap);
  end;
  Move(Src^, Dest[DestLen], SrcCount);
  DestLen := Need;
end;

function DecodeChunkedBounded(const RawBody: TBytes; MaxBytes: SizeInt): TBytes;
var
  Idx, Len, LineEnd, SemiPos, ChunkSize, OutLen, NewCap: SizeInt;
  SizeHex: string;
  ParsedSize: Int64;
begin
  Result := nil;
  OutLen := 0;
  Idx := 0;
  Len := Length(RawBody);
  while Idx < Len do
  begin
    LineEnd := Idx;
    while (LineEnd + 1 < Len) and not ((RawBody[LineEnd] = 13) and (RawBody[LineEnd + 1] = 10)) do
      Inc(LineEnd);
    if LineEnd + 1 >= Len then
      raise EPaymosTransportError.CreateCode('invalid_transport_response',
        'Malformed chunked HTTP response from IPv6 loopback.');
    SizeHex := Trim(PaymosBytesToString(PaymosBytesSlice(RawBody, Idx, LineEnd - Idx)));
    SemiPos := Pos(';', SizeHex);
    if SemiPos > 0 then
      SizeHex := Trim(Copy(SizeHex, 1, SemiPos - 1));
    if (Length(SizeHex) = 0) or (not TryStrToInt64('$' + SizeHex, ParsedSize)) or (ParsedSize < 0) then
      raise EPaymosTransportError.CreateCode('invalid_transport_response',
        'Invalid chunk size in IPv6 loopback response.');
    ChunkSize := SizeInt(ParsedSize);
    Idx := LineEnd + 2;
    if ChunkSize = 0 then
      Break;
    if (Int64(OutLen) + Int64(ChunkSize) > Int64(MaxBytes)) or (Idx + ChunkSize + 2 > Len) then
      raise EPaymosResponseTooLarge.Create('Chunked response exceeded maximum byte bound.');
    if OutLen + ChunkSize > Length(Result) then
    begin
      NewCap := Length(Result);
      if NewCap < 256 then NewCap := 256;
      while NewCap < OutLen + ChunkSize do
        NewCap := NewCap * 2;
      if NewCap > MaxBytes then NewCap := MaxBytes;
      SetLength(Result, NewCap);
    end;
    Move(RawBody[Idx], Result[OutLen], ChunkSize);
    Inc(OutLen, ChunkSize);
    Inc(Idx, ChunkSize + 2);
  end;
  SetLength(Result, OutLen);
end;

{ TPaymosClient }

constructor TPaymosClient.Create(const Options: TPaymosClientOptions);
var
  RawBase, UA: string;
begin
  inherited Create;

  RawBase := Options.BaseUrl;
  if Length(RawBase) = 0 then
    RawBase := PAYMOS_API_BASE_URL;
  FBaseUrl := PaymosValidateApiBaseUrl(RawBase, Options.AllowLoopbackHttp);

  if (Length(Options.CaBundlePath) > 0) and PaymosHasControlChars(Options.CaBundlePath) then
    raise EPaymosAuthError.CreateCode('invalid_ca_bundle',
      'CaBundlePath must not contain control characters.');
  FCaBundlePath := Options.CaBundlePath;

  if (Length(Options.ApiKey) > 0) or (Length(Options.ApiSecret) > 0) then
  begin
    if (Length(Options.ApiKey) = 0) or (Length(Options.ApiSecret) = 0) then
      raise EPaymosAuthError.CreateCode('incomplete_credentials',
        'Both ApiKey and ApiSecret must be provided together.');
    FCredentials := PaymosNewCredentials(Options.ApiKey, Options.ApiSecret);
    FHasCredentials := True;
  end
  else
  begin
    FCredentials := Default(TPaymosCredentials);
    FHasCredentials := False;
  end;

  if Options.TimeoutMs = 0 then
    FTimeoutMs := PAYMOS_DEFAULT_TIMEOUT_MS
  else if (Options.TimeoutMs < 1) or (Options.TimeoutMs > PAYMOS_MAX_TIMEOUT_MS) then
    raise EPaymosAuthError.CreateCode('invalid_timeout',
      'TimeoutMs must be between 1 and 2147000.')
  else
    FTimeoutMs := Options.TimeoutMs;

  if (Options.MaxRetries < 0) or (Options.MaxRetries > PAYMOS_MAX_ALLOWED_RETRIES) then
    raise EPaymosAuthError.CreateCode('invalid_max_retries',
      'MaxRetries must be between 0 and 10.');
  FMaxRetries := Options.MaxRetries;

  if (Options.BaseDelayMs < 0) or (Options.BaseDelayMs > PAYMOS_MAX_RETRY_DELAY_MS) then
    raise EPaymosAuthError.CreateCode('invalid_base_delay',
      'BaseDelayMs must be between 0 and 60000.');
  FBaseDelayMs := Options.BaseDelayMs;

  if Options.MaxResponseBytes = 0 then
    FMaxResponseBytes := PAYMOS_DEFAULT_MAX_RESPONSE_BYTES
  else if (Options.MaxResponseBytes < 1) or (Options.MaxResponseBytes > PAYMOS_MAX_ALLOWED_RESPONSE_BYTES) then
    raise EPaymosAuthError.CreateCode('invalid_max_response_bytes',
      'MaxResponseBytes must be between 1 and 16777216.')
  else
    FMaxResponseBytes := Options.MaxResponseBytes;

  UA := Options.UserAgent;
  if Length(UA) = 0 then
    UA := PAYMOS_USER_AGENT;
  if (Length(UA) > 256) or PaymosHasControlChars(UA) then
    raise EPaymosAuthError.CreateCode('invalid_user_agent',
      'UserAgent must be 1..256 characters without control characters.');
  FUserAgent := UA;

  FTransportFunc := Options.TransportFunc;
  FTransportMethod := Options.TransportMethod;
  FClockFunc := Options.ClockFunc;
  FSleepProc := Options.SleepProc;
end;

function TPaymosClient.ToSafeString: string;
var
  CredDesc: string;
begin
  if FHasCredentials then
    CredDesc := PaymosCredentialsToSafeString(FCredentials)
  else
    CredDesc := 'anonymous';
  Result := 'TPaymosClient(base_url=' + FBaseUrl + ', credentials=' + CredDesc + ')';
end;

function TPaymosClient.GetSecrets: TPaymosStringArray;
begin
  Result := nil;
  if FHasCredentials then
  begin
    SetLength(Result, 2);
    Result[0] := FCredentials.ApiSecret;
    Result[1] := FCredentials.ApiKey;
  end;
end;

function TPaymosClient.ExtractExpectedHost: string;
var
  Rest: string;
  SlashPos, ColonPos: SizeInt;
begin
  if Copy(FBaseUrl, 1, 8) = 'https://' then
    Rest := Copy(FBaseUrl, 9, Length(FBaseUrl) - 8)
  else if Copy(FBaseUrl, 1, 7) = 'http://' then
    Rest := Copy(FBaseUrl, 8, Length(FBaseUrl) - 7)
  else
    Rest := FBaseUrl;

  SlashPos := Pos('/', Rest);
  if SlashPos > 0 then
    Rest := Copy(Rest, 1, SlashPos - 1);
  if (Length(Rest) > 0) and (Rest[1] = '[') then
  begin
    Result := '::1';
    Exit;
  end;
  ColonPos := Pos(':', Rest);
  if ColonPos > 0 then
    Rest := Copy(Rest, 1, ColonPos - 1);
  Result := Rest;
end;

function TPaymosClient.ExecuteIpv6LoopbackHttp(const Req: TPaymosHttpRequest;
  StartTick: QWord; TotalTimeoutMs: Integer): TPaymosHttpResponse;
var
  PortStr, Target, ReqHead, StatusLine, Line, HName, HVal: string;
  PortNum, RemMs, StatusCode, Space1, Space2, ColonPos, HCount: Integer;
  Sock: TSocket;
  Addr6: TInetSockAddr6;
  HeadBytes, RawBuf, BodySlice: TBytes;
  BufChunk: array[0..4095] of Byte;
  RawLen, SentTotal, SentNow, RecvNow, HeaderEndPos, I, MaxTotalBytes, LineStart: SizeInt;
  ContentLenVal: Int64;
  HasContentLen, IsChunked: Boolean;
begin
  Result := Default(TPaymosHttpResponse);

  { Parse port strictly from validated http://[::1]:<port> BaseUrl }
  PortStr := Copy(FBaseUrl, Length('http://[::1]:') + 1, Length(FBaseUrl));
  PortNum := StrToIntDef(PortStr, 0);
  if (PortNum < 1) or (PortNum > 65535) then
    raise EPaymosTransportError.CreateCode('transport_error', 'Invalid IPv6 loopback port.');

  RemMs := RemainingDeadlineMs(StartTick, TotalTimeoutMs);
  if RemMs <= 0 then
    raise EPaymosTransportError.CreateCode('timeout', 'Paymos API request exceeded overall timeout.');

  Sock := fpSocket(AF_INET6, SOCK_STREAM, 0);
  if Sock < 0 then
    raise EPaymosTransportError.CreateCode('transport_error', 'Failed to allocate AF_INET6 socket.');

  try
    SetSocketTimeoutMs(Sock, RemMs);
    Addr6 := Default(TInetSockAddr6);
    Addr6.sin6_family := AF_INET6;
    Addr6.sin6_port := htons(Word(PortNum));
    Addr6.sin6_addr.u6_addr8[15] := 1; { ::1 }

    if fpConnect(Sock, @Addr6, SizeOf(Addr6)) <> 0 then
      raise EPaymosTransportError.CreateCode('transport_error', 'Failed to connect to IPv6 loopback host.');

    Target := Req.Path + Req.Query;
    ReqHead := Req.Method + ' ' + Target + ' HTTP/1.1' + #13#10 +
               'Host: [::1]:' + IntToStr(PortNum) + #13#10 +
               'Connection: close' + #13#10;
    for I := 0 to Length(Req.Headers) - 1 do
      ReqHead := ReqHead + Req.Headers[I].Name + ': ' + Req.Headers[I].Value + #13#10;
    if Length(Req.Body) > 0 then
      ReqHead := ReqHead + 'Content-Length: ' + IntToStr(Length(Req.Body)) + #13#10;
    ReqHead := ReqHead + #13#10;

    HeadBytes := PaymosStringToBytes(ReqHead);
    SentTotal := 0;
    while SentTotal < Length(HeadBytes) do
    begin
      RemMs := RemainingDeadlineMs(StartTick, TotalTimeoutMs);
      if RemMs <= 0 then
        raise EPaymosTransportError.CreateCode('timeout', 'IPv6 loopback send exceeded timeout.');
      SetSocketTimeoutMs(Sock, RemMs);
      SentNow := fpSend(Sock, @HeadBytes[SentTotal], Length(HeadBytes) - SentTotal,
        {$IFDEF LINUX}MSG_NOSIGNAL{$ELSE}0{$ENDIF});
      if SentNow <= 0 then
        raise EPaymosTransportError.CreateCode('transport_error', 'Failed sending HTTP headers over IPv6 loopback.');
      Inc(SentTotal, SentNow);
    end;

    SentTotal := 0;
    while SentTotal < Length(Req.Body) do
    begin
      RemMs := RemainingDeadlineMs(StartTick, TotalTimeoutMs);
      if RemMs <= 0 then
        raise EPaymosTransportError.CreateCode('timeout', 'IPv6 loopback body send exceeded timeout.');
      SetSocketTimeoutMs(Sock, RemMs);
      SentNow := fpSend(Sock, @Req.Body[SentTotal], Length(Req.Body) - SentTotal,
        {$IFDEF LINUX}MSG_NOSIGNAL{$ELSE}0{$ENDIF});
      if SentNow <= 0 then
        raise EPaymosTransportError.CreateCode('transport_error', 'Failed sending HTTP body over IPv6 loopback.');
      Inc(SentTotal, SentNow);
    end;

    { Bounded header + body read with monotonic deadline }
    RawBuf := nil;
    RawLen := 0;
    HeaderEndPos := -1;
    MaxTotalBytes := PAYMOS_MAX_RESPONSE_HEADER_BYTES + Req.MaxResponseBytes + 16;
    HasContentLen := False;
    ContentLenVal := -1;
    IsChunked := False;

    while True do
    begin
      RemMs := RemainingDeadlineMs(StartTick, TotalTimeoutMs);
      if RemMs <= 0 then
        raise EPaymosTransportError.CreateCode('timeout', 'IPv6 loopback response exceeded overall timeout.');
      SetSocketTimeoutMs(Sock, RemMs);

      RecvNow := fpRecv(Sock, @BufChunk[0], SizeOf(BufChunk), 0);
      if RecvNow = 0 then
        Break;
      if RecvNow < 0 then
      begin
        if RemainingDeadlineMs(StartTick, TotalTimeoutMs) <= 0 then
          raise EPaymosTransportError.CreateCode('timeout', 'IPv6 loopback receive timed out.');
        raise EPaymosTransportError.CreateCode('transport_error', 'IPv6 loopback socket read failed.');
      end;

      try
        AppendBytesToDyn(RawBuf, RawLen, @BufChunk[0], RecvNow, MaxTotalBytes);
      except
        on EPaymosResponseTooLarge do
          raise EPaymosTransportError.CreateCode('response_too_large',
            'Paymos API response exceeded maximum size of ' + IntToStr(Req.MaxResponseBytes) + ' bytes.');
      end;

      if HeaderEndPos < 0 then
      begin
        for I := 0 to RawLen - 4 do
        begin
          if (RawBuf[I] = 13) and (RawBuf[I + 1] = 10) and
             (RawBuf[I + 2] = 13) and (RawBuf[I + 3] = 10) then
          begin
            HeaderEndPos := I;
            Break;
          end;
        end;
        if (HeaderEndPos < 0) and (RawLen > PAYMOS_MAX_RESPONSE_HEADER_BYTES) then
          raise EPaymosTransportError.CreateCode('response_too_large',
            'Paymos API response headers exceeded 64 KiB.');
        if HeaderEndPos >= 0 then
        begin
          if HeaderEndPos > PAYMOS_MAX_RESPONSE_HEADER_BYTES then
            raise EPaymosTransportError.CreateCode('response_too_large',
              'Paymos API response headers exceeded 64 KiB.');

          { Parse status line & headers immediately for early Content-Length enforcement }
          LineStart := 0;
          HCount := 0;
          StatusLine := '';
          while LineStart < HeaderEndPos do
          begin
            I := LineStart;
            while (I + 1 < HeaderEndPos) and not ((RawBuf[I] = 13) and (RawBuf[I + 1] = 10)) do
              Inc(I);
            if I + 1 >= HeaderEndPos then
              I := HeaderEndPos;
            Line := PaymosBytesToString(PaymosBytesSlice(RawBuf, LineStart, I - LineStart));
            if Length(StatusLine) = 0 then
              StatusLine := Line
            else
            begin
              Inc(HCount);
              if HCount > PAYMOS_MAX_RESPONSE_HEADERS then
                raise EPaymosTransportError.CreateCode('response_too_large',
                  'Paymos API response header count exceeded 256.');
              ColonPos := Pos(':', Line);
              if ColonPos > 1 then
              begin
                HName := Trim(Copy(Line, 1, ColonPos - 1));
                HVal := Trim(Copy(Line, ColonPos + 1, Length(Line) - ColonPos));
                SetLength(Result.Headers, HCount);
                Result.Headers[HCount - 1].Name := HName;
                Result.Headers[HCount - 1].Value := HVal;
                if PaymosAsciiLower(HName) = 'content-length' then
                begin
                  if TryStrToInt64(HVal, ContentLenVal) then
                  begin
                    HasContentLen := True;
                    if ContentLenVal > Int64(Req.MaxResponseBytes) then
                      raise EPaymosTransportError.CreateCode('response_too_large',
                        'Paymos API response Content-Length exceeded maximum size of ' +
                        IntToStr(Req.MaxResponseBytes) + ' bytes.');
                  end;
                end
                else if (PaymosAsciiLower(HName) = 'transfer-encoding') and
                        (Pos('chunked', PaymosAsciiLower(HVal)) > 0) then
                  IsChunked := True;
              end;
            end;
            LineStart := I + 2;
          end;

          Space1 := Pos(' ', StatusLine);
          if Space1 <= 0 then
            raise EPaymosTransportError.CreateCode('invalid_transport_response',
              'Malformed HTTP status line from IPv6 loopback.');
          Line := Trim(Copy(StatusLine, Space1 + 1, Length(StatusLine) - Space1));
          Space2 := Pos(' ', Line);
          if Space2 > 0 then
            Line := Copy(Line, 1, Space2 - 1);
          StatusCode := StrToIntDef(Line, 0);
          Result.StatusCode := StatusCode;
        end;
      end;

      if (HeaderEndPos >= 0) and (not IsChunked) then
      begin
        if (RawLen - (HeaderEndPos + 4)) > Req.MaxResponseBytes then
          raise EPaymosTransportError.CreateCode('response_too_large',
            'Paymos API response exceeded maximum size of ' + IntToStr(Req.MaxResponseBytes) + ' bytes.');
        if HasContentLen and (Int64(RawLen - (HeaderEndPos + 4)) >= ContentLenVal) then
          Break;
      end;
    end;

    if HeaderEndPos < 0 then
      raise EPaymosTransportError.CreateCode('invalid_transport_response',
        'Incomplete HTTP response from IPv6 loopback.');

    BodySlice := PaymosBytesSlice(RawBuf, HeaderEndPos + 4, RawLen - (HeaderEndPos + 4));
    if IsChunked then
    begin
      try
        Result.Body := DecodeChunkedBounded(BodySlice, Req.MaxResponseBytes);
      except
        on EPaymosResponseTooLarge do
          raise EPaymosTransportError.CreateCode('response_too_large',
            'Paymos API chunked response exceeded maximum size of ' + IntToStr(Req.MaxResponseBytes) + ' bytes.');
      end;
    end
    else
    begin
      if HasContentLen and (ContentLenVal >= 0) and (Int64(Length(BodySlice)) > ContentLenVal) then
        BodySlice := PaymosBytesSlice(BodySlice, 0, SizeInt(ContentLenVal));
      if Length(BodySlice) > Req.MaxResponseBytes then
        raise EPaymosTransportError.CreateCode('response_too_large',
          'Paymos API response exceeded maximum size of ' + IntToStr(Req.MaxResponseBytes) + ' bytes.');
      Result.Body := BodySlice;
    end;
  finally
    CloseSocket(Sock);
  end;
end;

function TPaymosClient.DefaultTransport(const Req: TPaymosHttpRequest;
  StartTick: QWord; TotalTimeoutMs: Integer): TPaymosHttpResponse;
var
  Http: TFPHTTPClient;
  ReqStream: TMemoryStream;
  RespStream: TPaymosBoundedStream;
  Guard: TPaymosHttpTransferGuard;
  I, ColonPos, HCount: SizeInt;
  RemMs: Integer;
  Line, HName, HVal, TlsHint: string;
begin
  Result := Default(TPaymosHttpResponse);

  { Standard FPC TInetSocket is IPv4-only; use explicit AF_INET6 helper for opted-in http://[::1]:<port> }
  if Copy(Req.Url, 1, 13) = 'http://[::1]:' then
  begin
    Result := ExecuteIpv6LoopbackHttp(Req, StartTick, TotalTimeoutMs);
    Exit;
  end;

  RemMs := RemainingDeadlineMs(StartTick, TotalTimeoutMs);
  if RemMs <= 0 then
    raise EPaymosTransportError.CreateCode('timeout',
      'Paymos API request exceeded overall monotonic timeout.');

  Http := nil;
  ReqStream := nil;
  RespStream := nil;
  Guard := nil;
  try
    Http := TFPHTTPClient.Create(nil);
    RespStream := TPaymosBoundedStream.Create(Req.MaxResponseBytes, StartTick, TotalTimeoutMs);
    Guard := TPaymosHttpTransferGuard.Create(StartTick, TotalTimeoutMs,
      Req.MaxResponseBytes, ExtractExpectedHost, FCaBundlePath);

    Http.AllowRedirect := False;
    Http.ConnectTimeout := ClampConnectTimeoutMs(RemMs);
    Http.IOTimeout := RemMs;
    Http.OnGetSocketHandler := @Guard.HandleGetSocketHandler;
    Http.OnHeaders := @Guard.HandleHeaders;
    Http.OnDataReceived := @Guard.HandleDataReceived;

    for I := 0 to Length(Req.Headers) - 1 do
      Http.AddHeader(Req.Headers[I].Name, Req.Headers[I].Value);

    if Length(Req.Body) > 0 then
    begin
      ReqStream := TMemoryStream.Create;
      ReqStream.WriteBuffer(Req.Body[0], Length(Req.Body));
      ReqStream.Position := 0;
      Http.RequestBody := ReqStream;
    end;

    try
      Http.HTTPMethod(Req.Method, Req.Url, RespStream, []);
    except
      on E: EPaymosResponseTooLarge do
        raise EPaymosTransportError.CreateCode('response_too_large',
          'Paymos API response exceeded maximum size of ' + IntToStr(Req.MaxResponseBytes) + ' bytes.');
      on E: EPaymosMonotonicTimeout do
        raise EPaymosTransportError.CreateCode('timeout',
          'Paymos API request exceeded monotonic timeout.');
      on E: EPaymosTlsVerificationFailed do
        raise EPaymosTransportError.CreateCode('tls_error',
          PaymosRedactSecrets(E.Message, GetSecrets));
      on E: Exception do
      begin
        TlsHint := Guard.LastTlsError;
        if Length(TlsHint) > 0 then
          raise EPaymosTransportError.CreateCode('tls_error',
            PaymosRedactSecrets('Paymos TLS verification failed: ' + TlsHint, GetSecrets));
        if RemainingDeadlineMs(StartTick, TotalTimeoutMs) <= 0 then
          raise EPaymosTransportError.CreateCode('timeout',
            'Paymos API request exceeded monotonic timeout.');
        raise EPaymosTransportError.CreateCode('transport_error',
          PaymosRedactSecrets('Paymos transport error: ' + E.Message, GetSecrets));
      end;
    end;

    Result.StatusCode := Http.ResponseStatusCode;

    HCount := 0;
    SetLength(Result.Headers, Http.ResponseHeaders.Count);
    for I := 0 to Http.ResponseHeaders.Count - 1 do
    begin
      Line := Http.ResponseHeaders[I];
      ColonPos := Pos(':', Line);
      if ColonPos > 1 then
      begin
        HName := Trim(Copy(Line, 1, ColonPos - 1));
        HVal := Trim(Copy(Line, ColonPos + 1, Length(Line) - ColonPos));
        Result.Headers[HCount].Name := HName;
        Result.Headers[HCount].Value := HVal;
        Inc(HCount);
      end;
    end;
    SetLength(Result.Headers, HCount);

    SetLength(Result.Body, RespStream.Size);
    if RespStream.Size > 0 then
    begin
      RespStream.Position := 0;
      RespStream.ReadBuffer(Result.Body[0], RespStream.Size);
    end;
  finally
    { Free Http BEFORE ReqStream since Http.RequestBody references ReqStream }
    Http.Free;
    ReqStream.Free;
    RespStream.Free;
    Guard.Free;
  end;
end;

function TPaymosClient.ExecuteTransport(const Req: TPaymosHttpRequest;
  StartTick: QWord; TotalTimeoutMs: Integer): TPaymosHttpResponse;
begin
  if Assigned(FTransportMethod) then
    Result := FTransportMethod(Req)
  else if Assigned(FTransportFunc) then
    Result := FTransportFunc(Req)
  else
    Result := DefaultTransport(Req, StartTick, TotalTimeoutMs);
end;

procedure TPaymosClient.RequireCredentials(const Operation: string);
begin
  if not FHasCredentials then
    raise EPaymosAuthError.CreateCode('missing_credentials',
      Operation + ' requires configured Paymos credentials.');
end;

procedure TPaymosClient.ValidateInvoiceResponsePaymentUrl(const RawJson: RawByteString);
var
  Parsed, UrlData: TJSONData;
  Obj: TJSONObject;
begin
  if Length(Trim(RawJson)) = 0 then
    Exit;
  Parsed := nil;
  try
    try
      Parsed := GetJSON(RawJson);
    except
      Exit;
    end;
    if (Parsed <> nil) and (Parsed.JSONType = jtObject) then
    begin
      Obj := TJSONObject(Parsed);
      UrlData := Obj.Find('payment_url');
      if (UrlData <> nil) and (UrlData.JSONType <> jtNull) then
      begin
        if UrlData.JSONType <> jtString then
          raise EPaymosCheckoutUrlError.CreateCode('invalid_payment_url',
            'Paymos API returned a non-string payment_url value.');
        if not PaymosIsSafeCheckoutUrl(UrlData.AsString) then
          raise EPaymosCheckoutUrlError.CreateCode('invalid_payment_url',
            'Paymos API returned a payment_url outside the allowlisted Hosted Checkout origins.');
      end;
    end;
  finally
    Parsed.Free;
  end;
end;

procedure AppendHeader(var Headers: TPaymosHeaderArray; const Name, Value: string);
var
  N: SizeInt;
begin
  N := Length(Headers);
  SetLength(Headers, N + 1);
  Headers[N].Name := Name;
  Headers[N].Value := Value;
end;

function TPaymosClient.RequestRaw(const Method, Path: string;
  const QueryParams: TPaymosQueryParamArray; const BodyStr: RawByteString;
  const IdempotencyKey: string; Authenticated: Boolean): RawByteString;
var
  UpperMethod, CleanQuery, Url, ErrCode, ErrMsg, ErrCat, SafeMsg: string;
  BodyBytes: TBytes;
  Req: TPaymosHttpRequest;
  Resp: TPaymosHttpResponse;
  Signed: TPaymosSignedRequest;
  Attempt, Backoff, RetryAfter, DelayMs, RemMs: Integer;
  StartTick: QWord;
  Ts: Int64;
  Secrets: TPaymosStringArray;
  Problem: TPaymosProblemDetails;
  TransportErr: Boolean;
  TransportErrCode, TransportErrMsg: string;
  ParsedCheck: TJSONData;
begin
  Result := '';
  StartTick := GetTickCount64;
  UpperMethod := PaymosAsciiUpper(Method);
  CleanQuery := PaymosBuildCanonicalQuery(QueryParams);

  if Length(IdempotencyKey) > 0 then
  begin
    if (Length(IdempotencyKey) > 128) or PaymosHasControlChars(IdempotencyKey) then
      raise EPaymosPayloadError.CreateField('idempotency_key', 'invalid_idempotency_key',
        'Idempotency-Key must be 1..128 characters without control characters.');
  end;

  if Authenticated then
    RequireCredentials(UpperMethod + ' ' + Path);

  BodyBytes := PaymosStringToBytes(BodyStr);
  Url := FBaseUrl + Path + CleanQuery;
  Secrets := GetSecrets;

  for Attempt := 0 to FMaxRetries do
  begin
    RemMs := RemainingDeadlineMs(StartTick, FTimeoutMs);
    if RemMs <= 0 then
      raise EPaymosTransportError.CreateCode('timeout',
        'Paymos API request exceeded overall monotonic timeout.');

    Req := Default(TPaymosHttpRequest);
    Req.Method := UpperMethod;
    Req.Url := Url;
    Req.Path := Path;
    Req.Query := CleanQuery;
    Req.Body := BodyBytes;
    Req.TimeoutMs := RemMs;
    Req.MaxResponseBytes := FMaxResponseBytes;

    AppendHeader(Req.Headers, 'Accept', 'application/json');
    AppendHeader(Req.Headers, 'User-Agent', FUserAgent);
    AppendHeader(Req.Headers, 'Cache-Control', 'no-store');

    if Authenticated then
    begin
      if Assigned(FClockFunc) then
        Ts := FClockFunc()
      else
        Ts := DefaultUtcUnixClock;
      Signed := PaymosSignRequestBytes(FCredentials, UpperMethod, Path, CleanQuery, BodyBytes, Ts);
      AppendHeader(Req.Headers, PAYMOS_AUTHORIZATION_HEADER, Signed.Authorization);
      AppendHeader(Req.Headers, PAYMOS_TIMESTAMP_HEADER, Signed.Timestamp);
    end;

    if Length(BodyBytes) > 0 then
      AppendHeader(Req.Headers, 'Content-Type', 'application/json');
    if Length(IdempotencyKey) > 0 then
      AppendHeader(Req.Headers, PAYMOS_IDEMPOTENCY_KEY_HEADER, IdempotencyKey);

    TransportErr := False;
    TransportErrCode := '';
    TransportErrMsg := '';
    Resp := Default(TPaymosHttpResponse);

    try
      Resp := ExecuteTransport(Req, StartTick, FTimeoutMs);
    except
      on E: EPaymosTransportError do
      begin
        TransportErr := True;
        TransportErrCode := E.ErrorCode;
        TransportErrMsg := PaymosRedactSecrets(E.Message, Secrets);
      end;
      on E: EPaymosError do
        raise;
      on E: Exception do
      begin
        TransportErr := True;
        TransportErrCode := 'transport_error';
        TransportErrMsg := PaymosRedactSecrets('Paymos transport error: ' + E.Message, Secrets);
      end;
    end;

    if TransportErr then
    begin
      if (Attempt < FMaxRetries) and IsSafeHttpMethod(UpperMethod) and
         ((TransportErrCode = 'transport_error') or (TransportErrCode = 'timeout')) then
      begin
        DelayMs := ComputeBackoffMs(FBaseDelayMs, Attempt);
        RemMs := RemainingDeadlineMs(StartTick, FTimeoutMs);
        if (RemMs <= 0) or (DelayMs >= RemMs) then
          raise EPaymosTransportError.CreateCode('timeout',
            'Paymos API retry backoff would exceed overall monotonic timeout.');
        if DelayMs > 0 then
        begin
          if Assigned(FSleepProc) then FSleepProc(DelayMs) else DefaultSleepMs(DelayMs);
        end;
        Continue;
      end;
      raise EPaymosTransportError.CreateCode(TransportErrCode, TransportErrMsg);
    end;

    if (Resp.StatusCode < 100) or (Resp.StatusCode > 599) then
      raise EPaymosTransportError.CreateCode('invalid_transport_response',
        'Transport returned HTTP status outside 100..599.');

    if (Resp.StatusCode >= 300) and (Resp.StatusCode <= 399) then
      raise EPaymosTransportError.CreateCode('redirect_rejected',
        'Paymos API client refuses HTTP ' + IntToStr(Resp.StatusCode) + ' redirects fail-closed.',
        Resp.StatusCode);

    if Length(Resp.Body) > FMaxResponseBytes then
      raise EPaymosTransportError.CreateCode('response_too_large',
        'Paymos API response exceeded maximum size of ' + IntToStr(FMaxResponseBytes) + ' bytes.',
        Resp.StatusCode);

    if (Attempt < FMaxRetries) and ShouldRetryStatus(UpperMethod, Resp.StatusCode) then
    begin
      Backoff := ComputeBackoffMs(FBaseDelayMs, Attempt);
      RetryAfter := ParseRetryAfterMs(Resp.Headers);
      if RetryAfter > Backoff then
        DelayMs := RetryAfter
      else
        DelayMs := Backoff;
      if DelayMs > PAYMOS_MAX_RETRY_DELAY_MS then
        DelayMs := PAYMOS_MAX_RETRY_DELAY_MS;
      RemMs := RemainingDeadlineMs(StartTick, FTimeoutMs);
      if (RemMs <= 0) or (DelayMs >= RemMs) then
        raise EPaymosTransportError.CreateCode('timeout',
          'Paymos API retry delay would exceed overall monotonic timeout.', Resp.StatusCode);
      if DelayMs > 0 then
      begin
        if Assigned(FSleepProc) then FSleepProc(DelayMs) else DefaultSleepMs(DelayMs);
      end;
      Continue;
    end;

    if (Resp.StatusCode < 200) or (Resp.StatusCode > 299) then
    begin
      Problem := PaymosParseProblemDetails(PaymosBytesToString(Resp.Body),
        Resp.StatusCode, Secrets);
      ErrCat := PaymosErrorCategoryForStatus(Resp.StatusCode);
      if Problem.HasCode then
        ErrCode := Problem.Code
      else
        ErrCode := ErrCat;
      if Length(Problem.Detail) > 0 then
        ErrMsg := Problem.Detail
      else if Length(Problem.Title) > 0 then
        ErrMsg := Problem.Title
      else
        ErrMsg := 'Paymos API error (HTTP ' + IntToStr(Resp.StatusCode) + ').';
      SafeMsg := PaymosRedactSecrets(ErrMsg, Secrets);
      raise EPaymosApiError.CreateApi(ErrCode, SafeMsg, ErrCat, Resp.StatusCode, Problem);
    end;

    if Length(Resp.Body) = 0 then
    begin
      Result := '{}';
      Exit;
    end;

    if not PaymosIsValidUtf8(Resp.Body) then
      raise EPaymosTransportError.CreateCode('invalid_utf8',
        'Paymos API returned invalid UTF-8 response bytes.', Resp.StatusCode);

    Result := PaymosBytesToString(Resp.Body);
    ParsedCheck := nil;
    try
      try
        ParsedCheck := GetJSON(Result);
      except
        raise EPaymosTransportError.CreateCode('invalid_json',
          'Paymos API returned malformed JSON.', Resp.StatusCode);
      end;
    finally
      ParsedCheck.Free;
    end;
    Exit;
  end;

  raise EPaymosTransportError.CreateCode('retries_exhausted',
    'Paymos request exhausted retries.');
end;

function ValidatePrefixedResourceId(const Val, Prefix, FieldName: string): string;
begin
  Result := PaymosValidatePathIdSegment(Val, FieldName);
  if (Length(Result) <= Length(Prefix)) or (Copy(Result, 1, Length(Prefix)) <> Prefix) then
    raise EPaymosPayloadError.CreateField(FieldName, 'invalid_resource_id',
      FieldName + ' must start with ''' + Prefix + ''' followed by a valid identifier.');
end;

function TPaymosClient.GetTime: Int64;
var
  RawJson: RawByteString;
begin
  { GET /v1/time is an anonymous unsigned probe — NEVER attach auth headers }
  RawJson := RequestRaw('GET', '/v1/time', nil, '', '', False);
  Result := PaymosParseServerTime(RawJson);
end;

function TPaymosClient.GetBalances: TPaymosBalanceArray;
var
  RawJson: RawByteString;
  Parsed, ItemData, CurData, AvailData: TJSONData;
  Arr: TJSONArray;
  Obj: TJSONObject;
  CurStr, AvailStr: string;
  I: Integer;
begin
  Result := nil;
  RawJson := RequestRaw('GET', '/v1/balances', nil, '', '', True);
  Parsed := nil;
  try
    Parsed := GetJSON(RawJson);
    if (Parsed = nil) or (Parsed.JSONType <> jtArray) then
      raise EPaymosTransportError.CreateCode('invalid_response',
        'GET /v1/balances response must be a top-level JSON array.');
    Arr := TJSONArray(Parsed);
    SetLength(Result, Arr.Count);
    for I := 0 to Arr.Count - 1 do
    begin
      ItemData := Arr.Items[I];
      if (ItemData = nil) or (ItemData.JSONType <> jtObject) then
        raise EPaymosTransportError.CreateCode('invalid_response',
          'GET /v1/balances element must be a JSON object.');
      Obj := TJSONObject(ItemData);
      CurData := Obj.Find('currency');
      AvailData := Obj.Find('available');
      if (CurData = nil) or (CurData.JSONType <> jtString) or
         (AvailData = nil) or (AvailData.JSONType <> jtString) then
        raise EPaymosTransportError.CreateCode('invalid_response',
          'GET /v1/balances element missing string currency/available fields.');
      CurStr := CurData.AsString;
      AvailStr := AvailData.AsString;
      if not IsValidBalanceCurrency(CurStr) then
        raise EPaymosTransportError.CreateCode('invalid_response',
          'GET /v1/balances element contains invalid currency code.');
      if not IsValidBalanceAmount(AvailStr) then
        raise EPaymosTransportError.CreateCode('invalid_response',
          'GET /v1/balances element contains invalid decimal available amount.');
      Result[I].Currency := CurStr;
      Result[I].Available := AvailStr;
    end;
  finally
    Parsed.Free;
  end;
end;

function TPaymosClient.CreateInvoice(const Req: TPaymosCreateInvoiceRequest;
  const IdempotencyKey: string): RawByteString;
var
  Body: string;
begin
  Body := PaymosCreateInvoiceToJson(Req);
  Result := RequestRaw('POST', '/v1/invoices', nil, Body, IdempotencyKey, True);
  ValidateInvoiceResponsePaymentUrl(Result);
end;

function TPaymosClient.GetInvoice(const InvoiceId: string): RawByteString;
var
  CleanId: string;
begin
  CleanId := ValidatePrefixedResourceId(InvoiceId, 'inv_', 'invoice_id');
  Result := RequestRaw('GET', '/v1/invoices/' + CleanId, nil, '', '', True);
  ValidateInvoiceResponsePaymentUrl(Result);
end;

function TPaymosClient.ListInvoices(const Query: TPaymosQueryParamArray): RawByteString;
begin
  Result := RequestRaw('GET', '/v1/invoices', Query, '', '', True);
end;

function TPaymosClient.CancelInvoice(const InvoiceId: string;
  const Req: TPaymosCancelInvoiceRequest; const IdempotencyKey: string): RawByteString;
var
  CleanId, Body: string;
begin
  CleanId := ValidatePrefixedResourceId(InvoiceId, 'inv_', 'invoice_id');
  Body := PaymosCancelInvoiceToJson(Req);
  Result := RequestRaw('POST', '/v1/invoices/' + CleanId + '/cancel', nil, Body, IdempotencyKey, True);
  ValidateInvoiceResponsePaymentUrl(Result);
end;

function TPaymosClient.ConfirmInvoicePayment(const InvoiceId, Currency, Network: string;
  const IdempotencyKey: string): RawByteString;
var
  CleanId, Body: string;
begin
  CleanId := ValidatePrefixedResourceId(InvoiceId, 'inv_', 'invoice_id');
  Body := PaymosConfirmPaymentToJson(Currency, Network);
  Result := RequestRaw('POST', '/v1/invoices/' + CleanId + '/confirm-payment', nil, Body, IdempotencyKey, True);
  ValidateInvoiceResponsePaymentUrl(Result);
end;

function TPaymosClient.SimulateInvoicePayment(const InvoiceId, Stage: string): RawByteString;
var
  CleanId, Body: string;
begin
  CleanId := ValidatePrefixedResourceId(InvoiceId, 'inv_', 'invoice_id');
  Body := PaymosSimulateInvoicePaymentToJson(Stage);
  Result := RequestRaw('POST', '/v1/sandbox/invoices/' + CleanId + '/simulate-payment', nil, Body, '', True);
  ValidateInvoiceResponsePaymentUrl(Result);
end;

function TPaymosClient.CreatePaymentChannel(const Req: TPaymosCreatePaymentChannelRequest;
  const IdempotencyKey: string): RawByteString;
var
  Body: string;
begin
  Body := PaymosCreatePaymentChannelToJson(Req);
  Result := RequestRaw('POST', '/v1/payment-channels', nil, Body, IdempotencyKey, True);
end;

function TPaymosClient.GetPaymentChannel(const ChannelId: string): RawByteString;
begin
  Result := RequestRaw('GET',
    '/v1/payment-channels/' + ValidatePrefixedResourceId(ChannelId, 'pc_', 'channel_id'),
    nil, '', '', True);
end;

function TPaymosClient.ListPaymentChannels(const Query: TPaymosQueryParamArray): RawByteString;
begin
  Result := RequestRaw('GET', '/v1/payment-channels', Query, '', '', True);
end;

function TPaymosClient.BlockPaymentChannel(const ChannelId: string): RawByteString;
begin
  Result := RequestRaw('POST',
    '/v1/payment-channels/' + ValidatePrefixedResourceId(ChannelId, 'pc_', 'channel_id') + '/block',
    nil, '', '', True);
end;

function TPaymosClient.UnblockPaymentChannel(const ChannelId: string): RawByteString;
begin
  Result := RequestRaw('POST',
    '/v1/payment-channels/' + ValidatePrefixedResourceId(ChannelId, 'pc_', 'channel_id') + '/unblock',
    nil, '', '', True);
end;

function TPaymosClient.SimulatePaymentChannelDeposit(const ChannelId, Amount, Currency, Network: string;
  const Stage: string): RawByteString;
var
  Body: string;
begin
  Body := PaymosSimulateChannelDepositToJson(Amount, Currency, Network, Stage);
  Result := RequestRaw('POST',
    '/v1/sandbox/payment-channels/' + ValidatePrefixedResourceId(ChannelId, 'pc_', 'channel_id') + '/simulate-deposit',
    nil, Body, '', True);
end;

function TPaymosClient.ListPaymentChannelDeposits(const Query: TPaymosQueryParamArray): RawByteString;
begin
  Result := RequestRaw('GET', '/v1/payment-channel-deposits', Query, '', '', True);
end;

function TPaymosClient.GetPaymentChannelDeposit(const DepositId: string): RawByteString;
var
  CleanId: string;
begin
  CleanId := ValidatePrefixedResourceId(DepositId, 'pcd_', 'deposit_id');
  Result := RequestRaw('GET', '/v1/payment-channel-deposits/' + CleanId, nil, '', '', True);
end;

function TPaymosClient.CreateRefund(const Req: TPaymosCreateRefundRequest;
  const IdempotencyKey: string): RawByteString;
var
  Body: string;
begin
  Body := PaymosCreateRefundToJson(Req);
  Result := RequestRaw('POST', '/v1/refunds', nil, Body, IdempotencyKey, True);
end;

function TPaymosClient.GetRefund(const RefundId: string): RawByteString;
var
  CleanId: string;
begin
  CleanId := ValidatePrefixedResourceId(RefundId, 'wdr_', 'refund_id');
  Result := RequestRaw('GET', '/v1/refunds/' + CleanId, nil, '', '', True);
end;

function TPaymosClient.ListRefunds(const Query: TPaymosQueryParamArray): RawByteString;
begin
  Result := RequestRaw('GET', '/v1/refunds', Query, '', '', True);
end;

function TPaymosClient.SimulateRefund(const RefundId, Status: string): RawByteString;
var
  CleanId, Body: string;
begin
  CleanId := ValidatePrefixedResourceId(RefundId, 'wdr_', 'refund_id');
  Body := PaymosSimulateRefundToJson(Status);
  Result := RequestRaw('POST', '/v1/sandbox/refunds/' + CleanId + '/simulate', nil, Body, '', True);
end;

function TPaymosClient.CreateWithdrawal(const Req: TPaymosCreateWithdrawalRequest;
  const IdempotencyKey: string): RawByteString;
var
  Body: string;
begin
  Body := PaymosCreateWithdrawalToJson(Req);
  Result := RequestRaw('POST', '/v1/withdrawals', nil, Body, IdempotencyKey, True);
end;

function TPaymosClient.GetWithdrawal(const WithdrawalId: string): RawByteString;
var
  CleanId: string;
begin
  CleanId := ValidatePrefixedResourceId(WithdrawalId, 'wdr_', 'withdrawal_id');
  Result := RequestRaw('GET', '/v1/withdrawals/' + CleanId, nil, '', '', True);
end;

function TPaymosClient.ListWithdrawals(const Query: TPaymosQueryParamArray): RawByteString;
begin
  Result := RequestRaw('GET', '/v1/withdrawals', Query, '', '', True);
end;

function TPaymosClient.CancelWithdrawal(const WithdrawalId: string; const Reason: RawByteString;
  const IdempotencyKey: string): RawByteString;
var
  CleanId, Body: string;
begin
  CleanId := ValidatePrefixedResourceId(WithdrawalId, 'wdr_', 'withdrawal_id');
  Body := PaymosCancelInvoiceToJson(PaymosNewCancelInvoiceRequest(Reason));
  Result := RequestRaw('POST', '/v1/withdrawals/' + CleanId + '/cancel', nil, Body, IdempotencyKey, True);
end;

function TPaymosClient.SimulateWithdrawalCompletion(const WithdrawalId: string): RawByteString;
var
  CleanId: string;
begin
  CleanId := ValidatePrefixedResourceId(WithdrawalId, 'wdr_', 'withdrawal_id');
  Result := RequestRaw('POST', '/v1/sandbox/withdrawals/' + CleanId + '/simulate-completion',
    nil, '', '', True);
end;

function TPaymosClient.PaginatePath(const Path: string;
  const InitialQuery: TPaymosQueryParamArray; MaxPages: Integer): TPaymosStringArray;
var
  CurQuery, NextQuery: TPaymosQueryParamArray;
  SeenCursors: TPaymosStringArray;
  PageJson, NextCursor: string;
  Parsed, CursorData: TJSONData;
  Obj: TJSONObject;
  PageIdx, I, OutIdx, SeenCount: SizeInt;
  AlreadySeen: Boolean;
begin
  Result := nil;
  if (MaxPages < 1) or (MaxPages > 1000) then
    raise EPaymosPayloadError.CreateField('max_pages', 'invalid_max_pages',
      'MaxPages must be between 1 and 1000.');

  CurQuery := nil;
  SetLength(CurQuery, Length(InitialQuery));
  SeenCursors := nil;
  SeenCount := 0;
  for I := 0 to Length(InitialQuery) - 1 do
  begin
    CurQuery[I] := InitialQuery[I];
    if (InitialQuery[I].Key = 'cursor') and (Length(InitialQuery[I].Value) > 0) then
    begin
      Inc(SeenCount);
      SetLength(SeenCursors, SeenCount);
      SeenCursors[SeenCount - 1] := InitialQuery[I].Value;
    end;
  end;

  PageIdx := 0;
  while True do
  begin
    if PageIdx >= MaxPages then
      raise EPaymosPayloadError.CreateField('max_pages', 'pagination_limit_exceeded',
        'Pagination exceeded max_pages limit of ' + IntToStr(MaxPages) + '.');

    PageJson := RequestRaw('GET', Path, CurQuery, '', '', True);
    SetLength(Result, PageIdx + 1);
    Result[PageIdx] := PageJson;
    Inc(PageIdx);

    Parsed := nil;
    NextCursor := '';
    try
      Parsed := GetJSON(PageJson);
      if (Parsed = nil) or (Parsed.JSONType <> jtObject) then
        raise EPaymosTransportError.CreateCode('invalid_response',
          'Paginated Paymos API response page must be a JSON object.');
      Obj := TJSONObject(Parsed);
      CursorData := Obj.Find('next_cursor');
      if (CursorData = nil) or (CursorData.JSONType = jtNull) then
        Break;
      if CursorData.JSONType <> jtString then
        raise EPaymosTransportError.CreateCode('invalid_cursor',
          'Pagination next_cursor must be a string or null.');
      NextCursor := Trim(CursorData.AsString);
      if Length(NextCursor) = 0 then
        Break;
    finally
      Parsed.Free;
    end;

    AlreadySeen := False;
    for I := 0 to SeenCount - 1 do
    begin
      if SeenCursors[I] = NextCursor then
      begin
        AlreadySeen := True;
        Break;
      end;
    end;
    if AlreadySeen then
      raise EPaymosPayloadError.CreateField('next_cursor', 'repeated_cursor',
        'Pagination server returned a repeated next_cursor.');

    Inc(SeenCount);
    SetLength(SeenCursors, SeenCount);
    SeenCursors[SeenCount - 1] := NextCursor;

    { Rebuild CurQuery stripping ALL prior 'cursor' entries so duplicates cannot accumulate }
    NextQuery := nil;
    SetLength(NextQuery, Length(CurQuery) + 1);
    OutIdx := 0;
    for I := 0 to Length(CurQuery) - 1 do
    begin
      if CurQuery[I].Key <> 'cursor' then
      begin
        NextQuery[OutIdx] := CurQuery[I];
        Inc(OutIdx);
      end;
    end;
    NextQuery[OutIdx].Key := 'cursor';
    NextQuery[OutIdx].Value := NextCursor;
    Inc(OutIdx);
    SetLength(NextQuery, OutIdx);
    CurQuery := NextQuery;
  end;
end;

end.
