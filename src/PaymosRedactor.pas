{
  SPDX-License-Identifier: MIT
  Copyright (c) 2026 Paymos Labs

  Fail-closed strictly linear O(N) secret redactor and RFC 9457 ProblemDetails
  model / parser / serializer for the Paymos FreePascal / Lazarus SDK.
}
unit PaymosRedactor;

{$mode objfpc}{$H+}

interface

uses
  SysUtils, fpjson, jsonparser, PaymosCrypto, PaymosCatalog;

const
  PAYMOS_REDACTED = '[REDACTED]';
  PAYMOS_DEFAULT_MAX_DIAGNOSTIC_LENGTH = 512;
  PAYMOS_MAX_PROBLEM_FIELD_ERRORS = 100;

type
  TPaymosProblemFieldError = record
    Code: string;
    HasCode: Boolean;
    Field: string;
    HasField: Boolean;
    Message: string;
    HasMessage: Boolean;
  end;
  TPaymosProblemFieldErrorArray = array of TPaymosProblemFieldError;

  TPaymosProblemDetails = record
    TypeUri: string;
    Title: string;
    Status: Integer;
    Detail: string;
    Code: string;
    HasCode: Boolean;
    Field: string;
    HasField: Boolean;
    TraceId: string;
    HasTraceId: Boolean;
    FieldErrors: TPaymosProblemFieldErrorArray;
  end;

function PaymosProblemResponseHeaders: TPaymosHeaderArray;

function PaymosRedactSecrets(const Input: RawByteString;
  const ExtraSecrets: array of string): RawByteString; overload;
function PaymosRedactSecrets(const Input: RawByteString): RawByteString; overload;

function PaymosRedactAndTruncate(const Input: RawByteString; MaxBytes: SizeInt;
  const ExtraSecrets: array of string): RawByteString; overload;
function PaymosRedactAndTruncate(const Input: RawByteString;
  MaxBytes: SizeInt = PAYMOS_DEFAULT_MAX_DIAGNOSTIC_LENGTH): RawByteString; overload;

function PaymosNewProblemDetails(const Code: string; Status: Integer;
  const Title, Detail: RawByteString; const Field: string;
  const ExtraSecrets: array of string): TPaymosProblemDetails; overload;
function PaymosNewProblemDetails(const Code: string; Status: Integer;
  const Title, Detail: RawByteString; const Field: string = ''): TPaymosProblemDetails; overload;

function PaymosParseProblemDetails(const RawBody: RawByteString; FallbackStatus: Integer;
  const ExtraSecrets: array of string;
  MaxLen: SizeInt = PAYMOS_DEFAULT_MAX_DIAGNOSTIC_LENGTH): TPaymosProblemDetails; overload;
function PaymosParseProblemDetails(const RawBody: RawByteString; FallbackStatus: Integer;
  MaxLen: SizeInt = PAYMOS_DEFAULT_MAX_DIAGNOSTIC_LENGTH): TPaymosProblemDetails; overload;

function PaymosProblemDetailsToJson(const P: TPaymosProblemDetails): string;
function PaymosProblemDetailsToString(const P: TPaymosProblemDetails): string;
function PaymosProblemCategory(const P: TPaymosProblemDetails): string;
function PaymosProblemFirstFieldError(const P: TPaymosProblemDetails;
  out Err: TPaymosProblemFieldError): Boolean;

implementation

const
  MAX_DECODE_PASSES = 6;
  POST_VERIFY_DECODE_PASSES = 2;

  SECRET_PREFIX_COUNT = 10;
  SECRET_PREFIXES: array[0..SECRET_PREFIX_COUNT - 1] of string = (
    'sk_live_', 'sk_test_', 'rs_live_', 'rs_test_',
    'pk_live_', 'pk_test_', 'rk_live_', 'rk_test_',
    'whsec_', 'wgt_'
  );

  MIN_EXPLICIT_SECRET_LEN = 4;

  AUTH_SCHEME_COUNT = 4;
  AUTH_SCHEMES: array[0..AUTH_SCHEME_COUNT - 1] of string = (
    'hmac-sha256', 'bearer', 'basic', 'token'
  );

  AUTH_PROSE_STOP_COUNT = 23;
  AUTH_PROSE_STOP_WORDS: array[0..AUTH_PROSE_STOP_COUNT - 1] of string = (
    'authentication', 'auth', 'expired', 'failed', 'invalid', 'missing',
    'required', 'header', 'scheme', 'credentials', 'error', 'denied',
    'rejected', 'revoked', 'format', 'mode', 'plan', 'type', 'value',
    'not', 'is', 'was', 'must'
  );

type
  TByteBuf = record
    Data: TBytes;
    Count: SizeInt;
  end;

  TSizeIntArray = array of SizeInt;

  TSizeIntBuf = record
    Data: TSizeIntArray;
    Count: SizeInt;
  end;

  TSpan = record
    StartPos: SizeInt;
    EndPos: SizeInt;
  end;
  TSpanArray = array of TSpan;

  TSpanBuf = record
    Data: TSpanArray;
    Count: SizeInt;
  end;

  TSpanDecoded = record
    Bytes: TBytes;
    Starts: TSizeIntArray;
    Ends: TSizeIntArray;
  end;
  TSpanDecodedArray = array of TSpanDecoded;

procedure ByteBufInit(out Buf: TByteBuf; InitCap: SizeInt);
begin
  Buf.Data := nil;
  Buf.Count := 0;
  if InitCap > 0 then
    SetLength(Buf.Data, InitCap);
end;

procedure ByteBufPush(var Buf: TByteBuf; B: Byte); inline;
var
  NewCap: SizeInt;
begin
  if Buf.Count >= Length(Buf.Data) then
  begin
    NewCap := Length(Buf.Data) * 2;
    if NewCap < 32 then
      NewCap := 32;
    SetLength(Buf.Data, NewCap);
  end;
  Buf.Data[Buf.Count] := B;
  Inc(Buf.Count);
end;

procedure ByteBufAppendRange(var Buf: TByteBuf; const Src: TBytes; StartIdx, EndIdx: SizeInt);
var
  AddLen, Need, NewCap: SizeInt;
begin
  AddLen := EndIdx - StartIdx;
  if AddLen <= 0 then
    Exit;
  Need := Buf.Count + AddLen;
  if Need > Length(Buf.Data) then
  begin
    NewCap := Length(Buf.Data);
    if NewCap < 32 then
      NewCap := 32;
    while NewCap < Need do
      NewCap := NewCap * 2;
    SetLength(Buf.Data, NewCap);
  end;
  Move(Src[StartIdx], Buf.Data[Buf.Count], AddLen);
  Inc(Buf.Count, AddLen);
end;

function ByteBufFinish(var Buf: TByteBuf): TBytes;
begin
  SetLength(Buf.Data, Buf.Count);
  Result := Buf.Data;
end;

procedure SizeIntBufInit(out Buf: TSizeIntBuf; InitCap: SizeInt);
begin
  Buf.Data := nil;
  Buf.Count := 0;
  if InitCap > 0 then
    SetLength(Buf.Data, InitCap);
end;

procedure SizeIntBufPush(var Buf: TSizeIntBuf; V: SizeInt); inline;
var
  NewCap: SizeInt;
begin
  if Buf.Count >= Length(Buf.Data) then
  begin
    NewCap := Length(Buf.Data) * 2;
    if NewCap < 32 then
      NewCap := 32;
    SetLength(Buf.Data, NewCap);
  end;
  Buf.Data[Buf.Count] := V;
  Inc(Buf.Count);
end;

function SizeIntBufFinish(var Buf: TSizeIntBuf): TSizeIntArray;
begin
  SetLength(Buf.Data, Buf.Count);
  Result := Buf.Data;
end;

procedure SpanBufInit(out Buf: TSpanBuf);
begin
  Buf.Data := nil;
  Buf.Count := 0;
end;

procedure SpanBufPush(var Buf: TSpanBuf; StartPos, EndPos: SizeInt);
var
  NewCap: SizeInt;
begin
  if EndPos <= StartPos then
    Exit;
  if Buf.Count >= Length(Buf.Data) then
  begin
    NewCap := Length(Buf.Data) * 2;
    if NewCap < 16 then
      NewCap := 16;
    SetLength(Buf.Data, NewCap);
  end;
  Buf.Data[Buf.Count].StartPos := StartPos;
  Buf.Data[Buf.Count].EndPos := EndPos;
  Inc(Buf.Count);
end;

function PaymosProblemResponseHeaders: TPaymosHeaderArray;
begin
  Result := nil;
  SetLength(Result, 3);
  Result[0].Name := 'Content-Type';
  Result[0].Value := PAYMOS_PROBLEM_CONTENT_TYPE;
  Result[1].Name := 'X-Content-Type-Options';
  Result[1].Value := 'nosniff';
  Result[2].Name := 'Cache-Control';
  Result[2].Value := 'no-store';
end;

function AuthSepStep(const Data: TBytes; Idx: SizeInt): SizeInt;
var
  Len: SizeInt;
  B0, B1, B2: Byte;
begin
  Len := Length(Data);
  if (Idx < 0) or (Idx >= Len) then
  begin
    Result := 0;
    Exit;
  end;
  B0 := Data[Idx];
  if (B0 <= $20) or (B0 = $2B) then
  begin
    Result := 1;
    Exit;
  end;
  if (B0 = $C2) and (Idx + 1 < Len) and (Data[Idx + 1] = $A0) then
  begin
    Result := 2;
    Exit;
  end;
  if Idx + 2 < Len then
  begin
    B1 := Data[Idx + 1];
    B2 := Data[Idx + 2];
    if (B0 = $E2) and (B1 = $80) and
       (((B2 >= $80) and (B2 <= $8F)) or (B2 = $A8) or (B2 = $A9) or (B2 = $AF)) then
    begin
      Result := 3;
      Exit;
    end;
    if (B0 = $E2) and (B1 = $81) and ((B2 = $9F) or (B2 = $A0)) then
    begin
      Result := 3;
      Exit;
    end;
    if (B0 = $E3) and (B1 = $80) and (B2 = $80) then
    begin
      Result := 3;
      Exit;
    end;
    if (B0 = $EF) and (B1 = $BB) and (B2 = $BF) then
    begin
      Result := 3;
      Exit;
    end;
  end;
  Result := 0;
end;

function IsSecretTokenByte(B: Byte): Boolean;
begin
  if (B < $21) or (B > $7E) then
  begin
    Result := False;
    Exit;
  end;
  case B of
    $22, $27, $60, $2C, $3B, $26, $3C, $3E, $5C,
    $7B, $7D, $5B, $5D, $28, $29, $3A, $3F, $25:
      Result := False;
  else
    Result := True;
  end;
end;

function BytesToAsciiLower(const Src: TBytes): TBytes;
var
  I, Len: SizeInt;
  B: Byte;
begin
  Len := Length(Src);
  Result := nil;
  SetLength(Result, Len);
  for I := 0 to Len - 1 do
  begin
    B := Src[I];
    if (B >= $41) and (B <= $5A) then
      Result[I] := Byte(B + 32)
    else
      Result[I] := B;
  end;
end;

function MatchesBytesAt(const Haystack: TBytes; StartIdx: SizeInt; const Needle: TBytes): Boolean;
var
  M, K: SizeInt;
begin
  M := Length(Needle);
  if (StartIdx < 0) or (StartIdx + M > Length(Haystack)) then
  begin
    Result := False;
    Exit;
  end;
  for K := 0 to M - 1 do
  begin
    if Haystack[StartIdx + K] <> Needle[K] then
    begin
      Result := False;
      Exit;
    end;
  end;
  Result := True;
end;

function BytesSliceEquals(const Arr: TBytes; StartIdx, EndIdx: SizeInt; const Expected: TBytes): Boolean;
var
  K: SizeInt;
begin
  if (EndIdx - StartIdx) <> Length(Expected) then
  begin
    Result := False;
    Exit;
  end;
  for K := 0 to Length(Expected) - 1 do
  begin
    if Arr[StartIdx + K] <> Expected[K] then
    begin
      Result := False;
      Exit;
    end;
  end;
  Result := True;
end;

function BuildKmpLps(const Needle: TBytes): TSizeIntArray;
var
  M, Len, I: SizeInt;
begin
  M := Length(Needle);
  Result := nil;
  SetLength(Result, M);
  if M = 0 then
    Exit;
  Result[0] := 0;
  Len := 0;
  I := 1;
  while I < M do
  begin
    if Needle[I] = Needle[Len] then
    begin
      Inc(Len);
      Result[I] := Len;
      Inc(I);
    end
    else if Len <> 0 then
      Len := Result[Len - 1]
    else
    begin
      Result[I] := 0;
      Inc(I);
    end;
  end;
end;

function FindAllKmp(const Haystack, Needle: TBytes): TSizeIntArray;
var
  N, M, I, J: SizeInt;
  Lps: TSizeIntArray;
  Hits: TSizeIntBuf;
begin
  Result := nil;
  N := Length(Haystack);
  M := Length(Needle);
  if (M = 0) or (M > N) then
    Exit;
  Lps := BuildKmpLps(Needle);
  SizeIntBufInit(Hits, 8);
  I := 0;
  J := 0;
  while I < N do
  begin
    if Haystack[I] = Needle[J] then
    begin
      Inc(I);
      Inc(J);
      if J = M then
      begin
        SizeIntBufPush(Hits, I - M);
        J := 0;
      end;
    end
    else if J <> 0 then
      J := Lps[J - 1]
    else
      Inc(I);
  end;
  Result := SizeIntBufFinish(Hits);
end;

function ParseHexU8(const Data: TBytes; Idx: SizeInt; out Val: Byte): Boolean;
var
  Hi, Lo: SmallInt;
begin
  Val := 0;
  Result := False;
  if Idx + 2 > Length(Data) then
    Exit;
  Hi := PaymosHexNibble(Data[Idx]);
  Lo := PaymosHexNibble(Data[Idx + 1]);
  if (Hi < 0) or (Lo < 0) then
    Exit;
  Val := Byte((Hi shl 4) or Lo);
  Result := True;
end;

function ParseHexU16(const Data: TBytes; Idx: SizeInt; out Val: LongWord): Boolean;
var
  N0, N1, N2, N3: SmallInt;
begin
  Val := 0;
  Result := False;
  if Idx + 4 > Length(Data) then
    Exit;
  N0 := PaymosHexNibble(Data[Idx]);
  N1 := PaymosHexNibble(Data[Idx + 1]);
  N2 := PaymosHexNibble(Data[Idx + 2]);
  N3 := PaymosHexNibble(Data[Idx + 3]);
  if (N0 < 0) or (N1 < 0) or (N2 < 0) or (N3 < 0) then
    Exit;
  Val := (LongWord(N0) shl 12) or (LongWord(N1) shl 8) or (LongWord(N2) shl 4) or LongWord(N3);
  Result := True;
end;

function ParseHexU32(const Data: TBytes; Idx: SizeInt; out Val: LongWord): Boolean;
var
  Offset: SizeInt;
  Nib: SmallInt;
begin
  Val := 0;
  Result := False;
  if Idx + 8 > Length(Data) then
    Exit;
  for Offset := 0 to 7 do
  begin
    Nib := PaymosHexNibble(Data[Idx + Offset]);
    if Nib < 0 then
      Exit;
    Val := (Val shl 4) or LongWord(Nib);
  end;
  Result := True;
end;

function IsValidUnicodeScalar(CP: LongWord): Boolean; inline;
begin
  Result := (CP <= $D7FF) or ((CP >= $E000) and (CP <= $10FFFF));
end;

function ParseBracedUnicode(const Data: TBytes; OpenBraceIdx: SizeInt;
  out CP: LongWord; out CloseIdx: SizeInt): Boolean;
var
  Len, Idx: SizeInt;
  Val: LongWord;
  HasDigit: Boolean;
  Nib: SmallInt;
begin
  CP := 0;
  CloseIdx := -1;
  Result := False;
  Len := Length(Data);
  if (OpenBraceIdx < 0) or (OpenBraceIdx >= Len) or (Data[OpenBraceIdx] <> $7B) then
    Exit;

  Val := 0;
  HasDigit := False;
  Idx := OpenBraceIdx + 1;
  while Idx < Len do
  begin
    if Data[Idx] = $7D then
    begin
      if (not HasDigit) or (not IsValidUnicodeScalar(Val)) then
        Exit;
      CP := Val;
      CloseIdx := Idx;
      Result := True;
      Exit;
    end;
    Nib := PaymosHexNibble(Data[Idx]);
    if Nib < 0 then
      Exit;
    HasDigit := True;
    { Skip arbitrary leading zeros without overflowing }
    if not ((Val = 0) and (Nib = 0)) then
    begin
      Val := (Val shl 4) or LongWord(Nib);
      if Val > $10FFFF then
        Exit;
    end;
    Inc(Idx);
  end;
end;

procedure PushCodepointUtf8WithSpan(CP: LongWord; SpanStart, SpanEnd: SizeInt;
  var OutBytes: TByteBuf; var OutStarts, OutEnds: TSizeIntBuf);
begin
  if CP < $80 then
  begin
    ByteBufPush(OutBytes, Byte(CP));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
  end
  else if CP < $800 then
  begin
    ByteBufPush(OutBytes, Byte($C0 or (CP shr 6)));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
    ByteBufPush(OutBytes, Byte($80 or (CP and $3F)));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
  end
  else if CP < $10000 then
  begin
    ByteBufPush(OutBytes, Byte($E0 or (CP shr 12)));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
    ByteBufPush(OutBytes, Byte($80 or ((CP shr 6) and $3F)));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
    ByteBufPush(OutBytes, Byte($80 or (CP and $3F)));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
  end
  else
  begin
    ByteBufPush(OutBytes, Byte($F0 or (CP shr 18)));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
    ByteBufPush(OutBytes, Byte($80 or ((CP shr 12) and $3F)));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
    ByteBufPush(OutBytes, Byte($80 or ((CP shr 6) and $3F)));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
    ByteBufPush(OutBytes, Byte($80 or (CP and $3F)));
    SizeIntBufPush(OutStarts, SpanStart);
    SizeIntBufPush(OutEnds, SpanEnd);
  end;
end;

function SpanDecodedIdentity(const Raw: TBytes): TSpanDecoded;
var
  I, Len: SizeInt;
begin
  Len := Length(Raw);
  Result.Bytes := nil;
  Result.Starts := nil;
  Result.Ends := nil;
  SetLength(Result.Bytes, Len);
  SetLength(Result.Starts, Len);
  SetLength(Result.Ends, Len);
  for I := 0 to Len - 1 do
  begin
    Result.Bytes[I] := Raw[I];
    Result.Starts[I] := I;
    Result.Ends[I] := I + 1;
  end;
end;

function SpanDecodedDecodeOnePass(const Cur: TSpanDecoded;
  out NextState: TSpanDecoded): Boolean;
const
  REPLACEMENT_CP: LongWord = $FFFD;
var
  Src: TBytes;
  Len, I, CloseIdx: SizeInt;
  OutBytes: TByteBuf;
  OutStarts, OutEnds: TSizeIntBuf;
  B, NextB, U8Val: Byte;
  U16Val, LowVal, U32Val, Scalar: LongWord;
  Changed, HandledPair: Boolean;
begin
  Src := Cur.Bytes;
  Len := Length(Src);
  ByteBufInit(OutBytes, Len);
  SizeIntBufInit(OutStarts, Len);
  SizeIntBufInit(OutEnds, Len);
  Changed := False;
  I := 0;

  while I < Len do
  begin
    B := Src[I];
    if B = $25 then { '%' }
    begin
      if ParseHexU8(Src, I + 1, U8Val) then
      begin
        ByteBufPush(OutBytes, U8Val);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I + 2]);
        Changed := True;
        Inc(I, 3);
      end
      else
      begin
        ByteBufPush(OutBytes, B);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I]);
        Inc(I);
      end;
    end
    else if (B = $5C) and (I + 1 < Len) then { '\' }
    begin
      NextB := Src[I + 1];
      if (NextB = $2F) or (NextB = $22) or (NextB = $27) or (NextB = $5C) then
      begin
        ByteBufPush(OutBytes, NextB);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I + 1]);
        Changed := True;
        Inc(I, 2);
      end
      else if NextB = Ord('n') then
      begin
        ByteBufPush(OutBytes, $0A);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I + 1]);
        Changed := True;
        Inc(I, 2);
      end
      else if NextB = Ord('r') then
      begin
        ByteBufPush(OutBytes, $0D);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I + 1]);
        Changed := True;
        Inc(I, 2);
      end
      else if NextB = Ord('t') then
      begin
        ByteBufPush(OutBytes, $09);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I + 1]);
        Changed := True;
        Inc(I, 2);
      end
      else if NextB = Ord('b') then
      begin
        ByteBufPush(OutBytes, $08);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I + 1]);
        Changed := True;
        Inc(I, 2);
      end
      else if NextB = Ord('f') then
      begin
        ByteBufPush(OutBytes, $0C);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I + 1]);
        Changed := True;
        Inc(I, 2);
      end
      else if NextB = Ord('v') then
      begin
        ByteBufPush(OutBytes, $0B);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I + 1]);
        Changed := True;
        Inc(I, 2);
      end
      else if NextB = Ord('0') then
      begin
        ByteBufPush(OutBytes, $00);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I + 1]);
        Changed := True;
        Inc(I, 2);
      end
      else if NextB = Ord('x') then
      begin
        if ParseHexU8(Src, I + 2, U8Val) then
        begin
          ByteBufPush(OutBytes, U8Val);
          SizeIntBufPush(OutStarts, Cur.Starts[I]);
          SizeIntBufPush(OutEnds, Cur.Ends[I + 3]);
          Changed := True;
          Inc(I, 4);
        end
        else
        begin
          ByteBufPush(OutBytes, B);
          SizeIntBufPush(OutStarts, Cur.Starts[I]);
          SizeIntBufPush(OutEnds, Cur.Ends[I]);
          Inc(I);
        end;
      end
      else if NextB = Ord('u') then
      begin
        if ParseBracedUnicode(Src, I + 2, Scalar, CloseIdx) then
        begin
          PushCodepointUtf8WithSpan(Scalar, Cur.Starts[I], Cur.Ends[CloseIdx],
            OutBytes, OutStarts, OutEnds);
          Changed := True;
          I := CloseIdx + 1;
        end
        else if ParseHexU16(Src, I + 2, U16Val) then
        begin
          if (U16Val >= $D800) and (U16Val <= $DBFF) then
          begin
            HandledPair := False;
            if (I + 11 < Len) and (Src[I + 6] = $5C) and (Src[I + 7] = Ord('u')) and
               ParseHexU16(Src, I + 8, LowVal) and
               (LowVal >= $DC00) and (LowVal <= $DFFF) then
            begin
              Scalar := $10000 + (((U16Val - $D800) shl 10) or (LowVal - $DC00));
              PushCodepointUtf8WithSpan(Scalar, Cur.Starts[I], Cur.Ends[I + 11],
                OutBytes, OutStarts, OutEnds);
              Changed := True;
              Inc(I, 12);
              HandledPair := True;
            end;
            if not HandledPair then
            begin
              PushCodepointUtf8WithSpan(REPLACEMENT_CP, Cur.Starts[I], Cur.Ends[I + 5],
                OutBytes, OutStarts, OutEnds);
              Changed := True;
              Inc(I, 6);
            end;
          end
          else if (U16Val >= $DC00) and (U16Val <= $DFFF) then
          begin
            PushCodepointUtf8WithSpan(REPLACEMENT_CP, Cur.Starts[I], Cur.Ends[I + 5],
              OutBytes, OutStarts, OutEnds);
            Changed := True;
            Inc(I, 6);
          end
          else
          begin
            PushCodepointUtf8WithSpan(U16Val, Cur.Starts[I], Cur.Ends[I + 5],
              OutBytes, OutStarts, OutEnds);
            Changed := True;
            Inc(I, 6);
          end;
        end
        else
        begin
          ByteBufPush(OutBytes, B);
          SizeIntBufPush(OutStarts, Cur.Starts[I]);
          SizeIntBufPush(OutEnds, Cur.Ends[I]);
          Inc(I);
        end;
      end
      else if NextB = Ord('U') then
      begin
        if ParseHexU32(Src, I + 2, U32Val) then
        begin
          if IsValidUnicodeScalar(U32Val) then
            Scalar := U32Val
          else
            Scalar := REPLACEMENT_CP;
          PushCodepointUtf8WithSpan(Scalar, Cur.Starts[I], Cur.Ends[I + 9],
            OutBytes, OutStarts, OutEnds);
          Changed := True;
          Inc(I, 10);
        end
        else
        begin
          ByteBufPush(OutBytes, B);
          SizeIntBufPush(OutStarts, Cur.Starts[I]);
          SizeIntBufPush(OutEnds, Cur.Ends[I]);
          Inc(I);
        end;
      end
      else
      begin
        ByteBufPush(OutBytes, B);
        SizeIntBufPush(OutStarts, Cur.Starts[I]);
        SizeIntBufPush(OutEnds, Cur.Ends[I]);
        Inc(I);
      end;
    end
    else
    begin
      ByteBufPush(OutBytes, B);
      SizeIntBufPush(OutStarts, Cur.Starts[I]);
      SizeIntBufPush(OutEnds, Cur.Ends[I]);
      Inc(I);
    end;
  end;

  NextState.Bytes := ByteBufFinish(OutBytes);
  NextState.Starts := SizeIntBufFinish(OutStarts);
  NextState.Ends := SizeIntBufFinish(OutEnds);
  Result := Changed;
end;

function BuildDecodedStates(const Raw: TBytes; MaxPasses: Integer;
  out States: TSpanDecodedArray): Boolean;
var
  HasEscape: Boolean;
  I: SizeInt;
  P, StateCount: Integer;
  NextState, ProbeState: TSpanDecoded;
begin
  States := nil;
  SetLength(States, 1);
  States[0] := SpanDecodedIdentity(Raw);
  StateCount := 1;

  HasEscape := False;
  for I := 0 to Length(Raw) - 1 do
  begin
    if (Raw[I] = $25) or (Raw[I] = $5C) then
    begin
      HasEscape := True;
      Break;
    end;
  end;

  if not HasEscape then
  begin
    Result := True;
    Exit;
  end;

  Result := False;
  for P := 1 to MaxPasses do
  begin
    if not SpanDecodedDecodeOnePass(States[StateCount - 1], NextState) then
    begin
      Result := True;
      Exit;
    end;
    Inc(StateCount);
    SetLength(States, StateCount);
    States[StateCount - 1] := NextState;
  end;

  if not Result then
    Result := not SpanDecodedDecodeOnePass(States[StateCount - 1], ProbeState);
end;

function IsSubstringOfRedactedCI(const Candidate: string): Boolean;
var
  LowCand, LowRed: string;
begin
  if Length(Candidate) = 0 then
  begin
    Result := False;
    Exit;
  end;
  LowCand := PaymosAsciiLower(Candidate);
  LowRed := PaymosAsciiLower(PAYMOS_REDACTED);
  Result := Pos(LowCand, LowRed) > 0;
end;

function NormalizeExtraSecrets(const ExtraSecrets: array of string): TPaymosStringArray;
var
  I, J, Count: SizeInt;
  Tmp: string;
  Filtered: TPaymosStringArray;
begin
  Result := nil;
  Filtered := nil;
  Count := 0;
  for I := Low(ExtraSecrets) to High(ExtraSecrets) do
  begin
    if (Length(ExtraSecrets[I]) >= MIN_EXPLICIT_SECRET_LEN) and
       (not IsSubstringOfRedactedCI(ExtraSecrets[I])) then
    begin
      Inc(Count);
      SetLength(Filtered, Count);
      Filtered[Count - 1] := ExtraSecrets[I];
    end;
  end;
  if Count = 0 then
    Exit;

  { Insertion sort longest-first, then lexicographical }
  for I := 1 to Count - 1 do
  begin
    Tmp := Filtered[I];
    J := I;
    while (J > 0) and
          ((Length(Filtered[J - 1]) < Length(Tmp)) or
           ((Length(Filtered[J - 1]) = Length(Tmp)) and (Filtered[J - 1] > Tmp))) do
    begin
      Filtered[J] := Filtered[J - 1];
      Dec(J);
    end;
    Filtered[J] := Tmp;
  end;

  SetLength(Result, Count);
  J := 0;
  for I := 0 to Count - 1 do
  begin
    if (J = 0) or (Result[J - 1] <> Filtered[I]) then
    begin
      Result[J] := Filtered[I];
      Inc(J);
    end;
  end;
  SetLength(Result, J);
end;

procedure CollectLiteralSpans(const Haystack, LowerHaystack: TBytes;
  const Needle: RawByteString; CaseInsensitive: Boolean;
  const Starts, Ends: TSizeIntArray; var Spans: TSpanBuf);
var
  SearchN: TBytes;
  Hits: TSizeIntArray;
  M, K, HitIdx: SizeInt;
begin
  if Length(Needle) = 0 then
    Exit;
  if CaseInsensitive then
    SearchN := PaymosStringToBytes(PaymosAsciiLower(Needle))
  else
    SearchN := PaymosStringToBytes(Needle);
  M := Length(SearchN);
  if (M = 0) or (M > Length(Haystack)) then
    Exit;
  if CaseInsensitive then
    Hits := FindAllKmp(LowerHaystack, SearchN)
  else
    Hits := FindAllKmp(Haystack, SearchN);
  for K := 0 to Length(Hits) - 1 do
  begin
    HitIdx := Hits[K];
    SpanBufPush(Spans, Starts[HitIdx], Ends[HitIdx + M - 1]);
  end;
end;

procedure CollectPrefixedTokens(const Data, Lower: TBytes;
  const Starts, Ends: TSizeIntArray; var Spans: TSpanBuf);
var
  PIdx: Integer;
  PBytes: TBytes;
  Len, PLen, I, J: SizeInt;
  B, DecodedByte: Byte;
  PrevOk: Boolean;
begin
  Len := Length(Data);
  for PIdx := 0 to SECRET_PREFIX_COUNT - 1 do
  begin
    PBytes := PaymosStringToBytes(SECRET_PREFIXES[PIdx]);
    PLen := Length(PBytes);
    I := 0;
    while I + PLen <= Len do
    begin
      if MatchesBytesAt(Lower, I, PBytes) then
      begin
        PrevOk := (I = 0) or (not PaymosIsAsciiAlnum(Data[I - 1]));
        if PrevOk then
        begin
          J := I + PLen;
          while J < Len do
          begin
            B := Data[J];
            if IsSecretTokenByte(B) then
              Inc(J)
            else if B = $25 then
            begin
              if ParseHexU8(Data, J + 1, DecodedByte) then
              begin
                if IsSecretTokenByte(DecodedByte) or (DecodedByte = $3A) or
                   (DecodedByte = $25) or (DecodedByte >= $80) then
                  Inc(J, 3)
                else
                  Break;
              end
              else
                { Literal '%' not starting a %XX escape (e.g. credential containing '%~' or '%real') }
                Inc(J);
            end
            else
              Break;
          end;
          if J > I + PLen then
          begin
            SpanBufPush(Spans, Starts[I], Ends[J - 1]);
            I := J;
          end
          else
            Inc(I, PLen);
        end
        else
          Inc(I, PLen);
      end
      else
        Inc(I);
    end;
  end;
end;

function IsAuthProseWord(const Lower: TBytes; StartIdx, EndIdx: SizeInt): Boolean;
var
  I: Integer;
  WBytes: TBytes;
begin
  Result := False;
  if EndIdx <= StartIdx then
    Exit;
  for I := 0 to AUTH_PROSE_STOP_COUNT - 1 do
  begin
    WBytes := PaymosStringToBytes(AUTH_PROSE_STOP_WORDS[I]);
    if BytesSliceEquals(Lower, StartIdx, EndIdx, WBytes) then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function IsInAuthorizationHeaderContext(const Lower: TBytes; SchemePos: SizeInt): Boolean;
var
  K, Steps: SizeInt;
  SawDelim: Boolean;
  AuthWord: TBytes;
begin
  Result := False;
  if SchemePos <= 0 then
    Exit;
  K := SchemePos - 1;
  Steps := 0;
  SawDelim := False;
  while (K >= 0) and (Steps < 32) do
  begin
    if (Lower[K] = $3A) or (Lower[K] = $3D) then
    begin
      SawDelim := True;
      Dec(K);
      Inc(Steps);
    end
    else if (Lower[K] = $20) or (Lower[K] = $09) or (Lower[K] = $2B) or
            (Lower[K] = $22) or (Lower[K] = $27) or (Lower[K] = $5C) then
    begin
      Dec(K);
      Inc(Steps);
    end
    else
      Break;
  end;
  if not SawDelim then
    Exit;
  AuthWord := PaymosStringToBytes('authorization');
  if (K + 1 >= Length(AuthWord)) and
     MatchesBytesAt(Lower, K + 1 - Length(AuthWord), AuthWord) then
    Result := True;
end;

function TokenEndsWithAnyAuthScheme(const Data, Lower: TBytes;
  TokStart, TokEnd: SizeInt): Boolean;
var
  K: Integer;
  SBytes: TBytes;
  SLen: SizeInt;
begin
  Result := False;
  for K := 0 to AUTH_SCHEME_COUNT - 1 do
  begin
    SBytes := PaymosStringToBytes(AUTH_SCHEMES[K]);
    SLen := Length(SBytes);
    if ((TokEnd - TokStart) >= SLen) and
       MatchesBytesAt(Lower, TokEnd - SLen, SBytes) and
       (((TokEnd - TokStart) = SLen) or (not PaymosIsAsciiAlnum(Data[TokEnd - SLen - 1]))) then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure CollectAuthHeaderSpans(const Data, Lower: TBytes;
  const Starts, Ends: TSizeIntArray; var Spans: TSpanBuf;
  SkipRedacted: Boolean);
var
  SIdx: Integer;
  SBytes, RedactedBytes, RealmEqBytes, RealmBytes: TBytes;
  Len, SLen, I, J, WsStart, TokStart, NextI, K, Step, CloseEnd: SizeInt;
  IsBasic, IsHmac, PrevOk, OnlySpaceTab, HadColon, HadSpaceAfterColon: Boolean;
  Quoted, EscapedQuote, IsRedactedMarker, InAuthHdr, IsProse, ContinueQuotedChain: Boolean;
  B, QuoteChar: Byte;
begin
  Len := Length(Data);
  RedactedBytes := PaymosStringToBytes(PAYMOS_REDACTED);
  RealmEqBytes := PaymosStringToBytes('realm=');
  RealmBytes := PaymosStringToBytes('realm');

  for SIdx := 0 to AUTH_SCHEME_COUNT - 1 do
  begin
    SBytes := PaymosStringToBytes(AUTH_SCHEMES[SIdx]);
    SLen := Length(SBytes);
    IsBasic := (AUTH_SCHEMES[SIdx] = 'basic');
    IsHmac := (AUTH_SCHEMES[SIdx] = 'hmac-sha256');
    I := 0;
    while I + SLen <= Len do
    begin
      if MatchesBytesAt(Lower, I, SBytes) then
      begin
        PrevOk := (I = 0) or (not PaymosIsAsciiAlnum(Data[I - 1]));
        if not PrevOk then
        begin
          Inc(I, SLen);
          Continue;
        end;

        J := I + SLen;
        WsStart := J;
        OnlySpaceTab := True;
        HadColon := False;
        HadSpaceAfterColon := False;

        { Recognize optional immediate ':' separator (e.g. Bearer:jwt, HMAC-SHA256:pk:sig, Token:jwt) }
        if (J < Len) and (Data[J] = $3A) then
        begin
          HadColon := True;
          OnlySpaceTab := False;
          Inc(J);
        end;

        while J < Len do
        begin
          Step := AuthSepStep(Data, J);
          if Step > 0 then
          begin
            if HadColon and (Step = 1) and ((Data[J] = $20) or (Data[J] = $09)) then
              HadSpaceAfterColon := True;
            if (Step <> 1) or ((Data[J] <> $20) and (Data[J] <> $09)) then
              OnlySpaceTab := False;
            Inc(J, Step);
          end
          else
            Break;
        end;

        if J > I + SLen then
          NextI := J
        else
          NextI := I + SLen;

        if (J > WsStart) and (J < Len) then
        begin
          InAuthHdr := IsInAuthorizationHeaderContext(Lower, I);
          ContinueQuotedChain := True;
          while ContinueQuotedChain and (J < Len) do
          begin
            ContinueQuotedChain := False;
            Quoted := False;
            EscapedQuote := False;
            QuoteChar := 0;

            if (Data[J] = $22) or (Data[J] = $27) then
            begin
              Quoted := True;
              QuoteChar := Data[J];
              Inc(J);
            end
            else if (Data[J] = $5C) and (J + 1 < Len) and
                    ((Data[J + 1] = $22) or (Data[J + 1] = $27)) then
            begin
              Quoted := True;
              EscapedQuote := True;
              QuoteChar := Data[J + 1];
              Inc(J, 2);
            end;

            TokStart := J;

            { O(1) Basic realm=... preservation only on plain ASCII space/tab unquoted WWW-Authenticate }
            if IsBasic and OnlySpaceTab and (not Quoted) and (not InAuthHdr) then
            begin
              if MatchesBytesAt(Lower, TokStart, RealmEqBytes) then
              begin
                NextI := TokStart + Length(RealmEqBytes);
                Break;
              end;
              if MatchesBytesAt(Lower, TokStart, RealmBytes) then
              begin
                K := TokStart + Length(RealmBytes);
                while (K < Len) and ((Data[K] = $20) or (Data[K] = $09)) do
                  Inc(K);
                if (K < Len) and (Data[K] = $3D) then
                begin
                  NextI := K + 1;
                  Break;
                end;
              end;
            end;

            if Quoted then
            begin
              { Quoted credentials may contain internal spaces; scan to matching quote or control/newline }
              while J < Len do
              begin
                B := Data[J];
                if (B < $20) or (B = $7F) then
                  Break;
                if EscapedQuote then
                begin
                  if (B = $5C) and (J + 1 < Len) and (Data[J + 1] = QuoteChar) then
                    Break;
                end
                else if B = QuoteChar then
                  Break;
                Inc(J);
              end;
            end
            else
            begin
              while J < Len do
              begin
                B := Data[J];
                if (B <= $20) or
                   (B = $22) or (B = $27) or (B = $2C) or (B = $3B) or
                   (B = $26) or (B = $3C) or (B = $3E) or (B = $5C) or
                   (B = $7D) or (AuthSepStep(Data, J) > 1) then
                  Break;
                Inc(J);
              end;
            end;

            CloseEnd := J;
            if Quoted then
            begin
              if EscapedQuote and (CloseEnd + 1 < Len) and
                 (Data[CloseEnd] = $5C) and (Data[CloseEnd + 1] = QuoteChar) then
                Inc(CloseEnd, 2)
              else if (not EscapedQuote) and (CloseEnd < Len) and (Data[CloseEnd] = QuoteChar) then
                Inc(CloseEnd);
            end;

            IsProse := (not IsHmac) and (not Quoted) and (not InAuthHdr) and
                       (OnlySpaceTab or (HadColon and HadSpaceAfterColon)) and
                       IsAuthProseWord(Lower, TokStart, J);

            if (J > TokStart) and (not IsProse) then
            begin
              IsRedactedMarker := SkipRedacted and BytesSliceEquals(Data, TokStart, J, RedactedBytes);
              if not IsRedactedMarker then
                SpanBufPush(Spans, Starts[TokStart], Ends[J - 1]);
            end;

            if CloseEnd > I + SLen then
              NextI := CloseEnd
            else
              NextI := I + SLen;

            { Defeat quoted repeated auth schemes like Bearer "Bearer" <jwt> or Bearer 'Bearer' <jwt>
              monotonically forward in strictly O(N) time. }
            if Quoted and (CloseEnd > J) and (J > TokStart) and
               TokenEndsWithAnyAuthScheme(Data, Lower, TokStart, J) and
               (CloseEnd < Len) and ((AuthSepStep(Data, CloseEnd) > 0) or (Data[CloseEnd] = $3A)) then
            begin
              J := CloseEnd;
              OnlySpaceTab := True;
              HadColon := False;
              HadSpaceAfterColon := False;
              if (J < Len) and (Data[J] = $3A) then
              begin
                HadColon := True;
                OnlySpaceTab := False;
                Inc(J);
              end;
              while J < Len do
              begin
                Step := AuthSepStep(Data, J);
                if Step > 0 then
                begin
                  if HadColon and (Step = 1) and ((Data[J] = $20) or (Data[J] = $09)) then
                    HadSpaceAfterColon := True;
                  if (Step <> 1) or ((Data[J] <> $20) and (Data[J] <> $09)) then
                    OnlySpaceTab := False;
                  Inc(J, Step);
                end
                else
                  Break;
              end;
              NextI := J;
              ContinueQuotedChain := True;
            end
            else if (not Quoted) and (J > TokStart) and ((J - TokStart) >= SLen) and
                    MatchesBytesAt(Lower, J - SLen, SBytes) and
                    (((J - TokStart) = SLen) or (not PaymosIsAsciiAlnum(Data[J - SLen - 1]))) then
            begin
              { Defeat adjacent repeated unquoted scheme keywords like "Bearer Bearer <jwt>"
                while preserving strict O(N): each byte is scanned at most twice. }
              NextI := J - SLen;
            end;
          end;
        end;

        I := NextI;
      end
      else
        Inc(I);
    end;
  end;
end;

function ParseSigSegment(const Data, Lower: TBytes; StartIdx: SizeInt;
  out IsT: Boolean; out LeadingHexLen: SizeInt; out EndIdx: SizeInt): Boolean;
var
  Len, J, ValStart: SizeInt;
  AllHex: Boolean;
  QuoteChar: Byte;
  EscapedQuote: Boolean;
begin
  IsT := False;
  LeadingHexLen := 0;
  EndIdx := StartIdx;
  Result := False;
  Len := Length(Data);

  if (StartIdx + 1 < Len) and (Lower[StartIdx] = Ord('t')) then
  begin
    J := StartIdx + 1;
    while (J < Len) and ((Data[J] = $20) or (Data[J] = $09)) do
      Inc(J);
    if (J >= Len) or (Data[J] <> $3D) then
      Exit;
    Inc(J);
    while (J < Len) and ((Data[J] = $20) or (Data[J] = $09)) do
      Inc(J);
    ValStart := J;
    while (J < Len) and PaymosIsAsciiDigit(Data[J]) do
      Inc(J);
    if J > ValStart then
    begin
      IsT := True;
      LeadingHexLen := 0;
      EndIdx := J;
      Result := True;
    end;
    Exit;
  end;

  if (StartIdx + 2 < Len) and (Lower[StartIdx] = Ord('v')) and (Lower[StartIdx + 1] = Ord('1')) then
  begin
    J := StartIdx + 2;
    while (J < Len) and ((Data[J] = $20) or (Data[J] = $09)) do
      Inc(J);
    if (J >= Len) or (Data[J] <> $3D) then
      Exit;
    Inc(J);
    while (J < Len) and ((Data[J] = $20) or (Data[J] = $09)) do
      Inc(J);

    QuoteChar := 0;
    EscapedQuote := False;
    if (J < Len) and ((Data[J] = $22) or (Data[J] = $27)) then
    begin
      QuoteChar := Data[J];
      Inc(J);
    end
    else if (J + 1 < Len) and (Data[J] = $5C) and
            ((Data[J + 1] = $22) or (Data[J + 1] = $27)) then
    begin
      QuoteChar := Data[J + 1];
      EscapedQuote := True;
      Inc(J, 2);
    end;

    ValStart := J;
    AllHex := True;
    LeadingHexLen := 0;
    while (J < Len) and PaymosIsAsciiAlnum(Data[J]) do
    begin
      if AllHex then
      begin
        if PaymosIsAsciiHex(Lower[J]) then
          Inc(LeadingHexLen)
        else
          AllHex := False;
      end;
      Inc(J);
    end;

    if J > ValStart then
    begin
      if QuoteChar <> 0 then
      begin
        if EscapedQuote and (J + 1 < Len) and (Data[J] = $5C) and (Data[J + 1] = QuoteChar) then
          Inc(J, 2)
        else if (not EscapedQuote) and (J < Len) and (Data[J] = QuoteChar) then
          Inc(J);
      end;
      IsT := False;
      EndIdx := J;
      Result := True;
    end;
  end;
end;

procedure CollectWebhookSigSpans(const Data, Lower: TBytes;
  const Starts, Ends: TSizeIntArray; var Spans: TSpanBuf);
var
  Len, I, Cur, NextPos, ClusterEnd, FirstHexLen, MaxV1Hex, SegHexLen, SegEnd: SizeInt;
  PrevOk, FirstIsT, HasT, SegIsT: Boolean;
begin
  Len := Length(Data);
  I := 0;
  while I + 2 < Len do
  begin
    PrevOk := (I = 0) or (not PaymosIsAsciiAlnum(Data[I - 1]));
    if PrevOk and ParseSigSegment(Data, Lower, I, FirstIsT, FirstHexLen, Cur) then
    begin
      HasT := FirstIsT;
      MaxV1Hex := FirstHexLen;
      ClusterEnd := Cur;

      while True do
      begin
        NextPos := Cur;
        if (NextPos >= Len) or (Data[NextPos] <> $2C) then
          Break;
        Inc(NextPos);
        while (NextPos < Len) and ((Data[NextPos] = $20) or (Data[NextPos] = $09)) do
          Inc(NextPos);
        if ParseSigSegment(Data, Lower, NextPos, SegIsT, SegHexLen, SegEnd) then
        begin
          if SegIsT then
            HasT := True;
          if SegHexLen > MaxV1Hex then
            MaxV1Hex := SegHexLen;
          ClusterEnd := SegEnd;
          Cur := SegEnd;
        end
        else
          Break;
      end;

      if (HasT and (MaxV1Hex >= 8)) or (MaxV1Hex >= 16) then
        SpanBufPush(Spans, Starts[I], Ends[ClusterEnd - 1]);
      I := ClusterEnd;
    end
    else
      Inc(I);
  end;
end;

function ReplaceAsciiSubstr(const S, OldPat, NewPat: string): string;
begin
  Result := StringReplace(S, OldPat, NewPat, [rfReplaceAll]);
end;

function SlashEscape(const S: RawByteString): RawByteString;
begin
  Result := StringReplace(S, '/', '\/', [rfReplaceAll]);
end;

procedure CollectAllSpans(const States: TSpanDecodedArray;
  const ExtraSecrets: TPaymosStringArray; SkipRedacted: Boolean;
  out Spans: TSpanBuf);
var
  SIdx, SecIdx: SizeInt;
  Lower: TBytes;
  Sec, JEsc, SlEsc, UEnc, FormEnc, PctUnder: string;
begin
  SpanBufInit(Spans);
  for SIdx := 0 to Length(States) - 1 do
  begin
    Lower := BytesToAsciiLower(States[SIdx].Bytes);

    for SecIdx := 0 to Length(ExtraSecrets) - 1 do
    begin
      Sec := ExtraSecrets[SecIdx];
      CollectLiteralSpans(States[SIdx].Bytes, Lower, Sec, False,
        States[SIdx].Starts, States[SIdx].Ends, Spans);

      JEsc := PaymosJsonEscapeValue(Sec);
      if JEsc <> Sec then
        CollectLiteralSpans(States[SIdx].Bytes, Lower, JEsc, False,
          States[SIdx].Starts, States[SIdx].Ends, Spans);

      SlEsc := SlashEscape(Sec);
      if SlEsc <> Sec then
        CollectLiteralSpans(States[SIdx].Bytes, Lower, SlEsc, False,
          States[SIdx].Starts, States[SIdx].Ends, Spans);

      UEnc := PaymosRfc3986Encode(Sec);
      if UEnc <> Sec then
      begin
        CollectLiteralSpans(States[SIdx].Bytes, Lower, UEnc, True,
          States[SIdx].Starts, States[SIdx].Ends, Spans);
        FormEnc := ReplaceAsciiSubstr(UEnc, '%20', '+');
        if FormEnc <> UEnc then
          CollectLiteralSpans(States[SIdx].Bytes, Lower, FormEnc, True,
            States[SIdx].Starts, States[SIdx].Ends, Spans);
      end;

      if Pos('_', Sec) > 0 then
      begin
        PctUnder := ReplaceAsciiSubstr(Sec, '_', '%5F');
        CollectLiteralSpans(States[SIdx].Bytes, Lower, PctUnder, True,
          States[SIdx].Starts, States[SIdx].Ends, Spans);
      end;
    end;

    CollectAuthHeaderSpans(States[SIdx].Bytes, Lower,
      States[SIdx].Starts, States[SIdx].Ends, Spans, SkipRedacted);
    CollectPrefixedTokens(States[SIdx].Bytes, Lower,
      States[SIdx].Starts, States[SIdx].Ends, Spans);
    CollectWebhookSigSpans(States[SIdx].Bytes, Lower,
      States[SIdx].Starts, States[SIdx].Ends, Spans);
  end;
end;

procedure ExpandToUtf8Boundaries(const Raw: TBytes; var S, E: SizeInt);
var
  Len: SizeInt;
begin
  Len := Length(Raw);
  if S < 0 then S := 0 else if S > Len then S := Len;
  if E < 0 then E := 0 else if E > Len then E := Len;
  while (S > 0) and ((Raw[S] and $C0) = $80) do
    Dec(S);
  while (E < Len) and ((Raw[E] and $C0) = $80) do
    Inc(E);
end;

function SpanComesBefore(const A, B: TSpan): Boolean; inline;
begin
  if A.StartPos <> B.StartPos then
    Result := A.StartPos < B.StartPos
  else
    Result := A.EndPos > B.EndPos;
end;

procedure MergeSortSpans(var Arr, Tmp: TSpanArray; Left, Right: SizeInt);
var
  Mid, I, J, K: SizeInt;
begin
  if Right - Left <= 1 then
    Exit;
  Mid := Left + ((Right - Left) shr 1);
  MergeSortSpans(Arr, Tmp, Left, Mid);
  MergeSortSpans(Arr, Tmp, Mid, Right);
  I := Left;
  J := Mid;
  K := Left;
  while (I < Mid) and (J < Right) do
  begin
    if SpanComesBefore(Arr[I], Arr[J]) then
    begin
      Tmp[K] := Arr[I];
      Inc(I);
    end
    else
    begin
      Tmp[K] := Arr[J];
      Inc(J);
    end;
    Inc(K);
  end;
  while I < Mid do
  begin
    Tmp[K] := Arr[I];
    Inc(I);
    Inc(K);
  end;
  while J < Right do
  begin
    Tmp[K] := Arr[J];
    Inc(J);
    Inc(K);
  end;
  for K := Left to Right - 1 do
    Arr[K] := Tmp[K];
end;

function MergeSpans(const Raw: TBytes; const Spans: TSpanBuf): TSpanArray;
var
  Norm, Tmp: TSpanArray;
  I, OutCount: SizeInt;
  S, E, CurS, CurE: SizeInt;
begin
  Result := nil;
  if Spans.Count = 0 then
    Exit;

  Norm := nil;
  SetLength(Norm, Spans.Count);
  OutCount := 0;
  for I := 0 to Spans.Count - 1 do
  begin
    S := Spans.Data[I].StartPos;
    E := Spans.Data[I].EndPos;
    if E > S then
    begin
      ExpandToUtf8Boundaries(Raw, S, E);
      if E > S then
      begin
        Norm[OutCount].StartPos := S;
        Norm[OutCount].EndPos := E;
        Inc(OutCount);
      end;
    end;
  end;
  if OutCount = 0 then
    Exit;

  SetLength(Norm, OutCount);
  Tmp := nil;
  SetLength(Tmp, OutCount);
  MergeSortSpans(Norm, Tmp, 0, OutCount);

  SetLength(Result, OutCount);
  CurS := Norm[0].StartPos;
  CurE := Norm[0].EndPos;
  OutCount := 0;
  for I := 1 to Length(Norm) - 1 do
  begin
    if Norm[I].StartPos <= CurE then
    begin
      if Norm[I].EndPos > CurE then
        CurE := Norm[I].EndPos;
    end
    else
    begin
      Result[OutCount].StartPos := CurS;
      Result[OutCount].EndPos := CurE;
      Inc(OutCount);
      CurS := Norm[I].StartPos;
      CurE := Norm[I].EndPos;
    end;
  end;
  Result[OutCount].StartPos := CurS;
  Result[OutCount].EndPos := CurE;
  Inc(OutCount);
  SetLength(Result, OutCount);
end;

function PaymosRedactSecrets(const Input: RawByteString;
  const ExtraSecrets: array of string): RawByteString;
var
  Secrets: TPaymosStringArray;
  Raw, RedactedBytes, VerifyRaw: TBytes;
  States, VerifyStates, DeepStates: TSpanDecodedArray;
  Spans, Residual, DeepResidual: TSpanBuf;
  Merged: TSpanArray;
  OutBuf: TByteBuf;
  I, Cursor: SizeInt;
  Candidate: RawByteString;
  Converged, VerifyConverged, DeepConverged: Boolean;
begin
  if Length(Input) = 0 then
  begin
    Result := '';
    Exit;
  end;

  Secrets := NormalizeExtraSecrets(ExtraSecrets);
  Raw := PaymosStringToBytes(Input);

  Converged := BuildDecodedStates(Raw, MAX_DECODE_PASSES, States);
  if not Converged then
  begin
    Result := PAYMOS_REDACTED;
    Exit;
  end;

  CollectAllSpans(States, Secrets, False, Spans);
  if Spans.Count = 0 then
    Candidate := PaymosStripControlChars(Input)
  else
  begin
    Merged := MergeSpans(Raw, Spans);
    RedactedBytes := PaymosStringToBytes(PAYMOS_REDACTED);
    ByteBufInit(OutBuf, Length(Raw));
    Cursor := 0;
    for I := 0 to Length(Merged) - 1 do
    begin
      if Merged[I].StartPos > Cursor then
        ByteBufAppendRange(OutBuf, Raw, Cursor, Merged[I].StartPos);
      ByteBufAppendRange(OutBuf, RedactedBytes, 0, Length(RedactedBytes));
      Cursor := Merged[I].EndPos;
    end;
    if Cursor < Length(Raw) then
      ByteBufAppendRange(OutBuf, Raw, Cursor, Length(Raw));
    Candidate := PaymosStripControlChars(PaymosBytesToString(ByteBufFinish(OutBuf)));
  end;

  { Unconditional fail-closed post-redaction verification }
  VerifyRaw := PaymosStringToBytes(Candidate);
  VerifyConverged := BuildDecodedStates(VerifyRaw, POST_VERIFY_DECODE_PASSES, VerifyStates);
  CollectAllSpans(VerifyStates, Secrets, True, Residual);
  if Residual.Count > 0 then
  begin
    Result := PAYMOS_REDACTED;
    Exit;
  end;

  if not VerifyConverged then
  begin
    DeepConverged := BuildDecodedStates(VerifyRaw, MAX_DECODE_PASSES, DeepStates);
    CollectAllSpans(DeepStates, Secrets, True, DeepResidual);
    if (not DeepConverged) or (DeepResidual.Count > 0) then
    begin
      Result := PAYMOS_REDACTED;
      Exit;
    end;
  end;

  Result := Candidate;
end;

function PaymosRedactSecrets(const Input: RawByteString): RawByteString;
begin
  Result := PaymosRedactSecrets(Input, []);
end;

function PaymosRedactAndTruncate(const Input: RawByteString; MaxBytes: SizeInt;
  const ExtraSecrets: array of string): RawByteString;
var
  Clean: RawByteString;
  Raw, RedactedBytes: TBytes;
  Hits: TSizeIntArray;
  Cut, I, S, E, RLen: SizeInt;
begin
  Clean := PaymosRedactSecrets(Input, ExtraSecrets);
  Raw := PaymosStringToBytes(Clean);
  if Length(Raw) <= MaxBytes then
  begin
    Result := Clean;
    Exit;
  end;
  if MaxBytes <= 0 then
  begin
    Result := '';
    Exit;
  end;
  if MaxBytes < 4 then
  begin
    Result := Copy('...', 1, MaxBytes);
    Exit;
  end;

  Cut := MaxBytes - 3;
  while (Cut > 0) and ((Raw[Cut] and $C0) = $80) do
    Dec(Cut);

  RedactedBytes := PaymosStringToBytes(PAYMOS_REDACTED);
  RLen := Length(RedactedBytes);
  Hits := FindAllKmp(Raw, RedactedBytes);
  for I := 0 to Length(Hits) - 1 do
  begin
    S := Hits[I];
    E := S + RLen;
    if (S < Cut) and (Cut < E) then
    begin
      if S = 0 then
      begin
        if MaxBytes >= RLen then
          Result := PAYMOS_REDACTED
        else
          Result := '...';
        Exit;
      end;
      Cut := S;
      Break;
    end;
  end;

  if Cut <= 0 then
  begin
    Result := '...';
    Exit;
  end;

  Result := PaymosBytesToString(PaymosBytesSlice(Raw, 0, Cut)) + '...';
end;

function PaymosRedactAndTruncate(const Input: RawByteString; MaxBytes: SizeInt): RawByteString;
begin
  Result := PaymosRedactAndTruncate(Input, MaxBytes, []);
end;

function SanitizeProblemCode(const Code: string; const ExtraSecrets: array of string): string;
var
  RedactedCode: RawByteString;
  I: SizeInt;
  B: Byte;
begin
  if Length(Code) = 0 then
  begin
    Result := 'client_error';
    Exit;
  end;
  RedactedCode := PaymosRedactAndTruncate(Code, 128, ExtraSecrets);
  if (RedactedCode = PAYMOS_REDACTED) or (Pos(PAYMOS_REDACTED, RedactedCode) > 0) then
  begin
    Result := 'client_error';
    Exit;
  end;
  Result := '';
  for I := 1 to Length(RedactedCode) do
  begin
    B := Byte(RedactedCode[I]);
    if PaymosIsAsciiAlnum(B) or (B = $5F) or (B = $2D) or (B = $2E) then
      Result := Result + AnsiChar(B);
  end;
  if Length(Result) = 0 then
    Result := 'client_error';
end;

function PaymosNewProblemDetails(const Code: string; Status: Integer;
  const Title, Detail: RawByteString; const Field: string;
  const ExtraSecrets: array of string): TPaymosProblemDetails;
var
  CleanCode: string;
begin
  Result := Default(TPaymosProblemDetails);
  CleanCode := SanitizeProblemCode(Code, ExtraSecrets);
  Result.TypeUri := PAYMOS_PROBLEM_TYPE_BASE + CleanCode;
  Result.Title := PaymosRedactAndTruncate(Title, 128, ExtraSecrets);
  Result.Status := Status;
  Result.Detail := PaymosRedactAndTruncate(Detail, PAYMOS_DEFAULT_MAX_DIAGNOSTIC_LENGTH, ExtraSecrets);
  Result.Code := CleanCode;
  Result.HasCode := True;
  if Length(Field) > 0 then
  begin
    Result.Field := PaymosRedactAndTruncate(Field, 128, ExtraSecrets);
    Result.HasField := True;
  end;
end;

function PaymosNewProblemDetails(const Code: string; Status: Integer;
  const Title, Detail: RawByteString; const Field: string): TPaymosProblemDetails;
begin
  Result := PaymosNewProblemDetails(Code, Status, Title, Detail, Field, []);
end;

function TryGetJsonOptString(Obj: TJSONObject; const Key: string; out Val: string): Boolean;
var
  Item: TJSONData;
begin
  Val := '';
  Result := False;
  Item := Obj.Find(Key);
  if (Item <> nil) and (Item.JSONType = jtString) then
  begin
    Val := Item.AsString;
    Result := True;
  end;
end;

function PaymosParseProblemDetails(const RawBody: RawByteString; FallbackStatus: Integer;
  const ExtraSecrets: array of string; MaxLen: SizeInt): TPaymosProblemDetails;
var
  ShortLimit, UriLimit: SizeInt;
  Parsed, StatusData, FieldErrorsData, EntryData: TJSONData;
  Obj, EntryObj: TJSONObject;
  Arr: TJSONArray;
  StatusNum: TJSONNumber;
  SVal: string;
  StatusInt: Int64;
  I, ErrCount: Integer;
begin
  Result := Default(TPaymosProblemDetails);
  if MaxLen < 128 then ShortLimit := MaxLen else ShortLimit := 128;
  if MaxLen < 256 then UriLimit := MaxLen else UriLimit := 256;

  if Length(Trim(RawBody)) = 0 then
  begin
    Result.TypeUri := PaymosRedactAndTruncate('about:blank', UriLimit, ExtraSecrets);
    Result.Title := PaymosRedactAndTruncate('HTTP Error', ShortLimit, ExtraSecrets);
    Result.Status := FallbackStatus;
    Result.Detail := PaymosRedactAndTruncate('Empty error response.', MaxLen, ExtraSecrets);
    Exit;
  end;

  Parsed := nil;
  try
    try
      Parsed := GetJSON(RawBody);
    except
      Parsed := nil;
    end;

    if (Parsed = nil) or (Parsed.JSONType <> jtObject) then
    begin
      Result.TypeUri := PaymosRedactAndTruncate('about:blank', UriLimit, ExtraSecrets);
      Result.Title := PaymosRedactAndTruncate('HTTP Error', ShortLimit, ExtraSecrets);
      Result.Status := FallbackStatus;
      Result.Detail := PaymosRedactAndTruncate('Non-JSON error response.', MaxLen, ExtraSecrets);
      Exit;
    end;

    Obj := TJSONObject(Parsed);
    Result.Status := FallbackStatus;
    StatusData := Obj.Find('status');
    if (StatusData <> nil) and (StatusData.JSONType = jtNumber) then
    begin
      StatusNum := TJSONNumber(StatusData);
      if StatusNum.NumberType in [ntInteger, ntInt64] then
      begin
        StatusInt := StatusNum.AsInt64;
        if (StatusInt >= 400) and (StatusInt <= 599) then
          Result.Status := Integer(StatusInt);
      end;
    end;

    if TryGetJsonOptString(Obj, 'type', SVal) then
      Result.TypeUri := PaymosRedactAndTruncate(SVal, UriLimit, ExtraSecrets)
    else
      Result.TypeUri := PaymosRedactAndTruncate('about:blank', UriLimit, ExtraSecrets);

    if TryGetJsonOptString(Obj, 'title', SVal) then
      Result.Title := PaymosRedactAndTruncate(SVal, ShortLimit, ExtraSecrets)
    else
      Result.Title := PaymosRedactAndTruncate('HTTP Error', ShortLimit, ExtraSecrets);

    if TryGetJsonOptString(Obj, 'detail', SVal) then
      Result.Detail := PaymosRedactAndTruncate(SVal, MaxLen, ExtraSecrets)
    else
      Result.Detail := '';

    if TryGetJsonOptString(Obj, 'code', SVal) then
    begin
      Result.Code := PaymosRedactAndTruncate(SVal, ShortLimit, ExtraSecrets);
      Result.HasCode := True;
    end;

    if TryGetJsonOptString(Obj, 'field', SVal) then
    begin
      Result.Field := PaymosRedactAndTruncate(SVal, ShortLimit, ExtraSecrets);
      Result.HasField := True;
    end;

    if TryGetJsonOptString(Obj, 'trace_id', SVal) then
    begin
      Result.TraceId := PaymosRedactAndTruncate(SVal, ShortLimit, ExtraSecrets);
      Result.HasTraceId := True;
    end;

    FieldErrorsData := Obj.Find('errors');
    if (FieldErrorsData <> nil) and (FieldErrorsData.JSONType = jtArray) then
    begin
      Arr := TJSONArray(FieldErrorsData);
      ErrCount := 0;
      SetLength(Result.FieldErrors, PAYMOS_MAX_PROBLEM_FIELD_ERRORS);
      for I := 0 to Arr.Count - 1 do
      begin
        if ErrCount >= PAYMOS_MAX_PROBLEM_FIELD_ERRORS then
          Break;
        EntryData := Arr.Items[I];
        if (EntryData <> nil) and (EntryData.JSONType = jtObject) then
        begin
          EntryObj := TJSONObject(EntryData);
          Result.FieldErrors[ErrCount] := Default(TPaymosProblemFieldError);
          if TryGetJsonOptString(EntryObj, 'code', SVal) then
          begin
            Result.FieldErrors[ErrCount].Code := PaymosRedactAndTruncate(SVal, ShortLimit, ExtraSecrets);
            Result.FieldErrors[ErrCount].HasCode := True;
          end;
          if TryGetJsonOptString(EntryObj, 'field', SVal) then
          begin
            Result.FieldErrors[ErrCount].Field := PaymosRedactAndTruncate(SVal, ShortLimit, ExtraSecrets);
            Result.FieldErrors[ErrCount].HasField := True;
          end;
          if TryGetJsonOptString(EntryObj, 'message', SVal) then
          begin
            Result.FieldErrors[ErrCount].Message := PaymosRedactAndTruncate(SVal, MaxLen, ExtraSecrets);
            Result.FieldErrors[ErrCount].HasMessage := True;
          end;
          Inc(ErrCount);
        end;
      end;
      SetLength(Result.FieldErrors, ErrCount);
    end;
  finally
    Parsed.Free;
  end;
end;

function PaymosParseProblemDetails(const RawBody: RawByteString; FallbackStatus: Integer;
  MaxLen: SizeInt): TPaymosProblemDetails;
begin
  Result := PaymosParseProblemDetails(RawBody, FallbackStatus, [], MaxLen);
end;

function PaymosProblemDetailsToJson(const P: TPaymosProblemDetails): string;
var
  I: SizeInt;
  NeedComma: Boolean;
begin
  Result := '{"type":' + PaymosJsonEscapeString(P.TypeUri) +
            ',"title":' + PaymosJsonEscapeString(P.Title) +
            ',"status":' + IntToStr(P.Status) +
            ',"detail":' + PaymosJsonEscapeString(P.Detail);
  if P.HasCode then
    Result := Result + ',"code":' + PaymosJsonEscapeString(P.Code);
  if P.HasField then
    Result := Result + ',"field":' + PaymosJsonEscapeString(P.Field);
  if P.HasTraceId then
    Result := Result + ',"trace_id":' + PaymosJsonEscapeString(P.TraceId);
  if Length(P.FieldErrors) > 0 then
  begin
    Result := Result + ',"errors":[';
    for I := 0 to Length(P.FieldErrors) - 1 do
    begin
      if I > 0 then
        Result := Result + ',';
      Result := Result + '{';
      NeedComma := False;
      if P.FieldErrors[I].HasCode then
      begin
        Result := Result + '"code":' + PaymosJsonEscapeString(P.FieldErrors[I].Code);
        NeedComma := True;
      end;
      if P.FieldErrors[I].HasField then
      begin
        if NeedComma then Result := Result + ',';
        Result := Result + '"field":' + PaymosJsonEscapeString(P.FieldErrors[I].Field);
        NeedComma := True;
      end;
      if P.FieldErrors[I].HasMessage then
      begin
        if NeedComma then Result := Result + ',';
        Result := Result + '"message":' + PaymosJsonEscapeString(P.FieldErrors[I].Message);
      end;
      Result := Result + '}';
    end;
    Result := Result + ']';
  end;
  Result := Result + '}';
end;

function PaymosProblemDetailsToString(const P: TPaymosProblemDetails): string;
begin
  Result := 'HTTP ' + IntToStr(P.Status) + ' ' + P.Title;
  if P.HasCode then
    Result := Result + ' [' + P.Code + ']';
  if Length(P.Detail) > 0 then
    Result := Result + ': ' + P.Detail;
end;

function PaymosProblemCategory(const P: TPaymosProblemDetails): string;
begin
  Result := PaymosErrorCategoryForStatus(P.Status);
end;

function PaymosProblemFirstFieldError(const P: TPaymosProblemDetails;
  out Err: TPaymosProblemFieldError): Boolean;
const
  FIRST_IDX = 0;
begin
  Err := Default(TPaymosProblemFieldError);
  if Length(P.FieldErrors) > 0 then
  begin
    Err := P.FieldErrors[FIRST_IDX];
    Result := True;
  end
  else
    Result := False;
end;

end.
