{
  SPDX-License-Identifier: MIT
  Copyright (c) 2026 Paymos Labs

  Zero-dependency cryptographic, encoding, UTF-8, and constant-time primitives
  for the Paymos FreePascal / Lazarus SDK.
}
unit PaymosCrypto;

{$mode objfpc}{$H+}

interface

uses
  SysUtils;

type
  TPaymosBytes = TBytes;

function PaymosStringToBytes(const S: RawByteString): TBytes;
function PaymosBytesToString(const Data: TBytes): RawByteString;
function PaymosBytesSlice(const Data: TBytes; StartIdx, Count: SizeInt): TBytes;

function PaymosSha256(const Data: TBytes): TBytes;
function PaymosHexEncodeLower(const Data: TBytes): string;
function PaymosSha256Hex(const Data: TBytes): string;
function PaymosSha256HexStr(const Data: RawByteString): string;
function PaymosSha256BodyHash(const Body: TBytes): string;

function PaymosHmacSha256(const Key, Data: TBytes): TBytes;
function PaymosHmacSha256Hex(const Key, Data: TBytes): string;
function PaymosBase64Encode(const Data: TBytes): string;
function PaymosHmacSha256Base64(const Key, Data: TBytes): string;

function PaymosConstantTimeEqualsBit(const A, B: TBytes): LongInt;
function PaymosConstantTimeEquals(const A, B: TBytes): Boolean;
function PaymosConstantTimeEqualsStr(const A, B: RawByteString): Boolean;

function PaymosIsAsciiAlpha(B: Byte): Boolean;
function PaymosIsAsciiDigit(B: Byte): Boolean;
function PaymosIsAsciiAlnum(B: Byte): Boolean;
function PaymosIsAsciiHex(B: Byte): Boolean;
function PaymosHexNibble(B: Byte): SmallInt;
function PaymosAsciiLower(const S: string): string;
function PaymosAsciiUpper(const S: string): string;

function PaymosIsRfc3986Unreserved(B: Byte): Boolean;
function PaymosRfc3986Encode(const Input: RawByteString): string;
function PaymosRfc3986EncodeLower(const Input: RawByteString): string;

function PaymosDecodeUtf8At(const Data: TBytes; Idx: SizeInt;
  out CodePoint: LongWord; out SeqLen: SizeInt): Boolean;
function PaymosIsValidUtf8(const Data: TBytes): Boolean;
function PaymosIsValidUtf8Str(const S: RawByteString): Boolean;
function PaymosUtf8CodepointCount(const S: RawByteString; out Count: SizeInt): Boolean;
function PaymosHasControlChars(const S: RawByteString): Boolean;
function PaymosStripControlChars(const S: RawByteString): RawByteString;

function PaymosJsonEscapeValue(const S: RawByteString): string;
function PaymosJsonEscapeString(const S: RawByteString): string;

implementation

type
  TSha256W = array[0..63] of LongWord;
  TSha256Tail = array[0..127] of Byte;
  TSha256Block = array[0..63] of Byte;

const
  SHA256_K: array[0..63] of LongWord = (
    $428a2f98, $71374491, $b5c0fbcf, $e9b5dba5, $3956c25b, $59f111f1, $923f82a4, $ab1c5ed5,
    $d807aa98, $12835b01, $243185be, $550c7dc3, $72be5d74, $80deb1fe, $9bdc06a7, $c19bf174,
    $e49b69c1, $efbe4786, $0fc19dc6, $240ca1cc, $2de92c6f, $4a7484aa, $5cb0a9dc, $76f988da,
    $983e5152, $a831c66d, $b00327c8, $bf597fc7, $c6e00bf3, $d5a79147, $06ca6351, $14292967,
    $27b70a85, $2e1b2138, $4d2c6dfc, $53380d13, $650a7354, $766a0abb, $81c2c92e, $92722c85,
    $a2bfe8a1, $a81a664b, $c24b8b70, $c76c51a3, $d192e819, $d6990624, $f40e3585, $106aa070,
    $19a4c116, $1e376c08, $2748774c, $34b0bcb5, $391c0cb3, $4ed8aa4a, $5b9cca4f, $682e6ff3,
    $748f82ee, $78a5636f, $84c87814, $8cc70208, $90befffa, $a4506ceb, $bef9a3f7, $c67178f2
  );

  HEX_LOWER: array[0..15] of AnsiChar = '0123456789abcdef';
  HEX_UPPER: array[0..15] of AnsiChar = '0123456789ABCDEF';
  BASE64_CHARS: array[0..63] of AnsiChar =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function PaymosStringToBytes(const S: RawByteString): TBytes;
var
  Len: SizeInt;
begin
  Len := Length(S);
  Result := nil;
  SetLength(Result, Len);
  if Len > 0 then
    Move(S[1], Result[0], Len);
end;

function PaymosBytesToString(const Data: TBytes): RawByteString;
var
  Len: SizeInt;
begin
  Len := Length(Data);
  Result := '';
  if Len > 0 then
  begin
    SetLength(Result, Len);
    Move(Data[0], Result[1], Len);
  end;
end;

function PaymosBytesSlice(const Data: TBytes; StartIdx, Count: SizeInt): TBytes;
begin
  Result := nil;
  if (Count <= 0) or (StartIdx < 0) or (StartIdx >= Length(Data)) then
    Exit;
  if Count > Length(Data) - StartIdx then
    Count := Length(Data) - StartIdx;
  SetLength(Result, Count);
  if Count > 0 then
    Move(Data[StartIdx], Result[0], Count);
end;

{$PUSH}
{$Q-}{$R-}

function RotR32(X: LongWord; N: Byte): LongWord; inline;
begin
  Result := (X shr N) or (X shl (32 - N));
end;

function ReadBE32(const Data: TBytes; Offset: SizeInt): LongWord; inline;
begin
  Result :=
    (LongWord(Data[Offset]) shl 24) or
    (LongWord(Data[Offset + 1]) shl 16) or
    (LongWord(Data[Offset + 2]) shl 8) or
    LongWord(Data[Offset + 3]);
end;

function ReadBE32Tail(const Tail: array of Byte; Offset: SizeInt): LongWord;
begin
  Result :=
    (LongWord(Tail[Offset]) shl 24) or
    (LongWord(Tail[Offset + 1]) shl 16) or
    (LongWord(Tail[Offset + 2]) shl 8) or
    LongWord(Tail[Offset + 3]);
end;

procedure Sha256Compress(var State: array of LongWord; var W: array of LongWord);
var
  I: Integer;
  S0, S1, Ch, Maj, Temp1, Temp2: LongWord;
  A, B, C, D, E, F, G, H: LongWord;
begin
  for I := 16 to 63 do
  begin
    S0 := RotR32(W[I - 15], 7) xor RotR32(W[I - 15], 18) xor (W[I - 15] shr 3);
    S1 := RotR32(W[I - 2], 17) xor RotR32(W[I - 2], 19) xor (W[I - 2] shr 10);
    W[I] := W[I - 16] + S0 + W[I - 7] + S1;
  end;

  A := State[0];
  B := State[1];
  C := State[2];
  D := State[3];
  E := State[4];
  F := State[5];
  G := State[6];
  H := State[7];

  for I := 0 to 63 do
  begin
    S1 := RotR32(E, 6) xor RotR32(E, 11) xor RotR32(E, 25);
    Ch := (E and F) xor ((not E) and G);
    Temp1 := H + S1 + Ch + SHA256_K[I] + W[I];
    S0 := RotR32(A, 2) xor RotR32(A, 13) xor RotR32(A, 22);
    Maj := (A and B) xor (A and C) xor (B and C);
    Temp2 := S0 + Maj;

    H := G;
    G := F;
    F := E;
    E := D + Temp1;
    D := C;
    C := B;
    B := A;
    A := Temp1 + Temp2;
  end;

  State[0] := State[0] + A;
  State[1] := State[1] + B;
  State[2] := State[2] + C;
  State[3] := State[3] + D;
  State[4] := State[4] + E;
  State[5] := State[5] + F;
  State[6] := State[6] + G;
  State[7] := State[7] + H;
end;

function PaymosSha256(const Data: TBytes): TBytes;
var
  State: array[0..7] of LongWord;
  W: TSha256W;
  Tail: TSha256Tail;
  Len, Offset, Rem, TotalTail: SizeInt;
  I: Integer;
  BitLen: QWord;
  WordVal: LongWord;
begin
  State[0] := $6a09e667;
  State[1] := $bb67ae85;
  State[2] := $3c6ef372;
  State[3] := $a54ff53a;
  State[4] := $510e527f;
  State[5] := $9b05688c;
  State[6] := $1f83d9ab;
  State[7] := $5be0cd19;

  W := Default(TSha256W);
  Tail := Default(TSha256Tail);

  Len := Length(Data);
  Offset := 0;
  while (Len - Offset) >= 64 do
  begin
    for I := 0 to 15 do
      W[I] := ReadBE32(Data, Offset + I * 4);
    Sha256Compress(State, W);
    Inc(Offset, 64);
  end;

  Rem := Len - Offset;
  if Rem > 0 then
    Move(Data[Offset], Tail[0], Rem);
  Tail[Rem] := $80;

  if Rem < 56 then
    TotalTail := 64
  else
    TotalTail := 128;

  BitLen := QWord(Len) * 8;
  Tail[TotalTail - 8] := Byte((BitLen shr 56) and $FF);
  Tail[TotalTail - 7] := Byte((BitLen shr 48) and $FF);
  Tail[TotalTail - 6] := Byte((BitLen shr 40) and $FF);
  Tail[TotalTail - 5] := Byte((BitLen shr 32) and $FF);
  Tail[TotalTail - 4] := Byte((BitLen shr 24) and $FF);
  Tail[TotalTail - 3] := Byte((BitLen shr 16) and $FF);
  Tail[TotalTail - 2] := Byte((BitLen shr 8) and $FF);
  Tail[TotalTail - 1] := Byte(BitLen and $FF);

  for I := 0 to 15 do
    W[I] := ReadBE32Tail(Tail, I * 4);
  Sha256Compress(State, W);

  if TotalTail = 128 then
  begin
    for I := 0 to 15 do
      W[I] := ReadBE32Tail(Tail, 64 + I * 4);
    Sha256Compress(State, W);
  end;

  Result := nil;
  SetLength(Result, 32);
  for I := 0 to 7 do
  begin
    WordVal := State[I];
    Result[I * 4] := Byte((WordVal shr 24) and $FF);
    Result[I * 4 + 1] := Byte((WordVal shr 16) and $FF);
    Result[I * 4 + 2] := Byte((WordVal shr 8) and $FF);
    Result[I * 4 + 3] := Byte(WordVal and $FF);
  end;
end;

function PaymosConstantTimeEqualsBit(const A, B: TBytes): LongInt;
var
  LenA, LenB, MaxLen, I: SizeInt;
  Diff: LongWord;
  BA, BB: Byte;
begin
  LenA := Length(A);
  LenB := Length(B);
  if LenA >= LenB then
    MaxLen := LenA
  else
    MaxLen := LenB;

  Diff := LongWord(LenA xor LenB);
  for I := 0 to MaxLen - 1 do
  begin
    if I < LenA then
      BA := A[I]
    else
      BA := 0;
    if I < LenB then
      BB := B[I]
    else
      BB := 0;
    Diff := Diff or LongWord(BA xor BB);
  end;

  { Branchless fold of non-zero Diff into bit 0: 1 when Diff = 0, 0 otherwise }
  Result := LongInt((((Diff or LongWord(-LongInt(Diff))) shr 31) xor 1) and 1);
end;

{$POP}

function PaymosHexEncodeLower(const Data: TBytes): string;
var
  I, Len: SizeInt;
  B: Byte;
begin
  Len := Length(Data);
  Result := '';
  if Len = 0 then
    Exit;
  SetLength(Result, Len * 2);
  for I := 0 to Len - 1 do
  begin
    B := Data[I];
    Result[I * 2 + 1] := HEX_LOWER[(B shr 4) and $0F];
    Result[I * 2 + 2] := HEX_LOWER[B and $0F];
  end;
end;

function PaymosSha256Hex(const Data: TBytes): string;
begin
  Result := PaymosHexEncodeLower(PaymosSha256(Data));
end;

function PaymosSha256HexStr(const Data: RawByteString): string;
begin
  Result := PaymosSha256Hex(PaymosStringToBytes(Data));
end;

function PaymosSha256BodyHash(const Body: TBytes): string;
begin
  if Length(Body) = 0 then
    Result := ''
  else
    Result := PaymosSha256Hex(Body);
end;

function PaymosHmacSha256(const Key, Data: TBytes): TBytes;
var
  KeyBlock: TSha256Block;
  HashedKey, InnerBuf, InnerHash, OuterBuf: TBytes;
  I, DataLen: SizeInt;
begin
  KeyBlock := Default(TSha256Block);
  if Length(Key) > 64 then
  begin
    HashedKey := PaymosSha256(Key);
    Move(HashedKey[0], KeyBlock[0], 32);
  end
  else if Length(Key) > 0 then
    Move(Key[0], KeyBlock[0], Length(Key));

  DataLen := Length(Data);
  InnerBuf := nil;
  SetLength(InnerBuf, 64 + DataLen);
  for I := 0 to 63 do
    InnerBuf[I] := KeyBlock[I] xor $36;
  if DataLen > 0 then
    Move(Data[0], InnerBuf[64], DataLen);

  InnerHash := PaymosSha256(InnerBuf);

  OuterBuf := nil;
  SetLength(OuterBuf, 96);
  for I := 0 to 63 do
    OuterBuf[I] := KeyBlock[I] xor $5C;
  Move(InnerHash[0], OuterBuf[64], 32);

  Result := PaymosSha256(OuterBuf);

  { Zero intermediate key/MAC buffers before return }
  KeyBlock := Default(TSha256Block);
  if Length(HashedKey) > 0 then
    FillChar(HashedKey[0], Length(HashedKey), 0);
  if Length(InnerBuf) > 0 then
    FillChar(InnerBuf[0], Length(InnerBuf), 0);
  if Length(InnerHash) > 0 then
    FillChar(InnerHash[0], Length(InnerHash), 0);
  if Length(OuterBuf) > 0 then
    FillChar(OuterBuf[0], Length(OuterBuf), 0);
end;

function PaymosHmacSha256Hex(const Key, Data: TBytes): string;
begin
  Result := PaymosHexEncodeLower(PaymosHmacSha256(Key, Data));
end;

function PaymosBase64Encode(const Data: TBytes): string;
var
  Len, OutLen, I, OutPos, Rem: SizeInt;
  N: LongWord;
begin
  Len := Length(Data);
  Result := '';
  if Len = 0 then
    Exit;

  OutLen := ((Len + 2) div 3) * 4;
  SetLength(Result, OutLen);
  I := 0;
  OutPos := 1;
  while (Len - I) >= 3 do
  begin
    N := (LongWord(Data[I]) shl 16) or (LongWord(Data[I + 1]) shl 8) or LongWord(Data[I + 2]);
    Result[OutPos] := BASE64_CHARS[(N shr 18) and $3F];
    Result[OutPos + 1] := BASE64_CHARS[(N shr 12) and $3F];
    Result[OutPos + 2] := BASE64_CHARS[(N shr 6) and $3F];
    Result[OutPos + 3] := BASE64_CHARS[N and $3F];
    Inc(I, 3);
    Inc(OutPos, 4);
  end;

  Rem := Len - I;
  if Rem = 1 then
  begin
    N := LongWord(Data[I]) shl 16;
    Result[OutPos] := BASE64_CHARS[(N shr 18) and $3F];
    Result[OutPos + 1] := BASE64_CHARS[(N shr 12) and $3F];
    Result[OutPos + 2] := '=';
    Result[OutPos + 3] := '=';
  end
  else if Rem = 2 then
  begin
    N := (LongWord(Data[I]) shl 16) or (LongWord(Data[I + 1]) shl 8);
    Result[OutPos] := BASE64_CHARS[(N shr 18) and $3F];
    Result[OutPos + 1] := BASE64_CHARS[(N shr 12) and $3F];
    Result[OutPos + 2] := BASE64_CHARS[(N shr 6) and $3F];
    Result[OutPos + 3] := '=';
  end;
end;

function PaymosHmacSha256Base64(const Key, Data: TBytes): string;
begin
  Result := PaymosBase64Encode(PaymosHmacSha256(Key, Data));
end;

function PaymosConstantTimeEquals(const A, B: TBytes): Boolean;
begin
  Result := PaymosConstantTimeEqualsBit(A, B) = 1;
end;

function PaymosConstantTimeEqualsStr(const A, B: RawByteString): Boolean;
begin
  Result := PaymosConstantTimeEqualsBit(PaymosStringToBytes(A), PaymosStringToBytes(B)) = 1;
end;

function PaymosIsAsciiAlpha(B: Byte): Boolean;
begin
  Result := ((B >= $41) and (B <= $5A)) or ((B >= $61) and (B <= $7A));
end;

function PaymosIsAsciiDigit(B: Byte): Boolean;
begin
  Result := (B >= $30) and (B <= $39);
end;

function PaymosIsAsciiAlnum(B: Byte): Boolean;
begin
  Result := PaymosIsAsciiAlpha(B) or PaymosIsAsciiDigit(B);
end;

function PaymosIsAsciiHex(B: Byte): Boolean;
begin
  Result := ((B >= $30) and (B <= $39)) or
            ((B >= $61) and (B <= $66)) or
            ((B >= $41) and (B <= $46));
end;

function PaymosHexNibble(B: Byte): SmallInt;
begin
  if (B >= $30) and (B <= $39) then
    Result := SmallInt(B - $30)
  else if (B >= $61) and (B <= $66) then
    Result := SmallInt(B - $61 + 10)
  else if (B >= $41) and (B <= $46) then
    Result := SmallInt(B - $41 + 10)
  else
    Result := -1;
end;

function PaymosAsciiLower(const S: string): string;
var
  I: SizeInt;
  C: AnsiChar;
begin
  Result := S;
  for I := 1 to Length(Result) do
  begin
    C := Result[I];
    if (C >= 'A') and (C <= 'Z') then
      Result[I] := AnsiChar(Ord(C) + 32);
  end;
end;

function PaymosAsciiUpper(const S: string): string;
var
  I: SizeInt;
  C: AnsiChar;
begin
  Result := S;
  for I := 1 to Length(Result) do
  begin
    C := Result[I];
    if (C >= 'a') and (C <= 'z') then
      Result[I] := AnsiChar(Ord(C) - 32);
  end;
end;

function PaymosIsRfc3986Unreserved(B: Byte): Boolean;
begin
  Result :=
    PaymosIsAsciiAlnum(B) or
    (B = $2D) or { - }
    (B = $2E) or { . }
    (B = $5F) or { _ }
    (B = $7E);   { ~ }
end;

function Rfc3986EncodeCase(const Input: RawByteString; Uppercase: Boolean): string;
var
  Data: TBytes;
  I, Len, OutLen, PosOut: SizeInt;
  B: Byte;
begin
  Data := PaymosStringToBytes(Input);
  Len := Length(Data);
  Result := '';
  if Len = 0 then
    Exit;

  OutLen := 0;
  for I := 0 to Len - 1 do
  begin
    if PaymosIsRfc3986Unreserved(Data[I]) then
      Inc(OutLen)
    else
      Inc(OutLen, 3);
  end;

  SetLength(Result, OutLen);
  PosOut := 1;
  for I := 0 to Len - 1 do
  begin
    B := Data[I];
    if PaymosIsRfc3986Unreserved(B) then
    begin
      Result[PosOut] := AnsiChar(B);
      Inc(PosOut);
    end
    else
    begin
      Result[PosOut] := '%';
      if Uppercase then
      begin
        Result[PosOut + 1] := HEX_UPPER[(B shr 4) and $0F];
        Result[PosOut + 2] := HEX_UPPER[B and $0F];
      end
      else
      begin
        Result[PosOut + 1] := HEX_LOWER[(B shr 4) and $0F];
        Result[PosOut + 2] := HEX_LOWER[B and $0F];
      end;
      Inc(PosOut, 3);
    end;
  end;
end;

function PaymosRfc3986Encode(const Input: RawByteString): string;
begin
  Result := Rfc3986EncodeCase(Input, True);
end;

function PaymosRfc3986EncodeLower(const Input: RawByteString): string;
begin
  Result := Rfc3986EncodeCase(Input, False);
end;

function PaymosDecodeUtf8At(const Data: TBytes; Idx: SizeInt;
  out CodePoint: LongWord; out SeqLen: SizeInt): Boolean;
var
  Rem: SizeInt;
  B0, B1, B2, B3: Byte;
begin
  CodePoint := 0;
  SeqLen := 0;
  Result := False;
  Rem := Length(Data) - Idx;
  if (Idx < 0) or (Rem <= 0) then
    Exit;

  B0 := Data[Idx];
  if B0 <= $7F then
  begin
    CodePoint := B0;
    SeqLen := 1;
    Result := True;
    Exit;
  end;

  if (B0 >= $C2) and (B0 <= $DF) then
  begin
    if Rem < 2 then Exit;
    B1 := Data[Idx + 1];
    if (B1 and $C0) <> $80 then Exit;
    CodePoint := (LongWord(B0 and $1F) shl 6) or LongWord(B1 and $3F);
    SeqLen := 2;
    Result := True;
    Exit;
  end;

  if B0 = $E0 then
  begin
    if Rem < 3 then Exit;
    B1 := Data[Idx + 1];
    B2 := Data[Idx + 2];
    if (B1 < $A0) or (B1 > $BF) or ((B2 and $C0) <> $80) then Exit;
    CodePoint := (LongWord(B0 and $0F) shl 12) or (LongWord(B1 and $3F) shl 6) or LongWord(B2 and $3F);
    SeqLen := 3;
    Result := True;
    Exit;
  end;

  if ((B0 >= $E1) and (B0 <= $EC)) or ((B0 >= $EE) and (B0 <= $EF)) then
  begin
    if Rem < 3 then Exit;
    B1 := Data[Idx + 1];
    B2 := Data[Idx + 2];
    if ((B1 and $C0) <> $80) or ((B2 and $C0) <> $80) then Exit;
    CodePoint := (LongWord(B0 and $0F) shl 12) or (LongWord(B1 and $3F) shl 6) or LongWord(B2 and $3F);
    SeqLen := 3;
    Result := True;
    Exit;
  end;

  if B0 = $ED then
  begin
    if Rem < 3 then Exit;
    B1 := Data[Idx + 1];
    B2 := Data[Idx + 2];
    { Reject UTF-16 surrogate codepoints U+D800..U+DFFF }
    if (B1 < $80) or (B1 > $9F) or ((B2 and $C0) <> $80) then Exit;
    CodePoint := (LongWord(B0 and $0F) shl 12) or (LongWord(B1 and $3F) shl 6) or LongWord(B2 and $3F);
    SeqLen := 3;
    Result := True;
    Exit;
  end;

  if B0 = $F0 then
  begin
    if Rem < 4 then Exit;
    B1 := Data[Idx + 1];
    B2 := Data[Idx + 2];
    B3 := Data[Idx + 3];
    if (B1 < $90) or (B1 > $BF) or ((B2 and $C0) <> $80) or ((B3 and $C0) <> $80) then Exit;
    CodePoint := (LongWord(B0 and $07) shl 18) or (LongWord(B1 and $3F) shl 12) or
                 (LongWord(B2 and $3F) shl 6) or LongWord(B3 and $3F);
    SeqLen := 4;
    Result := True;
    Exit;
  end;

  if (B0 >= $F1) and (B0 <= $F3) then
  begin
    if Rem < 4 then Exit;
    B1 := Data[Idx + 1];
    B2 := Data[Idx + 2];
    B3 := Data[Idx + 3];
    if ((B1 and $C0) <> $80) or ((B2 and $C0) <> $80) or ((B3 and $C0) <> $80) then Exit;
    CodePoint := (LongWord(B0 and $07) shl 18) or (LongWord(B1 and $3F) shl 12) or
                 (LongWord(B2 and $3F) shl 6) or LongWord(B3 and $3F);
    SeqLen := 4;
    Result := True;
    Exit;
  end;

  if B0 = $F4 then
  begin
    if Rem < 4 then Exit;
    B1 := Data[Idx + 1];
    B2 := Data[Idx + 2];
    B3 := Data[Idx + 3];
    if (B1 < $80) or (B1 > $8F) or ((B2 and $C0) <> $80) or ((B3 and $C0) <> $80) then Exit;
    CodePoint := (LongWord(B0 and $07) shl 18) or (LongWord(B1 and $3F) shl 12) or
                 (LongWord(B2 and $3F) shl 6) or LongWord(B3 and $3F);
    SeqLen := 4;
    Result := True;
  end;
end;

function PaymosIsValidUtf8(const Data: TBytes): Boolean;
var
  Idx, SeqLen: SizeInt;
  CP: LongWord;
begin
  Idx := 0;
  while Idx < Length(Data) do
  begin
    if not PaymosDecodeUtf8At(Data, Idx, CP, SeqLen) then
    begin
      Result := False;
      Exit;
    end;
    Inc(Idx, SeqLen);
  end;
  Result := True;
end;

function PaymosIsValidUtf8Str(const S: RawByteString): Boolean;
begin
  Result := PaymosIsValidUtf8(PaymosStringToBytes(S));
end;

function PaymosUtf8CodepointCount(const S: RawByteString; out Count: SizeInt): Boolean;
var
  Data: TBytes;
  Idx, SeqLen: SizeInt;
  CP: LongWord;
begin
  Data := PaymosStringToBytes(S);
  Count := 0;
  Idx := 0;
  while Idx < Length(Data) do
  begin
    if not PaymosDecodeUtf8At(Data, Idx, CP, SeqLen) then
    begin
      Result := False;
      Exit;
    end;
    Inc(Count);
    Inc(Idx, SeqLen);
  end;
  Result := True;
end;

function IsControlCodepoint(CP: LongWord): Boolean; inline;
begin
  Result :=
    (CP < $20) or
    (CP = $7F) or
    ((CP >= $80) and (CP <= $9F)) or
    (CP = $2028) or
    (CP = $2029);
end;

function PaymosHasControlChars(const S: RawByteString): Boolean;
var
  Data: TBytes;
  Idx, SeqLen: SizeInt;
  CP: LongWord;
begin
  Data := PaymosStringToBytes(S);
  Idx := 0;
  while Idx < Length(Data) do
  begin
    if not PaymosDecodeUtf8At(Data, Idx, CP, SeqLen) then
    begin
      Result := True;
      Exit;
    end;
    if IsControlCodepoint(CP) then
    begin
      Result := True;
      Exit;
    end;
    Inc(Idx, SeqLen);
  end;
  Result := False;
end;

function PaymosStripControlChars(const S: RawByteString): RawByteString;
var
  Data, OutBuf: TBytes;
  Idx, SeqLen, OutLen, K: SizeInt;
  CP: LongWord;
begin
  Data := PaymosStringToBytes(S);
  if Length(Data) = 0 then
  begin
    Result := '';
    Exit;
  end;
  OutBuf := nil;
  SetLength(OutBuf, Length(Data));
  OutLen := 0;
  Idx := 0;
  while Idx < Length(Data) do
  begin
    if PaymosDecodeUtf8At(Data, Idx, CP, SeqLen) then
    begin
      if not IsControlCodepoint(CP) then
      begin
        for K := 0 to SeqLen - 1 do
        begin
          OutBuf[OutLen] := Data[Idx + K];
          Inc(OutLen);
        end;
      end;
      Inc(Idx, SeqLen);
    end
    else
    begin
      { Drop invalid raw byte safely rather than emitting malformed controls }
      Inc(Idx);
    end;
  end;
  SetLength(OutBuf, OutLen);
  Result := PaymosBytesToString(OutBuf);
end;

function PaymosJsonEscapeValue(const S: RawByteString): string;
var
  Data: TBytes;
  I, Len, OutLen, PosOut: SizeInt;
  B: Byte;
begin
  Data := PaymosStringToBytes(S);
  Len := Length(Data);
  Result := '';
  if Len = 0 then
    Exit;

  { Two-pass preallocated O(N) JSON string escaper }
  OutLen := 0;
  for I := 0 to Len - 1 do
  begin
    B := Data[I];
    case B of
      $22, $5C, $08, $0C, $0A, $0D, $09:
        Inc(OutLen, 2);
    else
      if B < $20 then
        Inc(OutLen, 6)
      else
        Inc(OutLen, 1);
    end;
  end;

  SetLength(Result, OutLen);
  PosOut := 1;
  for I := 0 to Len - 1 do
  begin
    B := Data[I];
    case B of
      $22: begin Result[PosOut] := '\'; Result[PosOut + 1] := '"'; Inc(PosOut, 2); end;
      $5C: begin Result[PosOut] := '\'; Result[PosOut + 1] := '\'; Inc(PosOut, 2); end;
      $08: begin Result[PosOut] := '\'; Result[PosOut + 1] := 'b'; Inc(PosOut, 2); end;
      $0C: begin Result[PosOut] := '\'; Result[PosOut + 1] := 'f'; Inc(PosOut, 2); end;
      $0A: begin Result[PosOut] := '\'; Result[PosOut + 1] := 'n'; Inc(PosOut, 2); end;
      $0D: begin Result[PosOut] := '\'; Result[PosOut + 1] := 'r'; Inc(PosOut, 2); end;
      $09: begin Result[PosOut] := '\'; Result[PosOut + 1] := 't'; Inc(PosOut, 2); end;
    else
      if B < $20 then
      begin
        Result[PosOut] := '\';
        Result[PosOut + 1] := 'u';
        Result[PosOut + 2] := '0';
        Result[PosOut + 3] := '0';
        Result[PosOut + 4] := HEX_LOWER[(B shr 4) and $0F];
        Result[PosOut + 5] := HEX_LOWER[B and $0F];
        Inc(PosOut, 6);
      end
      else
      begin
        Result[PosOut] := AnsiChar(B);
        Inc(PosOut);
      end;
    end;
  end;
end;

function PaymosJsonEscapeString(const S: RawByteString): string;
begin
  Result := '"' + PaymosJsonEscapeValue(S) + '"';
end;

end.
