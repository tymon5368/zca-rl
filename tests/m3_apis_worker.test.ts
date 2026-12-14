import { describe, test, expect, beforeAll, afterAll } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";

const REPO_ROOT = resolve(import.meta.dir, "..");

// ---------------------------------------------------------------------------
// Pure-Rul M1/M2 loopback test stubs (placed in /tmp only during test run;
// never committed over src/zca_{crypto,context,http,auth,ws}.rls)
// ---------------------------------------------------------------------------

const STUB_ZCA_CRYPTO_RLS = `# Loopback test stub for M1 zca_crypto.rls (real OpenSSL MD5 + url_encode + base64)
cap FFI|DIVERGE
default fg=1 pol=simd

export region zcac.in 0
export region zcac.out 1
export region zcac.key 2
export region zcac.meta 3

export func zcac::init 0
export func zcac::zero_keys 1
export func zcac::md5_hex 2
export func zcac::encode_aes_b64 3
export func zcac::url_encode 4

ffi 0 lib="libcrypto.so.3" sym="MD5" params=ptr_ro,i64,ptr_mut ret=i64

proof 1 rule=region_decl target=0 lo=0 hi=16777216 witness=u8:plain
proof 2 rule=region_decl target=1 lo=0 hi=33554432 witness=u8:plain
proof 3 rule=region_decl target=2 lo=0 hi=512 witness=u8:plain
proof 4 rule=region_decl target=3 lo=0 hi=64 witness=i64:plain
proof 5 rule=func_sig target=zcac::init lo=0 hi=0 witness=i64
proof 6 rule=func_sig target=zcac::zero_keys lo=0 hi=0 witness=i64
proof 7 rule=func_sig target=zcac::md5_hex lo=3 hi=i64,i64,i64 witness=i64
proof 8 rule=func_sig target=zcac::encode_aes_b64 lo=4 hi=i64,i64,i64,i64 witness=i64
proof 9 rule=func_sig target=zcac::url_encode lo=3 hi=i64,i64,i64 witness=i64
func_region_effect func=zcac::init slots=0..=3 pre=owned post=owned
func_region_effect func=zcac::zero_keys slots=2 pre=owned post=owned
func_region_effect func=zcac::md5_hex slots=0,1,3 pre=owned post=owned
func_region_effect func=zcac::encode_aes_b64 slots=0..=3 pre=owned post=owned
func_region_effect func=zcac::url_encode slots=0,1 pre=owned post=owned

data seg 0 {
  HEX = "0123456789abcdef"
}

$f0 = Func zcac::init
_ = RegionNew u8x1 0 65536
_ = RegionNew u8x1 1 65536
_ = RegionNew u8x1 2 512
_ = RegionNew i64x1 3 64
End 0

$f1 = Func zcac::zero_keys
local %i = 0
%i = 0
Block
  Loop
    $lt = CmpLt %i 512
    $dn = MaskNot $lt
    BrIf $dn 1
    $z = Cast u8x1 0
    RegionStore u8x1 2 %i $z
    %i = Add %i 1
    Br 0
  End
End
End 0

$f2 = Func zcac::md5_hex
local %in_off = 0
local %in_len = 1
local %out_off = 2
local %i = 3
$need = Add %out_off 64
$cur = RegionLen 1
$lt_o = CmpLt $cur $need
If $lt_o
  $d = Sub $need $cur
  _ = RegionGrow 1 $d
End
$dig_off = Add %out_off 32
$len16 = ConstI64 16
RegionLease u8x1 0
$p_in = FfiBuf i64x1 a=0 b=ptr_ro c=%in_off d=%in_len
$p_out = FfiBuf i64x1 a=1 b=ptr_mut c=$dig_off d=$len16
_ = FfiCall i64x1 a=0 b=$p_in c=%in_len d=$p_out
RegionEndLease u8x1 0
%i = 0
Block
  Loop
    $lt2 = CmpLt %i 16
    $dn2 = MaskNot $lt2
    BrIf $dn2 1
    $si = Add $dig_off %i
    $bu = RegionLoad u8x1 1 $si
    $bi = Cast $bu
    $hi = ShrU $bi 4
    $lo = BitAnd $bi 15
    $hc = ConstDataLoad u8x1 0 $hi
    $lc = ConstDataLoad u8x1 0 $lo
    $i2 = Mul %i 2
    $d0 = Add %out_off $i2
    $d1 = Add $d0 1
    RegionStore u8x1 1 $d0 $hc
    RegionStore u8x1 1 $d1 $lc
    %i = Add %i 1
    Br 0
  End
End
End 32

$f3 = Func zcac::encode_aes_b64
local %kspan = 0
local %pspan = 1
local %use_hex = 2
local %out_off = 3
local %poff = 4
local %plen = 5
local %i = 6
$ps = ShrU %pspan 32
%poff = BitAnd $ps 0xFFFFFFFF
%plen = BitAnd %pspan 0xFFFFFFFF
$need3 = Add %out_off %plen
$need3b = Add $need3 16
$cur3 = RegionLen 1
$lt3 = CmpLt $cur3 $need3b
If $lt3
  $d3 = Sub $need3b $cur3
  _ = RegionGrow 1 $d3
End
%i = 0
Block
  Loop
    $lt3b = CmpLt %i %plen
    $dn3 = MaskNot $lt3b
    BrIf $dn3 1
    $si3 = Add %poff %i
    $b3 = RegionLoad u8x1 0 $si3
    $di3 = Add %out_off %i
    RegionStore u8x1 1 $di3 $b3
    %i = Add %i 1
    Br 0
  End
End
End %plen

$f4 = Func zcac::url_encode
local %in_off = 0
local %in_len = 1
local %out_off = 2
local %i = 3
local %o = 4
$need4 = Mul %in_len 3
$need4b = Add %out_off $need4
$need4c = Add $need4b 16
$cur4 = RegionLen 1
$lt4 = CmpLt $cur4 $need4c
If $lt4
  $d4 = Sub $need4c $cur4
  _ = RegionGrow 1 $d4
End
%i = 0
%o = %out_off
Block
  Loop
    $lt4b = CmpLt %i %in_len
    $dn4 = MaskNot $lt4b
    BrIf $dn4 1
    $si4 = Add %in_off %i
    $bu4 = RegionLoad u8x1 0 $si4
    $bi4 = Cast $bu4
    $gA = CmpGt $bi4 64
    $lZ = CmpLt $bi4 91
    $isU = MaskAnd $gA $lZ
    $ga = CmpGt $bi4 96
    $lz = CmpLt $bi4 123
    $isL = MaskAnd $ga $lz
    $g0 = CmpGt $bi4 47
    $l9 = CmpLt $bi4 58
    $isD = MaskAnd $g0 $l9
    $is_dash = CmpEq $bi4 45
    $is_und = CmpEq $bi4 95
    $is_dot = CmpEq $bi4 46
    $ok1 = MaskOr $isU $isL
    $ok2 = MaskOr $ok1 $isD
    $ok3 = MaskOr $ok2 $is_dash
    $ok4 = MaskOr $ok3 $is_und
    $safe = MaskOr $ok4 $is_dot
    If $safe
      RegionStore u8x1 1 %o $bu4
      %o = Add %o 1
    Else
      $pct = Cast u8x1 37
      RegionStore u8x1 1 %o $pct
      $o1 = Add %o 1
      $hi4 = ShrU $bi4 4
      $lo4 = BitAnd $bi4 15
      $hc4 = ConstDataLoad u8x1 0 $hi4
      $lc4 = ConstDataLoad u8x1 0 $lo4
      RegionStore u8x1 1 $o1 $hc4
      $o2 = Add %o 2
      RegionStore u8x1 1 $o2 $lc4
      %o = Add %o 3
    End
    %i = Add %i 1
    Br 0
  End
End
$olen4 = Sub %o %out_off
End $olen4

output $f4
`;

const STUB_ZCA_CONTEXT_RLS = `# Loopback test stub for M1 zca_context.rls
cap FFI|DIVERGE
default fg=1 pol=simd

export region zcactx.buf 0
export region zcactx.idx 1

export func zcactx::init 0
export func zcactx::reset 1
export func zcactx::set_field 2
export func zcactx::get_field 3
export func zcactx::cookie_load_json 4
export func zcactx::cookie_dump_json 5
export func zcactx::service_map_load_json 6
export func zcactx::service_get_url 7

proof 1 rule=region_decl target=0 lo=0 hi=524288 witness=u8:plain
proof 2 rule=region_decl target=1 lo=0 hi=2048 witness=i64:plain
proof 3 rule=func_sig target=zcactx::init lo=0 hi=0 witness=i64
proof 4 rule=func_sig target=zcactx::reset lo=0 hi=0 witness=i64
proof 5 rule=func_sig target=zcactx::set_field lo=3 hi=i64,i64,i64 witness=i64
proof 6 rule=func_sig target=zcactx::get_field lo=2 hi=i64,i64 witness=i64
proof 7 rule=func_sig target=zcactx::cookie_load_json lo=1 hi=i64 witness=i64
proof 8 rule=func_sig target=zcactx::cookie_dump_json lo=1 hi=i64 witness=i64
proof 9 rule=func_sig target=zcactx::service_map_load_json lo=1 hi=i64 witness=i64
proof 10 rule=func_sig target=zcactx::service_get_url lo=2 hi=i64,i64 witness=i64
func_region_effect func=zcactx::init slots=0,1 pre=owned post=owned
func_region_effect func=zcactx::reset slots=0,1 pre=owned post=owned
func_region_effect func=zcactx::set_field slots=0,1 pre=owned post=owned
func_region_effect func=zcactx::get_field slots=0,1 pre=owned post=owned
func_region_effect func=zcactx::cookie_load_json slots=0,1 pre=owned post=owned
func_region_effect func=zcactx::cookie_dump_json slots=0,1 pre=owned post=owned
func_region_effect func=zcactx::service_map_load_json slots=0,1 pre=owned post=owned
func_region_effect func=zcactx::service_get_url slots=0,1 pre=owned post=owned

data seg 0 {
  EMPTY_ARR = "[]"
}

# Layout in zcactx.buf:
#   field k (1..7): offset = k * 4096, len stored in zcactx.idx[100 + k]
#   cookies JSON:   offset = 65536,    len stored in zcactx.idx[120]
#   service_map:    offset = 131072,   len stored in zcactx.idx[121]

$f0 = Func zcactx::init
_ = RegionNew u8x1 0 524288
_ = RegionNew i64x1 1 2048
RegionStore i64x1 1 0 645
RegionStore i64x1 1 1 30
End 0

$f1 = Func zcactx::reset
local %i = 0
%i = 0
Block
  Loop
    $lt = CmpLt %i 4096
    $dn = MaskNot $lt
    BrIf $dn 1
    $o5 = Add 20480 %i
    $z = Cast u8x1 0
    RegionStore u8x1 0 $o5 $z
    %i = Add %i 1
    Br 0
  End
End
RegionStore i64x1 1 105 0
RegionStore i64x1 1 120 0
RegionStore i64x1 1 2 0
End 0

$f2 = Func zcactx::set_field
local %fid = 0
local %off = 1
local %len = 2
local %i = 3
$bad1 = CmpLt %fid 1
$bad2 = CmpGt %fid 7
$bad = MaskOr $bad1 $bad2
If $bad
  Return -1
End
$base = Mul %fid 4096
%i = 0
Block
  Loop
    $lt2 = CmpLt %i %len
    $dn2 = MaskNot $lt2
    BrIf $dn2 1
    $si = Add %off %i
    $b = RegionLoad u8x1 0 $si
    $di = Add $base %i
    RegionStore u8x1 0 $di $b
    %i = Add %i 1
    Br 0
  End
End
$li = Add 100 %fid
RegionStore i64x1 1 $li %len
End 0

$f3 = Func zcactx::get_field
local %fid = 0
local %dst = 1
local %i = 2
$bad3 = CmpLt %fid 1
$bad4 = CmpGt %fid 7
$badb = MaskOr $bad3 $bad4
If $badb
  Return -1
End
$li3 = Add 100 %fid
$len3 = RegionLoad i64x1 1 $li3
$base3 = Mul %fid 4096
%i = 0
Block
  Loop
    $lt3 = CmpLt %i $len3
    $dn3 = MaskNot $lt3
    BrIf $dn3 1
    $si3 = Add $base3 %i
    $b3 = RegionLoad u8x1 0 $si3
    $di3 = Add %dst %i
    RegionStore u8x1 0 $di3 $b3
    %i = Add %i 1
    Br 0
  End
End
End $len3

$f4 = Func zcactx::cookie_load_json
local %span = 0
local %off = 1
local %len = 2
local %i = 3
$s4 = ShrU %span 32
%off = BitAnd $s4 0xFFFFFFFF
%len = BitAnd %span 0xFFFFFFFF
%i = 0
Block
  Loop
    $lt4 = CmpLt %i %len
    $dn4 = MaskNot $lt4
    BrIf $dn4 1
    $si4 = Add %off %i
    $b4 = RegionLoad u8x1 0 $si4
    $di4 = Add 65536 %i
    RegionStore u8x1 0 $di4 $b4
    %i = Add %i 1
    Br 0
  End
End
RegionStore i64x1 1 120 %len
RegionStore i64x1 1 3 1
End 1

$f5 = Func zcactx::cookie_dump_json
local %dst = 0
local %i = 1
$clen = RegionLoad i64x1 1 120
$has = CmpGt $clen 0
If $has
  %i = 0
  Block
    Loop
      $lt5 = CmpLt %i $clen
      $dn5 = MaskNot $lt5
      BrIf $dn5 1
      $si5 = Add 65536 %i
      $b5 = RegionLoad u8x1 0 $si5
      $di5 = Add %dst %i
      RegionStore u8x1 0 $di5 $b5
      %i = Add %i 1
      Br 0
    End
  End
  Return $clen
End
$b5a = ConstDataLoad u8x1 0 0
$b5b = ConstDataLoad u8x1 0 1
RegionStore u8x1 0 %dst $b5a
$d5b = Add %dst 1
RegionStore u8x1 0 $d5b $b5b
End 2

$f6 = Func zcactx::service_map_load_json
local %span = 0
$len6 = BitAnd %span 0xFFFFFFFF
RegionStore i64x1 1 121 $len6
End 16

$f7 = Func zcactx::service_get_url
local %svc_id = 0
local %dst = 1
local %i = 2
# Reject svc_id > 16 to prove fallback to 1..16 works cleanly!
$ov = CmpGt %svc_id 16
If $ov
  Return -1
End
# Return field 6 (base_url_override)
$blen = RegionLoad i64x1 1 106
$no_b = CmpLt $blen 1
If $no_b
  Return -10
End
%i = 0
Block
  Loop
    $lt7 = CmpLt %i $blen
    $dn7 = MaskNot $lt7
    BrIf $dn7 1
    $si7 = Add 24576 %i
    $b7 = RegionLoad u8x1 0 $si7
    $di7 = Add %dst %i
    RegionStore u8x1 0 $di7 $b7
    %i = Add %i 1
    Br 0
  End
End
End $blen

output $f7
`;

const STUB_ZCA_HTTP_RLS = `# Loopback TCP HTTP/1.1 test stub for M1 zca_http.rls (talks to real 127.0.0.1 mock Zalo server)
cap NET|FS_READ|CLOCK|FFI|DIVERGE
default fg=1 pol=simd

import region zcac.in 0
import region zcac.out 1
import region zcac.key 2
import region zcac.meta 3
import region zcactx.buf 4
import region zcactx.idx 5
export region zcah.req 6
export region zcah.resp 7
export region zcah.meta 8

export func zcah::init 0
export func zcah::request_encrypted 5
export func zcah::upload_chunk_multipart 6

proof 1 rule=region_decl target=0 lo=0 hi=16777216 witness=u8:plain
proof 2 rule=region_decl target=1 lo=0 hi=33554432 witness=u8:plain
proof 3 rule=region_decl target=2 lo=0 hi=512 witness=u8:plain
proof 4 rule=region_decl target=3 lo=0 hi=64 witness=i64:plain
proof 5 rule=region_decl target=4 lo=0 hi=524288 witness=u8:plain
proof 6 rule=region_decl target=5 lo=0 hi=2048 witness=i64:plain
proof 7 rule=region_decl target=6 lo=0 hi=33554432 witness=u8:plain
proof 8 rule=region_decl target=7 lo=0 hi=33554432 witness=u8:plain
proof 9 rule=region_decl target=8 lo=0 hi=128 witness=i64:plain
proof 10 rule=func_sig target=zcah::init lo=0 hi=0 witness=i64
proof 11 rule=func_sig target=1 lo=3 hi=i64,i64,i64 witness=i64
proof 12 rule=func_sig target=2 lo=3 hi=i64,i64,i64 witness=i64
proof 13 rule=func_sig target=3 lo=2 hi=i64,i64 witness=i64
proof 14 rule=func_sig target=4 lo=4 hi=i64,i64,i64,i64 witness=i64
proof 15 rule=func_sig target=zcah::request_encrypted lo=4 hi=i64,i64,i64,i64 witness=i64
proof 16 rule=func_sig target=zcah::upload_chunk_multipart lo=4 hi=i64,i64,i64,i64 witness=i64
func_region_effect func=zcah::init slots=6..=8 pre=owned post=owned
func_region_effect func=1 slots=6,8 pre=owned post=owned
func_region_effect func=2 slots=6,8 pre=owned post=owned
func_region_effect func=3 slots=6,8 pre=owned post=owned
func_region_effect func=4 slots=6,7,8 pre=owned post=owned
func_region_effect func=zcah::request_encrypted slots=0..=8 pre=owned post=owned
func_region_effect func=zcah::upload_chunk_multipart slots=0..=8 pre=owned post=owned

data seg 0 {
  K_POST = "POST "
  K_HTTP = " HTTP/1.1"
  K_CRLF = hex "0d0a"
  K_HOST = "Host: 127.0.0.1"
  K_CONN = "Connection: close"
  K_XMETH = "X-Zca-Method: "
  K_XFLAGS = "X-Zca-Flags: "
  K_GET = "GET"
  K_POSTW = "POST"
  K_CLEN = "Content-Length: "
  K_CT_JSON = "Content-Type: application/json"
  K_CT_MP = "Content-Type: multipart/form-data; boundary=ZcaRlStubBoundary"
  K_MP1 = "--ZcaRlStubBoundary"
  K_MP2 = "Content-Disposition: form-data; name="
  K_MP3 = "; filename="
  K_MP4 = "Content-Type: application/octet-stream"
  K_MPEND = "--ZcaRlStubBoundary--"
  K_ZERR = "x-zalo-error-code:"
}

# Staging buffer in zcah.req at TX_BASE = 25165824 (24 MiB), sockaddr at 25165000
# zcah.meta[10] = tx_cur, zcah.meta[11] = parsed_port, zcah.meta[12] = path_off, zcah.meta[13] = path_len

$f0 = Func zcah::init
_ = RegionNew u8x1 6 29360128
_ = RegionNew u8x1 7 4194304
_ = RegionNew i64x1 8 128
RegionStore i64x1 8 3 30000
End 0

# func 1: tx_seg(seg_off, seg_len, dummy)
$f1 = Func 1
local %so = 0
local %sl = 1
local %dm = 2
local %i = 3
local %c = 4
%c = RegionLoad i64x1 8 10
%i = 0
Block
  Loop
    $lt = CmpLt %i %sl
    $dn = MaskNot $lt
    BrIf $dn 1
    $si = Add %so %i
    $b = ConstDataLoad u8x1 0 $si
    $di = Add %c %i
    RegionStore u8x1 6 $di $b
    %i = Add %i 1
    Br 0
  End
End
$c2 = Add %c %sl
RegionStore i64x1 8 10 $c2
End $c2

# func 2: tx_copy_req(src_off, len, dummy)
$f2 = Func 2
local %so = 0
local %sl = 1
local %dm = 2
local %i = 3
local %c = 4
%c = RegionLoad i64x1 8 10
%i = 0
Block
  Loop
    $lt = CmpLt %i %sl
    $dn = MaskNot $lt
    BrIf $dn 1
    $si = Add %so %i
    $b = RegionLoad u8x1 6 $si
    $di = Add %c %i
    RegionStore u8x1 6 $di $b
    %i = Add %i 1
    Br 0
  End
End
$c2 = Add %c %sl
RegionStore i64x1 8 10 $c2
End $c2

# func 3: tx_i64(val, dummy)
$f3 = Func 3
local %val = 0
local %dm = 1
local %v = 2
local %st = 3
local %ep = 4
local %lo = 5
local %hi = 6
%v = %val
$z = CmpEq %v 0
If $z
  $c0 = RegionLoad i64x1 8 10
  $ch0 = Cast u8x1 48
  RegionStore u8x1 6 $c0 $ch0
  $c1 = Add $c0 1
  RegionStore i64x1 8 10 $c1
  Return 0
End
%st = RegionLoad i64x1 8 10
Block
  Loop
    $gt = CmpGt %v 0
    $dn = MaskNot $gt
    BrIf $dn 1
    $d = Rem %v 10
    $ch = Add $d 48
    $cb = Cast u8x1 $ch
    $c = RegionLoad i64x1 8 10
    RegionStore u8x1 6 $c $cb
    $cn = Add $c 1
    RegionStore i64x1 8 10 $cn
    %v = Div %v 10
    Br 0
  End
End
%ep = RegionLoad i64x1 8 10
%lo = %st
%hi = Sub %ep 1
Block
  Loop
    $lt = CmpLt %lo %hi
    $dn2 = MaskNot $lt
    BrIf $dn2 1
    $a = RegionLoad u8x1 6 %lo
    $b = RegionLoad u8x1 6 %hi
    RegionStore u8x1 6 %lo $b
    RegionStore u8x1 6 %hi $a
    %lo = Add %lo 1
    %hi = Sub %hi 1
    Br 0
  End
End
End 0

# func 4: do_http_exchange(url_off, url_len, tx_len, dummy) -> body_len | <0
$f4 = Func 4
local %uoff = 0
local %ulen = 1
local %tx_len = 2
local %dm = 3
local %i = 4
local %port = 5
local %fd = 6
local %sent = 7
local %got = 8
local %hdr_end = 9
local %zcode = 10
local %scan = 11
# Parse port from http://127.0.0.1:<port>/... (find second ':')
%port = 0
%i = 7
Block
  Loop
    $lt = CmpLt %i %ulen
    $dn = MaskNot $lt
    BrIf $dn 1
    $p = Add %uoff %i
    $bu = RegionLoad u8x1 6 $p
    $bi = Cast $bu
    $isc = CmpEq $bi 58
    If $isc
      %i = Add %i 1
      Block
        Loop
          $lt2 = CmpLt %i %ulen
          $dn2 = MaskNot $lt2
          BrIf $dn2 1
          $p2 = Add %uoff %i
          $bu2 = RegionLoad u8x1 6 $p2
          $bi2 = Cast $bu2
          $lo = CmpLt $bi2 48
          $hi = CmpGt $bi2 57
          $stop = MaskOr $lo $hi
          BrIf $stop 1
          $d = Sub $bi2 48
          $p10 = Mul %port 10
          %port = Add $p10 $d
          %i = Add %i 1
          Br 0
        End
      End
      Br 2
    End
    %i = Add %i 1
    Br 0
  End
End
# Build 16-byte sockaddr_in at zcah.req[25165000..+16]
$sa = ConstI64 25165000
$b2 = Cast u8x1 2
$b0 = Cast u8x1 0
$phi = ShrU %port 8
$phib = Cast u8x1 $phi
$plob = Cast u8x1 %port
$b127 = Cast u8x1 127
$b1 = Cast u8x1 1
RegionStore u8x1 6 25165000 $b2
RegionStore u8x1 6 25165001 $b0
RegionStore u8x1 6 25165002 $phib
RegionStore u8x1 6 25165003 $plob
RegionStore u8x1 6 25165004 $b127
RegionStore u8x1 6 25165005 $b0
RegionStore u8x1 6 25165006 $b0
RegionStore u8x1 6 25165007 $b1
RegionStore u8x1 6 25165008 $b0
RegionStore u8x1 6 25165009 $b0
RegionStore u8x1 6 25165010 $b0
RegionStore u8x1 6 25165011 $b0
RegionStore u8x1 6 25165012 $b0
RegionStore u8x1 6 25165013 $b0
RegionStore u8x1 6 25165014 $b0
RegionStore u8x1 6 25165015 $b0
$af = ConstI64 2
$st = ConstI64 1
$z0 = ConstI64 0
$fd_r = SysSocket i64x1 a=$af b=$st c=$z0
%fd = $fd_r
$fb = CmpLt %fd 0
If $fb
  Return -6
End
$len16 = ConstI64 16
$fd_v = Add %fd 0
$cr = SysConnect i64x1 a=$fd_v b=6 c=$sa d=$len16
$cb = CmpLt $cr 0
If $cb
  _ = SysClose %fd
  Return -6
End
# Write all tx bytes from zcah.req[25165824..+tx_len]
%sent = 0
Block
  Loop
    $ltw = CmpLt %sent %tx_len
    $dnw = MaskNot $ltw
    BrIf $dnw 1
    $offw = Add 25165824 %sent
    $remw = Sub %tx_len %sent
    $fdw = Add %fd 0
    $nw = SysWrite i64x1 a=$fdw b=6 c=$offw d=$remw
    $wb = CmpLt $nw 1
    If $wb
      _ = SysClose %fd
      Return -6
    End
    %sent = Add %sent $nw
    Br 0
  End
End
# Read entire HTTP response into zcah.resp[2097152..] (upper half scratch)
%got = 0
Block
  Loop
    $cap = Sub 2097152 %got
    $okc = CmpGt $cap 0
    $dnc = MaskNot $okc
    BrIf $dnc 1
    $offr = Add 2097152 %got
    $fdr = Add %fd 0
    $nr = SysRead i64x1 a=$fdr b=7 c=$offr d=$cap
    $eof = CmpLt $nr 1
    If $eof
      Br 2
    End
    %got = Add %got $nr
    Br 0
  End
End
_ = SysClose %fd
# Parse HTTP status (3 digits at offset 9..12)
$s0u = RegionLoad u8x1 7 2097161
$s1u = RegionLoad u8x1 7 2097162
$s2u = RegionLoad u8x1 7 2097163
$s0 = Cast $s0u
$s1 = Cast $s1u
$s2 = Cast $s2u
$s0i = Sub $s0 48
$s1i = Sub $s1 48
$s2i = Sub $s2 48
$st1 = Mul $s0i 100
$st2 = Mul $s1i 10
$st3 = Add $st1 $st2
$status = Add $st3 $s2i
RegionStore i64x1 8 0 $status
RegionStore i64x1 8 1 0
# Find \r\n\r\n
%hdr_end = -1
%i = 0
$lim = Sub %got 3
Block
  Loop
    $lth = CmpLt %i $lim
    $dnh = MaskNot $lth
    BrIf $dnh 1
    $o0 = Add 2097152 %i
    $o1 = Add $o0 1
    $o2 = Add $o0 2
    $o3 = Add $o0 3
    $h0 = RegionLoad u8x1 7 $o0
    $h1 = RegionLoad u8x1 7 $o1
    $h2 = RegionLoad u8x1 7 $o2
    $h3 = RegionLoad u8x1 7 $o3
    $h0i = Cast $h0
    $h1i = Cast $h1
    $h2i = Cast $h2
    $h3i = Cast $h3
    $e0 = CmpEq $h0i 13
    $e1 = CmpEq $h1i 10
    $e2 = CmpEq $h2i 13
    $e3 = CmpEq $h3i 10
    $ea = MaskAnd $e0 $e1
    $eb = MaskAnd $e2 $e3
    $ef = MaskAnd $ea $eb
    If $ef
      %hdr_end = Add %i 4
      Br 2
    End
    %i = Add %i 1
    Br 0
  End
End
$no_h = CmpLt %hdr_end 0
If $no_h
  Return -8
End
# Check header for "x-zalo-error-code:" (case-insensitive)
%zcode = 0
%scan = 0
Block
  Loop
    $lts = CmpLt %scan %hdr_end
    $dns = MaskNot $lts
    BrIf $dns 1
    $so = Add 2097152 %scan
    $sb = RegionLoad u8x1 7 $so
    $si = Cast $sb
    $isx = CmpEq $si 120
    $isX = CmpEq $si 88
    $mx = MaskOr $isx $isX
    If $mx
      $so2 = Add $so 1
      $sb2 = RegionLoad u8x1 7 $so2
      $si2 = Cast $sb2
      $isd = CmpEq $si2 45
      $so3 = Add $so 2
      $sb3 = RegionLoad u8x1 7 $so3
      $si3 = Cast $sb3
      $isz = CmpEq $si3 122
      $isZ = CmpEq $si3 90
      $mz = MaskOr $isz $isZ
      $mzd = MaskAnd $isd $mz
      If $mzd
        # Jump to ':' at offset +17 and parse integer
        $co = Add %scan 18
        $co_ok = CmpLt $co %hdr_end
        If $co_ok
          %i = $co
          Block
            Loop
              $ltz = CmpLt %i %hdr_end
              $dnz = MaskNot $ltz
              BrIf $dnz 1
              $zo = Add 2097152 %i
              $zb = RegionLoad u8x1 7 $zo
              $zi = Cast $zb
              $issp = CmpEq $zi 32
              If $issp
                %i = Add %i 1
                Br 1
              End
              $is_lo = CmpLt $zi 48
              $is_hi = CmpGt $zi 57
              $done_z = MaskOr $is_lo $is_hi
              BrIf $done_z 1
              $zd = Sub $zi 48
              $z10 = Mul %zcode 10
              %zcode = Add $z10 $zd
              %i = Add %i 1
              Br 0
            End
          End
        End
      End
    End
    %scan = Add %scan 1
    Br 0
  End
End
$has_ze = CmpGt %zcode 0
If $has_ze
  RegionStore i64x1 8 1 %zcode
  Return -9
End
# Copy body to zcah.resp[0..blen]
$blen = Sub %got %hdr_end
%i = 0
Block
  Loop
    $ltb = CmpLt %i $blen
    $dnb = MaskNot $ltb
    BrIf $dnb 1
    $bs = Add 2097152 %hdr_end
    $bs2 = Add $bs %i
    $bb = RegionLoad u8x1 7 $bs2
    RegionStore u8x1 7 %i $bb
    %i = Add %i 1
    Br 0
  End
End
RegionStore i64x1 8 2 $blen
End $blen

$f5 = Func zcah::request_encrypted
local %method = 0
local %url_sp = 1
local %json_sp = 2
local %flags = 3
local %uoff = 4
local %ulen = 5
local %joff = 6
local %jlen = 7
local %poff = 8
local %plen = 9
local %i = 10
$us = ShrU %url_sp 32
%uoff = BitAnd $us 0xFFFFFFFF
%ulen = BitAnd %url_sp 0xFFFFFFFF
$js = ShrU %json_sp 32
%joff = BitAnd $js 0xFFFFFFFF
%jlen = BitAnd %json_sp 0xFFFFFFFF
# Find path start (first '/' after http://)
%poff = %uoff
%plen = 0
%i = 7
Block
  Loop
    $lt = CmpLt %i %ulen
    $dn = MaskNot $lt
    BrIf $dn 1
    $p = Add %uoff %i
    $b = RegionLoad u8x1 6 $p
    $bi = Cast $b
    $iss = CmpEq $bi 47
    If $iss
      %poff = $p
      %plen = Sub %ulen %i
      Br 2
    End
    %i = Add %i 1
    Br 0
  End
End
RegionStore i64x1 8 10 25165824
_ = Call 1(K_POST.off, K_POST.len, 0)
_ = Call 2(%poff, %plen, 0)
_ = Call 1(K_HTTP.off, K_HTTP.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_HOST.off, K_HOST.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_CONN.off, K_CONN.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_XMETH.off, K_XMETH.len, 0)
$is_get = CmpEq %method 1
If $is_get
  _ = Call 1(K_GET.off, K_GET.len, 0)
Else
  _ = Call 1(K_POSTW.off, K_POSTW.len, 0)
End
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_XFLAGS.off, K_XFLAGS.len, 0)
_ = Call 3(%flags, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_CT_JSON.off, K_CT_JSON.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_CLEN.off, K_CLEN.len, 0)
_ = Call 3(%jlen, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 2(%joff, %jlen, 0)
$tx_end = RegionLoad i64x1 8 10
$tx_len = Sub $tx_end 25165824
$rc = Call 4(%uoff, %ulen, $tx_len, 0)
End $rc

$f6 = Func zcah::upload_chunk_multipart
local %url_sp = 0
local %fld_sp = 1
local %fnm_sp = 2
local %chk_sp = 3
local %uoff = 4
local %ulen = 5
local %foff = 6
local %flen = 7
local %noff = 8
local %nlen = 9
local %coff = 10
local %clen = 11
local %poff = 12
local %plen = 13
local %i = 14
$us2 = ShrU %url_sp 32
%uoff = BitAnd $us2 0xFFFFFFFF
%ulen = BitAnd %url_sp 0xFFFFFFFF
$fs2 = ShrU %fld_sp 32
%foff = BitAnd $fs2 0xFFFFFFFF
%flen = BitAnd %fld_sp 0xFFFFFFFF
$ns2 = ShrU %fnm_sp 32
%noff = BitAnd $ns2 0xFFFFFFFF
%nlen = BitAnd %fnm_sp 0xFFFFFFFF
$cs2 = ShrU %chk_sp 32
%coff = BitAnd $cs2 0xFFFFFFFF
%clen = BitAnd %chk_sp 0xFFFFFFFF
%poff = %uoff
%plen = 0
%i = 7
Block
  Loop
    $lt = CmpLt %i %ulen
    $dn = MaskNot $lt
    BrIf $dn 1
    $p = Add %uoff %i
    $b = RegionLoad u8x1 6 $p
    $bi = Cast $b
    $iss = CmpEq $bi 47
    If $iss
      %poff = $p
      %plen = Sub %ulen %i
      Br 2
    End
    %i = Add %i 1
    Br 0
  End
End
# Compute multipart body length for stub form-data payload
$bpart1 = Add K_MP1.len 2
$bpart2 = Add $bpart1 K_MP2.len
$bpart3 = Add $bpart2 1
$bpart4 = Add $bpart3 %flen
$bpart5 = Add $bpart4 1
$bpart6 = Add $bpart5 K_MP3.len
$bpart7 = Add $bpart6 1
$bpart8 = Add $bpart7 %nlen
$bpart9 = Add $bpart8 3
$bpart10 = Add $bpart9 K_MP4.len
$bpart11 = Add $bpart10 4
$bpart12 = Add $bpart11 %clen
$bpart13 = Add $bpart12 2
$bpart14 = Add $bpart13 K_MPEND.len
$body_len = Add $bpart14 2

RegionStore i64x1 8 10 25165824
_ = Call 1(K_POST.off, K_POST.len, 0)
_ = Call 2(%poff, %plen, 0)
_ = Call 1(K_HTTP.off, K_HTTP.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_HOST.off, K_HOST.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_CONN.off, K_CONN.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_CT_MP.off, K_CT_MP.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_CLEN.off, K_CLEN.len, 0)
_ = Call 3($body_len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
# Body
_ = Call 1(K_MP1.off, K_MP1.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_MP2.off, K_MP2.len, 0)
$q1 = RegionLoad i64x1 8 10
$qb = Cast u8x1 34
RegionStore u8x1 6 $q1 $qb
$q1n = Add $q1 1
RegionStore i64x1 8 10 $q1n
_ = Call 2(%foff, %flen, 0)
$q2 = RegionLoad i64x1 8 10
RegionStore u8x1 6 $q2 $qb
$q2n = Add $q2 1
RegionStore i64x1 8 10 $q2n
_ = Call 1(K_MP3.off, K_MP3.len, 0)
$q3 = RegionLoad i64x1 8 10
RegionStore u8x1 6 $q3 $qb
$q3n = Add $q3 1
RegionStore i64x1 8 10 $q3n
_ = Call 2(%noff, %nlen, 0)
$q4 = RegionLoad i64x1 8 10
RegionStore u8x1 6 $q4 $qb
$q4n = Add $q4 1
RegionStore i64x1 8 10 $q4n
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_MP4.off, K_MP4.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 2(%coff, %clen, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
_ = Call 1(K_MPEND.off, K_MPEND.len, 0)
_ = Call 1(K_CRLF.off, K_CRLF.len, 0)
$tx_end2 = RegionLoad i64x1 8 10
$tx_len2 = Sub $tx_end2 25165824
$rc2 = Call 4(%uoff, %ulen, $tx_len2, 0)
End $rc2

output $f6
`;

const STUB_ZCA_AUTH_RLS = `# Loopback test stub for M2 zca_auth.rls
cap NET|FS_WRITE|CLOCK|FFI|DIVERGE
default fg=1 pol=simd

import region zcac.in 0
import region zcac.out 1
import region zcac.key 2
import region zcac.meta 3
import region zcactx.buf 4
import region zcactx.idx 5
import region zcah.req 6
import region zcah.resp 7
import region zcah.meta 8
export region zcaa.buf 9
export region zcaa.state 10

export func zcaa::init 0
export func zcaa::qr_start 1
export func zcaa::qr_poll_step 2
export func zcaa::qr_abort 3
export func zcaa::login_cookie 4

proof 1 rule=region_decl target=0 lo=0 hi=16777216 witness=u8:plain
proof 2 rule=region_decl target=1 lo=0 hi=33554432 witness=u8:plain
proof 3 rule=region_decl target=2 lo=0 hi=512 witness=u8:plain
proof 4 rule=region_decl target=3 lo=0 hi=64 witness=i64:plain
proof 5 rule=region_decl target=4 lo=0 hi=524288 witness=u8:plain
proof 6 rule=region_decl target=5 lo=0 hi=2048 witness=i64:plain
proof 7 rule=region_decl target=6 lo=0 hi=33554432 witness=u8:plain
proof 8 rule=region_decl target=7 lo=0 hi=33554432 witness=u8:plain
proof 9 rule=region_decl target=8 lo=0 hi=128 witness=i64:plain
proof 10 rule=region_decl target=9 lo=0 hi=2097152 witness=u8:plain
proof 11 rule=region_decl target=10 lo=0 hi=64 witness=i64:plain
proof 12 rule=func_sig target=zcaa::init lo=0 hi=0 witness=i64
proof 13 rule=func_sig target=zcaa::qr_start lo=1 hi=i64 witness=i64
proof 14 rule=func_sig target=zcaa::qr_poll_step lo=2 hi=i64,i64 witness=i64
proof 15 rule=func_sig target=zcaa::qr_abort lo=0 hi=0 witness=i64
proof 16 rule=func_sig target=zcaa::login_cookie lo=1 hi=i64 witness=i64
func_region_effect func=zcaa::init slots=9,10 pre=owned post=owned
func_region_effect func=zcaa::qr_start slots=0..=10 pre=owned post=owned
func_region_effect func=zcaa::qr_poll_step slots=0..=10 pre=owned post=owned
func_region_effect func=zcaa::qr_abort slots=10 pre=owned post=owned
func_region_effect func=zcaa::login_cookie slots=0..=10 pre=owned post=owned

data seg 0 {
  QR_START = hex "7b227374617465223a2247656e657261746564222c22636f6465223a2251525f4d4f434b5f31222c22696d616765426173653634223a226956424f5277304b227d"
  QR_CONF = hex "7b22756964223a223130303031222c22646973706c61794e616d65223a224d6f636b2055736572227d"
  LOGIN_OK = hex "7b22756964223a223130303031222c226c6f67676564496e223a747275657d"
}

$f0 = Func zcaa::init
_ = RegionNew u8x1 9 65536
_ = RegionNew i64x1 10 64
End 0

$f1 = Func zcaa::qr_start
local %out_off = 0
local %i = 1
%i = 0
Block
  Loop
    $lt = CmpLt %i QR_START.len
    $dn = MaskNot $lt
    BrIf $dn 1
    $si = Add QR_START.off %i
    $b = ConstDataLoad u8x1 0 $si
    $di = Add %out_off %i
    RegionStore u8x1 9 $di $b
    %i = Add %i 1
    Br 0
  End
End
RegionStore i64x1 10 0 2
End QR_START.len

$f2 = Func zcaa::qr_poll_step
local %tm = 0
local %out_off = 1
local %i = 2
%i = 0
Block
  Loop
    $lt2 = CmpLt %i QR_CONF.len
    $dn2 = MaskNot $lt2
    BrIf $dn2 1
    $si2 = Add QR_CONF.off %i
    $b2 = ConstDataLoad u8x1 0 $si2
    $di2 = Add %out_off %i
    RegionStore u8x1 9 $di2 $b2
    %i = Add %i 1
    Br 0
  End
End
RegionStore i64x1 10 0 4
RegionStore i64x1 10 2 %out_off
RegionStore i64x1 10 3 QR_CONF.len
End 4

$f3 = Func zcaa::qr_abort
RegionStore i64x1 10 0 7
End 0

$f4 = Func zcaa::login_cookie
local %out_off = 0
local %i = 1
%i = 0
Block
  Loop
    $lt4 = CmpLt %i LOGIN_OK.len
    $dn4 = MaskNot $lt4
    BrIf $dn4 1
    $si4 = Add LOGIN_OK.off %i
    $b4 = ConstDataLoad u8x1 0 $si4
    $di4 = Add %out_off %i
    RegionStore u8x1 9 $di4 $b4
    %i = Add %i 1
    Br 0
  End
End
End LOGIN_OK.len

output $f4
`;

const STUB_ZCA_WS_RLS = `# Loopback non-blocking TCP event stream stub for M2 zca_ws.rls
cap NET|CLOCK|FFI|DIVERGE
default fg=1 pol=simd

import region zcac.in 0
import region zcac.out 1
import region zcac.key 2
import region zcac.meta 3
import region zcactx.buf 4
import region zcactx.idx 5
export region zcaws.ev 6
export region zcaws.state 7

export func zcaws::init 0
export func zcaws::connect 1
export func zcaws::get_fd 2
export func zcaws::poll_step 3
export func zcaws::request_old_messages 4
export func zcaws::request_old_reactions 5
export func zcaws::disconnect 6

proof 1 rule=region_decl target=0 lo=0 hi=16777216 witness=u8:plain
proof 2 rule=region_decl target=1 lo=0 hi=33554432 witness=u8:plain
proof 3 rule=region_decl target=2 lo=0 hi=512 witness=u8:plain
proof 4 rule=region_decl target=3 lo=0 hi=64 witness=i64:plain
proof 5 rule=region_decl target=4 lo=0 hi=524288 witness=u8:plain
proof 6 rule=region_decl target=5 lo=0 hi=2048 witness=i64:plain
proof 7 rule=region_decl target=6 lo=0 hi=16777216 witness=u8:plain
proof 8 rule=region_decl target=7 lo=0 hi=128 witness=i64:plain
proof 9 rule=func_sig target=zcaws::init lo=0 hi=0 witness=i64
proof 10 rule=func_sig target=zcaws::connect lo=0 hi=0 witness=i64
proof 11 rule=func_sig target=zcaws::get_fd lo=0 hi=0 witness=i64
proof 12 rule=func_sig target=zcaws::poll_step lo=2 hi=i64,i64 witness=i64
proof 13 rule=func_sig target=zcaws::request_old_messages lo=2 hi=i64,i64 witness=i64
proof 14 rule=func_sig target=zcaws::request_old_reactions lo=2 hi=i64,i64 witness=i64
proof 15 rule=func_sig target=zcaws::disconnect lo=1 hi=i64 witness=i64
func_region_effect func=zcaws::init slots=6,7 pre=owned post=owned
func_region_effect func=zcaws::connect slots=0..=7 pre=owned post=owned
func_region_effect func=zcaws::get_fd slots=7 pre=owned post=owned
func_region_effect func=zcaws::poll_step slots=0..=7 pre=owned post=owned
func_region_effect func=zcaws::request_old_messages slots=0..=7 pre=owned post=owned
func_region_effect func=zcaws::request_old_reactions slots=0..=7 pre=owned post=owned
func_region_effect func=zcaws::disconnect slots=6,7 pre=owned post=owned

# Reads WS mock port from zcactx field 7 (buf[28672..], len in idx[107]) as decimal port string.
# zcaws.ev[65536..] holds incoming TCP line accumulation buffer; zcaws.state[10] = rx_len.

$f0 = Func zcaws::init
_ = RegionNew u8x1 6 131072
_ = RegionNew i64x1 7 128
RegionStore i64x1 7 0 0
RegionStore i64x1 7 1 -1
RegionStore i64x1 7 3 20000
End 0

$f1 = Func zcaws::connect
local %port = 0
local %i = 1
local %fd = 2
$plen = RegionLoad i64x1 5 107
$bad = CmpLt $plen 1
If $bad
  Return -6
End
%port = 0
%i = 0
Block
  Loop
    $lt = CmpLt %i $plen
    $dn = MaskNot $lt
    BrIf $dn 1
    $o = Add 28672 %i
    $bu = RegionLoad u8x1 4 $o
    $bi = Cast $bu
    $d = Sub $bi 48
    $p10 = Mul %port 10
    %port = Add $p10 $d
    %i = Add %i 1
    Br 0
  End
End
$sa = ConstI64 130000
$b2 = Cast u8x1 2
$b0 = Cast u8x1 0
$phi = ShrU %port 8
$phib = Cast u8x1 $phi
$plob = Cast u8x1 %port
$b127 = Cast u8x1 127
$b1 = Cast u8x1 1
RegionStore u8x1 6 130000 $b2
RegionStore u8x1 6 130001 $b0
RegionStore u8x1 6 130002 $phib
RegionStore u8x1 6 130003 $plob
RegionStore u8x1 6 130004 $b127
RegionStore u8x1 6 130005 $b0
RegionStore u8x1 6 130006 $b0
RegionStore u8x1 6 130007 $b1
RegionStore u8x1 6 130008 $b0
RegionStore u8x1 6 130009 $b0
RegionStore u8x1 6 130010 $b0
RegionStore u8x1 6 130011 $b0
RegionStore u8x1 6 130012 $b0
RegionStore u8x1 6 130013 $b0
RegionStore u8x1 6 130014 $b0
RegionStore u8x1 6 130015 $b0
$af = ConstI64 2
$st = ConstI64 1
$fl = ConstI64 2048
$fd_r = SysSocket i64x1 a=$af b=$st c=$fl
%fd = $fd_r
$fb = CmpLt %fd 0
If $fb
  Return -6
End
$len16 = ConstI64 16
$fdv = Add %fd 0
$cr = SysConnect i64x1 a=$fdv b=6 c=$sa d=$len16
# Non-blocking connect returns 0 or -115 (EINPROGRESS)
$ok0 = CmpEq $cr 0
$okip = CmpEq $cr -115
$cok = MaskOr $ok0 $okip
$cbad = MaskNot $cok
If $cbad
  _ = SysClose %fd
  Return -6
End
RegionStore i64x1 7 0 1
RegionStore i64x1 7 1 %fd
RegionStore i64x1 7 10 0
End %fd

$f2 = Func zcaws::get_fd
$fd = RegionLoad i64x1 7 1
End $fd

$f3 = Func zcaws::poll_step
local %tmo = 0
local %out_off = 1
local %fd = 2
local %rlen = 3
local %i = 4
local %j = 5
local %nl = 6
%fd = RegionLoad i64x1 7 1
$no = CmpLt %fd 0
If $no
  Return 0
End
%rlen = RegionLoad i64x1 7 10
$dst = Add 65536 %rlen
$rem = Sub 60000 %rlen
$gt0 = CmpGt $rem 0
If $gt0
  $fdv3 = Add %fd 0
  $nr = SysRead i64x1 a=$fdv3 b=6 c=$dst d=$rem
  $is_eof = CmpEq $nr 0
  If $is_eof
    _ = SysClose %fd
    RegionStore i64x1 7 0 0
    RegionStore i64x1 7 1 -1
    RegionStore i64x1 7 4 1006
    Return -14
  End
  $got = CmpGt $nr 0
  If $got
    %rlen = Add %rlen $nr
    RegionStore i64x1 7 10 %rlen
  End
End
# Look for newline in 65536..65536+rlen
%nl = -1
%i = 0
Block
  Loop
    $lt = CmpLt %i %rlen
    $dn = MaskNot $lt
    BrIf $dn 1
    $p = Add 65536 %i
    $b = RegionLoad u8x1 6 $p
    $bi = Cast $b
    $isnl = CmpEq $bi 10
    If $isnl
      %nl = %i
      Br 2
    End
    %i = Add %i 1
    Br 0
  End
End
$no_nl = CmpLt %nl 0
If $no_nl
  Return 0
End
# Copy 0..nl to zcaws.ev[out_off..+nl]
%i = 0
Block
  Loop
    $ltc = CmpLt %i %nl
    $dnc = MaskNot $ltc
    BrIf $dnc 1
    $s = Add 65536 %i
    $bc = RegionLoad u8x1 6 $s
    $d = Add %out_off %i
    RegionStore u8x1 6 $d $bc
    %i = Add %i 1
    Br 0
  End
End
# Compact remaining bytes
$start_rem = Add %nl 1
$new_len = Sub %rlen $start_rem
%j = 0
Block
  Loop
    $ltm = CmpLt %j $new_len
    $dnm = MaskNot $ltm
    BrIf $dnm 1
    $s2 = Add 65536 $start_rem
    $s3 = Add $s2 %j
    $b2 = RegionLoad u8x1 6 $s3
    $d2 = Add 65536 %j
    RegionStore u8x1 6 $d2 $b2
    %j = Add %j 1
    Br 0
  End
End
RegionStore i64x1 7 10 $new_len
End %nl

$f4 = Func zcaws::request_old_messages
local %tt = 0
local %sp = 1
RegionStore i64x1 7 6 510
RegionStore i64x1 7 7 %tt
End 0

$f5 = Func zcaws::request_old_reactions
local %tt = 0
local %sp = 1
RegionStore i64x1 7 6 610
RegionStore i64x1 7 7 %tt
End 0

$f6 = Func zcaws::disconnect
local %code = 0
$fd6 = RegionLoad i64x1 7 1
$ok6 = CmpGt $fd6 -1
If $ok6
  _ = SysClose $fd6
End
RegionStore i64x1 7 0 0
RegionStore i64x1 7 1 -1
RegionStore i64x1 7 4 %code
End 0

output $f6
`;

// ---------------------------------------------------------------------------
// Test harness state
// ---------------------------------------------------------------------------

interface RecordedReq {
  origMethod: string;
  flags: number;
  pathname: string;
  search: string;
  params: Record<string, any> | null;
  multipart?: {
    fieldName: string;
    fileName: string;
    bytesLen: number;
    md5: string;
  };
}

let tempDir = "";
let workerBin = "";
let mockServer: ReturnType<typeof Bun.serve> | null = null;
let mockBaseUrl = "";
let recorded: RecordedReq[] = [];
let nextErrorCode = 0;

let wsServer: ReturnType<typeof Bun.listen> | null = null;
let wsPort = 0;
let wsClientSocket: any = null;

function createMinimalPng(width: number, height: number): Uint8Array {
  // Valid 33-byte PNG signature + IHDR chunk header for dimension sniffing
  const buf = new Uint8Array(33);
  buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  buf.set([0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52], 8);
  const dv = new DataView(buf.buffer);
  dv.setUint32(16, width, false);
  dv.setUint32(20, height, false);
  buf.set([8, 2, 0, 0, 0, 0, 0, 0, 0], 24);
  return buf;
}

function lastReq(): RecordedReq {
  expect(recorded.length).toBeGreaterThan(0);
  return recorded[recorded.length - 1]!;
}

class StdioWorkerClient {
  proc: ReturnType<typeof Bun.spawn>;
  private pending: Array<(line: string) => void> = [];
  private lines: string[] = [];
  private events: any[] = [];
  private closed = false;

  constructor(binPath: string, args: string[] = ["--stdio"]) {
    this.proc = Bun.spawn([binPath, ...args], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    this.readLoop();
  }

  private async readLoop() {
    const reader = (this.proc.stdout as ReadableStream<Uint8Array>).getReader();
    const decoder = new TextDecoder();
    let carry = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        carry += decoder.decode(value, { stream: true });
        let nl: number;
        while ((nl = carry.indexOf("\n")) !== -1) {
          const line = carry.slice(0, nl).trim();
          carry = carry.slice(nl + 1);
          if (!line) continue;
          const parsed = JSON.parse(line);
          if (parsed && typeof parsed === "object" && "event" in parsed) {
            this.events.push(parsed);
            continue;
          }
          const waiter = this.pending.shift();
          if (waiter) waiter(line);
          else this.lines.push(line);
        }
      }
    } finally {
      this.closed = true;
    }
  }

  async rpc(id: number | string, op: string, args: Record<string, any> = {}): Promise<any> {
    const payload = JSON.stringify({ id, op, args }) + "\n";
    (this.proc.stdin as any).write(payload);
    if (this.lines.length > 0) {
      return JSON.parse(this.lines.shift()!);
    }
    const line = await new Promise<string>((resolveLine, rejectLine) => {
      const timer = setTimeout(() => rejectLine(new Error(`RPC timeout for op=${op}`)), 5000);
      this.pending.push((l) => {
        clearTimeout(timer);
        resolveLine(l);
      });
    });
    return JSON.parse(line);
  }

  async waitForEvent(predicate: (ev: any) => boolean, timeoutMs = 3000): Promise<any> {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const idx = this.events.findIndex(predicate);
      if (idx !== -1) {
        return this.events.splice(idx, 1)[0];
      }
      await Bun.sleep(15);
    }
    throw new Error(`Timed out waiting for WS event (have ${this.events.length} events)`);
  }

  async closeEof(): Promise<number> {
    (this.proc.stdin as any).end();
    return await this.proc.exited;
  }
}

beforeAll(async () => {
  tempDir = mkdtempSync(join(tmpdir(), "zca-rl-m3-test-"));
  const stubsDir = join(tempDir, "stubs");
  const outDir = join(tempDir, "out");
  await Bun.$`mkdir -p ${stubsDir} ${outDir}`;

  writeFileSync(join(stubsDir, "zca_crypto.rls"), STUB_ZCA_CRYPTO_RLS);
  writeFileSync(join(stubsDir, "zca_context.rls"), STUB_ZCA_CONTEXT_RLS);
  writeFileSync(join(stubsDir, "zca_http.rls"), STUB_ZCA_HTTP_RLS);
  writeFileSync(join(stubsDir, "zca_auth.rls"), STUB_ZCA_AUTH_RLS);
  writeFileSync(join(stubsDir, "zca_ws.rls"), STUB_ZCA_WS_RLS);

  // Build real native zca-worker binary using scripts/build.sh!
  const buildProc = Bun.spawn(["bash", join(REPO_ROOT, "scripts/build.sh")], {
    env: {
      ...process.env,
      ZCA_RL_M1_DIR: stubsDir,
      ZCA_RL_M2_DIR: stubsDir,
      ZCA_RL_OUT: outDir,
    },
    stdout: "pipe",
    stderr: "pipe",
  });
  const buildExit = await buildProc.exited;
  const buildOut = await new Response(buildProc.stdout).text();
  const buildErr = await new Response(buildProc.stderr).text();
  if (buildExit !== 0) {
    throw new Error(`scripts/build.sh failed (${buildExit}):\n${buildOut}\n${buildErr}`);
  }
  workerBin = join(outDir, "zca-worker");

  // Start loopback mock Zalo HTTP server
  mockServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      const origMethod = req.headers.get("x-zca-method") || req.method;
      const flags = Number(req.headers.get("x-zca-flags") || "0");
      const ct = req.headers.get("content-type") || "";

      if (nextErrorCode !== 0) {
        const ec = nextErrorCode;
        nextErrorCode = 0;
        return new Response(JSON.stringify({ error_code: ec, error_message: "mock error" }), {
          status: 200,
          headers: {
            "content-type": "application/json",
            "x-zalo-error-code": String(ec),
          },
        });
      }

      if (ct.includes("multipart/form-data")) {
        const rawBytes = new Uint8Array(await req.arrayBuffer());
        const rawStr = new TextDecoder("latin1").decode(rawBytes);
        const nameMatch = rawStr.match(/name="([^"]+)"/);
        const fnMatch = rawStr.match(/filename="([^"]+)"/);
        const sep = "\r\n\r\n";
        const bodyStart = rawStr.indexOf(sep) + sep.length;
        const endMarker = "\r\n--ZcaRlStubBoundary--";
        const bodyEnd = rawStr.indexOf(endMarker, bodyStart);
        const chunkSlice = rawBytes.slice(bodyStart, bodyEnd);
        const md5 = createHash("md5").update(chunkSlice).digest("hex");
        const encodedParams = url.searchParams.get("params");
        const parsedParams = encodedParams ? JSON.parse(encodedParams) : null;
        recorded.push({
          origMethod: "POST",
          flags,
          pathname: url.pathname,
          search: url.search,
          params: parsedParams,
          multipart: {
            fieldName: nameMatch?.[1] ?? "",
            fileName: fnMatch?.[1] ?? "",
            bytesLen: chunkSlice.length,
            md5,
          },
        });
        if (url.pathname.includes("photo_original/upload")) {
          return Response.json({
            finished: 1,
            chunkId: parsedParams?.chunkId ?? 1,
            photoId: "99887766",
            normalUrl: "https://mock.zalo.local/img/normal.png",
            hdUrl: "https://mock.zalo.local/img/hd.png",
            thumbUrl: "https://mock.zalo.local/img/thumb.png",
          });
        }
        return Response.json({
          finished: 1,
          chunkId: parsedParams?.chunkId ?? 1,
          fileId: "file_554433",
          fileUrl: "https://mock.zalo.local/files/doc.bin",
        });
      }

      const bodyText = await req.text();
      const params = bodyText ? JSON.parse(bodyText) : null;
      recorded.push({
        origMethod,
        flags,
        pathname: url.pathname,
        search: url.search,
        params,
      });

      if (url.pathname === "/api/message/sticker/sticker_detail") {
        return Response.json({ id: params?.sid, cateId: 10, type: 1 });
      }
      if (url.pathname === "/api/friend/profile/get") {
        return Response.json({ uid: "84901234567_uid", displayName: "Nguyen Van A", phone: params?.phone });
      }
      if (url.pathname === "/api/friend/sendreq") {
        return Response.json({ sent: true, toid: params?.toid });
      }
      if (url.pathname === "/keepalive") {
        return Response.json({ config_vesion: 42 });
      }
      return Response.json({ ok: true, endpoint: url.pathname, echo: params });
    },
  });
  mockBaseUrl = `http://127.0.0.1:${mockServer.port}`;

  // Start loopback mock WS push server
  wsServer = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open(socket) {
        wsClientSocket = socket;
      },
      data() {},
      close() {
        wsClientSocket = null;
      },
    },
  });
  wsPort = wsServer.port;
});

afterAll(() => {
  mockServer?.stop(true);
  wsServer?.stop(true);
  if (tempDir) {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

describe("zca-rl M3 CLI modes (--version, --json)", () => {
  test("--version prints zca-rl 0.1.0 and exits 0", async () => {
    const proc = Bun.spawn([workerBin, "--version"], { stdout: "pipe", stderr: "pipe" });
    const code = await proc.exited;
    const out = await new Response(proc.stdout).text();
    expect(code).toBe(0);
    expect(out).toBe("zca-rl 0.1.0\n");
  });

  test("--json executes single op and returns structured JSON", async () => {
    const proc = Bun.spawn([workerBin, "--json", "auth.qrStart", "{}"], { stdout: "pipe", stderr: "pipe" });
    const code = await proc.exited;
    const out = await new Response(proc.stdout).text();
    expect(code).toBe(0);
    const parsed = JSON.parse(out.trim());
    expect(parsed.ok).toBe(true);
    expect(parsed.data.state).toBe("Generated");
    expect(parsed.data.code).toBe("QR_MOCK_1");
  });

  test("--json returns exit 1 and error envelope for invalid op", async () => {
    const proc = Bun.spawn([workerBin, "--json", "zca.nonexistent_op", "{}"], { stdout: "pipe", stderr: "pipe" });
    const code = await proc.exited;
    const out = await new Response(proc.stdout).text();
    expect(code).toBe(1);
    const parsed = JSON.parse(out.trim());
    expect(parsed.ok).toBe(false);
    expect(parsed.code).toBe(-1);
  });
});

describe("zca-rl M3 --stdio NDJSON worker, WS streaming & full Zalo API surface", () => {
  let client: StdioWorkerClient;

  beforeAll(async () => {
    recorded = [];
    client = new StdioWorkerClient(workerBin, ["--stdio"]);
    const cfgRes = await client.rpc(1, "ctx.configure", {
      imei: "test-imei-0001",
      userAgent: "Mozilla/5.0 Test",
      language: "vi",
      uid: "10001",
      secretKey: "c2VjcmV0X2tleV8zMl9ieXRlc190ZXN0X21vY2s=",
      baseUrl: mockBaseUrl,
      wsCipherKey: String(wsPort),
      tlsInsecureLoopback: true,
      cookies: [{ name: "zpw_sek", value: "demo_val", domain: ".zalo.me", path: "/" }],
      serviceMap: { chat: [mockBaseUrl] },
    });
    expect(cfgRes).toEqual({ id: 1, ok: true, data: { configured: true } });
  });

  afterAll(async () => {
    if (client) {
      const exitCode = await client.closeEof();
      expect(exitCode).toBe(0);
    }
  });

  test("session, auth, cookies, and live WS event multiplexing over poll()", async () => {
    const ckRes = await client.rpc(2, "ctx.getCookies");
    expect(ckRes.ok).toBe(true);
    expect(Array.isArray(ckRes.data)).toBe(true);
    expect(ckRes.data[0].name).toBe("zpw_sek");

    const qrStart = await client.rpc(3, "auth.qrStart");
    expect(qrStart.ok).toBe(true);
    expect(qrStart.data.state).toBe("Generated");

    const qrPoll = await client.rpc(4, "auth.qrPoll", { timeoutMs: 250 });
    expect(qrPoll.ok).toBe(true);
    expect(qrPoll.data.state).toBe(4);
    expect(qrPoll.data.info.uid).toBe("10001");

    const qrAbort = await client.rpc(5, "auth.qrAbort");
    expect(qrAbort.ok).toBe(true);
    expect(qrAbort.data.aborted).toBe(true);

    const loginCk = await client.rpc(6, "auth.loginCookie");
    expect(loginCk.ok).toBe(true);
    expect(loginCk.data.loggedIn).toBe(true);

    // Connect mock WS socket and verify real-time push event arrives while RPCs work!
    const wsConn = await client.rpc(7, "ws.connect");
    expect(wsConn.ok).toBe(true);
    expect(wsConn.data.connected).toBe(true);

    // Wait briefly for server socket open
    for (let i = 0; i < 40 && !wsClientSocket; i++) await Bun.sleep(10);
    expect(wsClientSocket).not.toBeNull();

    // Push a live event from server over TCP socket
    wsClientSocket.write(JSON.stringify({ type: "message", msgId: "m_live_1", content: "hello live ws" }) + "\n");
    const liveEv = await client.waitForEvent((ev) => ev.event === "zalo.ws" && ev.data?.msgId === "m_live_1");
    expect(liveEv.data.type).toBe("message");
    expect(liveEv.data.content).toBe("hello live ws");

    const oldMsg = await client.rpc(8, "ws.requestOldMessages", { threadType: 1, reqId: "req_1" });
    expect(oldMsg.ok).toBe(true);
    const oldReact = await client.rpc(9, "ws.requestOldReactions", { threadType: 0, reqId: "req_2" });
    expect(oldReact.ok).toBe(true);

    const wsDisc = await client.rpc(10, "ws.disconnect", { code: 1000 });
    expect(wsDisc.ok).toBe(true);
  });

  test("Messaging: send_message (1-1 text, styles, group @mentions, quote, image & file attachments)", async () => {
    // 1-1 text with styles & ttl
    const r1 = await client.rpc("m1", "zca.send_message", {
      threadId: "20002",
      threadType: 0,
      msg: "Xin chao Zalo!",
      ttl: 60000,
      styles: [{ start: 0, len: 8, st: "b" }],
      urgency: 1,
    });
    expect(r1.id).toBe("m1");
    expect(r1.ok).toBe(true);
    expect(lastReq().origMethod).toBe("POST");
    expect(lastReq().pathname).toBe("/api/message/sms");
    expect(lastReq().search).toBe("?nretry=0");
    expect(lastReq().params?.toid).toBe("20002");
    expect(lastReq().params?.message).toBe("Xin chao Zalo!");
    expect(lastReq().params?.ttl).toBe(60000);
    expect(lastReq().params?.imei).toBe("test-imei-0001");
    expect(JSON.parse(lastReq().params?.textProperties)).toEqual({ styles: [{ start: 0, len: 8, st: "b" }], ver: 0 });
    expect(lastReq().params?.metaData).toEqual({ urgency: 1 });

    // Group @mentions -> /api/group/mention
    const r2 = await client.rpc("m2", "zca.send_message", {
      threadId: "g_9001",
      threadType: 1,
      msg: "@All hop team!",
      mentions: [{ pos: 0, len: 4, uid: "-1" }],
    });
    expect(r2.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/mention");
    expect(lastReq().params?.grid).toBe("g_9001");
    expect(JSON.parse(lastReq().params?.mentionInfo)).toEqual([{ pos: 0, uid: "-1", len: 4, type: 1 }]);

    // Quote reply -> /api/message/quote
    const r3 = await client.rpc("m3", "zca.send_message", {
      threadId: "20002",
      threadType: 0,
      msg: "Dong y!",
      quote: { uidFrom: "20002", msgId: "555111", cliMsgId: "555110", ts: 1700000000, ttl: 0, content: "Chot don nhe" },
    });
    expect(r3.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/quote");
    expect(lastReq().params?.qmsgOwner).toBe("20002");
    expect(lastReq().params?.qmsgId).toBe(555111);
    expect(lastReq().params?.qmsg).toBe("Chot don nhe");

    // Pre-uploaded image attachment -> /api/message/photo_original/send
    const r4 = await client.rpc("m4", "zca.send_message", {
      threadId: "20002",
      threadType: 0,
      msg: "Anh san pham",
      attachment: {
        fileType: "image",
        photoId: "99887766",
        normalUrl: "https://mock.zalo.local/img/normal.png",
        hdUrl: "https://mock.zalo.local/img/hd.png",
        thumbUrl: "https://mock.zalo.local/img/thumb.png",
        width: 800,
        height: 600,
        hdSize: 12345,
      },
    });
    expect(r4.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/photo_original/send");
    expect(lastReq().params?.photoId).toBe("99887766");
    expect(lastReq().params?.desc).toBe("Anh san pham");

    // Pre-uploaded file attachment in group -> /api/group/asyncfile/msg
    const r5 = await client.rpc("m5", "zca.send_message", {
      threadId: "g_9001",
      threadType: 1,
      attachment: {
        fileType: "others",
        fileId: "file_554433",
        fileUrl: "https://mock.zalo.local/files/doc.bin",
        checksum: "d41d8cd98f00b204e9800998ecf8427e",
        fileName: "bao_gia.pdf",
        extention: "pdf",
        totalSize: 4096,
      },
    });
    expect(r5.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/asyncfile/msg");
    expect(lastReq().params?.fileId).toBe("file_554433");
  });

  test("Media: upload_attachment reads local PNG & multi-chunk binary file with real MD5 & PNG dimensions", async () => {
    const pngPath = join(tempDir, "sample.png");
    const pngBytes = createMinimalPng(640, 480);
    writeFileSync(pngPath, pngBytes);
    const expectedPngMd5 = createHash("md5").update(pngBytes).digest("hex");

    const upImg = await client.rpc(20, "zca.upload_attachment", {
      threadId: "20002",
      threadType: 0,
      filePath: pngPath,
    });
    expect(upImg.ok).toBe(true);
    expect(upImg.data.fileType).toBe("image");
    expect(upImg.data.photoId).toBe("99887766");
    expect(upImg.data.checksum).toBe(expectedPngMd5);
    expect(upImg.data.width).toBe(640);
    expect(upImg.data.height).toBe(480);
    expect(upImg.data.totalSize).toBe(pngBytes.length);
    expect(lastReq().pathname).toBe("/api/message/photo_original/upload");
    expect(lastReq().multipart?.fieldName).toBe("chunkContent");
    expect(lastReq().multipart?.fileName).toBe("sample.png");
    expect(lastReq().multipart?.md5).toBe(expectedPngMd5);

    // Multi-chunk binary file upload (chunkSize = 100, 250-byte file -> 3 chunks!)
    const binPath = join(tempDir, "contract.pdf");
    const binBytes = new Uint8Array(250);
    for (let i = 0; i < binBytes.length; i++) binBytes[i] = (i * 37) & 0xff;
    writeFileSync(binPath, binBytes);
    const expectedBinMd5 = createHash("md5").update(binBytes).digest("hex");

    const beforeCount = recorded.length;
    const upFile = await client.rpc(21, "zca.upload_attachment", {
      threadId: "g_9001",
      threadType: 1,
      filePath: binPath,
      chunkSize: 100,
    });
    expect(upFile.ok).toBe(true);
    expect(upFile.data.fileType).toBe("others");
    expect(upFile.data.fileId).toBe("file_554433");
    expect(upFile.data.fileUrl).toBe("https://mock.zalo.local/files/doc.bin");
    expect(upFile.data.checksum).toBe(expectedBinMd5);
    expect(upFile.data.totalChunks).toBe(3);
    expect(recorded.length - beforeCount).toBe(3);
    expect(recorded[beforeCount]!.pathname).toBe("/api/group/asyncfile/upload");
    expect(recorded[beforeCount]!.multipart?.bytesLen).toBe(100);
    expect(recorded[beforeCount + 2]!.multipart?.bytesLen).toBe(50);
  });

  test("Messaging ops: forward_message, undo, delete_message, set_reaction/add_reaction, send_seen, send_typing, stickers, parse_link", async () => {
    const fw = await client.rpc(30, "zca.forward_message", {
      message: "Chuyen tiep don hang",
      threadIds: ["20002", "20003"],
      threadType: 0,
    });
    expect(fw.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/mforward");
    expect(lastReq().params?.totalIds).toBe(2);

    const un1 = await client.rpc(31, "zca.undo", { msgId: "12345", cliMsgId: "12344", threadId: "20002", threadType: 0 });
    expect(un1.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/undo");
    expect(lastReq().params?.msgId).toBe(12345);

    const un2 = await client.rpc(32, "zca.undo", { msgId: "12346", cliMsgId: "12345", threadId: "g_9001", threadType: 1 });
    expect(un2.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/undomsg");
    expect(lastReq().params?.grid).toBe("g_9001");

    const del = await client.rpc(33, "zca.delete_message", {
      msgId: "12345",
      cliMsgId: "12344",
      uidFrom: "10001",
      threadId: "20002",
      threadType: 0,
      onlyMe: true,
    });
    expect(del.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/delete");
    expect(lastReq().params?.onlyMe).toBe(1);

    const react = await client.rpc(34, "zca.set_reaction", {
      icon: "/-heart",
      msgId: "777",
      cliMsgId: "776",
      threadId: "20002",
      threadType: 0,
    });
    expect(react.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/reaction");
    const reactInner = JSON.parse(lastReq().params?.react_list[0].message);
    expect(reactInner.rIcon).toBe("/-heart");
    expect(reactInner.rType).toBe(5);
    expect(reactInner.source).toBe(6);

    const reactAlias = await client.rpc(35, "zca.add_reaction", {
      icon: "like",
      msgId: "778",
      cliMsgId: "777",
      threadId: "g_9001",
      threadType: 1,
    });
    expect(reactAlias.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/reaction");
    const reactInner2 = JSON.parse(lastReq().params?.react_list[0].message);
    expect(reactInner2.rIcon).toBe("/-strong");
    expect(reactInner2.rType).toBe(3);

    const seen = await client.rpc(36, "zca.send_seen", {
      threadId: "20002",
      threadType: 0,
      messages: [{ msgId: "11", cliMsgId: "10", uidFrom: "20002", idTo: "10001", msgType: "webchat", st: 0, at: 0, cmd: 0, ts: 1700000000 }],
    });
    expect(seen.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/seenv2");

    const typ = await client.rpc(37, "zca.send_typing", { threadId: "20002", threadType: 0 });
    expect(typ.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/typing");

    const stk = await client.rpc(38, "zca.get_stickers", { keyword: "hello" });
    expect(stk.ok).toBe(true);
    expect(lastReq().origMethod).toBe("GET");
    expect(lastReq().pathname).toBe("/api/message/sticker/suggest/stickers");

    const stkDet = await client.rpc(39, "zca.get_stickers_detail", { stickerIds: [101, 202] });
    expect(stkDet.ok).toBe(true);
    expect(Array.isArray(stkDet.data)).toBe(true);
    expect(stkDet.data.map((x: any) => x.id)).toEqual([101, 202]);

    const plink = await client.rpc(40, "zca.parse_link", { link: "https://example.com" });
    expect(plink.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/message/parselink");
  });

  test("Friends & Profile: find_user (0->84), get_user_info (_0), send_friend_request (/api/friend/sendreq), accept/reject/undo/alias/block", async () => {
    const fu = await client.rpc(50, "zca.find_user", { phone: "0901234567" });
    expect(fu.ok).toBe(true);
    expect(lastReq().origMethod).toBe("GET");
    expect(lastReq().pathname).toBe("/api/friend/profile/get");
    expect(lastReq().params?.phone).toBe("84901234567");

    const ui = await client.rpc(51, "zca.get_user_info", { userIds: ["30001", "30002_0"] });
    expect(ui.ok).toBe(true);
    expect(lastReq().origMethod).toBe("POST");
    expect(lastReq().pathname).toBe("/api/social/friend/getprofiles/v2");
    expect(lastReq().params?.friend_pversion_map).toEqual(["30001_0", "30002_0"]);

    const me = await client.rpc(52, "zca.fetch_account_info");
    expect(me.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/social/profile/me-v2");

    const allFr = await client.rpc(53, "zca.get_all_friends", { page: 1, count: 500 });
    expect(allFr.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/social/friend/getfriends");

    // Critical endpoint for "Ket ban Zalo" button: /api/friend/sendreq
    const sfr = await client.rpc(54, "zca.send_friend_request", {
      toid: "84901234567_uid",
      msg: "Chao anh/chi, ket ban Zalo nhe!",
    });
    expect(sfr.ok).toBe(true);
    expect(lastReq().origMethod).toBe("POST");
    expect(lastReq().pathname).toBe("/api/friend/sendreq");
    expect(lastReq().params?.toid).toBe("84901234567_uid");
    expect(lastReq().params?.msg).toBe("Chao anh/chi, ket ban Zalo nhe!");
    expect(lastReq().params?.reqsrc).toBe(30);
    expect(lastReq().params?.imei).toBe("test-imei-0001");
    expect(JSON.parse(lastReq().params?.srcParams)).toEqual({ uidTo: "84901234567_uid" });

    const ops: Array<[string, Record<string, any>, string, string]> = [
      ["accept_friend_request", { friendId: "30001" }, "POST", "/api/friend/accept"],
      ["reject_friend_request", { friendId: "30001" }, "POST", "/api/friend/reject"],
      ["undo_friend_request", { friendId: "30001" }, "POST", "/api/friend/undo"],
      ["get_sent_friend_request", {}, "GET", "/api/friend/requested/list"],
      ["get_friend_request_status", { friendId: "30001" }, "GET", "/api/friend/reqstatus"],
      ["remove_friend", { friendId: "30001" }, "POST", "/api/friend/remove"],
      ["change_friend_alias", { friendId: "30001", alias: "Khach VIP" }, "GET", "/api/alias/update"],
      ["remove_friend_alias", { friendId: "30001" }, "GET", "/api/alias/remove"],
      ["get_alias_list", { page: 1, count: 50 }, "GET", "/api/alias/list"],
      ["block_user", { userId: "30001" }, "POST", "/api/friend/block"],
      ["unblock_user", { userId: "30001" }, "POST", "/api/friend/unblock"],
      ["block_view_feed", { userId: "30001", isBlockFeed: true }, "POST", "/api/friend/feed/block"],
    ];
    for (let i = 0; i < ops.length; i++) {
      const [op, args, meth, path] = ops[i]!;
      const res = await client.rpc(60 + i, `zca.${op}`, args);
      expect(res.ok).toBe(true);
      expect(lastReq().origMethod).toBe(meth);
      expect(lastReq().pathname).toBe(path);
    }
  });

  test("Groups, Admin, Boards, Notes, Polls, Reminders, Catalogs, KeepAlive & Custom", async () => {
    // get_group_info gridVerMap check
    const gi = await client.rpc(100, "zca.get_group_info", { groupIds: ["g_1", "g_2"] });
    expect(gi.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/getmg-v2");
    expect(JSON.parse(lastReq().params?.gridVerMap)).toEqual({ g_1: 0, g_2: 0 });

    // get_group_members_info
    const gm = await client.rpc(101, "zca.get_group_members_info", { memberIds: ["40001", "40002_0"] });
    expect(gm.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/social/group/members");
    expect(lastReq().params?.friend_pversion_map).toEqual(["40001_0", "40002_0"]);

    // get_group_chat_history
    const gh = await client.rpc(102, "zca.get_group_chat_history", { groupId: "g_1", count: 25, lastActionId: "cursor_9" });
    expect(gh.ok).toBe(true);
    expect(lastReq().pathname).toBe("/api/group/history");
    expect(lastReq().params?.grid).toBe("g_1");
    expect(lastReq().params?.count).toBe(25);
    expect(lastReq().params?.lastActionId).toBe("cursor_9");

    const table: Array<[string, Record<string, any>, string, string]> = [
      ["get_all_groups", {}, "GET", "/api/group/getlg/v4"],
      ["create_group", { name: "Nhom Sales", members: ["30001", "30002"] }, "POST", "/api/group/create/v2"],
      ["add_user_to_group", { groupId: "g_1", members: ["30003"] }, "POST", "/api/group/invite/v2"],
      ["remove_user_from_group", { groupId: "g_1", members: ["30003"] }, "POST", "/api/group/kickout"],
      ["change_group_name", { groupId: "g_1", name: "Nhom Sales V2" }, "POST", "/api/group/updateinfo"],
      ["add_group_deputy", { groupId: "g_1", members: ["30002"] }, "GET", "/api/group/admins/add"],
      ["remove_group_deputy", { groupId: "g_1", members: ["30002"] }, "GET", "/api/group/admins/remove"],
      ["change_group_owner", { groupId: "g_1", memberId: "30002" }, "GET", "/api/group/change-owner"],
      ["enable_group_link", { groupId: "g_1" }, "GET", "/api/group/link/new"],
      ["disable_group_link", { groupId: "g_1" }, "GET", "/api/group/link/disable"],
      ["get_group_link_detail", { groupId: "g_1" }, "GET", "/api/group/link/detail"],
      ["get_pending_group_members", { groupId: "g_1" }, "GET", "/api/group/pending-mems/list"],
      ["review_pending_member_request", { groupId: "g_1", members: ["30004"], approve: true }, "GET", "/api/group/pending-mems/review"],
      ["get_group_blocked_member", { groupId: "g_1", page: 1, count: 20 }, "GET", "/api/group/blockedmems/list"],
      ["add_group_blocked_member", { groupId: "g_1", members: ["30005"] }, "GET", "/api/group/blockedmems/add"],
      ["remove_group_blocked_member", { groupId: "g_1", members: ["30005"] }, "GET", "/api/group/blockedmems/remove"],
      ["update_group_settings", { groupId: "g_1", lockSendMsg: true, joinAppr: false }, "GET", "/api/group/setting/update"],
      ["leave_group", { groupId: "g_1", silent: true }, "POST", "/api/group/leave"],
      ["disperse_group", { groupId: "g_1" }, "POST", "/api/group/disperse"],
      ["get_list_board", { groupId: "g_1", page: 1, count: 10 }, "GET", "/api/board/list"],
      ["create_note", { groupId: "g_1", title: "Ghi chu quan trong", pinAct: true }, "POST", "/api/board/topic/createv2"],
      ["edit_note", { groupId: "g_1", topicId: "t_1", title: "Ghi chu da sua", pinAct: false }, "POST", "/api/board/topic/updatev2"],
      ["create_poll", { groupId: "g_1", question: "An gi?", options: ["Pho", "Bun"], allowMultiChoices: true }, "POST", "/api/poll/create"],
      ["get_poll_detail", { pollId: 888 }, "POST", "/api/poll/detail"],
      ["vote_poll", { pollId: 888, optionIds: [1] }, "GET", "/api/poll/vote"],
      ["lock_poll", { pollId: 888 }, "POST", "/api/poll/end"],
      ["create_reminder", { threadId: "20002", threadType: 0, title: "Goi lai khach" }, "POST", "/api/board/oneone/create"],
      ["create_reminder", { threadId: "g_1", threadType: 1, title: "Hop tuan" }, "POST", "/api/board/topic/createv2"],
      ["edit_reminder", { threadId: "20002", threadType: 0, reminderId: "r_1", title: "Goi 15h" }, "POST", "/api/board/oneone/update"],
      ["edit_reminder", { threadId: "g_1", threadType: 1, topicId: "r_2", title: "Hop 16h" }, "POST", "/api/board/topic/updatev2"],
      ["remove_reminder", { threadId: "20002", threadType: 0, reminderId: "r_1" }, "POST", "/api/board/oneone/remove"],
      ["remove_reminder", { threadId: "g_1", threadType: 1, reminderId: "r_2" }, "POST", "/api/board/topic/remove"],
      ["get_reminder", { reminderId: "r_2" }, "GET", "/api/board/topic/getReminder"],
      ["get_list_reminder", { threadId: "20002", threadType: 0 }, "GET", "/api/board/oneone/list"],
      ["get_list_reminder", { threadId: "g_1", threadType: 1 }, "GET", "/api/board/listReminder"],
      ["get_reminder_responses", { reminderId: "r_2" }, "GET", "/api/board/topic/listResponseEvent"],
      ["get_catalog_list", { limit: 20, page: 0 }, "POST", "/api/prodcatalog/catalog/list"],
      ["create_catalog", { catalogName: "San pham moi" }, "POST", "/api/prodcatalog/catalog/create"],
      ["update_catalog", { catalogId: "cat_1", catalogName: "San pham hot" }, "POST", "/api/prodcatalog/catalog/update"],
      ["delete_catalog", { catalogId: "cat_1" }, "POST", "/api/prodcatalog/catalog/delete"],
      ["get_product_catalog_list", { catalogId: "cat_1", limit: 50 }, "POST", "/api/prodcatalog/product/list"],
      ["create_product_catalog", { catalogId: "cat_1", productName: "Goi Pro", price: "500000", description: "CRM" }, "POST", "/api/prodcatalog/product/create"],
      ["update_product_catalog", { catalogId: "cat_1", productId: "p_1", productName: "Goi Pro+", price: "600000", createTime: 1700000000 }, "POST", "/api/prodcatalog/product/update"],
      ["delete_product_catalog", { catalogId: "cat_1", productIds: ["p_1"] }, "POST", "/api/prodcatalog/product/mdelete"],
      ["keep_alive", {}, "GET", "/keepalive"],
      ["custom", { method: "POST", service: "profile", path: "/api/custom/ping", params: { hello: "world" } }, "POST", "/api/custom/ping"],
    ];

    for (let i = 0; i < table.length; i++) {
      const [op, args, meth, path] = table[i]!;
      const res = await client.rpc(110 + i, `zca.${op}`, args);
      expect(res.ok).toBe(true);
      expect(lastReq().origMethod).toBe(meth);
      expect(lastReq().pathname).toBe(path);
    }
  });

  test("Zalo API error_code != 0 propagates code=-9 and zaloCode in NDJSON envelope", async () => {
    nextErrorCode = 225;
    const res = await client.rpc(200, "zca.send_friend_request", { toid: "already_friend", msg: "hi" });
    expect(res.id).toBe(200);
    expect(res.ok).toBe(false);
    expect(res.code).toBe(-9);
    expect(res.zaloCode).toBe(225);
  });

  test("SIGTERM triggers clean shutdown with exit code 0", async () => {
    const termClient = new StdioWorkerClient(workerBin, ["--stdio"]);
    const ping = await termClient.rpc(1, "auth.qrAbort");
    expect(ping.ok).toBe(true);
    termClient.proc.kill("SIGTERM");
    const exitCode = await termClient.proc.exited;
    expect(exitCode).toBe(0);
  });
});
