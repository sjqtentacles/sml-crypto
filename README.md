# sml-crypto

[![CI](https://github.com/sjqtentacles/sml-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-crypto/actions/workflows/ci.yml)

Keyed authentication primitives for the Standard ML web stack: HMAC over
SHA-1 / SHA-256 / SHA-512 (or any hash, through the `HmacFn` functor), tag
verification and truncation, PBKDF2 key derivation, and signed tokens for
cookies and CSRF with optional context binding, expiry and key rotation.

Built on [`sml-codec`](https://github.com/sjqtentacles/sml-codec) (vendored
under `lib/`), it gives you message authentication without confidentiality --
exactly what you need to sign a cookie or a CSRF nonce so it can't be forged
without the secret key. Pure Standard ML over the Basis library.

Verified on **MLton** and **Poly/ML** against the RFC 2202 HMAC-SHA1 and RFC
4231 HMAC-SHA256/512 test vectors and the RFC 7914 PBKDF2-HMAC-SHA256 vectors.

> **Authenticity, not secrecy.** Signed tokens are tamper-evident but their
> payloads are readable (Base64). Don't put secrets in a token payload.

## Modules

| Structure | Spec | Purpose |
| --- | --- | --- |
| `Hmac`  | RFC 2104 / 2202 / 4231 | `hmacSha1`, `hmacSha256`, `hmacSha512` (+`Hex`), `keyedSha*`, `verifySha*`, `constantEq` |
| `HmacFn` | RFC 2104 | functor: HMAC over any hash, with `mac`, `macHex`, `keyed`, `truncated`, `verify` |
| `HmacSha1`, `HmacSha256`, `HmacSha512` | RFC 2104 | the three ready-made `HmacFn` instances |
| `Pbkdf2` | RFC 8018 (PBKDF2) | `pbkdf2Sha256`, `pbkdf2Sha512` |
| `Token` | -- | `sign` / `verify` URL-safe `payload.signature` tokens; `signWith` / `verifyWith` (context, key rotation); `signExpiring` / `verifyAt` (expiry) |

## API

```sml
structure Hmac : sig
  val hmacSha1      : string -> string -> string   (* key -> msg -> 20 raw bytes *)
  val hmacSha1Hex   : string -> string -> string
  val hmacSha256    : string -> string -> string   (* key -> msg -> 32 raw bytes *)
  val hmacSha256Hex : string -> string -> string
  val hmacSha512    : string -> string -> string   (* key -> msg -> 64 raw bytes *)
  val hmacSha512Hex : string -> string -> string

  (* key prepared once: `val f = keyedSha256 key`, then `f msg` many times *)
  val keyedSha1     : string -> string -> string
  val keyedSha256   : string -> string -> string
  val keyedSha512   : string -> string -> string

  (* true iff tag is the full raw MAC; compared with constantEq *)
  val verifySha1    : {key : string, message : string, tag : string} -> bool
  val verifySha256  : {key : string, message : string, tag : string} -> bool
  val verifySha512  : {key : string, message : string, tag : string} -> bool

  val constantEq    : string -> string -> bool      (* best-effort timing-safe equality *)
end

signature HMAC_HASH = sig
  val digest     : string -> string   (* message -> raw digest *)
  val blockSize  : int                (* bytes: 64 for SHA-1/SHA-256, 128 for SHA-512 *)
  val digestSize : int                (* bytes *)
end

functor HmacFn (H : HMAC_HASH) :> sig   (* signature HMAC_FN *)
  exception InvalidLength of string    (* = HmacCommon.InvalidLength *)
  val blockSize  : int
  val digestSize : int
  val mac       : string -> string -> string          (* key -> msg -> raw MAC *)
  val macHex    : string -> string -> string
  val keyed     : string -> string -> string          (* key prepared once *)
  val truncated : int -> string -> string -> string   (* leftmost n bytes, 1 <= n <= digestSize *)
  val verify    : {key : string, message : string, tag : string} -> bool
end

structure HmacSha1   : HMAC_FN
structure HmacSha256 : HMAC_FN
structure HmacSha512 : HMAC_FN

structure HmacCommon : sig
  exception InvalidLength of string
  val constantEq : string -> string -> bool   (* the same function as Hmac.constantEq *)
end

structure Pbkdf2 : sig
  exception InvalidParams of string
  val pbkdf2Sha256 : {password : string, salt : string, iters : int, dkLen : int} -> string
  val pbkdf2Sha512 : {password : string, salt : string, iters : int, dkLen : int} -> string
end

structure Token : sig
  val sign   : string -> string -> string           (* key -> payload -> token *)
  val verify : string -> string -> string option    (* SOME payload iff valid *)

  datatype error = Malformed | BadSignature | Expired
  datatype ('a, 'e) result = Ok of 'a | Error of 'e
  val errorToString : error -> string

  val signWith     : {key : string, context : string} -> string -> string
  val verifyWith   : {keys : string list, context : string}
                     -> string -> (string, error) result
  val signExpiring : {key : string, context : string, expires : IntInf.int}
                     -> string -> string
  val verifyAt     : {keys : string list, context : string, now : IntInf.int}
                     -> string -> (string, error) result
end
```

### HMAC

```sml
val tag = Hmac.hmacSha256 key message              (* 32 raw bytes *)
val ok  = Hmac.verifySha256 {key = key, message = message, tag = tag}

(* leftmost 16 bytes (RFC 2104 section 5); raises InvalidLength outside 1..32 *)
val short = HmacSha256.truncated 16 key message

(* HMAC over another hash; Sha384 stands for one you supply *)
structure HmacSha384 = HmacFn (struct
  val digest = Sha384.digest  val blockSize = 128  val digestSize = 48
end)
```

`verify` and `constantEq` return `false` at once when the lengths differ, so
a tag's length is not hidden. For equal lengths every byte is read and the
differences are OR-ed together with no early exit. That is best effort:
neither compiler promises timing-independent code.

### PBKDF2

```sml
val dk = Pbkdf2.pbkdf2Sha256
           {password = "correct horse", salt = salt, iters = 600000, dkLen = 32}
```

`iters` must be at least 1 and `dkLen` at least 0 (`dkLen = 0` gives `""`);
anything else raises `Pbkdf2.InvalidParams`. The salt is an input: generate
it elsewhere and store it with the derived key. The password is prepared as
an HMAC key once per call, not once per iteration.

### Tokens

```sml
val key = "server-secret"
val tok = Token.sign key "uid=42"
(* later, on the next request *)
val uid =
  case Token.verify key tok of
      SOME payload => payload          (* "uid=42" *)
    | NONE => raise Fail "forged or tampered token"
```

A token made by `sign` verifies anywhere the same key is used. To tie a token
to one purpose, give it a context; to make it lapse, give it an expiry:

```sml
val t = Token.signWith {key = key, context = "session"} "uid=42"
val r = Token.verifyWith {keys = [key], context = "session"} t   (* Ok "uid=42" *)
val x = Token.verifyWith {keys = [key], context = "csrf"} t      (* Error BadSignature *)

(* rotation: sign with the newest key, keep accepting the older ones *)
val r' = Token.verifyWith {keys = [newKey, key], context = "session"} t

(* expiry in Unix seconds; the clock is an argument *)
val e = Token.signExpiring {key = key, context = "reset:v1", expires = now + 3600} "uid=42"
val v = Token.verifyAt {keys = [key], context = "reset:v1", now = now} e
        (* Ok "uid=42" while now < expires, then Error Expired *)
```

Wire format (`b64url` is URL-safe Base64 without padding):

| Function | Token | MAC key | MAC (HMAC-SHA256) covers |
| --- | --- | --- | --- |
| `sign` | `b64url(payload).b64url(mac)` | `key` | `payload` |
| `signWith` | `b64url(payload).b64url(mac)` | HMAC-SHA512(`key`, `"sml-crypto Token.signWith v1"`) | `len:context` then `payload` |
| `signExpiring` | `b64url(payload).expires.b64url(mac)` | HMAC-SHA512(`key`, `"sml-crypto Token.signExpiring v1"`) | `len:context` then `expires:payload` |

`len` is the context's byte length in decimal. `expires` is decimal digits
with no leading zero, with a leading `-` if negative.

- **One spelling per token.** Each verify function accepts only the exact
  string its sign function returns. Padded, standard-alphabet or otherwise
  re-encoded variants, and any other spelling of the expiry, are refused
  (`NONE` or `Error Malformed`), so a token string can be used as a key in a
  revocation list or replay cache.
- **Errors.** `Malformed` (wrong number of fields, a field that is not
  canonical Base64, a non-canonical expiry), then `BadSignature` (the MAC
  field matches under no key for this context), then `Expired`
  (`now >= expires`), checked in that order: `Expired` is only reported for
  an authentic token.
- **Contexts** are fixed strings chosen by the application. Any string works,
  the empty one included; the length prefix, not a separator byte, marks
  where the context ends.
- **The three kinds are separate, even under one key.** `signWith` and
  `signExpiring` never MAC under the caller's key itself: each uses its own
  64-byte subkey, derived with HMAC-SHA512 while `sign` uses HMAC-SHA256. A
  token of one kind therefore never verifies as another kind, a MAC taken
  from one kind is not a valid MAC for another, and nothing `sign` returns is
  a subkey. Tokens made by `sign` are unchanged from earlier versions.
- **Use a token key for tokens only.** The subkeys are HMAC-SHA512 of fixed
  labels under the key. If the same key also signs data someone else chooses
  with HMAC-SHA512, that party could obtain a subkey and forge tokens.

## What is not here

This library is the MAC, PBKDF2 and token layer only. Sibling libraries build
on it: [`sml-kdf`](https://github.com/sjqtentacles/sml-kdf) (HKDF, scrypt),
[`sml-jwt`](https://github.com/sjqtentacles/sml-jwt),
[`sml-totp`](https://github.com/sjqtentacles/sml-totp) and
[`sml-aead`](https://github.com/sjqtentacles/sml-aead) (encryption).

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
runs HMAC, PBKDF2, and signed tokens on fixed RFC 2202 / RFC 4231 / reference
vectors:

```
$ make example
HMAC (RFC 2202 / RFC 4231 vectors):
  HMAC-SHA1  (Jefe) = effcdf6ae5eb2fa2d27416d5f184df9c259a7c79
  HMAC-SHA256(Jefe) = 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
  HMAC-SHA256(0x0b*20, "Hi There") = b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
  HMAC-SHA256-128(0x0c*20, "Test With Truncation") = a3b6167473100ee06e0c796c2955552b
  verifySha256 (right tag, wrong tag) = true, false

PBKDF2-HMAC-SHA256 (P="password", S="salt", c=4096, dkLen=32):
  derived key = c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a

Signed token (Token.sign / Token.verify):
  token  = dWlkPTQyO3JvbGU9YWRtaW4.Z4oe7VJqG8v0oBcJxlURpzSuWdzGvc3cnACzTue5pgs
  verify = uid=42;role=admin
  wrong key verify = rejected

Context-bound token (Token.signWith / Token.verifyWith):
  token  = dWlkPTQyO3JvbGU9YWRtaW4.9k4AgMYYF9_3rzeA5yVFeJHe_WLA21IanGM6ZbZUdbw
  verify as session = uid=42;role=admin
  verify as csrf    = <bad signature>
  verify after key rotation = uid=42;role=admin

Expiring token (Token.signExpiring / Token.verifyAt):
  token  = dWlkPTQyO3JvbGU9YWRtaW4.1700000000.nXKrSh1MJO_fsGdIAjcS6Lqd7pQ3bTMQSmPuFMLF6-o
  verify at 1699999999 = uid=42;role=admin
  verify at 1700000000 = <expired>
```

## Build & test

```sh
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
make example     # build + run the demo
make clean
```

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-crypto
smlpkg sync
```

Reference `lib/github.com/sjqtentacles/sml-crypto/sml-crypto.mlb` from your
own `.mlb`, or feed `sources.mlb` to `tools/polybuild` (Poly/ML). The
`sml-codec` dependency is vendored under `lib/` and committed, so builds need
no network.

## Tests

275 deterministic checks:

- HMAC-SHA1 against the seven RFC 2202 cases; HMAC-SHA256 against RFC 4231
  cases 1-7 and HMAC-SHA512 against cases 1-7 (truncation and
  longer-than-block keys included).
- PBKDF2-HMAC-SHA256 against the two 64-byte vectors of RFC 7914 section 11
  (one of them 80,000 iterations), the usual `password`/`salt` reference
  values, and parameter checks.
- Values computed with Python `hashlib`/`hmac` (OpenSSL) for PBKDF2 output
  lengths that are not a whole number of blocks and for HMAC keys of 63/64/65
  and 127/128/129 bytes, empty keys and empty messages.
- `HmacFn`: every instance (and one over a custom hash) against an HMAC
  written out again in the test for key lengths 0-140; `keyed`, `truncated`
  and `verify`, including every one-bit change of a tag.
- Tokens: round-trips for payload lengths 0-70 and all 256 byte values;
  every one-bit change of the MAC or payload; every re-encoded spelling;
  wrong key, wrong context, key rotation, expiry boundaries (including
  expiries past 2^31 and 2^70 and negative ones), non-canonical expiries,
  contexts containing any byte, and every way of passing one token kind off
  as another (plain to context, plain to expiring, each of those back, and
  context to expiring both ways).
- PBKDF2 against a textbook PBKDF2 written in the test, and the prefix law
  (a shorter key is a prefix of a longer one) across block boundaries.

Generated inputs come from a fixed linear congruential generator, so the
output is the same on every run and under both compilers. Run `make all-tests`.

## License

MIT. See [LICENSE](LICENSE).
