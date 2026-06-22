# sml-crypto

[![CI](https://github.com/sjqtentacles/sml-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-crypto/actions/workflows/ci.yml)

Keyed authentication primitives for the Standard ML web stack: HMAC-SHA1 /
HMAC-SHA256 / HMAC-SHA512, constant-time comparison, and signed tokens for
cookies and CSRF.

Built on [`sml-codec`](https://github.com/sjqtentacles/sml-codec) (vendored
under `lib/`), it gives you message authentication without confidentiality --
exactly what you need to sign a cookie or a CSRF nonce so it can't be forged
without the secret key. Pure Standard ML over the Basis library.

Verified on **MLton** and **Poly/ML** against the RFC 2202 HMAC-SHA1 and RFC
4231 HMAC-SHA256/512 test vectors.

> **Authenticity, not secrecy.** Signed tokens are tamper-evident but their
> payloads are readable (Base64). Don't put secrets in a token payload.

## Modules

| Structure | Spec | Purpose |
| --- | --- | --- |
| `Hmac`  | RFC 2104 / 2202 / 4231 | `hmacSha1`, `hmacSha256`, `hmacSha512` (+`Hex`), `constantEq` |
| `Token` | -- | `sign` / `verify` URL-safe `payload.signature` tokens |

## API

```sml
structure Hmac : sig
  val hmacSha1      : string -> string -> string   (* key -> msg -> 20 raw bytes *)
  val hmacSha1Hex   : string -> string -> string
  val hmacSha256    : string -> string -> string   (* key -> msg -> 32 raw bytes *)
  val hmacSha256Hex : string -> string -> string
  val hmacSha512    : string -> string -> string   (* key -> msg -> 64 raw bytes *)
  val hmacSha512Hex : string -> string -> string
  val constantEq    : string -> string -> bool      (* timing-safe equality *)
end

structure Token : sig
  val sign   : string -> string -> string           (* key -> payload -> token *)
  val verify : string -> string -> string option    (* SOME payload iff valid *)
end
```

### Example

```sml
val key = "server-secret"
val tok = Token.sign key "uid=42"
(* later, on the next request *)
val uid =
  case Token.verify key tok of
      SOME payload => payload          (* "uid=42" *)
    | NONE => raise Fail "forged or tampered token"
```

## Build & test

```sh
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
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

32 deterministic checks: HMAC-SHA1 against the seven RFC 2202 cases,
HMAC-SHA256/512 against RFC 4231 cases (including the longer-than-block key
cases), PBKDF2 reference vectors, constant-time comparison behavior, and
sign/verify round-trips including tampered-payload, tampered-signature,
wrong-key, and garbage-token rejection. Run `make all-tests`.

## License

MIT. See [LICENSE](LICENSE).
