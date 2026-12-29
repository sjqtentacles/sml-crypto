(* Tests for sml-crypto. HMAC-SHA256 vectors are RFC 4231. *)

structure CryptoTests =
struct
  open Harness

  fun rep n c = String.implode (List.tabulate (n, fn _ => c))

  fun run () =
    let
      (* RFC 2202 HMAC-SHA-1 test vectors (cases 1-7). *)
      val () = section "HMAC-SHA1 (RFC 2202 vectors)"

      (* Case 1: key = 0x0b x20, data = "Hi There" *)
      val () = checkString "case 1"
        ("b617318655057264e28bc0b6fb378c8ef146be00",
         Hmac.hmacSha1Hex (rep 20 (Char.chr 0x0b)) "Hi There")

      (* Case 2: key = "Jefe", data = "what do ya want for nothing?" *)
      val () = checkString "case 2"
        ("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
         Hmac.hmacSha1Hex "Jefe" "what do ya want for nothing?")

      (* Case 3: key = 0xaa x20, data = 0xdd x50 *)
      val () = checkString "case 3"
        ("125d7342b9ac11cd91a39af48aa17b4f63f175d3",
         Hmac.hmacSha1Hex (rep 20 (Char.chr 0xaa)) (rep 50 (Char.chr 0xdd)))

      (* Case 4: key = 0x01..0x19 (25 bytes), data = 0xcd x50 *)
      val () = checkString "case 4"
        ("4c9007f4026250c6bc8414f9bf50c86c2d7235da",
         Hmac.hmacSha1Hex
           (String.implode (List.tabulate (25, fn i => Char.chr (i + 1))))
           (rep 50 (Char.chr 0xcd)))

      (* Case 5: key = 0x0c x20, data = "Test With Truncation"; first 96 bits *)
      val () = checkString "case 5 (96-bit truncation)"
        ("4c1a03424b55e07fe7f27be1",
         String.substring
           (Hmac.hmacSha1Hex (rep 20 (Char.chr 0x0c)) "Test With Truncation",
            0, 24))

      (* Case 6: key = 0xaa x80 (longer than block), hashed first *)
      val () = checkString "case 6 (long key)"
        ("aa4ae5e15272d00e95705637ce8a3b55ed402112",
         Hmac.hmacSha1Hex (rep 80 (Char.chr 0xaa))
           "Test Using Larger Than Block-Size Key - Hash Key First")

      (* Case 7: key = 0xaa x80, longer-than-block data *)
      val () = checkString "case 7 (long key + data)"
        ("e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
         Hmac.hmacSha1Hex (rep 80 (Char.chr 0xaa))
           "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data")

      val () = section "HMAC-SHA256 (RFC 4231 vectors)"

      (* Case 1: key = 0x0b x20, data = "Hi There" *)
      val () = checkString "case 1"
        ("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
         Hmac.hmacSha256Hex (rep 20 (Char.chr 0x0b)) "Hi There")

      (* Case 2: key = "Jefe", data = "what do ya want for nothing?" *)
      val () = checkString "case 2"
        ("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
         Hmac.hmacSha256Hex "Jefe" "what do ya want for nothing?")

      (* Case 3: key = 0xaa x20, data = 0xdd x50 *)
      val () = checkString "case 3"
        ("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
         Hmac.hmacSha256Hex (rep 20 (Char.chr 0xaa)) (rep 50 (Char.chr 0xdd)))

      (* Case 6: key = 0xaa x131 (longer than block), data = "Test Using Larger Than Block-Size Key - Hash Key First" *)
      val () = checkString "case 6 (long key)"
        ("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
         Hmac.hmacSha256Hex (rep 131 (Char.chr 0xaa))
           "Test Using Larger Than Block-Size Key - Hash Key First")

      (* RFC 4231 HMAC-SHA-512 vectors (cases 1-7). *)
      val () = section "HMAC-SHA512 (RFC 4231 vectors)"

      (* Case 1: key = 0x0b x20, data = "Hi There" *)
      val () = checkString "case 1"
        ("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
         \daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
         Hmac.hmacSha512Hex (rep 20 (Char.chr 0x0b)) "Hi There")

      (* Case 2: key = "Jefe", data = "what do ya want for nothing?" *)
      val () = checkString "case 2"
        ("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
         \9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
         Hmac.hmacSha512Hex "Jefe" "what do ya want for nothing?")

      (* Case 3: key = 0xaa x20, data = 0xdd x50 *)
      val () = checkString "case 3"
        ("fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39\
         \bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
         Hmac.hmacSha512Hex (rep 20 (Char.chr 0xaa)) (rep 50 (Char.chr 0xdd)))

      (* Case 4: key = 0x01..0x19 (25 bytes), data = 0xcd x50 *)
      val () = checkString "case 4"
        ("b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db\
         \a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
         Hmac.hmacSha512Hex
           (String.implode (List.tabulate (25, fn i => Char.chr (i + 1))))
           (rep 50 (Char.chr 0xcd)))

      (* Case 5: key = 0x0c x20, data = "Test With Truncation"; first 128 bits *)
      val () = checkString "case 5 (128-bit truncation)"
        ("415fad6271580a531d4179bc891d87a6",
         String.substring
           (Hmac.hmacSha512Hex (rep 20 (Char.chr 0x0c)) "Test With Truncation",
            0, 32))

      (* Case 6: key = 0xaa x131 (longer than block), hashed first *)
      val () = checkString "case 6 (long key)"
        ("80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
         \6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
         Hmac.hmacSha512Hex (rep 131 (Char.chr 0xaa))
           "Test Using Larger Than Block-Size Key - Hash Key First")

      (* Case 7: key = 0xaa x131, longer-than-block data *)
      val () = checkString "case 7 (long key + data)"
        ("e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944\
         \b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
         Hmac.hmacSha512Hex (rep 131 (Char.chr 0xaa))
           "This is a test using a larger than block-size key and a larger \
           \than block-size data. The key needs to be hashed before being \
           \used by the HMAC algorithm.")

      (* PBKDF2-HMAC-SHA256 vectors are the widely-published "password"/"salt"
         reference values; PBKDF2-HMAC-SHA512 from the same well-known set. *)
      val () = section "PBKDF2 (reference vectors)"

      fun pbkdf2Hex f args = Base16.encode (f args)

      (* PBKDF2-HMAC-SHA256, P="password", S="salt", c=1, dkLen=32 *)
      val () = checkString "sha256 c=1 dkLen=32"
        ("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="password", salt="salt", iters=1, dkLen=32})

      (* PBKDF2-HMAC-SHA256, P="password", S="salt", c=4096, dkLen=32 *)
      val () = checkString "sha256 c=4096 dkLen=32"
        ("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="password", salt="salt", iters=4096, dkLen=32})

      (* PBKDF2-HMAC-SHA512, P="password", S="salt", c=1, dkLen=64 *)
      val () = checkString "sha512 c=1 dkLen=64"
        ("867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252\
         \c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce",
         pbkdf2Hex Pbkdf2.pbkdf2Sha512
           {password="password", salt="salt", iters=1, dkLen=64})

      (* PBKDF2-HMAC-SHA512, P="password", S="salt", c=4096, dkLen=64 *)
      val () = checkString "sha512 c=4096 dkLen=64"
        ("d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b51\
         \43f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5",
         pbkdf2Hex Pbkdf2.pbkdf2Sha512
           {password="password", salt="salt", iters=4096, dkLen=64})

      (* Out-of-range parameters are rejected, not silently adjusted *)
      fun invalid f args =
        (ignore (f args); false) handle Pbkdf2.InvalidParams _ => true
      fun params (iters, dkLen) =
        {password="password", salt="salt", iters=iters, dkLen=dkLen}
      val () = checkBool "iters = 0 rejected"
                 (true, invalid Pbkdf2.pbkdf2Sha256 (params (0, 32)))
      val () = checkBool "negative iters rejected"
                 (true, invalid Pbkdf2.pbkdf2Sha512 (params (~5, 32)))
      val () = checkBool "dkLen = ~1 rejected"
                 (true, invalid Pbkdf2.pbkdf2Sha256 (params (1, ~1)))
      val () = checkBool "dkLen = ~40 rejected"
                 (true, invalid Pbkdf2.pbkdf2Sha256 (params (1, ~40)))
      val () = checkString "dkLen = 0 is the empty key"
                 ("", Pbkdf2.pbkdf2Sha256 (params (1, 0)))

      val () = section "constant-time compare"
      val () = checkBool "equal strings" (true, Hmac.constantEq "abcdef" "abcdef")
      val () = checkBool "differing strings" (false, Hmac.constantEq "abcdef" "abcxef")
      val () = checkBool "different lengths" (false, Hmac.constantEq "abc" "abcd")
      val () = checkBool "both empty" (true, Hmac.constantEq "" "")

      val () = section "signed tokens"
      val key = "super-secret-key"
      val tok = Token.sign key "user=42;role=admin"
      val () = checkBool "verify recovers payload"
                 (true, Token.verify key tok = SOME "user=42;role=admin")
      val () = checkBool "wrong key fails"
                 (true, Token.verify "other-key" tok = NONE)

      (* tamper with the payload portion -> verify must fail *)
      val tampered =
        case String.fields (fn c => c = #".") tok of
            [_, sig'] => Base64.encodeUrl "user=99;role=admin" ^ "." ^ sig'
          | _ => tok
      val () = checkBool "tampered payload fails" (true, Token.verify key tampered = NONE)

      (* tamper with the signature *)
      val () = checkBool "tampered signature fails"
                 (true, Token.verify key (tok ^ "x") = NONE)
      val () = checkBool "garbage token fails"
                 (true, Token.verify key "not-a-token" = NONE)
      val () = checkBool "empty payload round-trips"
                 (true, Token.verify key (Token.sign key "") = SOME "")

      (* Only the exact string `sign` returned verifies, not other spellings
         that Base64-decode to the same bytes. *)
      val ctok = Token.sign "server-secret" "uid=42;role=admin"
      val () = checkString "token encoding"
                 ("dWlkPTQyO3JvbGU9YWRtaW4.Z4oe7VJqG8v0oBcJxlURpzSuWdzGvc3cnACzTue5pgs",
                  ctok)
      fun rejected t = Token.verify "server-secret" t = NONE
      val () = checkBool "original token verifies" (false, rejected ctok)
      val () = checkBool "changed spare bits in signature rejected"
                 (true, rejected
                    "dWlkPTQyO3JvbGU9YWRtaW4.Z4oe7VJqG8v0oBcJxlURpzSuWdzGvc3cnACzTue5pgt")
      val () = checkBool "changed spare bits in payload rejected"
                 (true, rejected
                    "dWlkPTQyO3JvbGU9YWRtaW5.Z4oe7VJqG8v0oBcJxlURpzSuWdzGvc3cnACzTue5pgs")
      val () = checkBool "trailing padding rejected" (true, rejected (ctok ^ "="))
      val () = checkBool "leading padding rejected" (true, rejected ("=" ^ ctok))
      (* "~~~" encodes to "fn5-" in the URL alphabet, "fn5+" in the standard one *)
      val utok = Token.sign "server-secret" "~~~"
      val () = checkBool "URL-alphabet payload verifies"
                 (true, String.isPrefix "fn5-." utok andalso not (rejected utok))
      val () = checkBool "standard-alphabet payload rejected"
                 (true, rejected ("fn5+" ^ String.extract (utok, 4, NONE)))
    in
      ()
    end
end
