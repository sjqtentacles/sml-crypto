(* Tests for sml-crypto.

   Where the expected values come from:
     HMAC-SHA1              RFC 2202 section 3, cases 1-7
     HMAC-SHA256, -SHA512   RFC 4231 sections 4.2-4.8
     PBKDF2-HMAC-SHA256     RFC 7914 section 11 (the two 64-byte vectors)
     other PBKDF2 and HMAC  computed with Python hashlib/hmac (OpenSSL); the
                            section names say so
     tokens                 the format in token.sig, computed with Python
                            hmac + base64 *)

structure CryptoTests =
struct
  open Harness

  fun rep n c = String.implode (List.tabulate (n, fn _ => c))

  (* A hash that is none of the three built in: SHA-256 cut to 16 bytes. *)
  fun half s = String.substring (Sha256.digest s, 0, 16)
  structure HmacHalf = HmacFn (struct
    val digest = half
    val blockSize = 64
    val digestSize = 16
  end)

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

      (* ---- Vectors for paths the cases above do not reach ---- *)

      val () = section "HMAC-SHA256 (RFC 4231 cases 4, 5, 7)"

      (* RFC 4231 section 4.5: key = 0x01..0x19 (25 bytes), data = 0xcd x50 *)
      val () = checkString "case 4"
        ("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
         Hmac.hmacSha256Hex
           (String.implode (List.tabulate (25, fn i => Char.chr (i + 1))))
           (rep 50 (Char.chr 0xcd)))

      (* RFC 4231 section 4.6: key = 0x0c x20, output truncated to 128 bits *)
      val () = checkString "case 5 (128-bit truncation)"
        ("a3b6167473100ee06e0c796c2955552b",
         Base16.encode
           (HmacSha256.truncated 16 (rep 20 (Char.chr 0x0c)) "Test With Truncation"))

      (* RFC 4231 section 4.8: key = 0xaa x131, longer-than-block data *)
      val () = checkString "case 7 (long key + data)"
        ("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
         Hmac.hmacSha256Hex (rep 131 (Char.chr 0xaa))
           "This is a test using a larger than block-size key and a larger \
           \than block-size data. The key needs to be hashed before being \
           \used by the HMAC algorithm.")

      (* RFC 7914 section 11: PBKDF2-HMAC-SHA-256 with a 64-byte key, so the
         second output block is computed. *)
      val () = section "PBKDF2-HMAC-SHA256 (RFC 7914 section 11)"
      val () = checkString "passwd/salt c=1 dkLen=64"
        ("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
         \49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="passwd", salt="salt", iters=1, dkLen=64})
      val () = checkString "Password/NaCl c=80000 dkLen=64"
        ("4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56\
         \a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="Password", salt="NaCl", iters=80000, dkLen=64})

      (* Lengths that are not a whole number of PRF blocks. Expected values
         computed with Python hashlib.pbkdf2_hmac (OpenSSL), not taken from a
         standard. P="password", S="salt", c=3. *)
      val () = section "PBKDF2 output lengths (reference: Python hashlib)"
      val () = checkString "sha256 c=3 dkLen=1"
        ("ad",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="password", salt="salt", iters=3, dkLen=1})
      val () = checkString "sha256 c=3 dkLen=20"
        ("ad35240ac683febfaf3cd49d845473fbbbaa2437",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="password", salt="salt", iters=3, dkLen=20})
      val () = checkString "sha256 c=3 dkLen=33"
        ("ad35240ac683febfaf3cd49d845473fbbbaa2437f5f82d5a415ae00ac76c6bfc\
          \cf",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="password", salt="salt", iters=3, dkLen=33})
      val () = checkString "sha256 c=3 dkLen=64"
        ("ad35240ac683febfaf3cd49d845473fbbbaa2437f5f82d5a415ae00ac76c6bfc\
          \cf9a9b8d6d2fe4a1e700c4460b040dbed692c1cb85a747f35588c08930fcfc41",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="password", salt="salt", iters=3, dkLen=64})
      val () = checkString "sha256 c=3 dkLen=65"
        ("ad35240ac683febfaf3cd49d845473fbbbaa2437f5f82d5a415ae00ac76c6bfc\
          \cf9a9b8d6d2fe4a1e700c4460b040dbed692c1cb85a747f35588c08930fcfc41\
          \ac",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="password", salt="salt", iters=3, dkLen=65})
      val () = checkString "sha256 c=3 dkLen=100"
        ("ad35240ac683febfaf3cd49d845473fbbbaa2437f5f82d5a415ae00ac76c6bfc\
          \cf9a9b8d6d2fe4a1e700c4460b040dbed692c1cb85a747f35588c08930fcfc41\
          \ac48082086069b111a9c752f1856237f3af8adc86757f26c60870d3eb52a7c20\
          \60c3749b",
         pbkdf2Hex Pbkdf2.pbkdf2Sha256
           {password="password", salt="salt", iters=3, dkLen=100})
      val () = checkString "sha512 c=3 dkLen=1"
        ("b6",
         pbkdf2Hex Pbkdf2.pbkdf2Sha512
           {password="password", salt="salt", iters=3, dkLen=1})
      val () = checkString "sha512 c=3 dkLen=63"
        ("b6b07cb2cebf4ad84468391a543824fccffe0e0769dbe6bddf10a65673c4b648\
          \e612d44918f9ce9a19a1294cf5140628084ba994c3b21a4ef4741220b811c6",
         pbkdf2Hex Pbkdf2.pbkdf2Sha512
           {password="password", salt="salt", iters=3, dkLen=63})
      val () = checkString "sha512 c=3 dkLen=65"
        ("b6b07cb2cebf4ad84468391a543824fccffe0e0769dbe6bddf10a65673c4b648\
          \e612d44918f9ce9a19a1294cf5140628084ba994c3b21a4ef4741220b811c633\
          \cf",
         pbkdf2Hex Pbkdf2.pbkdf2Sha512
           {password="password", salt="salt", iters=3, dkLen=65})
      val () = checkString "sha512 c=3 dkLen=129"
        ("b6b07cb2cebf4ad84468391a543824fccffe0e0769dbe6bddf10a65673c4b648\
          \e612d44918f9ce9a19a1294cf5140628084ba994c3b21a4ef4741220b811c633\
          \cfc0641fccbcc4164f1bbfcb1f33f595ae9aa4a33ddcce570157775980362c0e\
          \e28aa340c842a3ae84710167aea2f9ba34833cbf66a8922e5f165d886868fd3f\
          \d4",
         pbkdf2Hex Pbkdf2.pbkdf2Sha512
           {password="password", salt="salt", iters=3, dkLen=129})

      (* The hash-the-key boundary: keys one byte below, at, and one byte above
         the block size, plus empty key and empty message. Expected values
         computed with Python hmac (OpenSSL), not taken from a standard. *)
      val () = section "HMAC key-length boundaries (reference: Python hmac)"
      val () = checkString "sha1 key of 63 bytes"
        ("fd5b051a4ec26af9163853d751c5f4196005303c",
         Hmac.hmacSha1Hex (rep 63 #"k") "boundary")
      val () = checkString "sha1 key of 64 bytes"
        ("5e1275463a41d0952f3e7119e31d13239308d15e",
         Hmac.hmacSha1Hex (rep 64 #"k") "boundary")
      val () = checkString "sha1 key of 65 bytes"
        ("a93bc751ff41dc20ad41849646d87560143d6014",
         Hmac.hmacSha1Hex (rep 65 #"k") "boundary")
      val () = checkString "sha1 empty key"
        ("69e0ddd5a8d84d7423bb78ae381f80298dd7b5fd",
         Hmac.hmacSha1Hex "" "boundary")
      val () = checkString "sha1 empty message"
        ("f42bb0eeb018ebbd4597ae7213711ec60760843f",
         Hmac.hmacSha1Hex "key" "")
      val () = checkString "sha1 empty key and message"
        ("fbdb1d1b18aa6c08324b7d64b71fb76370690e1d",
         Hmac.hmacSha1Hex "" "")
      val () = checkString "sha256 key of 63 bytes"
        ("39a2a2bbece85d5123e0da59869dd103ef466596c886acbab684e93c772eedc6",
         Hmac.hmacSha256Hex (rep 63 #"k") "boundary")
      val () = checkString "sha256 key of 64 bytes"
        ("5a1af747e37d07140ec0b58fa01f85d1b3f0aeef2f6719091e9517e8b474a978",
         Hmac.hmacSha256Hex (rep 64 #"k") "boundary")
      val () = checkString "sha256 key of 65 bytes"
        ("ef3f1f0b6c378507c6cd325246f1e48412bbceab9e755d485dc639946cfe3785",
         Hmac.hmacSha256Hex (rep 65 #"k") "boundary")
      val () = checkString "sha256 empty key"
        ("2c6150df91d94a25a8bf27130093b7a25b6ac1238c7092be2efffc3040248e73",
         Hmac.hmacSha256Hex "" "boundary")
      val () = checkString "sha256 empty message"
        ("5d5d139563c95b5967b9bd9a8c9b233a9dedb45072794cd232dc1b74832607d0",
         Hmac.hmacSha256Hex "key" "")
      val () = checkString "sha256 empty key and message"
        ("b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
         Hmac.hmacSha256Hex "" "")
      val () = checkString "sha512 key of 127 bytes"
        ("49efd5d3801241e38fbf46cda8407a6d27810c60fce36e59dd81c0587b3a4f74\
          \e6a4f97e80895bbe61ed3429d3b08da8bfab73d78b02fb306f32b35c94e260c9",
         Hmac.hmacSha512Hex (rep 127 #"k") "boundary")
      val () = checkString "sha512 key of 128 bytes"
        ("09612aad9806c4649ec0c86014bfbce9588df85b68c1c8be0cfe151a8ed8b658\
          \0ae694362357406c0e7b38d7efebefbdb87ecd8a6f6d438ac4ae706ae413339b",
         Hmac.hmacSha512Hex (rep 128 #"k") "boundary")
      val () = checkString "sha512 key of 129 bytes"
        ("8597a4f7ec82f17554395c2a3f4aebdfbf3091a60afbece266c992fb5a03b288\
          \d77211add76d0f9b2316f8090a1e80b0415b691ef9ef3626408897727bf7ab09",
         Hmac.hmacSha512Hex (rep 129 #"k") "boundary")
      val () = checkString "sha512 empty key"
        ("ddea379be17544dfb8a19669944f9abc8ac93ecc6d7a8345c01a0752a435faaf\
          \b04e13328cced6b1180249795b3dc003d3f9bf84c6c1b4d30ae2df21f1a29b9e",
         Hmac.hmacSha512Hex "" "boundary")
      val () = checkString "sha512 empty message"
        ("84fa5aa0279bbc473267d05a53ea03310a987cecc4c1535ff29b6d76b8f1444a\
          \728df3aadb89d4a9a6709e1998f373566e8f824a8ca93b1821f0b69bc2a2f65e",
         Hmac.hmacSha512Hex "key" "")
      val () = checkString "sha512 empty key and message"
        ("b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac673\
          \0c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47",
         Hmac.hmacSha512Hex "" "")

      (* ---- HmacFn ---- *)

      (* HMAC as RFC 2104 section 2 states it, written out again here so the
         library is compared with code that shares nothing with it. *)
      fun textbook (h : string -> string, b : int) key msg =
        let
          val k = if String.size key > b then h key else key
          val k = k ^ rep (b - String.size k) (Char.chr 0)
          fun pad p = String.map (fn c => Char.chr (Word8.toInt
                        (Word8.xorb (Word8.fromInt (Char.ord c), p)))) k
        in
          h (pad 0wx5c ^ h (pad 0wx36 ^ msg))
        end

      (* Fixed linear congruential generator: the same bytes on every run and
         under both compilers. *)
      val seed = ref (0wx2545F491 : Word32.word)
      fun nextByte () =
        ( seed := !seed * 0w1103515245 + 0w12345
        ; Char.chr (Word32.toInt (Word32.andb (Word32.>> (!seed, 0w16), 0wxff))) )
      fun randBytes n = String.implode (List.tabulate (n, fn _ => nextByte ()))
      fun upTo n = List.tabulate (n + 1, fn i => i)
      val allBytes = String.implode (List.tabulate (256, Char.chr))

      val () = section "HmacFn"
      val () = checkInt "sha1 digestSize" (20, HmacSha1.digestSize)
      val () = checkInt "sha1 blockSize" (64, HmacSha1.blockSize)
      val () = checkInt "sha256 digestSize" (32, HmacSha256.digestSize)
      val () = checkInt "sha256 blockSize" (64, HmacSha256.blockSize)
      val () = checkInt "sha512 digestSize" (64, HmacSha512.digestSize)
      val () = checkInt "sha512 blockSize" (128, HmacSha512.blockSize)
      val () = checkString "instance mac is Hmac.hmacSha256"
        (Hmac.hmacSha256Hex "Jefe" "what do ya want for nothing?",
         Base16.encode (HmacSha256.mac "Jefe" "what do ya want for nothing?"))
      val () = checkString "macHex (RFC 4231 case 2)"
        ("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
         HmacSha256.macHex "Jefe" "what do ya want for nothing?")
      val () = checkString "sha1 macHex (RFC 2202 case 2)"
        ("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
         HmacSha1.macHex "Jefe" "what do ya want for nothing?")

      (* Key lengths 0..140 cross both block sizes (64 and 128) for random
         keys and messages of varying length. *)
      fun agrees (mac, h, b) =
        List.all
          (fn n =>
             let val key = randBytes n
                 val msg = randBytes ((n * 7) mod 150)
             in mac key msg = textbook (h, b) key msg end)
          (upTo 140)
      val () = checkBool "sha1 agrees with textbook HMAC, key lengths 0-140"
                 (true, agrees (HmacSha1.mac, Sha1.digest, 64))
      val () = checkBool "sha256 agrees with textbook HMAC, key lengths 0-140"
                 (true, agrees (HmacSha256.mac, Sha256.digest, 64))
      val () = checkBool "sha512 agrees with textbook HMAC, key lengths 0-140"
                 (true, agrees (HmacSha512.mac, Sha512.digest, 128))
      val () = checkBool "custom hash agrees with textbook HMAC, key lengths 0-140"
                 (true, agrees (HmacHalf.mac, half, 64))
      val () = checkInt "custom hash MAC length" (16, String.size (HmacHalf.mac "k" "m"))

      (* keyed *)
      fun keyedAgrees (keyed, mac) =
        List.all
          (fn n =>
             let val key = randBytes n
                 val f = keyed key
             in List.all (fn m => let val msg = randBytes m in f msg = mac key msg end)
                         [0, 1, 55, 56, 64, 119, 200]
             end)
          [0, 1, 20, 63, 64, 65, 127, 128, 129, 200]
      val () = checkBool "keyed = mac (sha1)" (true, keyedAgrees (HmacSha1.keyed, HmacSha1.mac))
      val () = checkBool "keyed = mac (sha256)" (true, keyedAgrees (HmacSha256.keyed, HmacSha256.mac))
      val () = checkBool "keyed = mac (sha512)" (true, keyedAgrees (HmacSha512.keyed, HmacSha512.mac))
      val () = checkBool "Hmac.keyedSha1 = hmacSha1" (true, keyedAgrees (Hmac.keyedSha1, Hmac.hmacSha1))
      val () = checkBool "Hmac.keyedSha256 = hmacSha256" (true, keyedAgrees (Hmac.keyedSha256, Hmac.hmacSha256))
      val () = checkBool "Hmac.keyedSha512 = hmacSha512" (true, keyedAgrees (Hmac.keyedSha512, Hmac.hmacSha512))
      val () = checkString "keyed (RFC 4231 case 1)"
        ("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
         Base16.encode (Hmac.keyedSha256 (rep 20 (Char.chr 0x0b)) "Hi There"))

      (* truncated *)
      val () = checkString "truncated 12 (RFC 2202 case 5, HMAC-SHA1-96)"
        ("4c1a03424b55e07fe7f27be1",
         Base16.encode (HmacSha1.truncated 12 (rep 20 (Char.chr 0x0c)) "Test With Truncation"))
      val () = checkString "truncated 16 (RFC 4231 case 5, HMAC-SHA512-128)"
        ("415fad6271580a531d4179bc891d87a6",
         Base16.encode (HmacSha512.truncated 16 (rep 20 (Char.chr 0x0c)) "Test With Truncation"))
      fun prefixes (truncated, mac, size) =
        let val key = randBytes 33 and msg = randBytes 77
            val full = mac key msg
        in List.all (fn n => n = 0 orelse
                       truncated n key msg = String.substring (full, 0, n))
                    (upTo size)
        end
      val () = checkBool "truncated n is the first n bytes, n = 1..20 (sha1)"
                 (true, prefixes (HmacSha1.truncated, HmacSha1.mac, 20))
      val () = checkBool "truncated n is the first n bytes, n = 1..32 (sha256)"
                 (true, prefixes (HmacSha256.truncated, HmacSha256.mac, 32))
      val () = checkBool "truncated n is the first n bytes, n = 1..64 (sha512)"
                 (true, prefixes (HmacSha512.truncated, HmacSha512.mac, 64))
      val () = checkString "truncated digestSize is the whole MAC"
                 (HmacSha256.macHex "k" "m", Base16.encode (HmacSha256.truncated 32 "k" "m"))
      fun badLength f = (ignore (f ()); false) handle HmacCommon.InvalidLength _ => true
      val () = checkBool "truncated 0 rejected"
                 (true, badLength (fn () => HmacSha256.truncated 0 "k" "m"))
      val () = checkBool "truncated ~1 rejected"
                 (true, badLength (fn () => HmacSha256.truncated ~1 "k" "m"))
      val () = checkBool "truncated digestSize + 1 rejected"
                 (true, badLength (fn () => HmacSha256.truncated 33 "k" "m"))
      val () = checkBool "truncated 21 rejected for sha1"
                 (true, badLength (fn () => HmacSha1.truncated 21 "k" "m"))
      val () = checkBool "the instance's own exception name catches it"
                 (true, (ignore (HmacSha512.truncated 65 "k" "m"); false)
                        handle HmacSha512.InvalidLength _ => true)

      (* verify *)
      val tag = Hmac.hmacSha256 "k" "message"
      fun flipBit (s, bit) =
        String.implode (List.tabulate (String.size s, fn i =>
          if i = bit div 8
          then Char.chr (Word8.toInt (Word8.xorb
                 (Word8.fromInt (Char.ord (String.sub (s, i))),
                  Word8.<< (0w1, Word.fromInt (bit mod 8)))))
          else String.sub (s, i)))
      val () = checkBool "verifySha256 accepts the MAC"
                 (true, Hmac.verifySha256 {key="k", message="message", tag=tag})
      val () = checkBool "verifySha256 rejects another key"
                 (false, Hmac.verifySha256 {key="K", message="message", tag=tag})
      val () = checkBool "verifySha256 rejects another message"
                 (false, Hmac.verifySha256 {key="k", message="messagf", tag=tag})
      val () = checkBool "verifySha256 rejects every one-bit change of the tag"
                 (true, List.all (fn bit => not (Hmac.verifySha256
                           {key="k", message="message", tag=flipBit (tag, bit)}))
                         (List.tabulate (256, fn i => i)))
      val () = checkBool "verifySha256 rejects a truncated tag"
                 (false, Hmac.verifySha256
                           {key="k", message="message", tag=String.substring (tag, 0, 31)})
      val () = checkBool "verifySha256 rejects a lengthened tag"
                 (false, Hmac.verifySha256 {key="k", message="message", tag=tag ^ "\000"})
      val () = checkBool "verifySha256 rejects the empty tag"
                 (false, Hmac.verifySha256 {key="k", message="message", tag=""})
      val () = checkBool "verifySha256 rejects the hex form"
                 (false, Hmac.verifySha256 {key="k", message="message", tag=Base16.encode tag})
      val () = checkBool "verifySha1 accepts the MAC"
                 (true, Hmac.verifySha1 {key="", message="", tag=Hmac.hmacSha1 "" ""})
      val () = checkBool "verifySha1 rejects a SHA-256 tag"
                 (false, Hmac.verifySha1 {key="k", message="message", tag=tag})
      val () = checkBool "verifySha512 accepts the MAC"
                 (true, Hmac.verifySha512 {key="k", message="m", tag=Hmac.hmacSha512 "k" "m"})
      val () = checkBool "verifySha512 rejects a one-bit change"
                 (false, Hmac.verifySha512
                           {key="k", message="m", tag=flipBit (Hmac.hmacSha512 "k" "m", 511)})
      val () = checkBool "instance verify"
                 (true, HmacHalf.verify {key="k", message="m", tag=HmacHalf.mac "k" "m"})

      val () = section "constant-time compare (single differences)"
      val base = "0123456789abcdef"
      val () = checkBool "first byte differs" (false, Hmac.constantEq base ("1" ^ String.extract (base, 1, NONE)))
      val () = checkBool "last byte differs" (false, Hmac.constantEq base (String.substring (base, 0, 15) ^ "g"))
      val () = checkBool "only bit 7 of the first byte differs"
                 (false, Hmac.constantEq base (flipBit (base, 7)))
      val () = checkBool "only bit 7 of the last byte differs"
                 (false, Hmac.constantEq base (flipBit (base, 127)))
      val () = checkBool "every single-bit difference is seen"
                 (true, List.all (fn bit => not (Hmac.constantEq base (flipBit (base, bit))))
                          (List.tabulate (128, fn i => i)))
      val () = checkBool "all 256 byte values equal themselves" (true, Hmac.constantEq allBytes allBytes)
      val () = checkBool "empty against non-empty" (false, Hmac.constantEq "" "a")
      val () = checkBool "a prefix is not equal" (false, Hmac.constantEq "abc" "ab")

      (* ---- Tokens ---- *)

      val () = section "signed tokens (malformed input)"
      fun parts t = String.fields (fn c => c = #".") t
      fun macOf t = valOf (Base64.decode (List.last (parts t)))
      fun withMac (t, mac) =
        String.concatWith "." (List.take (parts t, length (parts t) - 1) @ [Base64.encodeUrl mac])
      val () = checkBool "empty string" (true, Token.verify key "" = NONE)
      val () = checkBool "a lone dot" (true, Token.verify key "." = NONE)
      val () = checkBool "three fields" (true, Token.verify key (tok ^ "." ^ List.last (parts tok)) = NONE)
      val () = checkBool "payload only" (true, Token.verify key (hd (parts tok)) = NONE)
      val () = checkBool "payload and empty signature" (true, Token.verify key (hd (parts tok) ^ ".") = NONE)
      val () = checkBool "a character outside the alphabet"
                 (true, Token.verify key ("!" ^ tok) = NONE)
      val () = checkBool "re-encoded MAC is the same token" (true, withMac (tok, macOf tok) = tok)
      val () = checkBool "every one-bit change of the MAC is rejected"
                 (true, List.all (fn bit => Token.verify key (withMac (tok, flipBit (macOf tok, bit))) = NONE)
                          (List.tabulate (256, fn i => i)))
      val () = checkBool "MAC truncated to 31 bytes is rejected"
                 (true, Token.verify key (withMac (tok, String.substring (macOf tok, 0, 31))) = NONE)
      val () = checkBool "MAC lengthened to 33 bytes is rejected"
                 (true, Token.verify key (withMac (tok, macOf tok ^ "\000")) = NONE)

      val () = section "context-bound tokens"
      fun ii s = valOf (IntInf.fromString s)
      val sk = "server-secret"
      val wtok = Token.signWith {key=sk, context="session"} "uid=42;role=admin"
      (* Expected strings computed with Python hmac + base64 from the format
         in token.sig. *)
      val () = checkString "signWith encoding"
        ("dWlkPTQyO3JvbGU9YWRtaW4.9k4AgMYYF9_3rzeA5yVFeJHe_WLA21IanGM6ZbZUdbw", wtok)
      val () = checkString "signWith, empty context and payload"
        (".T2AXBVDGeFDeBKaEF-x5GBfeAB4AKXE1g31Dn5K-sZ8",
         Token.signWith {key=sk, context=""} "")
      val () = checkString "signWith, context and payload with bytes 0 and 1"
        ("AA.rkVZB9YhgRpZr80arRQH_mV68rI0GJTfLu1d1qoNsuM",
         Token.signWith {key=sk, context="a\000b\001"} "\000")
      (* The construction, spelled out: a subkey from HMAC-SHA512 and a fixed
         label, then HMAC-SHA256 over the length-prefixed context and payload. *)
      val kW = Hmac.hmacSha512 sk "sml-crypto Token.signWith v1"
      val kE = Hmac.hmacSha512 sk "sml-crypto Token.signExpiring v1"
      val () = checkString "MAC is under the signWith subkey, over length:context payload"
        (Base64.encodeUrl (Hmac.hmacSha256 kW "7:sessionuid=42;role=admin"),
         List.last (parts wtok))
      val () = checkBool "the two subkeys differ from each other and are 64 bytes"
                 (true, kW <> kE andalso String.size kW = 64 andalso String.size kE = 64)
      fun vw (keys, context) t = Token.verifyWith {keys=keys, context=context} t
      val () = checkBool "verifyWith recovers the payload"
                 (true, vw ([sk], "session") wtok = Token.Ok "uid=42;role=admin")
      val () = checkBool "empty context and payload round-trip"
                 (true, vw ([sk], "") (Token.signWith {key=sk, context=""} "") = Token.Ok "")
      val () = checkBool "another context is a bad signature"
                 (true, vw ([sk], "csrf") wtok = Token.Error Token.BadSignature)
      val () = checkBool "empty context is a bad signature"
                 (true, vw ([sk], "") wtok = Token.Error Token.BadSignature)
      val () = checkBool "another key is a bad signature"
                 (true, vw (["other"], "session") wtok = Token.Error Token.BadSignature)
      val () = checkBool "no keys is a bad signature"
                 (true, vw ([], "session") wtok = Token.Error Token.BadSignature)
      val () = checkBool "key rotation: old key listed second"
                 (true, vw (["new-secret", sk], "session") wtok = Token.Ok "uid=42;role=admin")
      val () = checkBool "key rotation: old key listed first"
                 (true, vw ([sk, "new-secret"], "session") wtok = Token.Ok "uid=42;role=admin")
      val () = checkBool "key rotation: third of three"
                 (true, vw (["a", "b", sk], "session") wtok = Token.Ok "uid=42;role=admin")
      val () = checkBool "key rotation: none of three"
                 (true, vw (["a", "b", "c"], "session") wtok = Token.Error Token.BadSignature)
      val () = checkBool "context and payload do not run together"
                 (false, Token.signWith {key=sk, context="ab"} "c"
                         = Token.signWith {key=sk, context="a"} "bc")
      val () = checkBool "a plain token is not a context token"
                 (true, vw ([sk], "") (Token.sign sk "uid=42;role=admin")
                        = Token.Error Token.BadSignature)
      val () = checkBool "a context token is not a plain token"
                 (true, Token.verify sk wtok = NONE)
      val () = checkBool "tampered payload is a bad signature"
                 (true, vw ([sk], "session")
                          (Base64.encodeUrl "uid=43;role=admin" ^ "." ^ List.last (parts wtok))
                        = Token.Error Token.BadSignature)
      val () = checkBool "every one-bit change of the MAC is a bad signature"
                 (true, List.all (fn bit => vw ([sk], "session") (withMac (wtok, flipBit (macOf wtok, bit)))
                                            = Token.Error Token.BadSignature)
                          (List.tabulate (256, fn i => i)))
      val () = checkBool "truncated MAC is a bad signature"
                 (true, vw ([sk], "session") (withMac (wtok, String.substring (macOf wtok, 0, 31)))
                        = Token.Error Token.BadSignature)
      fun malformedW t = vw ([sk], "session") t = Token.Error Token.Malformed
      val () = checkBool "empty string is malformed" (true, malformedW "")
      val () = checkBool "a lone dot is a bad signature, not a crash"
                 (true, vw ([sk], "session") "." = Token.Error Token.BadSignature)
      val () = checkBool "one field is malformed" (true, malformedW (hd (parts wtok)))
      val () = checkBool "three fields are malformed" (true, malformedW (wtok ^ ".AAAA"))
      val () = checkBool "trailing padding is malformed" (true, malformedW (wtok ^ "="))
      val () = checkBool "leading padding is malformed" (true, malformedW ("=" ^ wtok))
      val () = checkBool "changed spare bits in the signature are malformed"
                 (true, malformedW (String.substring (wtok, 0, String.size wtok - 1) ^ "x"))
      val () = checkBool "changed spare bits in the payload are malformed"
                 (true, malformedW ("dWlkPTQyO3JvbGU9YWRtaW5." ^ List.last (parts wtok)))
      val () = checkBool "a character outside the alphabet is malformed"
                 (true, malformedW ("dWlk*TQyO3JvbGU9YWRtaW4." ^ List.last (parts wtok)))
      val wurl = Token.signWith {key=sk, context="session"} "~~~"
      val () = checkBool "URL-alphabet payload verifies"
                 (true, String.isPrefix "fn5-." wurl andalso vw ([sk], "session") wurl = Token.Ok "~~~")
      val () = checkBool "standard-alphabet payload is malformed"
                 (true, malformedW ("fn5+" ^ String.extract (wurl, 4, NONE)))
      (* Any string is a context: the length in front of it, not a
         separator byte, marks where it ends. *)
      val () = checkBool "a context of all 256 byte values round-trips"
                 (true, vw ([sk], allBytes) (Token.signWith {key=sk, context=allBytes} allBytes)
                        = Token.Ok allBytes)
      fun moved (c1, p1) (c2, p2) =
        let val t1 = Token.signWith {key=sk, context=c1} p1
            val t2 = Token.signWith {key=sk, context=c2} p2
        in List.last (parts t1) <> List.last (parts t2)
           andalso vw ([sk], c2) (Base64.encodeUrl p2 ^ "." ^ List.last (parts t1))
                   = Token.Error Token.BadSignature
        end
      val () = checkBool "a 0 byte cannot move between context and payload"
                 (true, moved ("a\000b", "c") ("a", "b\000c")
                        andalso moved ("a", "\000bc") ("a\000", "bc"))
      val () = checkBool "a 1 byte cannot move between context and payload"
                 (true, moved ("a\001b", "c") ("a", "b\001c"))
      val () = checkBool "a colon or digit cannot move between context and payload"
                 (true, moved ("a:", "b") ("a", ":b") andalso moved ("1", "1:a") ("1:a", "")
                        andalso moved ("", "1:a") ("a", "") andalso moved ("2:ab", "") ("ab", ""))
      val () = checkBool "an empty context is not a missing context"
                 (true, moved ("", "p") ("p", ""))
      val () = checkString "errorToString Malformed" ("malformed", Token.errorToString Token.Malformed)
      val () = checkString "errorToString BadSignature" ("bad signature", Token.errorToString Token.BadSignature)
      val () = checkString "errorToString Expired" ("expired", Token.errorToString Token.Expired)

      val () = section "expiring tokens"
      val etok = Token.signExpiring {key=sk, context="session", expires=ii "1700000000"}
                   "uid=42;role=admin"
      val () = checkString "signExpiring encoding"
        ("dWlkPTQyO3JvbGU9YWRtaW4.1700000000.nXKrSh1MJO_fsGdIAjcS6Lqd7pQ3bTMQSmPuFMLF6-o", etok)
      val () = checkString "signExpiring, expiry past 2^31 (year 2100)"
        ("fn5-.4102444800.iAPQVciwhJO3O4AU0_fDG6hVR7AJOS6Ovt7AORiOtCY",
         Token.signExpiring {key=sk, context="reset:v1", expires=ii "4102444800"} "~~~")
      val () = checkString "signExpiring, negative expiry, empty context and payload"
        (".-5.1fO9_7-KQ4rbk2UNMUoafwCa1HCJHv3sYzVJWztBBAA",
         Token.signExpiring {key=sk, context="", expires=ii "~5"} "")
      val () = checkString "signExpiring, expiry of 2^70"
        ("eA.1180591620717411303424.HAjRc992o3HFXwySDjVdpFk1zCVQ4warhLK--PIt5pE",
         Token.signExpiring {key=sk, context="session", expires=IntInf.pow (2, 70)} "x")
      val () = checkString "MAC is under the signExpiring subkey, over length:context expiry:payload"
        (Base64.encodeUrl (Hmac.hmacSha256 kE "7:session1700000000:uid=42;role=admin"),
         List.last (parts etok))
      fun va (keys, context, now) t =
        Token.verifyAt {keys=keys, context=context, now=ii now} t
      val okE = Token.Ok "uid=42;role=admin"
      val () = checkBool "valid long before expiry" (true, va ([sk], "session", "0") etok = okE)
      val () = checkBool "valid one second before expiry"
                 (true, va ([sk], "session", "1699999999") etok = okE)
      val () = checkBool "expired at the expiry second"
                 (true, va ([sk], "session", "1700000000") etok = Token.Error Token.Expired)
      val () = checkBool "expired one second after"
                 (true, va ([sk], "session", "1700000001") etok = Token.Error Token.Expired)
      val () = checkBool "expired long after"
                 (true, va ([sk], "session", "99999999999999999999") etok = Token.Error Token.Expired)
      val () = checkBool "valid at a negative clock" (true, va ([sk], "session", "~1") etok = okE)
      val far = Token.signExpiring {key=sk, context="reset:v1", expires=ii "4102444800"} "~~~"
      val () = checkBool "expiry past 2^31: valid at 2^31"
                 (true, va ([sk], "reset:v1", "2147483648") far = Token.Ok "~~~")
      val () = checkBool "expiry past 2^31: valid one second before"
                 (true, va ([sk], "reset:v1", "4102444799") far = Token.Ok "~~~")
      val () = checkBool "expiry past 2^31: expired at it"
                 (true, va ([sk], "reset:v1", "4102444800") far = Token.Error Token.Expired)
      val huge = Token.signExpiring {key=sk, context="session", expires=IntInf.pow (2, 70)} "x"
      val () = checkBool "expiry of 2^70: valid at 2^70 - 1"
                 (true, Token.verifyAt {keys=[sk], context="session", now=IntInf.pow (2, 70) - 1} huge
                        = Token.Ok "x")
      val () = checkBool "expiry of 2^70: expired at 2^70"
                 (true, Token.verifyAt {keys=[sk], context="session", now=IntInf.pow (2, 70)} huge
                        = Token.Error Token.Expired)
      val neg = Token.signExpiring {key=sk, context="", expires=ii "~5"} ""
      val () = checkBool "negative expiry: valid at -6" (true, va ([sk], "", "~6") neg = Token.Ok "")
      val () = checkBool "negative expiry: expired at -5"
                 (true, va ([sk], "", "~5") neg = Token.Error Token.Expired)
      val zero = Token.signExpiring {key=sk, context="c", expires=ii "0"} "p"
      val () = checkBool "zero expiry is written as 0" (true, List.nth (parts zero, 1) = "0")
      val () = checkBool "zero expiry: valid at -1" (true, va ([sk], "c", "~1") zero = Token.Ok "p")
      val () = checkBool "zero expiry: expired at 0"
                 (true, va ([sk], "c", "0") zero = Token.Error Token.Expired)
      val () = checkBool "another context is a bad signature"
                 (true, va ([sk], "csrf", "0") etok = Token.Error Token.BadSignature)
      val () = checkBool "another key is a bad signature"
                 (true, va (["other"], "session", "0") etok = Token.Error Token.BadSignature)
      val () = checkBool "no keys is a bad signature"
                 (true, va ([], "session", "0") etok = Token.Error Token.BadSignature)
      val () = checkBool "key rotation: old key listed second"
                 (true, va (["new-secret", sk], "session", "0") etok = okE)
      val () = checkBool "key rotation still reports expiry"
                 (true, va (["new-secret", sk], "session", "1700000000") etok
                        = Token.Error Token.Expired)
      val () = checkBool "bad signature is reported before expiry"
                 (true, va (["other"], "session", "1800000000") etok = Token.Error Token.BadSignature)
      (* Moving the expiry: the same payload and MAC under a later time. *)
      val () = checkBool "a changed expiry is a bad signature"
                 (true, va ([sk], "session", "0")
                          (String.concatWith "." [hd (parts etok), "1800000000", List.last (parts etok)])
                        = Token.Error Token.BadSignature)
      val () = checkBool "a changed payload is a bad signature"
                 (true, va ([sk], "session", "0")
                          (String.concatWith "." [Base64.encodeUrl "uid=43;role=admin", "1700000000",
                                                  List.last (parts etok)])
                        = Token.Error Token.BadSignature)
      val () = checkBool "every one-bit change of the MAC is a bad signature"
                 (true, List.all (fn bit => va ([sk], "session", "0") (withMac (etok, flipBit (macOf etok, bit)))
                                            = Token.Error Token.BadSignature)
                          (List.tabulate (256, fn i => i)))
      (* An expiry spelled any other way is refused even when the MAC was
         computed over that spelling with the right key. *)
      fun spelled e =
        String.concatWith "."
          [Base64.encodeUrl "p", e,
           Base64.encodeUrl (Hmac.hmacSha256 kE ("7:session" ^ e ^ ":p"))]
      fun malformedE t = va ([sk], "session", "0") t = Token.Error Token.Malformed
      val () = checkBool "the canonical spelling verifies"
                 (true, va ([sk], "session", "0") (spelled "17") = Token.Ok "p"
                        andalso spelled "17" = Token.signExpiring {key=sk, context="session", expires=ii "17"} "p")
      val () = checkBool "the canonical negative spelling verifies"
                 (true, va ([sk], "session", "~18") (spelled "-17") = Token.Ok "p")
      val () = checkBool "leading zero is malformed" (true, malformedE (spelled "017"))
      val () = checkBool "double zero is malformed" (true, malformedE (spelled "00"))
      val () = checkBool "plus sign is malformed" (true, malformedE (spelled "+17"))
      val () = checkBool "minus zero is malformed" (true, malformedE (spelled "-0"))
      val () = checkBool "negative with leading zero is malformed" (true, malformedE (spelled "-017"))
      val () = checkBool "SML tilde is malformed" (true, malformedE (spelled "~17"))
      val () = checkBool "empty expiry is malformed" (true, malformedE (spelled ""))
      val () = checkBool "lone minus is malformed" (true, malformedE (spelled "-"))
      val () = checkBool "double minus is malformed" (true, malformedE (spelled "--17"))
      val () = checkBool "embedded space is malformed" (true, malformedE (spelled "1 7"))
      val () = checkBool "trailing space is malformed" (true, malformedE (spelled "17 "))
      val () = checkBool "hex is malformed" (true, malformedE (spelled "0x11"))
      val () = checkBool "exponent is malformed" (true, malformedE (spelled "1e3"))
      val () = checkBool "empty string is malformed" (true, malformedE "")
      val () = checkBool "two dots (all fields empty) are malformed"
                 (true, malformedE "..")
      val () = checkBool "two fields are malformed" (true, malformedE wtok)
      val () = checkBool "four fields are malformed" (true, malformedE (etok ^ ".AAAA"))
      val () = checkBool "trailing padding is malformed" (true, malformedE (etok ^ "="))
      val () = checkBool "changed spare bits in the signature are malformed"
                 (true, malformedE (String.substring (etok, 0, String.size etok - 1) ^ "p"))
      val () = checkBool "an expiring token is not a context token"
                 (true, vw ([sk], "session") etok = Token.Error Token.Malformed)
      val () = checkBool "an expiring token is not a plain token" (true, Token.verify sk etok = NONE)
      val () = checkBool "an expiring context of all 256 byte values round-trips"
                 (true, Token.verifyAt {keys=[sk], context=allBytes, now=ii "0"}
                          (Token.signExpiring {key=sk, context=allBytes, expires=ii "1"} allBytes)
                        = Token.Ok allBytes)
      val () = checkBool "a digit cannot move between context and expiry"
                 (false, List.last (parts (Token.signExpiring {key=sk, context="a1", expires=ii "7"} "p"))
                         = List.last (parts (Token.signExpiring {key=sk, context="a", expires=ii "17"} "p")))

      (* ---- No token of one kind is accepted as another ---- *)

      val () = section "token kinds are separate under one key"
      val ep = "uid=42;role=admin"
      val wmac = List.last (parts wtok)      (* signWith, context "session", payload ep *)
      val emac = List.last (parts etok)      (* signExpiring, same, expiry 1700000000 *)
      fun plainMac bytes = List.last (parts (Token.sign sk bytes))
      (* Every byte string a context token's MAC could be said to cover. *)
      val wframes = ["7:session" ^ ep, "session\000" ^ ep, "session" ^ ep, ep]
      val eframes = ["7:session1700000000:" ^ ep, "session\0011700000000\000" ^ ep,
                     "session\0001700000000\000" ^ ep, "1700000000:" ^ ep, ep]

      (* context token -> plain token *)
      val () = checkBool "signWith token as it stands is not a plain token"
                 (true, Token.verify sk wtok = NONE)
      val () = checkBool "signWith MAC with the covered bytes as payload is not a plain token"
                 (true, List.all (fn f => Token.verify sk (Base64.encodeUrl f ^ "." ^ wmac) = NONE) wframes)
      val () = checkBool "signWith MAC is not the plain MAC of any framing"
                 (true, List.all (fn f => plainMac f <> wmac) wframes)
      (* expiring token -> plain token *)
      val () = checkBool "signExpiring token as it stands is not a plain token"
                 (true, Token.verify sk etok = NONE)
      val () = checkBool "signExpiring MAC with the covered bytes as payload is not a plain token"
                 (true, List.all (fn f => Token.verify sk (Base64.encodeUrl f ^ "." ^ emac) = NONE) eframes)
      val () = checkBool "signExpiring MAC is not the plain MAC of any framing"
                 (true, List.all (fn f => plainMac f <> emac) eframes)
      (* plain token -> context token: `sign` applied to bytes chosen to look
         like a framed input does not give a MAC the context functions take. *)
      val () = checkBool "a plain token as it stands is not a context token"
                 (true, vw ([sk], "") (Token.sign sk ep) = Token.Error Token.BadSignature
                        andalso vw ([sk], "session") (Token.sign sk ep) = Token.Error Token.BadSignature)
      val () = checkBool "a plain MAC over a framed input is not a signWith MAC"
                 (true, List.all (fn f => vw ([sk], "session") (Base64.encodeUrl ep ^ "." ^ plainMac f)
                                          = Token.Error Token.BadSignature) wframes)
      (* plain token -> expiring token, with an expiry of the attacker's choice *)
      val () = checkBool "a plain MAC over a framed input is not a signExpiring MAC"
                 (true, List.all (fn f => va ([sk], "session", "0")
                                            (String.concatWith "." [Base64.encodeUrl ep, "1700000000", plainMac f])
                                          = Token.Error Token.BadSignature) eframes)
      val () = checkBool "a plain MAC cannot set an expiry"
                 (true, List.all (fn f => va ([sk], "csrf", "5")
                                            (String.concatWith "." [Base64.encodeUrl "uid=7", "99999999999", plainMac f])
                                          = Token.Error Token.BadSignature)
                          ["4:csrf99999999999:uid=7", "csrf\00199999999999\000uid=7"])
      val () = checkBool "a plain token with an expiry field added is a bad signature"
                 (true, va ([sk], "", "0")
                          (String.concatWith "." [Base64.encodeUrl ep, "1700000000", plainMac ep])
                        = Token.Error Token.BadSignature)
      (* Signing a subkey label with `sign` does not hand out the subkey:
         `sign` gives HMAC-SHA256 of the label, the subkey is HMAC-SHA512. *)
      val leakedW = macOf (Token.sign sk "sml-crypto Token.signWith v1")
      val leakedE = macOf (Token.sign sk "sml-crypto Token.signExpiring v1")
      val () = checkBool "sign over a label is not a subkey"
                 (true, leakedW <> kW andalso leakedE <> kE
                        andalso leakedW <> String.substring (kW, 0, 32)
                        andalso leakedE <> String.substring (kE, 0, 32))
      val () = checkBool "a MAC keyed with sign-of-the-label is not a signWith MAC"
                 (true, vw ([sk], "session")
                          (Base64.encodeUrl ep ^ "."
                           ^ Base64.encodeUrl (Hmac.hmacSha256 leakedW ("7:session" ^ ep)))
                        = Token.Error Token.BadSignature)
      val () = checkBool "a MAC keyed with sign-of-the-label is not a signExpiring MAC"
                 (true, va ([sk], "session", "0")
                          (String.concatWith "."
                             [Base64.encodeUrl ep, "1700000000",
                              Base64.encodeUrl (Hmac.hmacSha256 leakedE ("7:session1700000000:" ^ ep))])
                        = Token.Error Token.BadSignature)
      (* context token <-> expiring token. The signWith payload
         "1700000000:evil" under context "session" frames to exactly the
         bytes of the expiring token (1700000000, "evil"); only the subkeys
         keep them apart. *)
      val crafted = Token.signWith {key=sk, context="session"} "1700000000:evil"
      val () = checkBool "a signWith MAC does not make an expiring token"
                 (true, va ([sk], "session", "0")
                          (String.concatWith "." [Base64.encodeUrl "evil", "1700000000",
                                                  List.last (parts crafted)])
                        = Token.Error Token.BadSignature)
      val () = checkBool "a signExpiring MAC does not make a context token"
                 (true, vw ([sk], "session") (Base64.encodeUrl ("1700000000:" ^ ep) ^ "." ^ emac)
                        = Token.Error Token.BadSignature)
      val () = checkBool "a signWith token is malformed for verifyAt"
                 (true, va ([sk], "session", "0") wtok = Token.Error Token.Malformed)
      val () = checkBool "a signExpiring token is malformed for verifyWith"
                 (true, vw ([sk], "session") etok = Token.Error Token.Malformed)
      (* The caller's key is not accepted in place of a subkey, nor one
         kind's subkey in place of the other's. *)
      val () = checkBool "a MAC under the caller's key itself is not a signWith MAC"
                 (true, vw ([sk], "session")
                          (Base64.encodeUrl ep ^ "." ^ Base64.encodeUrl (Hmac.hmacSha256 sk ("7:session" ^ ep)))
                        = Token.Error Token.BadSignature)
      val () = checkBool "a MAC under the caller's key itself is not a signExpiring MAC"
                 (true, va ([sk], "session", "0")
                          (String.concatWith "."
                             [Base64.encodeUrl ep, "1700000000",
                              Base64.encodeUrl (Hmac.hmacSha256 sk ("7:session1700000000:" ^ ep))])
                        = Token.Error Token.BadSignature)
      val () = checkBool "a MAC under the other kind's subkey is refused"
                 (true, vw ([sk], "session")
                          (Base64.encodeUrl ep ^ "." ^ Base64.encodeUrl (Hmac.hmacSha256 kE ("7:session" ^ ep)))
                        = Token.Error Token.BadSignature
                        andalso
                        va ([sk], "session", "0")
                          (String.concatWith "."
                             [Base64.encodeUrl ep, "1700000000",
                              Base64.encodeUrl (Hmac.hmacSha256 kW ("7:session1700000000:" ^ ep))])
                        = Token.Error Token.BadSignature)

      (* ---- Properties over generated inputs ---- *)

      val () = section "properties (fixed LCG)"
      val pkey = randBytes 32
      val payloads = allBytes :: List.map randBytes (upTo 70)
      val () = checkBool "verify (sign p) = SOME p, lengths 0-70 and all 256 bytes"
                 (true, List.all (fn p => Token.verify pkey (Token.sign pkey p) = SOME p) payloads)
      val () = checkBool "verifyWith (signWith p) = Ok p, lengths 0-70 and all 256 bytes"
                 (true, List.all (fn p => Token.verifyWith {keys=[pkey], context="ctx"}
                                            (Token.signWith {key=pkey, context="ctx"} p) = Token.Ok p)
                          payloads)
      val () = checkBool "verifyAt (signExpiring p) = Ok p, lengths 0-70 and all 256 bytes"
                 (true, List.all (fn p => Token.verifyAt {keys=[pkey], context="ctx", now=ii "99"}
                                            (Token.signExpiring {key=pkey, context="ctx", expires=ii "100"} p)
                                          = Token.Ok p)
                          payloads)
      val () = checkBool "tokens use only A-Z a-z 0-9 - _ and dots"
                 (true, List.all (fn p =>
                    CharVector.all (fn c => Char.isAlphaNum c orelse c = #"-" orelse c = #"_" orelse c = #".")
                      (Token.signExpiring {key=pkey, context="ctx", expires=ii "100"} p)) payloads)

      (* Flip each bit of a 24-byte payload in turn, keeping the MAC. *)
      val pp = randBytes 24
      fun withPayload (t, p) = String.concatWith "." (Base64.encodeUrl p :: tl (parts t))
      val bits192 = List.tabulate (192, fn i => i)
      val () = checkBool "sign: every one-bit change of the payload is rejected"
                 (true, let val t = Token.sign pkey pp
                        in List.all (fn bit => Token.verify pkey (withPayload (t, flipBit (pp, bit))) = NONE)
                             bits192 end)
      val () = checkBool "signWith: every one-bit change of the payload is a bad signature"
                 (true, let val t = Token.signWith {key=pkey, context="ctx"} pp
                        in List.all (fn bit => Token.verifyWith {keys=[pkey], context="ctx"}
                                                 (withPayload (t, flipBit (pp, bit)))
                                               = Token.Error Token.BadSignature)
                             bits192 end)
      val () = checkBool "signExpiring: every one-bit change of the payload is a bad signature"
                 (true, let val t = Token.signExpiring {key=pkey, context="ctx", expires=ii "100"} pp
                        in List.all (fn bit => Token.verifyAt {keys=[pkey], context="ctx", now=ii "0"}
                                                 (withPayload (t, flipBit (pp, bit)))
                                               = Token.Error Token.BadSignature)
                             bits192 end)

      (* Other spellings of a valid token: padding added at either end of
         either field, the standard alphabet, and (when a field's length
         leaves spare bits in its last character) those bits changed. Each
         decodes to the same bytes under the lenient Base64.decode. *)
      val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
      fun indexOf c =
        let fun go i = if String.sub (alphabet, i) = c then i else go (i + 1) in go 0 end
      fun respellField f =
        let
          val n = String.size f
          val padded = if n mod 4 = 0 then [] else [f ^ rep (4 - n mod 4) #"="]
          val std = String.map (fn #"-" => #"+" | #"_" => #"/" | c => c) f
          val spare =
            if n mod 4 = 0 orelse n = 0 then []
            else [String.substring (f, 0, n - 1)
                  ^ String.str (String.sub (alphabet, indexOf (String.sub (f, n - 1)) + 1))]
        in
          List.filter (fn g => g <> f) ([f ^ "=", "=" ^ f, std] @ padded @ spare)
        end
      fun respellings t =
        case parts t of
            [a, b] => List.map (fn a' => a' ^ "." ^ b) (respellField a)
                      @ List.map (fn b' => a ^ "." ^ b') (respellField b)
          | [a, e, b] => List.map (fn a' => String.concatWith "." [a', e, b]) (respellField a)
                         @ List.map (fn b' => String.concatWith "." [a, e, b']) (respellField b)
          | _ => []
      val short = List.map randBytes (upTo 12)
      val counted = List.foldl (fn (p, n) => n + length (respellings (Token.sign pkey p))) 0 short
      val () = checkBool "respellings were generated" (true, counted > 60)
      val () = checkBool "the lenient decoder does accept a respelling"
                 (true, let val t = Token.sign pkey "ab"
                        in List.exists (fn t' =>
                             case parts t' of
                                 [a, _] => Base64.decode a = SOME "ab" andalso a <> hd (parts t)
                               | _ => false) (respellings t) end)
      val () = checkBool "sign: every respelling is rejected"
                 (true, List.all (fn p => List.all (fn t => Token.verify pkey t = NONE)
                                            (respellings (Token.sign pkey p))) short)
      val () = checkBool "signWith: every respelling is malformed"
                 (true, List.all (fn p => List.all
                    (fn t => Token.verifyWith {keys=[pkey], context="ctx"} t = Token.Error Token.Malformed)
                    (respellings (Token.signWith {key=pkey, context="ctx"} p))) short)
      val () = checkBool "signExpiring: every respelling is malformed"
                 (true, List.all (fn p => List.all
                    (fn t => Token.verifyAt {keys=[pkey], context="ctx", now=ii "0"} t
                             = Token.Error Token.Malformed)
                    (respellings (Token.signExpiring {key=pkey, context="ctx", expires=ii "100"} p))) short)

      (* Distinct contexts give distinct tokens for one payload. *)
      val ctxs = ["", "a", "b", "ab", "session", "csrf", "reset:v1", "reset:v2"]
      fun distinct [] = true
        | distinct (x :: xs) = not (List.exists (fn y => y = x) xs) andalso distinct xs
      val () = checkBool "distinct contexts give distinct tokens"
                 (true, distinct (List.map (fn c => Token.signWith {key=pkey, context=c} pp) ctxs))
      val () = checkBool "a token verifies only under its own context"
                 (true, List.all (fn c =>
                    let val t = Token.signWith {key=pkey, context=c} pp
                    in List.all (fn c' => (Token.verifyWith {keys=[pkey], context=c'} t = Token.Ok pp) = (c = c'))
                         ctxs end) ctxs)

      (* PBKDF2: a shorter key is a prefix of a longer one. *)
      fun prefixLaw (f, lens) =
        let
          val pw = randBytes 9 and salt = randBytes 16
          val longest = f {password=pw, salt=salt, iters=3, dkLen=List.last lens}
        in
          List.all (fn n => f {password=pw, salt=salt, iters=3, dkLen=n}
                            = String.substring (longest, 0, n)) lens
        end
      val () = checkBool "PBKDF2-SHA256 prefix law across the 32 and 64 byte boundaries"
                 (true, prefixLaw (Pbkdf2.pbkdf2Sha256, [0, 1, 31, 32, 33, 63, 64, 65, 100]))
      val () = checkBool "PBKDF2-SHA512 prefix law across the 64 and 128 byte boundaries"
                 (true, prefixLaw (Pbkdf2.pbkdf2Sha512, [0, 1, 63, 64, 65, 127, 128, 129]))

      (* PBKDF2 as RFC 8018 section 5.2 states it, on the textbook HMAC. *)
      fun xorStrings (a, b) =
        String.implode (ListPair.map (fn (x, y) => Char.chr (Word8.toInt
          (Word8.xorb (Word8.fromInt (Char.ord x), Word8.fromInt (Char.ord y)))))
          (String.explode a, String.explode b))
      fun textbookPbkdf2 (h, b, hLen) {password, salt, iters, dkLen} =
        let
          val prf = textbook (h, b) password
          fun be i = String.implode (List.map Char.chr [0, 0, i div 256, i mod 256])
          fun f i =
            let fun go (1, u, t) = t
                  | go (j, u, t) = let val u' = prf u in go (j - 1, u', xorStrings (t, u')) end
                val u1 = prf (salt ^ be i)
            in go (iters, u1, u1) end
          val n = (dkLen + hLen - 1) div hLen
        in
          String.substring (String.concat (List.tabulate (n, fn i => f (i + 1))), 0, dkLen)
        end
      fun pbkdf2Agrees (f, spec) =
        List.all (fn (iters, dkLen) =>
                    let val args = {password=randBytes (iters * 13), salt=randBytes dkLen,
                                    iters=iters, dkLen=dkLen}
                    in f args = textbookPbkdf2 spec args end)
          [(1, 0), (1, 1), (1, 32), (2, 33), (3, 64), (5, 65), (7, 130), (10, 200)]
      val () = checkBool "PBKDF2-SHA256 agrees with a textbook PBKDF2"
                 (true, pbkdf2Agrees (Pbkdf2.pbkdf2Sha256, (Sha256.digest, 64, 32)))
      val () = checkBool "PBKDF2-SHA512 agrees with a textbook PBKDF2"
                 (true, pbkdf2Agrees (Pbkdf2.pbkdf2Sha512, (Sha512.digest, 128, 64)))
    in
      ()
    end
end
