(* Tests for sml-crypto. HMAC-SHA256 vectors are RFC 4231. *)

structure CryptoTests =
struct
  open Harness

  fun rep n c = String.implode (List.tabulate (n, fn _ => c))

  fun run () =
    let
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
    in
      ()
    end
end
