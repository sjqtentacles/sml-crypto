(* demo.sml - exercise HMAC, PBKDF2, and signed tokens on fixed inputs (RFC 4231
   / reference PBKDF2 vectors), printing hex MACs and a round-tripped token.
   Deterministic: same output on every run and compiler (no RNG, no clock). *)

fun hex s =
  let val d = "0123456789abcdef"
  in String.concat (List.map
       (fn c => let val b = Char.ord c
                in String.implode [String.sub (d, b div 16), String.sub (d, b mod 16)] end)
       (String.explode s))
  end

fun rep n c = String.implode (List.tabulate (n, fn _ => c))

(* HMAC, RFC 4231 vectors *)
val () = print "HMAC (RFC 4231 vectors):\n"
val () = print ("  HMAC-SHA1  (Jefe) = " ^ Hmac.hmacSha1Hex "Jefe" "what do ya want for nothing?" ^ "\n")
val () = print ("  HMAC-SHA256(Jefe) = " ^ Hmac.hmacSha256Hex "Jefe" "what do ya want for nothing?" ^ "\n")
val () = print ("  HMAC-SHA256(0x0b*20, \"Hi There\") = "
                ^ Hmac.hmacSha256Hex (rep 20 (Char.chr 0x0b)) "Hi There" ^ "\n")

(* PBKDF2-HMAC-SHA256 reference vector: P="password", S="salt", c=4096, dkLen=32 *)
val dk = Pbkdf2.pbkdf2Sha256 {password="password", salt="salt", iters=4096, dkLen=32}
val () = print "\nPBKDF2-HMAC-SHA256 (P=\"password\", S=\"salt\", c=4096, dkLen=32):\n"
val () = print ("  derived key = " ^ hex dk ^ "\n")

(* Signed token round-trip *)
val key = "server-secret"
val tok = Token.sign key "uid=42;role=admin"
val () = print "\nSigned token (Token.sign / Token.verify):\n"
val () = print ("  token  = " ^ tok ^ "\n")
val () = print ("  verify = "
                ^ (case Token.verify key tok of SOME p => p | NONE => "<invalid>") ^ "\n")
val () = print ("  wrong key verify = "
                ^ (case Token.verify "other" tok of SOME p => p | NONE => "rejected") ^ "\n")
