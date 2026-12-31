(* demo.sml - exercise HMAC, PBKDF2, and signed tokens on fixed inputs (RFC 2202
   and RFC 4231 HMAC vectors, a reference PBKDF2 vector), printing hex MACs and
   round-tripped tokens.
   Deterministic: same output on every run and compiler (no RNG, no clock). *)

fun hex s =
  let val d = "0123456789abcdef"
  in String.concat (List.map
       (fn c => let val b = Char.ord c
                in String.implode [String.sub (d, b div 16), String.sub (d, b mod 16)] end)
       (String.explode s))
  end

fun rep n c = String.implode (List.tabulate (n, fn _ => c))

(* HMAC: RFC 2202 case 2 for SHA-1, RFC 4231 cases 2 and 1 for SHA-256 *)
val () = print "HMAC (RFC 2202 / RFC 4231 vectors):\n"
val () = print ("  HMAC-SHA1  (Jefe) = " ^ Hmac.hmacSha1Hex "Jefe" "what do ya want for nothing?" ^ "\n")
val () = print ("  HMAC-SHA256(Jefe) = " ^ Hmac.hmacSha256Hex "Jefe" "what do ya want for nothing?" ^ "\n")
val () = print ("  HMAC-SHA256(0x0b*20, \"Hi There\") = "
                ^ Hmac.hmacSha256Hex (rep 20 (Char.chr 0x0b)) "Hi There" ^ "\n")

(* Truncation and tag checking (RFC 4231 case 5: leftmost 128 bits) *)
val k5 = rep 20 (Char.chr 0x0c)
val () = print ("  HMAC-SHA256-128(0x0c*20, \"Test With Truncation\") = "
                ^ hex (HmacSha256.truncated 16 k5 "Test With Truncation") ^ "\n")
val () = print ("  verifySha256 (right tag, wrong tag) = "
                ^ Bool.toString (Hmac.verifySha256
                    {key="Jefe", message="what do ya want for nothing?",
                     tag=Hmac.hmacSha256 "Jefe" "what do ya want for nothing?"})
                ^ ", "
                ^ Bool.toString (Hmac.verifySha256
                    {key="Jefe", message="what do ya want for nothing?",
                     tag=Hmac.hmacSha256 "Jefe" "what do ya want for nothing!"})
                ^ "\n")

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

(* Context-bound token: the same key and payload, signed for one purpose,
   does not verify for another. Old keys keep verifying during rotation. *)
fun show (Token.Ok p) = p
  | show (Token.Error e) = "<" ^ Token.errorToString e ^ ">"
val wtok = Token.signWith {key=key, context="session"} "uid=42;role=admin"
val () = print "\nContext-bound token (Token.signWith / Token.verifyWith):\n"
val () = print ("  token  = " ^ wtok ^ "\n")
val () = print ("  verify as session = "
                ^ show (Token.verifyWith {keys=[key], context="session"} wtok) ^ "\n")
val () = print ("  verify as csrf    = "
                ^ show (Token.verifyWith {keys=[key], context="csrf"} wtok) ^ "\n")
val () = print ("  verify after key rotation = "
                ^ show (Token.verifyWith {keys=["new-secret", key], context="session"} wtok) ^ "\n")

(* Expiring token: the clock is an argument (Unix seconds). *)
val expires = valOf (IntInf.fromString "1700000000")
val etok = Token.signExpiring {key=key, context="session", expires=expires} "uid=42;role=admin"
val () = print "\nExpiring token (Token.signExpiring / Token.verifyAt):\n"
val () = print ("  token  = " ^ etok ^ "\n")
val () = print ("  verify at 1699999999 = "
                ^ show (Token.verifyAt {keys=[key], context="session", now=expires - 1} etok) ^ "\n")
val () = print ("  verify at 1700000000 = "
                ^ show (Token.verifyAt {keys=[key], context="session", now=expires} etok) ^ "\n")
