(* demo.sml - deterministic, sans-IO worked example for sml-tls: the RFC 8446
   wire codec (records, alerts, handshake messages) and the RFC 8448
   key-schedule vectors (Appendix A), reusing the same fixed byte constants
   as test/test.sml. This does NOT open a socket or run an actual
   client<->server exchange -- it only drives the pure encode/decode/
   key-schedule surface, plus a single sans-IO client state transition, by
   hand. Every input is a literal byte vector, so output is byte-identical
   under MLton and Poly/ML. *)

(* ---- Hex helpers (RFC 8448 publishes vectors as hex) ---- *)
fun nib c =
  if c >= #"0" andalso c <= #"9" then Char.ord c - Char.ord #"0"
  else if c >= #"a" andalso c <= #"f" then Char.ord c - Char.ord #"a" + 10
  else ~1

fun fromHex s =
  let
    fun isSpace c = c = #" " orelse c = #"\n"
    val cleaned = String.implode (List.filter (not o isSpace) (String.explode s))
    val n = String.size cleaned
    fun loop (i, acc) =
      if i >= n then String.implode (List.rev acc)
      else loop (i + 2,
                 Char.chr (nib (String.sub (cleaned, i)) * 16
                           + nib (String.sub (cleaned, i + 1))) :: acc)
  in loop (0, []) end

fun toHex s =
  let
    fun d n = if n < 10 then Char.chr (Char.ord #"0" + n) else Char.chr (Char.ord #"a" + n - 10)
    fun one c = let val v = Char.ord c in String.implode [d (v div 16), d (v mod 16)] end
  in String.concat (List.map one (String.explode s)) end

fun bytes ns = String.implode (List.map Char.chr ns)

val () = print "=== sml-tls demo ===\n\n"

(* ---- RFC 8448 Appendix A: 1-RTT key schedule from a fixed ECDHE secret --- *)
val () = print "-- key schedule (RFC 8448 Appendix A vectors) --\n"
val dhe = fromHex
  "8b d4 05 4f b5 5b 9d 63 fd fb ac f9 f0 4b 9f 0d\
  \35 e6 d6 6f 5e 79 39 76 f3 b5 d8 c7 70 41 33 0a"
val sched = TlsKeySchedule.schedule
  {dhe = dhe, handshakeTranscript = "", applicationTranscript = ""}
val () = print ("  earlySecret     = " ^ toHex (#earlySecret sched) ^ "\n")
val () = print ("  handshakeSecret = " ^ toHex (#handshakeSecret sched) ^ "\n")
val () = print ("  masterSecret    = " ^ toHex (#masterSecret sched) ^ "\n")

(* ---- Handshake message codec: ClientHello encode/decode round-trip ---- *)
val () = print "\n-- ClientHello encode/decode round-trip --\n"
val clientRandom = String.implode (List.tabulate (32, fn i => Char.chr ((i * 7) mod 256)))
val ch = {
  legacyVersion = 0wx0303,
  random = clientRandom,
  legacySessionId = "",
  cipherSuites = [TlsHandshake.suiteTlsAes128GcmSha256,
                  TlsHandshake.suiteTlsChaCha20Poly1305],
  legacyCompression = [0w0],
  extensions = [{extType = TlsHandshake.extSupportedVersions, data = bytes [2, 3, 4]}]
} : TlsHandshake.clientHello
val chBody = TlsHandshake.encodeClientHello ch
val chMsg = TlsHandshake.encodeMessage {msgType = TlsHandshake.ClientHello, body = chBody}
val () = print ("  encoded ClientHello message = " ^ Int.toString (String.size chMsg) ^ " bytes\n")
val () =
  case TlsHandshake.decodeMessage chMsg of
      NONE => print "  decodeMessage FAILED\n"
    | SOME (m, _) =>
        (print ("  msgType roundtrips     = "
                ^ Bool.toString (#msgType m = TlsHandshake.ClientHello) ^ "\n");
         case TlsHandshake.decodeClientHello (#body m) of
             NONE => print "  decodeClientHello FAILED\n"
           | SOME ch' =>
               print ("  cipherSuites roundtrip  = "
                      ^ Bool.toString (#cipherSuites ch' = #cipherSuites ch) ^ "\n"))

(* ---- Record layer: wrap the ClientHello in a plaintext record ---- *)
val () = print "\n-- TLSPlaintext record encode/decode --\n"
val plain = {contentType = TlsRecord.Handshake, fragment = chMsg} : TlsRecord.tlsPlaintext
val wire = TlsRecord.encodePlaintext plain
val () = print ("  wire record = " ^ Int.toString (String.size wire)
                ^ " bytes (5-byte header + fragment)\n")
val () =
  case TlsRecord.decodePlaintext wire of
      NONE => print "  decodePlaintext FAILED\n"
    | SOME (p, trailing) =>
        print ("  contentType roundtrips  = "
               ^ Bool.toString (#contentType p = TlsRecord.Handshake)
               ^ ", trailing bytes = " ^ Int.toString (String.size trailing) ^ "\n")

(* ---- Alert codec ---- *)
val () = print "\n-- Alert encode/decode round-trip --\n"
val alert = {level = TlsAlert.Warning, description = TlsAlert.CloseNotify} : TlsAlert.alert
val alertBytes = TlsAlert.encode alert
val () = print ("  close_notify wire bytes = " ^ toHex alertBytes ^ "\n")
val () =
  case TlsAlert.decode alertBytes of
      NONE => print "  decode FAILED\n"
    | SOME a =>
        print ("  roundtrips = "
               ^ Bool.toString (#description a = TlsAlert.CloseNotify) ^ "\n")

(* ---- One sans-IO client state transition: Idle -> ClientHelloSent ----
   No socket, no server on the other end -- just the pure function that
   builds and encodes a ClientHello from a config. *)
val () = print "\n-- TlsClient.startHandshake: one sans-IO state transition --\n"
val clientPriv = String.implode (List.tabulate (32, fn i => Char.chr ((i + 1) mod 256)))
val clientCfg = {
  x25519PrivateKey = clientPriv, p256PrivateKey = NONE,
  clientRandom = clientRandom, legacySessionId = "",
  cipherSuites = [TlsHandshake.suiteTlsAes128GcmSha256],
  extensions = [], serverName = "example.com",
  trustStore = [], now = 0, sigAlgs = []
} : TlsClient.clientConfig
val (clientState, outBytes) = TlsClient.startHandshake clientCfg
val () = print ("  bytes to send (ClientHello record) = " ^ Int.toString (String.size outBytes) ^ "\n")
val () = print ("  isConnected                        = "
                ^ Bool.toString (TlsClient.isConnected clientState) ^ "\n")
val () = print ("  negotiatedCipherSuite               = "
                ^ (case TlsClient.negotiatedCipherSuite clientState of
                       SOME _ => "SOME" | NONE => "NONE (not negotiated until ServerHello)")
                ^ "\n")
