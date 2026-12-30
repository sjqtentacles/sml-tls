(* harden.sml

   J2 robustness / hardening regression tests. Each case captures a
   malformed-input or illegal-field scenario that must produce the CORRECT
   fatal alert and NEVER crash (no exception may escape `step`). These were
   written test-first (red) and then driven green by hardening the pure
   library. They complement the fuzz/OpenSSL-differential harnesses in
   sml-tls-tool, which surface inputs that get distilled into cases here. *)

structure HardenTests =
struct
  open Harness

  fun bytes [] = ""
    | bytes (n :: ns) = String.str (Char.chr n) ^ bytes ns

  val clientRandom = String.implode (List.tabulate (32, fn i => Char.chr ((i + 1) mod 256)))
  val serverRandom = String.implode (List.tabulate (32, fn i => Char.chr ((i * 5 + 9) mod 256)))
  val clientX25519 = String.implode (List.tabulate (32, fn i => Char.chr ((i + 17) mod 256)))

  fun clientCfg () = {
    x25519PrivateKey = clientX25519, p256PrivateKey = NONE,
    clientRandom = clientRandom, legacySessionId = "",
    cipherSuites = [TlsHandshake.suiteTlsAes128GcmSha256],
    extensions = [], serverName = "example.com",
    trustStore = [], now = 0, sigAlgs = [TlsHandshake.sigRsaPssRsaSha256]
  } : TlsClient.clientConfig

  fun alertIs (errOpt, desc) =
    errOpt = SOME (TlsAlert.alertDescriptionToByte desc)

  (* A 32-byte placeholder peer public key. *)
  val peerPub32 = String.implode (List.tabulate (32, fn i => Char.chr ((i * 3) mod 256)))

  (* Build a ServerHello plaintext record from explicit fields. *)
  fun shRecord {legacyVersion, legacyCompression, keyShareKey} =
    let
      val keyShareData = TlsExtensions.encodeKeyShareSH
        {group = TlsHandshake.groupX25519, keyExchange = keyShareKey}
      val exts = [
        {extType = TlsHandshake.extSupportedVersions,
         data = TlsHandshake.word16ToBytes 0wx0304},
        {extType = TlsHandshake.extKeyShare, data = keyShareData}
      ]
      val sh = {
        legacyVersion = legacyVersion, random = serverRandom,
        legacySessionId = "", cipherSuite = TlsHandshake.suiteTlsAes128GcmSha256,
        legacyCompression = legacyCompression, extensions = exts
      } : TlsHandshake.serverHello
    in
      TlsRecord.encodePlaintext
        {contentType = TlsRecord.Handshake,
         fragment = TlsHandshake.encodeMessage
           {msgType = TlsHandshake.ServerHello,
            body = TlsHandshake.encodeServerHello sh}}
    end

  (* RFC 8446 §6 alert descriptions and their on-the-wire byte values. *)
  val alertCodes = [
    (TlsAlert.CloseNotify, 0), (TlsAlert.UnexpectedMessage, 10),
    (TlsAlert.BadRecordMac, 20), (TlsAlert.RecordOverflow, 22),
    (TlsAlert.HandshakeFailure, 40), (TlsAlert.BadCertificate, 42),
    (TlsAlert.UnsupportedCertificate, 43), (TlsAlert.CertificateRevoked, 44),
    (TlsAlert.CertificateExpired, 45), (TlsAlert.CertificateUnknown, 46),
    (TlsAlert.IllegalParameter, 47), (TlsAlert.UnknownCa, 48),
    (TlsAlert.AccessDenied, 49), (TlsAlert.DecodeError, 50),
    (TlsAlert.DecryptError, 51), (TlsAlert.ProtocolVersion, 70),
    (TlsAlert.InsufficientSecurity, 71), (TlsAlert.InternalError, 80),
    (TlsAlert.UserCancelled, 90), (TlsAlert.MissingExtension, 109),
    (TlsAlert.UnsupportedExtension, 110), (TlsAlert.UnrecognizedName, 112),
    (TlsAlert.BadCertificateStatus, 113), (TlsAlert.UnknownPskIdentity, 115),
    (TlsAlert.CertificateRequired, 116), (TlsAlert.NoApplicationProtocol, 120)
  ]

  (* ---- helpers for the state-machine regression tests ---- *)

  fun readBin path =
    let
      val ins = BinIO.openIn path
      val v = BinIO.inputAll ins
      val () = BinIO.closeIn ins
    in
      Byte.bytesToString v
    end
  fun fixture name = readBin ("test/fixtures/certs/" ^ name)
  (* cv-leaf is self-signed; pss-leaf (www.example.com) is signed by it and
     has the same key. *)
  val keyDer = fixture "cv-key.pkcs8.der"
  val caDer = fixture "cv-leaf.der"
  val leafDer = fixture "pss-leaf.der"

  val aes128 = TlsHandshake.suiteTlsAes128GcmSha256
  val aes256 = TlsHandshake.suiteTlsAes256GcmSha384
  val chacha = TlsHandshake.suiteTlsChaCha20Poly1305
  val x25519 = TlsHandshake.groupX25519
  val p256   = TlsHandshake.groupSecp256r1
  val serverX25519 = String.implode (List.tabulate (32, fn i => Char.chr ((i * 7 + 3) mod 256)))
  val p256Key = SOME clientRandom

  fun mkClient {suites, sigAlgs, trust, sid, p256Key, exts} : TlsClient.clientConfig =
    { x25519PrivateKey = clientX25519, p256PrivateKey = p256Key,
      clientRandom = clientRandom, legacySessionId = sid, cipherSuites = suites,
      extensions = exts, serverName = "www.example.com", trustStore = trust,
      now = 1798761600, sigAlgs = sigAlgs }
  (* A client that checks the chain against caDer. *)
  fun trusting suites = mkClient {suites = suites, sigAlgs = [], trust = [caDer],
                                  sid = "", p256Key = p256Key, exts = []}

  fun mkServer {suite, chain, key, now} : TlsServer.serverConfig =
    { x25519PrivateKey = serverX25519, p256PrivateKey = p256Key,
      serverRandom = serverRandom, cipherSuite = suite, legacySessionId = "",
      extensions = [], certChain = chain, rsaPrivateKeyDer = key,
      sigAlg = TlsHandshake.sigRsaPssRsaSha256, now = now, sigAlgs = [] }
  fun honest suite = mkServer {suite = suite, chain = [leafDer], key = keyDer, now = 0}

  fun hsBody record =
    case TlsRecord.decodePlaintext record of
        SOME (r, _) =>
          (case TlsHandshake.decodeMessage (#fragment r) of
               SOME ({body, ...}, _) => body
             | NONE => raise Fail "hsBody")
      | NONE => raise Fail "hsBody"

  fun code d = SOME (TlsAlert.alertDescriptionToByte d)
  fun clientStops name desc (st, _) =
    check name (TlsClient.error st = code desc andalso not (TlsClient.isConnected st))
  fun serverStops name desc (st, _) =
    check name (TlsServer.error st = code desc andalso not (TlsServer.isConnected st))
  (* The body must return true and not raise. *)
  fun checkTotal name f = check name (f () handle _ => false)

  fun msg (t, body) = TlsHandshake.encodeMessage {msgType = t, body = body}
  fun plainRecord m =
    TlsRecord.encodePlaintext {contentType = TlsRecord.Handshake, fragment = m}

  (* Seal (inner type, plaintext) pairs under (key, iv), from sequence
     number 0; one record each. *)
  fun algOf suite = if suite = chacha then Aead.ChaCha20Poly1305 else Aead.AesGcm128
  fun protFor (suite, SOME (key, iv)) =
        TlsRecordProtect.initWithAlg {key = Secret.fromString key,
                                      iv = Secret.fromString iv, alg = algOf suite}
    | protFor (_, NONE) = raise Fail "no key"
  fun sealAll (prot, items) =
    #1 (List.foldl
      (fn ((ct, pt), (acc, prot)) =>
         let val (b, prot') = TlsRecordProtect.protect
               {state = prot, innerType = ct, plaintext = pt, pad = 0}
         in (acc @ [TlsRecord.encodeCiphertext
               {contentType = TlsRecord.ApplicationData, encryptedRecord = b}], prot') end)
      ([], prot) items)
  fun openWith (prot, record) =
    case TlsRecord.decodeCiphertext record of
        SOME ({contentType = TlsRecord.ApplicationData, encryptedRecord}, "") =>
          Option.map (fn (ct, pt, _) => (ct, pt))
            (TlsRecordProtect.unprotect {state = prot, record = encryptedRecord})
      | _ => NONE
  fun hs m = (TlsRecord.Handshake, m)
  fun alertBody d = TlsAlert.encode {level = TlsAlert.Fatal, description = d}

  (* An arbitrary server: it answers `clientHello` (a message) with any
     ServerHello and knows the handshake secrets, which is all an active
     attacker needs. *)
  fun rogueHello (transcript0, {suite, sid, exts}) =
    let
      val sh = msg (TlsHandshake.ServerHello, TlsHandshake.encodeServerHello
        {legacyVersion = 0wx0303, random = serverRandom, legacySessionId = sid,
         cipherSuite = suite, legacyCompression = 0w0, extensions = exts})
    in
      (plainRecord sh, transcript0 ^ sh)
    end
  val verExt = {extType = TlsHandshake.extSupportedVersions,
                data = TlsHandshake.word16ToBytes 0wx0304} : TlsHandshake.extension
  fun shareExt (group, key) =
    {extType = TlsHandshake.extKeyShare,
     data = TlsExtensions.encodeKeyShareSH {group = group, keyExchange = key}}
    : TlsHandshake.extension
  val goodExts = [verExt, shareExt (x25519, X25519.base serverX25519)]
  val dhe = X25519.dh serverX25519 (X25519.base clientX25519)
  fun hsSecrets transcript = TlsKeySchedule.schedule
    {dhe = dhe, handshakeTranscript = transcript, applicationTranscript = ""}
  fun finishedMsg (secret, transcript) =
    msg (TlsHandshake.Finished, TlsKeySchedule.finishedVerifyData
      {finishedKey = TlsKeySchedule.finishedKey {secret = secret},
       transcript = transcript})
  val eeMsg = msg (TlsHandshake.EncryptedExtensions, bytes [0, 0])
  fun certMsg chain = msg (TlsHandshake.Certificate, TlsHandshake.encodeCertificate
    {certificateRequestContext = "",
     certificateList = List.map (fn d => {certData = d, extensions = []}) chain})
  fun cvMsg sgn = msg (TlsHandshake.CertificateVerify,
    TlsHandshake.encodeCertificateVerify {sigAlg = 0wx0804, sigBytes = sgn})
  fun signedCv transcript = cvMsg (TlsKeySchedule.signServerCertVerify
    {priv = Rsa.decodePkcs8Der keyDer, sigAlg = 0wx0804, transcript = transcript})

  (* The client state after a rogue ServerHello, plus what the rogue needs. *)
  fun rogueStart cfg =
    let
      val (c0, ch) = TlsClient.startHandshake cfg
      val (sh, t) = rogueHello (msg (TlsHandshake.ClientHello, hsBody ch),
                                {suite = aes128, sid = "", exts = goodExts})
      val (c1, _) = TlsClient.step (c0, sh)
    in
      (c1, t, #serverHandshakeSecret (hsSecrets t),
       protFor (aes128, TlsClient.serverHandshakeKey c1))
    end

  (* Edit a ClientHello body: its suites, compression and extensions. *)
  fun editHello f body =
    let
      val ch = Option.valOf (TlsHandshake.decodeClientHello body)
      val (suites, comp, exts) =
        f (#cipherSuites ch, #legacyCompression ch, #extensions ch)
    in
      TlsHandshake.encodeClientHello
        {legacyVersion = #legacyVersion ch, random = #random ch,
         legacySessionId = #legacySessionId ch, cipherSuites = suites,
         legacyCompression = comp, extensions = exts}
    end
  fun editExts f = editHello (fn (s, c, es) => (s, c, f es))
  fun without t = List.filter (fn {extType, ...} : TlsHandshake.extension => extType <> t)
  fun replaceExt (t, data) es = without t es @ [{extType = t, data = data}]

  (* A ClientHello body offering `ticket` under `psk`, with its binder over
     `prior` (earlier transcript) and the truncated ClientHello. *)
  fun offerPsk (prior, body, ticket, psk) =
    let
      val ids = TlsExtensions.encodeOfferedPsksIdentities
        [{identity = ticket, obfuscatedTicketAge = 0w0}]
      fun withBinder b = editExts (fn es => es @
        [{extType = TlsHandshake.extPskKeyExchangeModes, data = bytes [1, 1]},
         {extType = TlsHandshake.extPreSharedKey,
          data = ids ^ TlsExtensions.encodeBinderList [b]}]) body
      val m = prior ^ msg (TlsHandshake.ClientHello, withBinder TlsKeySchedule.zeros)
      val truncated = String.substring (m, 0, String.size m - 35)
    in
      withBinder (TlsKeySchedule.pskBinder {psk = psk, transcript = truncated})
    end
  fun acceptedPsk shRecord =
    List.exists (fn {extType, ...} => extType = TlsHandshake.extPreSharedKey)
      (#extensions (Option.valOf (TlsHandshake.decodeServerHello (hsBody shRecord))))

  (* A full handshake: (client, client Finished, server before it, flight). *)
  fun handshake (cfg, scfg) =
    let
      val (c0, ch) = TlsClient.startHandshake cfg
      val (s1, sh) = TlsServer.produceServerHello
        (TlsServer.receiveClientHello (hsBody ch), scfg)
      val (c1, _) = TlsClient.step (c0, sh)
      val (s2, flight) = TlsServer.produceServerFlight (s1, scfg)
      val (c2, out) = TlsClient.step (c1, flight)
    in
      {c0 = c0, c1 = c1, c2 = c2, fin = String.concat out, s1 = s1, s2 = s2,
       sh = sh, flight = flight}
    end

  (* Feed `input` to `step` one byte at a time. *)
  fun bytewise step (st, input) =
    let
      fun loop (i, st, outs) =
        if i = String.size input then (st, String.concat (List.rev outs))
        else let val (st', out) = step (st, String.substring (input, i, 1))
             in loop (i + 1, st', List.revAppend (out, outs)) end
    in
      loop (0, st, [])
    end

  fun splitRecords s =
    case TlsRecord.decodeCiphertext s of
        SOME (_, rest) =>
          String.substring (s, 0, String.size s - String.size rest) :: splitRecords rest
      | NONE => []

  fun runState () =
    let
      (* =============================================================== *)
      val () = section "server authentication: the full chain is required"
      val ok as {c0, c1, c2, fin, s1, s2, sh, flight} =
        handshake (trusting [aes128], honest aes128)
      val s3 = #1 (TlsServer.step (s2, fin))
      val () = check "auth: client connects to a server its trust store covers"
        (TlsClient.isConnected c2 andalso TlsClient.certVerified c2
         andalso TlsServer.isConnected s3)

      val (r1, rt, rSec, rProt) = rogueStart (trusting [aes128])
      fun rogue msgs = TlsClient.step (r1, String.concat (sealAll (rProt, List.map hs msgs)))
      (* Finished over whatever was sent before it. *)
      fun thenFinished msgs = msgs @ [finishedMsg (rSec, String.concat (rt :: msgs))]
      val certM = certMsg [leafDer]
      val signed = [eeMsg, certM, signedCv (rt ^ eeMsg ^ certM)]
      val () = check "auth: hand-made honest flight connects"
        (TlsClient.isConnected (#1 (rogue (thenFinished signed))))
      val () = clientStops "auth: no Certificate -> unexpected_message"
        TlsAlert.UnexpectedMessage (rogue (thenFinished [eeMsg]))
      val () = clientStops "auth: no CertificateVerify -> unexpected_message"
        TlsAlert.UnexpectedMessage (rogue (thenFinished [eeMsg, certM]))
      val () = clientStops "auth: no EncryptedExtensions -> unexpected_message"
        TlsAlert.UnexpectedMessage (rogue (thenFinished (List.tl signed)))
      val () = clientStops "auth: Certificate twice -> unexpected_message"
        TlsAlert.UnexpectedMessage (rogue [eeMsg, certM, certM])
      val () = clientStops "auth: empty Certificate -> decode_error"
        TlsAlert.DecodeError (rogue [eeMsg, certMsg []])
      val () = clientStops "auth: malformed EncryptedExtensions -> decode_error"
        TlsAlert.DecodeError (rogue [msg (TlsHandshake.EncryptedExtensions, bytes [0, 9])])
      val noSig = rogue (thenFinished [eeMsg, certM, cvMsg ""])
      val () = clientStops "auth: empty CertificateVerify signature -> decrypt_error"
        TlsAlert.DecryptError noSig
      val () = check "auth: empty signature is not certVerified"
        (not (TlsClient.certVerified (#1 noSig)))

      (* A CertificateRequest is legal; the answer is an empty Certificate. *)
      val crMsg = msg (TlsHandshake.CertificateRequest,
        bytes [0] ^ TlsHandshake.encodeExtensions
          [{extType = TlsHandshake.extSignatureAlgorithms, data = bytes [0, 2, 8, 4]}])
      val crFlight = [eeMsg, crMsg, certM, signedCv (rt ^ eeMsg ^ crMsg ^ certM)]
      val (crSt, crOut) = rogue (thenFinished crFlight)
      val crT = String.concat (rt :: thenFinished crFlight) ^ certMsg []
      val () = check "auth: CertificateRequest answered with an empty Certificate"
        (TlsClient.isConnected crSt andalso
         openWith (protFor (aes128, TlsClient.clientHandshakeKey crSt), String.concat crOut)
         = SOME (hs (certMsg [] ^ finishedMsg
                       (#clientHandshakeSecret (hsSecrets rt), crT))))

      val sNone = mkClient {suites = [aes128], sigAlgs = [], trust = [], sid = "",
                            p256Key = p256Key, exts = []}
      val (n0, _) = TlsClient.startHandshake sNone
      val (n1, _) = TlsClient.step (n0, sh)
      val () = clientStops "auth: an empty trust store trusts nobody -> unknown_ca"
        TlsAlert.UnknownCa (TlsClient.step (n1, flight))
      val (i1, _) = TlsClient.step (#1 (TlsClient.startHandshakeInsecure sNone), sh)
      val () = check "auth: startHandshakeInsecure skips the chain check"
        (TlsClient.isConnected (#1 (TlsClient.step (i1, flight))))
      fun badServer (chain, key) =
        TlsServer.produceServerFlight (s1, mkServer {suite = aes128, chain = chain,
                                                     key = key, now = 0})
      val () = checkTotal "auth: a server without a key sends no unsigned flight" (fn () =>
        (serverStops "auth: no key -> internal_error" TlsAlert.InternalError
           (badServer ([leafDer], "")); true))
      val () = checkTotal "auth: a bad server key does not raise" (fn () =>
        TlsServer.error (#1 (badServer ([leafDer], "junk"))) = code TlsAlert.InternalError)

      (* =============================================================== *)
      val () = section "input split anywhere"
      val records = splitRecords flight
      val () = checkInt "split: the flight has four records" (4, List.length records)
      val (h1, _) = TlsClient.step (c1, List.hd records)
      val (h2, hOut) = TlsClient.step (h1, String.concat (List.tl records))
      val () = check "split: flight in two calls"
        (TlsClient.isConnected h2 andalso String.concat hOut = fin)
      val (b1, bOut) = bytewise TlsClient.step (c0, sh ^ flight)
      val () = check "split: ServerHello and flight byte by byte"
        (TlsClient.isConnected b1 andalso bOut = fin)
      val () = check "split: an empty input changes nothing"
        (TlsClient.error (#1 (TlsClient.step (c0, ""))) = NONE)
      val (sb, _) = bytewise TlsServer.step (s2, fin)
      val () = check "split: client Finished byte by byte" (TlsServer.isConnected sb)
      (* Handshake messages cut across records, and all in one record. *)
      val whole = String.concat (thenFinished signed)
      fun cut n = List.map hs
        (List.tabulate ((String.size whole + n - 1) div n, fn i =>
           String.substring (whole, i * n, Int.min (n, String.size whole - i * n))))
      fun cutRun n = TlsClient.isConnected
        (#1 (TlsClient.step (r1, String.concat (sealAll (rProt, cut n)))))
      val () = check "split: messages across records of 100 bytes" (cutRun 100)
      val () = check "split: the whole flight in one record" (cutRun 16384)
      val () = clientStops "split: message over 65536 bytes -> decode_error"
        TlsAlert.DecodeError (rogue [bytes [8, 1, 0, 1]])
      val () = check "split: message of 65536 bytes is waited for"
        (TlsClient.error (#1 (rogue [bytes [8, 1, 0, 0]])) = NONE)
      val () = clientStops "split: oversized header refused before its body"
        TlsAlert.RecordOverflow (TlsClient.step (c1, bytes [23, 3, 3, 65, 1]))
      (* A Certificate message too long for one record goes out in several.
         The client ignores the filler: it is no certificate. *)
      fun longChain size =
        let val filler = size - String.size (certMsg [leafDer, ""])
        in [leafDer, CharVector.tabulate (filler, fn _ => #"x")] end
      fun longRun (size, records) = checkTotal
        ("split: server sends a Certificate message of " ^ Int.toString size ^ " bytes")
        (fn () =>
           let val {c2, s2, fin, flight, ...} = handshake (trusting [aes128],
                 mkServer {suite = aes128, chain = longChain size, key = keyDer, now = 0})
           in
             List.length (splitRecords flight) = records
             andalso TlsClient.isConnected c2
             andalso TlsServer.isConnected (#1 (TlsServer.step (s2, fin)))
           end)
      val () = List.app longRun [(16384, 4), (16385, 5), (32768, 5), (40000, 6)]
      (* Bytes after a message that changes the keys. *)
      val () = clientStops "split: data after Finished in its record"
        TlsAlert.UnexpectedMessage (rogue [whole ^ bytes [4]])

      (* =============================================================== *)
      val () = section "connected: every record of the input is read"
      fun sendN (st, n) =
        if n = 0 then (st, [])
        else let val (st', r) = TlsClient.sendApplicationData (st, "data" ^ Int.toString n)
                 val (st'', rs) = sendN (st', n - 1)
             in (st'', r :: rs) end
      val (_, apps) = sendN (c2, 4)
      fun app i = List.nth (apps, i)
      val (a0, a1, a2, a3) = (app 0, app 1, app 2, app 3)
      val (v1, _) = TlsServer.step (s3, a0 ^ a1)
      val (v2, _) = TlsServer.step (v1, a2 ^ a3)
      val () = check "connected: server reads two records per call"
        (TlsServer.error v2 = NONE)
      val (w1, _) = TlsServer.step (s2, fin ^ a0 ^ a1)
      val () = check "connected: server reads data after the client Finished"
        (TlsServer.isConnected w1 andalso
         TlsServer.error (#1 (TlsServer.step (w1, a2))) = NONE)
      val () = check "connected: replayed record -> bad_record_mac"
        (TlsServer.error (#1 (TlsServer.step (v1, a1))) = code TlsAlert.BadRecordMac)

      (* =============================================================== *)
      val () = section "cipher suites"
      val () = checkTotal "suite: TLS_CHACHA20_POLY1305_SHA256 handshake" (fn () =>
        let val {c2, s2, fin, ...} = handshake (trusting [aes256, chacha], honest chacha)
            val (s, _) = TlsServer.step (s2, fin)
            val (_, app) = TlsClient.sendApplicationData (c2, "x")
        in
          TlsClient.isConnected c2 andalso TlsServer.isConnected s
          andalso TlsClient.negotiatedCipherSuite c2 = SOME chacha
          andalso Option.map (String.size o #1) (TlsClient.serverAppKey c2) = SOME 32
          andalso TlsServer.error (#1 (TlsServer.step (s, app))) = NONE
        end)
      val () = checkRaises "suite: only TLS_AES_256_GCM_SHA384 -> Tls"
        (fn () => TlsClient.startHandshake (trusting [aes256]))
      val (m0, mch) = TlsClient.startHandshake (trusting [aes256, aes128])
      val () = check "suite: TLS_AES_256_GCM_SHA384 is not offered"
        (#cipherSuites (Option.valOf (TlsHandshake.decodeClientHello (hsBody mch)))
         = [aes128])
      val mchMsg = msg (TlsHandshake.ClientHello, hsBody mch)
      fun hello (suite, sid, exts) = TlsClient.step
        (m0, #1 (rogueHello (mchMsg, {suite = suite, sid = sid, exts = exts})))
      val () = clientStops "suite: ServerHello with TLS_AES_256_GCM_SHA384"
        TlsAlert.IllegalParameter (hello (aes256, "", goodExts))

      (* =============================================================== *)
      val () = section "signature_algorithms"
      fun offered sigAlgs =
        let val (_, ch) = TlsClient.startHandshake
              (mkClient {suites = [aes128], sigAlgs = sigAlgs, trust = [caDer], sid = "",
                         p256Key = NONE, exts = []})
            val exts = #extensions (Option.valOf (TlsHandshake.decodeClientHello (hsBody ch)))
        in
          case List.find (fn {extType, ...} => extType = TlsHandshake.extSignatureAlgorithms)
                         exts of
              SOME {data, ...} => TlsExtensions.decodeSignatureAlgorithms data
            | NONE => NONE
        end
      val () = check "sigalgs: [] offers what can be verified"
        (offered [] = SOME [0wx0804, 0wx0401, 0wx0601])
      val () = check "sigalgs: unverifiable schemes are not offered"
        (offered [0wx0805, 0wx0804, 0wx0403, 0wx0401] = SOME [0wx0804, 0wx0401])
      val () = checkRaises "sigalgs: nothing usable -> Tls" (fn () => offered [0wx0805])

      (* =============================================================== *)
      val () = section "ServerHello consistency"
      val () = clientStops "SH: legacy_session_id not ours"
        TlsAlert.IllegalParameter (hello (aes128, "x", goodExts))
      val () = clientStops "SH: extension never offered"
        TlsAlert.UnsupportedExtension
        (hello (aes128, "", goodExts @ [{extType = 0wx1234, data = ""}]))
      val () = clientStops "SH: offered extension in the wrong message"
        TlsAlert.IllegalParameter
        (hello (aes128, "", goodExts @ [{extType = TlsHandshake.extServerName, data = ""}]))
      val () = clientStops "SH: group we sent no share for"
        TlsAlert.IllegalParameter
        (hello (aes128, "", [verExt, shareExt (p256, P256.generatePublic clientRandom)]))
      val () = clientStops "EE: extension never offered"
        TlsAlert.UnsupportedExtension
        (rogue [msg (TlsHandshake.EncryptedExtensions, TlsHandshake.encodeExtensions
                       [{extType = 0w16, data = bytes [0, 3, 2] ^ "h2"}])])
      val () = clientStops "SH: all-zero X25519 share"
        TlsAlert.IllegalParameter
        (hello (aes128, "", [verExt, shareExt (x25519, TlsKeySchedule.zeros)]))
      (* After a HelloRetryRequest for secp256r1. *)
      fun hrr suite = plainRecord (msg (TlsHandshake.ServerHello,
        TlsHandshake.encodeServerHello
          {legacyVersion = 0wx0303, random = TlsHandshake.helloRetryRequestRandom,
           legacySessionId = "", cipherSuite = suite, legacyCompression = 0w0,
           extensions = [verExt, {extType = TlsHandshake.extKeyShare,
                                  data = TlsExtensions.encodeKeyShareHRR p256}]}))
      val (q0, _) = TlsClient.startHandshake (trusting [aes128, chacha])
      val (q1, _) = TlsClient.step (q0, hrr aes128)
      fun afterHrr (suite, share) = TlsClient.step
        (q1, #1 (rogueHello ("", {suite = suite, sid = "", exts = [verExt, share]})))
      val p256Share = shareExt (p256, P256.generatePublic clientRandom)
      val () = check "HRR: ServerHello with the same suite and the asked group"
        (TlsClient.error (#1 (afterHrr (aes128, p256Share))) = NONE)
      val () = clientStops "HRR: ServerHello with another group" TlsAlert.IllegalParameter
        (afterHrr (aes128, shareExt (x25519, X25519.base serverX25519)))
      val () = clientStops "HRR: ServerHello with another suite" TlsAlert.IllegalParameter
        (afterHrr (chacha, p256Share))
      val () = clientStops "HRR: suite never offered" TlsAlert.IllegalParameter
        (TlsClient.step (q0, hrr aes256))

      (* =============================================================== *)
      val () = section "ClientHello validation"
      val chBody = hsBody (#2 (TlsClient.startHandshake (trusting [aes128])))
      fun serve body = TlsServer.produceServerHello
        (TlsServer.receiveClientHello body, honest aes128)
      fun refuses name desc body =
        checkTotal name (fn () =>
          let val (st, out) = serve body in
            TlsServer.error st = code desc
            andalso TlsServer.serverHandshakeKey st = NONE
            andalso out = TlsRecord.encodePlaintext
              {contentType = TlsRecord.Alert, fragment = alertBody desc}
          end)
      val () = check "CH: accepted as sent" (TlsServer.error (#1 (serve chBody)) = NONE)
      val () = refuses "CH: our suite not offered -> handshake_failure"
        TlsAlert.HandshakeFailure (editHello (fn (_, c, e) => ([chacha], c, e)) chBody)
      val () = checkTotal "CH: TLS_AES_256_GCM_SHA384 is never selected" (fn () =>
        TlsServer.error (#1 (TlsServer.produceServerHello
          (TlsServer.receiveClientHello
             (editHello (fn (_, c, e) => ([aes256], c, e)) chBody), honest aes256)))
        = code TlsAlert.HandshakeFailure)
      val () = refuses "CH: compression -> illegal_parameter"
        TlsAlert.IllegalParameter (editHello (fn (s, _, e) => (s, [0w1, 0w0], e)) chBody)
      val () = refuses "CH: no supported_versions -> protocol_version"
        TlsAlert.ProtocolVersion (editExts (without TlsHandshake.extSupportedVersions) chBody)
      val () = refuses "CH: TLS 1.2 only -> protocol_version"
        TlsAlert.ProtocolVersion
        (editExts (replaceExt (TlsHandshake.extSupportedVersions, bytes [2, 3, 3])) chBody)
      val () = refuses "CH: no signature_algorithms -> missing_extension"
        TlsAlert.MissingExtension
        (editExts (without TlsHandshake.extSignatureAlgorithms) chBody)
      val () = refuses "CH: our signature scheme not offered -> handshake_failure"
        TlsAlert.HandshakeFailure
        (editExts (replaceExt (TlsHandshake.extSignatureAlgorithms, bytes [0, 2, 4, 1])) chBody)
      val () = refuses "CH: no key_share -> missing_extension"
        TlsAlert.MissingExtension (editExts (without TlsHandshake.extKeyShare) chBody)
      fun shares xs = editExts (replaceExt
        (TlsHandshake.extKeyShare, TlsExtensions.encodeKeyShareCH xs)) chBody
      val () = refuses "CH: no common group -> handshake_failure"
        TlsAlert.HandshakeFailure (shares [{group = 0wx1234, keyExchange = "k"}])
      val () = refuses "CH: 31-byte X25519 share -> illegal_parameter"
        TlsAlert.IllegalParameter
        (shares [{group = x25519, keyExchange = String.substring (peerPub32, 0, 31)}])
      val () = refuses "CH: all-zero X25519 share -> illegal_parameter"
        TlsAlert.IllegalParameter
        (shares [{group = x25519, keyExchange = TlsKeySchedule.zeros}])
      val () = refuses "CH: P-256 share off the curve -> illegal_parameter"
        TlsAlert.IllegalParameter
        (shares [{group = p256, keyExchange = bytes [4] ^ peerPub32 ^ peerPub32}])
      val (_, sidSh) = serve (hsBody (#2 (TlsClient.startHandshake
        (mkClient {suites = [aes128], sigAlgs = [], trust = [caDer], sid = "session",
                   p256Key = NONE, exts = []}))))
      val () = check "CH: legacy_session_id is echoed"
        (#legacySessionId (Option.valOf (TlsHandshake.decodeServerHello (hsBody sidSh)))
         = "session")

      val () = refuses "CH: undecodable -> decode_error" TlsAlert.DecodeError "x"
      val (hx, hxOut) = TlsServer.produceHelloRetryRequest
        (TlsServer.receiveClientHello "x", honest aes128, {group = p256, cookie = ""})
      val () = check "CH: undecodable, answered instead of a HelloRetryRequest"
        (TlsServer.error hx = code TlsAlert.DecodeError
         andalso hxOut = TlsRecord.encodePlaintext
           {contentType = TlsRecord.Alert, fragment = alertBody TlsAlert.DecodeError})
      val (hr, _) = TlsServer.produceHelloRetryRequest
        (TlsServer.receiveClientHello chBody, honest aes128, {group = p256, cookie = ""})
      val () = check "CH: undecodable second ClientHello -> decode_error"
        (TlsServer.error (#1 (TlsServer.produceServerHello
           (TlsServer.receiveSecondClientHello (hr, "x"), honest aes128)))
         = code TlsAlert.DecodeError)

      (* =============================================================== *)
      val () = section "change_cipher_spec (RFC 8446 sec 5)"
      fun ccs b = TlsRecord.encodePlaintext
        {contentType = TlsRecord.ChangeCipherSpec, fragment = bytes b}
      val () = check "CCS: dropped during the handshake"
        (TlsClient.isConnected (#1 (TlsClient.step (c1, ccs [1] ^ flight)))
         andalso TlsServer.isConnected (#1 (TlsServer.step (s2, ccs [1] ^ fin))))
      val () = check "CCS: another body -> unexpected_message"
        (List.all (fn b =>
           TlsClient.error (#1 (TlsClient.step (c1, ccs b))) = code TlsAlert.UnexpectedMessage
           andalso TlsServer.error (#1 (TlsServer.step (s2, ccs b)))
                   = code TlsAlert.UnexpectedMessage) [[], [2], [1, 1]])
      val () = check "CCS: after Finished -> unexpected_message"
        (TlsClient.error (#1 (TlsClient.step (c2, ccs [1]))) = code TlsAlert.UnexpectedMessage
         andalso TlsServer.error (#1 (TlsServer.step (s3, ccs [1])))
                 = code TlsAlert.UnexpectedMessage)

      (* =============================================================== *)
      val () = section "alerts"
      fun opened (key, record) = openWith (protFor (aes128, key), record)
      val garbageRec = TlsRecord.encodeCiphertext
        {contentType = TlsRecord.ApplicationData, encryptedRecord = peerPub32}
      val macAlert = SOME (TlsRecord.Alert, alertBody TlsAlert.BadRecordMac)
      val (_, x1) = TlsClient.step (c1, garbageRec)
      val () = check "alert: client, encrypted under the handshake key"
        (opened (TlsClient.clientHandshakeKey c1, String.concat x1) = macAlert)
      val (cBad, x2) = TlsClient.step (c2, garbageRec)
      val () = check "alert: client, encrypted under the application key"
        (opened (TlsClient.clientAppKey c2, String.concat x2) = macAlert)
      val () = check "alert: its nonce is not used again"
        (#2 (TlsClient.sendApplicationData (cBad, "data4")) <> a0)
      val (_, x3) = TlsServer.step (s1, garbageRec)
      val () = check "alert: server, encrypted under the handshake key"
        (opened (TlsServer.serverHandshakeKey s1, String.concat x3) = macAlert)
      val (_, x4) = TlsServer.step (s2, garbageRec)
      val () = check "alert: server, encrypted under the application key"
        (opened (TlsServer.serverAppKey s2, String.concat x4) = macAlert)

      fun rogueItems items = TlsClient.step (r1, String.concat (sealAll (rProt, items)))
      val (y1, y1out) = rogueItems [(TlsRecord.Alert, alertBody TlsAlert.HandshakeFailure)]
      val () = check "alert: encrypted alert during the flight is reported, not answered"
        (TlsClient.error y1 = code TlsAlert.HandshakeFailure andalso null y1out)
      val () = clientStops "alert: application data before Finished -> unexpected_message"
        TlsAlert.UnexpectedMessage
        (rogueItems (List.map hs signed @
                     [(TlsRecord.ApplicationData, List.last (thenFinished signed))]))
      val () = clientStops "alert: record inside a fragmented message -> unexpected_message"
        TlsAlert.UnexpectedMessage
        (rogueItems [hs (String.substring (eeMsg, 0, 3)), (TlsRecord.ApplicationData, "x")])

      (* =============================================================== *)
      val () = section "KeyUpdate"
      val nstMsg = msg (TlsHandshake.NewSessionTicket, TlsHandshake.encodeNewSessionTicket
        {ticketLifetime = 0w60, ticketAgeAdd = 0w0, ticketNonce = "n", ticket = "T",
         extensions = []})
      fun ku b = msg (TlsHandshake.KeyUpdate, bytes b)
      fun toClient m = TlsClient.step
        (c2, String.concat (sealAll (protFor (aes128, TlsClient.serverAppKey c2), [hs m])))
      fun toServer m = TlsServer.step
        (s3, String.concat (sealAll (protFor (aes128, TlsServer.clientAppKey s3), [hs m])))
      val (k1, k1out) = toClient (nstMsg ^ ku [0])
      val () = check "KeyUpdate: after another message in its record"
        (TlsClient.serverAppKey k1 <> TlsClient.serverAppKey c2
         andalso TlsClient.clientAppKey k1 = TlsClient.clientAppKey c2 andalso null k1out)
      val () = check "KeyUpdate: body 2 -> illegal_parameter"
        (TlsClient.error (#1 (toClient (ku [2]))) = code TlsAlert.IllegalParameter
         andalso TlsServer.error (#1 (toServer (ku [2]))) = code TlsAlert.IllegalParameter)
      val () = check "KeyUpdate: empty body -> decode_error"
        (TlsClient.error (#1 (toClient (ku []))) = code TlsAlert.DecodeError)
      val () = check "KeyUpdate: not at the end of its record -> unexpected_message"
        (TlsClient.error (#1 (toClient (ku [0] ^ nstMsg))) = code TlsAlert.UnexpectedMessage
         andalso TlsServer.error (#1 (toServer (ku [0] ^ ku [0])))
                 = code TlsAlert.UnexpectedMessage)
      (* update_requested: answered under the old write key, then rekeyed. *)
      val (k2, k2out) = toClient (ku [1])
      val () = check "KeyUpdate: client answers update_requested"
        (opened (TlsClient.clientAppKey c2, String.concat k2out) = SOME (hs (ku [0])))
      val (k3, _) = TlsServer.step (s3, String.concat k2out)
      val () = check "KeyUpdate: both sides use the client's next key"
        (TlsServer.clientAppKey k3 = TlsClient.clientAppKey k2
         andalso TlsClient.clientAppKey k2 <> TlsClient.clientAppKey c2)
      val (k4, k4out) = toServer (ku [1])
      val () = check "KeyUpdate: server answers update_requested"
        (opened (TlsServer.serverAppKey s3, String.concat k4out) = SOME (hs (ku [0]))
         andalso TlsServer.serverAppKey k4 <> TlsServer.serverAppKey s3)
      val (k5, _) = TlsClient.step (c2, String.concat k4out)
      val () = check "KeyUpdate: both sides use the server's next key"
        (TlsClient.serverAppKey k5 = TlsServer.serverAppKey k4)

      (* =============================================================== *)
      val () = section "resumption tickets"
      val () = TlsServer.clearTicketStore ()
      fun issue (st, scfg, ticket) = #1 (TlsServer.produceNewSessionTicket
        (st, scfg, TlsHandshake.encodeNewSessionTicket
           {ticketLifetime = 0w60, ticketAgeAdd = 0w0, ticketNonce = "n",
            ticket = ticket, extensions = []}))
      val _ = issue (s3, honest aes128, "T")
      val () = check "ticket: both transcripts end with the client Finished"
        (TlsServer.transcript s3 = TlsClient.transcript c2)
      val () = checkTotal "ticket: one longer than a record is sent in two" (fn () =>
        let
          val (_, out) = TlsServer.produceNewSessionTicket (s3, honest aes128,
            TlsHandshake.encodeNewSessionTicket
              {ticketLifetime = 0w60, ticketAgeAdd = 0w0, ticketNonce = "n",
               ticket = CharVector.tabulate (20000, fn _ => #"t"), extensions = []})
        in
          List.length (splitRecords out) = 2
          andalso TlsClient.error (#1 (TlsClient.step (c2, out))) = NONE
        end)
      val () = TlsServer.clearTicketStore ()
      val _ = issue (s3, honest aes128, "T")
      fun clientPsk (early, transcript) = TlsKeySchedule.resumptionPsk
        {ticketNonce = "n", resumptionMasterSecret = TlsKeySchedule.resumptionMasterSecret
          {transcript = transcript, masterSecret = #masterSecret (TlsKeySchedule.schedulePsk
            {psk = early, dhe = dhe, handshakeTranscript = "", applicationTranscript = ""})}}
      val psk = clientPsk (TlsKeySchedule.zeros, TlsClient.transcript c2)
      val () = check "ticket: PSK is what the client derives (RFC 8446 7.1)"
        (TlsServer.lookupTicket "T" = SOME psk)
      fun resumeAt (chain, now) =
        let val (_, shr) = TlsServer.produceServerHello
              (TlsServer.receiveClientHello (offerPsk ("", chBody, "T", psk)),
               mkServer {suite = aes128, chain = chain, key = keyDer, now = now})
        in acceptedPsk shr end
      val () = check "ticket: accepted when fresh and in its last second"
        (resumeAt ([leafDer], 0) andalso resumeAt ([leafDer], 59))
      val () = check "ticket: refused when expired or not yet issued"
        (not (resumeAt ([leafDer], 60)) andalso not (resumeAt ([leafDer], ~1)))
      val () = check "ticket: refused by a server with another certificate"
        (not (resumeAt ([caDer], 0)))

      (* Resume; the ticket store may change before the flight. *)
      val (z1, _) = serve (offerPsk ("", chBody, "T", psk))
      val () = TlsServer.clearTicketStore ()
      val (z2, zFlight) = TlsServer.produceServerFlight (z1, honest aes128)
      val () = checkInt "ticket: PSK flight has no certificate, store cleared or not"
        (2, List.length (splitRecords zFlight))
      (* A ticket issued on a resumed connection. *)
      val zt = TlsServer.transcript z2
      val zSec = #clientHandshakeSecret (TlsKeySchedule.schedulePsk
        {psk = psk, dhe = dhe, handshakeTranscript = TlsServer.transcript z1,
         applicationTranscript = ""})
      val zFin = finishedMsg (zSec, zt)
      val (z3, _) = TlsServer.step (z2, String.concat
        (sealAll (protFor (aes128, TlsServer.clientHandshakeKey z2), [hs zFin])))
      val _ = issue (z3, honest aes128, "T2")
      val () = check "ticket: PSK of a ticket from a resumed connection"
        (TlsServer.isConnected z3
         andalso TlsServer.lookupTicket "T2" = SOME (clientPsk (psk, zt ^ zFin)))

      (* PSK after a HelloRetryRequest: the binder covers message_hash and HRR. *)
      val () = TlsServer.storeTicketForTest ("T", psk)
      val (g1, _) = TlsServer.produceHelloRetryRequest
        (TlsServer.receiveClientHello chBody, honest aes128, {group = p256, cookie = ""})
      val ch2 = editExts (replaceExt (TlsHandshake.extKeyShare,
        TlsExtensions.encodeKeyShareCH
          [{group = p256, keyExchange = P256.generatePublic clientRandom}])) chBody
      fun second body = TlsServer.produceServerHello
        (TlsServer.receiveSecondClientHello (g1, body), honest aes128)
      val (g2, gSh) = second (offerPsk (TlsServer.transcript g1, ch2, "T", psk))
      val () = check "ticket: PSK accepted after a HelloRetryRequest"
        (TlsServer.error g2 = NONE andalso acceptedPsk gSh)
      val () = check "ticket: binder over ClientHello2 alone -> illegal_parameter"
        (TlsServer.error (#1 (second (offerPsk ("", ch2, "T", psk))))
         = code TlsAlert.IllegalParameter)
      val () = refuses "ticket: pre_shared_key not last -> illegal_parameter"
        TlsAlert.IllegalParameter
        (editExts (fn es => es @ [{extType = 0wx1234, data = ""}])
                  (offerPsk ("", chBody, "T", psk)))
      val () = refuses "ticket: no psk_key_exchange_modes -> missing_extension"
        TlsAlert.MissingExtension
        (editExts (without TlsHandshake.extPskKeyExchangeModes)
                  (offerPsk ("", chBody, "T", psk)))

      (* The store is bounded, and drops the oldest. *)
      val () = TlsServer.clearTicketStore ()
      val () = List.app (fn i => TlsServer.storeTicketForTest (Int.toString i, "psk"))
                        (List.tabulate (1025, fn i => i))
      val () = checkInt "ticket: at most 1024 are kept"
        (1024, List.length (TlsServer.ticketStoreSecretsForTest ()))
      val () = check "ticket: the oldest is dropped first"
        (TlsServer.lookupTicket "0" = NONE andalso TlsServer.lookupTicket "1" = SOME "psk")
      val () = TlsServer.clearTicketStore ()
    in
      ()
    end

  fun runCodecs () =
    let
      val () = section "codecs: NewSessionTicket has a 2-byte ticket length"
      fun nst ticket = {ticketLifetime = 0w0, ticketAgeAdd = 0w0, ticketNonce = "",
                        ticket = ticket, extensions = []} : TlsHandshake.newSessionTicket
      val z9 = bytes [0, 0, 0, 0, 0, 0, 0, 0, 0]
      val wire = z9 ^ bytes [0, 1] ^ "A" ^ bytes [0, 0]
      val () = check "NST: wire form" (TlsHandshake.encodeNewSessionTicket (nst "A") = wire)
      val () = check "NST: decodes" (TlsHandshake.decodeNewSessionTicket wire = SOME (nst "A"))
      val () = check "NST: empty ticket refused"
        (TlsHandshake.decodeNewSessionTicket (z9 ^ bytes [0, 0, 0, 0]) = NONE)
      val () = checkRaises "NST: empty ticket not encoded"
        (fn () => TlsHandshake.encodeNewSessionTicket (nst ""))
      val () = check "NST: missing extensions or trailing bytes refused"
        (TlsHandshake.decodeNewSessionTicket (z9 ^ bytes [0, 1] ^ "A") = NONE
         andalso TlsHandshake.decodeNewSessionTicket (wire ^ "x") = NONE)

      val () = section "codecs: exact lengths"
      val ext = {extType = 0wx1234, data = "ab"} : TlsHandshake.extension
      val () = check "extensions: bytes after the block"
        (TlsHandshake.decodeExtensions (bytes [0, 0] ^ "AB") = NONE)
      val () = check "extensions: last extension overruns the block"
        (TlsHandshake.decodeExtensions (bytes [0, 4, 18, 52, 0, 2] ^ "ab") = NONE)
      val () = check "extensions: exact block"
        (TlsHandshake.decodeExtensions (bytes [0, 6, 18, 52, 0, 2] ^ "ab") = SOME [ext])
      val head = bytes [3, 3] ^ clientRandom ^ bytes [0]
      val () = check "ClientHello: odd cipher suite length"
        (not (Option.isSome (TlsHandshake.decodeClientHello
                (head ^ bytes [0, 3, 19, 1, 1, 0, 0, 0])))
         andalso Option.isSome (TlsHandshake.decodeClientHello
                (head ^ bytes [0, 2, 19, 1, 1, 0, 0, 0])))
      fun certList s = TlsHandshake.decodeCertificate
        (bytes [0, 0, 0, String.size s] ^ s)
      val () = check "Certificate: entry without extensions field"
        (certList (bytes [0, 0, 1] ^ "C") = NONE)
      val () = check "Certificate: empty certificate"
        (certList (bytes [0, 0, 0, 0, 0]) = NONE)
      val () = check "Certificate: bytes after the list"
        (TlsHandshake.decodeCertificate (bytes [0, 0, 0, 0, 9]) = NONE)
      val two = {certificateRequestContext = "ctx",
                 certificateList = [{certData = "C", extensions = [ext]},
                                    {certData = "D", extensions = []}]}
      val () = check "Certificate: two entries round-trip"
        (TlsHandshake.decodeCertificate (TlsHandshake.encodeCertificate two) = SOME two)
      val () = check "CertificateVerify: bytes after the signature"
        (TlsHandshake.decodeCertificateVerify (bytes [8, 4, 0, 1] ^ "Sx") = NONE)
      val () = check "supported_versions: ClientHello form"
        (TlsExtensions.decodeSupportedVersionsCH (bytes [4, 3, 4, 3, 3])
           = SOME [0wx0304, 0wx0303]
         andalso List.all (fn s => TlsExtensions.decodeSupportedVersionsCH s = NONE)
           ["", bytes [0], bytes [3, 3, 4, 3], bytes [2, 3], bytes [2, 3, 4, 0]])

      val () = section "codecs: incomplete or malformed"
      fun plain n = bytes [22, 3, 3, n div 256, n mod 256]
      val filler = String.implode (List.tabulate (16385, fn _ => #"x"))
      val () = check "record: 2^14 bytes decode, 2^14 + 1 do not"
        (Option.isSome (TlsRecord.decodePlaintext
           (plain 16384 ^ String.substring (filler, 0, 16384)))
         andalso TlsRecord.decodePlaintext (plain 16385 ^ filler) = NONE)
      val () = check "record: needsMore"
        (List.all TlsRecord.needsMore ["", bytes [22], bytes [22, 3, 3, 0], plain 2 ^ "a"]
         andalso List.all (not o TlsRecord.needsMore)
           [bytes [99], plain 16641, plain 1 ^ "a"])
      val () = check "handshake: needsMore"
        (List.all TlsHandshake.needsMore ["", bytes [2], bytes [2, 0, 0, 2] ^ "a"]
         andalso List.all (not o TlsHandshake.needsMore)
           [bytes [99], bytes [2, 0, 0, 1] ^ "a"])

      val () = section "codecs: oversized fields are not encoded"
      val big = String.implode (List.tabulate (65536, fn _ => #"x"))
      val max = String.substring (big, 0, 65535)
      fun raisesTls f = (ignore (f ()); false) handle TlsHandshake.Tls _ => true | _ => false
      fun raisesFail f = (ignore (f ()); false) handle Fail _ => true | _ => false
      val () = check "encode: record of 65536 bytes"
        ((ignore (plainRecord big); false) handle TlsRecord.Tls _ => true)
      val () = check "encode: extension block over 65535 bytes"
        (raisesTls (fn () => TlsHandshake.encodeExtensions [{extType = 0w1, data = big}])
         andalso raisesTls (fn () => TlsHandshake.encodeExtensions [{extType = 0w1, data = max}]))
      val () = check "encode: signature of 65536 bytes, not 65535"
        (raisesTls (fn () => cvMsg big) andalso not (raisesTls (fn () => cvMsg max)))
      val () = check "encode: ticket of 65536 bytes"
        (raisesTls (fn () => TlsHandshake.encodeNewSessionTicket (nst big)))
      val () = check "encode: request context of 256 bytes"
        (raisesTls (fn () => TlsHandshake.encodeCertificate
           {certificateRequestContext = String.substring (big, 0, 256), certificateList = []}))
      val () = check "encode: session id of 256 bytes"
        (raisesTls (fn () => TlsHandshake.encodeServerHello
           {legacyVersion = 0wx0303, random = serverRandom,
            legacySessionId = String.substring (big, 0, 256), cipherSuite = aes128,
            legacyCompression = 0w0, extensions = []}))
      val () = check "encode: extension bodies"
        (raisesFail (fn () => TlsExtensions.encodeCookie big)
         andalso raisesFail (fn () => TlsExtensions.encodeServerName max)
         andalso raisesFail (fn () => TlsExtensions.encodeBinderList
                                        [String.substring (big, 0, 256)])
         andalso raisesFail (fn () => TlsExtensions.encodeKeyShareCH
                                        [{group = x25519, keyExchange = max}]))
    in
      ()
    end

  fun run () =
    let
      val () = section "harden: alert wire codes (RFC 8446 sec 6)"
      val () = List.app
        (fn (d, code) =>
           checkBool ("alert byte for code " ^ Int.toString code)
             (true, TlsAlert.alertDescriptionToByte d = Word8.fromInt code))
        alertCodes
      (* Every code must round-trip back to its description (no collisions). *)
      val () = List.app
        (fn (d, code) =>
           checkBool ("alert round-trip for code " ^ Int.toString code)
             (true, TlsAlert.byteToAlertDescription (Word8.fromInt code) = d))
        alertCodes

      val () = section "harden: decoders are total (no escaping exception)"
      (* Regression: fuzzing decodeServerHello / decodeClientHello surfaced an
         uncaught exception. decodeExtensions raised its (generative) local
         `Bad` from a `val` binding -- the length sanity check -- which sits
         OUTSIDE its `handle Bad => NONE`. Because exceptions are generative,
         that escaped the *caller's* own `handle Bad => NONE` too, so any
         message body whose 2-byte extensions-length prefix overstates the
         remaining bytes crashed the decoder instead of returning NONE. *)
      val badExts = bytes [255, 255] (* declares 65535 ext bytes, 0 present *)
      val () = checkBool "harden: decodeExtensions does not raise on short input"
        (true, (ignore (TlsHandshake.decodeExtensions badExts); true)
               handle _ => false)
      val () = checkBool "harden: decodeExtensions returns NONE on length lie"
        (true, TlsHandshake.decodeExtensions badExts = NONE)
      (* A whole ServerHello body whose extensions block lies about its size. *)
      val shBadExtBody =
        TlsHandshake.word16ToBytes 0wx0303          (* legacy_version *)
        ^ serverRandom                              (* 32-byte random   *)
        ^ bytes [0]                                 (* legacy_session_id len = 0 *)
        ^ TlsHandshake.word16ToBytes TlsHandshake.suiteTlsAes128GcmSha256
        ^ bytes [0]                                 (* legacy_compression = 0 *)
        ^ badExts                                   (* lying extensions block  *)
      val () = checkBool "harden: decodeServerHello does not raise on bad exts"
        (true, (ignore (TlsHandshake.decodeServerHello shBadExtBody); true)
               handle _ => false)
      val () = checkBool "harden: decodeServerHello returns NONE on bad exts"
        (true, TlsHandshake.decodeServerHello shBadExtBody = NONE)

      val () = section "harden: Certificate uses 1-byte request_context (RFC 8446 sec 4.4.2)"
      (* certificate_request_context is opaque<0..2^8-1> -- a 1-byte length
         prefix, NOT 3 bytes. A spec-compliant peer (e.g. OpenSSL) sends a
         single 0x00 context byte; our decoder must parse it. Build a
         spec-form Certificate body by hand and require it to decode. *)
      val specCertBody =
        bytes [0]                       (* request_context: 1-byte len = 0 *)
        ^ bytes [0, 0, 9]               (* certificate_list: 3-byte len = 9 *)
        ^ bytes [0, 0, 4] ^ "ABCD"      (* entry: cert_data 3-byte len + data *)
        ^ bytes [0, 0]                  (* entry extensions: 2-byte len = 0   *)
      val () = checkBool "harden: decodeCertificate parses 1-byte context"
        (true, case TlsHandshake.decodeCertificate specCertBody of
                   SOME {certificateRequestContext = "",
                         certificateList = [{certData, extensions = []}]} =>
                     certData = "ABCD"
                 | _ => false)
      (* encodeCertificate must produce that same 1-byte-context wire form. *)
      val () = checkBool "harden: encodeCertificate emits 1-byte context"
        (true, TlsHandshake.encodeCertificate
                 {certificateRequestContext = "",
                  certificateList = [{certData = "ABCD", extensions = []}]}
               = specCertBody)

      val () = section "harden: CertificateVerify signature uses 2-byte length (RFC 8446 sec 4.4.3)"
      (* CertificateVerify.signature is opaque<0..2^16-1> -- a 2-byte length
         prefix, NOT 3 bytes. OpenSSL emits e.g. 08 04 | 01 00 | <256 sig>.
         Our decoder must accept that wire form. *)
      val specCvBody =
        bytes [8, 4]                    (* algorithm = rsa_pss_rsae_sha256 *)
        ^ bytes [0, 4] ^ "SIGN"         (* signature: 2-byte len = 4 + bytes *)
      val () = checkBool "harden: decodeCertificateVerify parses 2-byte length"
        (true, case TlsHandshake.decodeCertificateVerify specCvBody of
                   SOME {sigAlg, sigBytes} =>
                     sigAlg = 0wx0804 andalso sigBytes = "SIGN"
                 | NONE => false)
      val () = checkBool "harden: encodeCertificateVerify emits 2-byte length"
        (true, TlsHandshake.encodeCertificateVerify
                 {sigAlg = 0wx0804, sigBytes = "SIGN"} = specCvBody)

      val () = section "harden: handshake type wire codes (RFC 8446 sec 4)"
      (* Regression: Finished was coded as 0w14 (decimal) instead of its wire
         value 20 (0x14) -- the same decimal/hex literal confusion as the
         alert table. Internal handshakes hid it (both ends agreed on 14);
         the OpenSSL differential exposed it (real peers send 20). Check the
         whole table against the RFC and require a clean round-trip. *)
      val hsTypeCodes = [
        (TlsHandshake.ClientHello, 1), (TlsHandshake.ServerHello, 2),
        (TlsHandshake.NewSessionTicket, 4), (TlsHandshake.EndOfEarlyData, 5),
        (TlsHandshake.EncryptedExtensions, 8), (TlsHandshake.Certificate, 11),
        (TlsHandshake.CertificateRequest, 13), (TlsHandshake.CertificateVerify, 15),
        (TlsHandshake.Finished, 20), (TlsHandshake.KeyUpdate, 24),
        (TlsHandshake.MessageHash, 254)
      ]
      val () = List.app
        (fn (t, code) =>
           checkBool ("hs type wire byte " ^ Int.toString code)
             (true, TlsHandshake.handshakeTypeToByte t = Word8.fromInt code
                    andalso TlsHandshake.byteToHandshakeType (Word8.fromInt code)
                            = SOME t))
        hsTypeCodes

      val () = section "harden: malformed input never crashes step"
      (* Random / truncated bytes fed to a fresh client must not raise. *)
      val (cst0, _) = TlsClient.startHandshake (clientCfg ())
      val garbages = [
        "",                                   (* empty *)
        bytes [0],                            (* 1 byte *)
        bytes [22, 3, 3, 255, 255],           (* header claims 65535-byte frag *)
        bytes [22, 3, 3, 0, 4, 2, 0, 0, 1],   (* Handshake/ServerHello len 1, junk *)
        String.implode (List.tabulate (50, fn i => Char.chr (i * 7 mod 256)))
      ]
      val noCrash =
        List.all
          (fn g => (ignore (TlsClient.step (cst0, g)); true) handle _ => false)
          garbages
      val () = checkBool "harden: garbage records never raise from client.step"
        (true, noCrash)
      (* Every garbage either errors or stays unconnected (never connects). *)
      val () = checkBool "harden: garbage never yields a connected client"
        (true, List.all
                 (fn g => let val (st, _) = TlsClient.step (cst0, g)
                          in not (TlsClient.isConnected st) end
                          handle _ => false)
                 garbages)

      val () = section "harden: ServerHello key_share with wrong-length key"
      (* X25519 shares are always 32 bytes; a 5-byte key must be rejected
         with illegal_parameter, not crash X25519.dh. *)
      val shortKeyRec = shRecord
        {legacyVersion = 0wx0303, legacyCompression = 0w0,
         keyShareKey = bytes [1, 2, 3, 4, 5]}
      val (cstSk, _) = TlsClient.step (cst0, shortKeyRec)
      val () = checkBool "harden: short X25519 key_share -> illegal_parameter"
        (true, alertIs (TlsClient.error cstSk, TlsAlert.IllegalParameter))

      val () = section "harden: illegal legacy fields rejected"
      (* legacy_version other than 0x0303 -> illegal_parameter (§4.1.3). *)
      val verRec = shRecord
        {legacyVersion = 0wx0302, legacyCompression = 0w0, keyShareKey = peerPub32}
      val (cstVer, _) = TlsClient.step (cst0, verRec)
      val () = checkBool "harden: SH legacy_version != 0x0303 -> illegal_parameter"
        (true, alertIs (TlsClient.error cstVer, TlsAlert.IllegalParameter))
      (* legacy_compression_method other than 0 -> illegal_parameter. *)
      val compRec = shRecord
        {legacyVersion = 0wx0303, legacyCompression = 0w1, keyShareKey = peerPub32}
      val (cstComp, _) = TlsClient.step (cst0, compRec)
      val () = checkBool "harden: SH legacy_compression != 0 -> illegal_parameter"
        (true, alertIs (TlsClient.error cstComp, TlsAlert.IllegalParameter))

      val () = section "harden: oversized record -> record_overflow"
      (* A TLSCiphertext whose length exceeds 2^14 + 256 must be rejected
         with record_overflow before any AEAD work. *)
      val (sst0, _) =
        let
          val (c0, ch) = TlsClient.startHandshake (clientCfg ())
          val chBody =
            case TlsRecord.decodePlaintext ch of
                SOME (r, _) =>
                  (case TlsHandshake.decodeMessage (#fragment r) of
                       SOME ({body, ...}, _) => body | _ => "")
              | _ => ""
          val s0 = TlsServer.receiveClientHello chBody
          val scfg = {
            x25519PrivateKey = clientX25519, p256PrivateKey = NONE,
            serverRandom = serverRandom,
            cipherSuite = TlsHandshake.suiteTlsAes128GcmSha256,
            legacySessionId = "", extensions = [], certChain = [],
            rsaPrivateKeyDer = "", sigAlg = TlsHandshake.sigRsaPssRsaSha256,
            now = 0, sigAlgs = []
          } : TlsServer.serverConfig
        in TlsServer.produceServerHello (s0, scfg) end
      val bigRecord = TlsRecord.encodeCiphertext
        {contentType = TlsRecord.ApplicationData,
         encryptedRecord = String.implode
           (List.tabulate (16384 + 257, fn _ => Char.chr 0))}
      val (sstBig, _) = TlsServer.step (sst0, bigRecord)
      val () = checkBool "harden: oversized ciphertext -> record_overflow"
        (true, alertIs (TlsServer.error sstBig, TlsAlert.RecordOverflow))
    in
      runCodecs ();
      runState ()
    end
end
