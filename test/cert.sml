(* Tests for certificate-chain validation (Track A2, Phase 3).

   Golden-chain fixtures (valid, expired, wrong-name, untrusted-CA,
   path-length-violation, bad-signature) are generated offline by a
   committed openssl script (test/fixtures/certs/gen.sh) and committed as
   DER/PEM under `test/fixtures/certs/`. Each fixture asserts the exact
   accept/alert outcome. No network access at test time.

   This file is self-contained for hex helpers; the A2 subagent owns it
   exclusively. *)

structure CertTests =
struct
  open Harness

  (* ---- Hex helpers (copied from test.sml so this file is standalone) ---- *)
  fun nib c =
    if c >= #"0" andalso c <= #"9" then Char.ord c - Char.ord #"0"
    else if c >= #"a" andalso c <= #"f" then Char.ord c - Char.ord #"a" + 10
    else if c >= #"A" andalso c <= #"F" then Char.ord c - Char.ord #"A" + 10
    else ~1

  fun fromHex s =
    let
      fun isSpace c = c = #" " orelse c = #"\n" orelse c = #"\t" orelse c = #"\r"
      val cleaned = String.implode (List.filter (not o isSpace) (String.explode s))
      val n = String.size cleaned
      fun loop (i, acc) =
        if i >= n then String.implode (List.rev acc)
        else
          let
            val hi = nib (String.sub (cleaned, i))
            val lo = if i + 1 < n then nib (String.sub (cleaned, i + 1)) else 0
          in
            if hi < 0 orelse lo < 0 then raise Fail "bad hex"
            else loop (i + 2, Char.chr (hi * 16 + lo) :: acc)
          end
    in
      loop (0, [])
    end

  fun toHex s =
    let
      fun one c =
        let val v = Char.ord c
            val h = v div 16 and l = v mod 16
            fun d n = if n < 10 then Char.chr (Char.ord #"0" + n)
                      else Char.chr (Char.ord #"a" + n - 10)
        in String.implode [d h, d l] end
    in String.concat (List.map one (String.explode s)) end

  fun bytesEq (a, b) = String.size a = String.size b andalso a = b

  fun bytes [] = ""
    | bytes (n :: ns) = String.str (Char.chr n) ^ bytes ns

  fun str2 a b = bytes [a, b]

  (* ---- File reading ----
     Reads a binary file (relative to the repo root, where the test binary
     is run) as a raw byte string. Works under both MLton and Poly/ML. *)
  fun readDerFile path =
    let
      val ins = BinIO.openIn path
      val content = BinIO.inputAll ins
      val () = BinIO.closeIn ins
    in
      Byte.bytesToString content
    end

  val fixturesDir = "test/fixtures/certs"

  fun readFixture name = readDerFile (fixturesDir ^ "/" ^ name)

  (* ---- signature algorithm constants (RFC 8446 §4.2.3) ---- *)
  val rsaPkcs1Sha256 = 0wx0401 : Word16.word
  val rsaPkcs1Sha384 = 0wx0501 : Word16.word
  val rsaPssRsaeSha256 = 0wx0804 : Word16.word
  val rsaPssSha256   = 0wx0809 : Word16.word

  (* A reasonable sigAlgs list for the tests: includes the PKCS#1 v1.5
     SHA-256 alg our fixtures use, plus a PSS variant. *)
  val sigAlgs = [rsaPkcs1Sha256, rsaPssSha256, rsaPkcs1Sha384]

  (* "now" inside the validity window of the leaf/intermediate/root
     fixtures (Jun 2026 - Sep 2028). Pick Jan 1 2027 00:00:00 UTC. *)
  val now = 1798761600        (* 2027-01-01T00:00:00Z *)

  (* ---- result pretty-printing (for failure diagnostics) ---- *)
  fun alertName a =
    case a of
      TlsAlert.CloseNotify              => "CloseNotify"
    | TlsAlert.UnexpectedMessage        => "UnexpectedMessage"
    | TlsAlert.BadRecordMac             => "BadRecordMac"
    | TlsAlert.RecordOverflow           => "RecordOverflow"
    | TlsAlert.HandshakeFailure         => "HandshakeFailure"
    | TlsAlert.BadCertificate           => "BadCertificate"
    | TlsAlert.UnsupportedCertificate   => "UnsupportedCertificate"
    | TlsAlert.CertificateRevoked       => "CertificateRevoked"
    | TlsAlert.CertificateExpired       => "CertificateExpired"
    | TlsAlert.CertificateUnknown       => "CertificateUnknown"
    | TlsAlert.IllegalParameter         => "IllegalParameter"
    | TlsAlert.UnknownCa                => "UnknownCa"
    | TlsAlert.AccessDenied             => "AccessDenied"
    | TlsAlert.DecodeError              => "DecodeError"
    | TlsAlert.DecryptError             => "DecryptError"
    | TlsAlert.ProtocolVersion          => "ProtocolVersion"
    | TlsAlert.InsufficientSecurity     => "InsufficientSecurity"
    | TlsAlert.InternalError            => "InternalError"
    | TlsAlert.UserCancelled            => "UserCancelled"
    | TlsAlert.MissingExtension         => "MissingExtension"
    | TlsAlert.UnsupportedExtension     => "UnsupportedExtension"
    | TlsAlert.UnrecognizedName         => "UnrecognizedName"
    | TlsAlert.BadCertificateStatus     => "BadCertificateStatus"
    | TlsAlert.UnknownPskIdentity       => "UnknownPskIdentity"
    | TlsAlert.CertificateRequired      => "CertificateRequired"
    | TlsAlert.NoApplicationProtocol    => "NoApplicationProtocol"
    | TlsAlert.Other w                  => "Other(0x" ^ Word8.toString w ^ ")"

  fun resultName r =
    case r of
      TlsCertVerify.Valid        => "Valid"
    | TlsCertVerify.Invalid a    => "Invalid " ^ alertName a

  (* Assert that [actual] equals [expected], printing both on failure. *)
  fun checkResult (name, expected, actual) =
    if expected = actual then check name true
    else
      let
        val () = print ("  FAIL - " ^ name ^ ": expected "
                        ^ resultName expected ^ " got "
                        ^ resultName actual ^ "\n")
      in
        check name false
      end

  (* The thunk-based check helpers let the test suite report a clean single
     failure for each assertion even when the implementation is still a
     `raise Fail "todo"` stub. Without them, an uncaught Fail would crash
     the whole test binary before later suites could run. *)

  (* Capture the outcome of a thunk: either SOME value or NONE with a
     printed diagnostic. *)
  fun try name thunk =
    let
      val r = ref NONE
      val v = (thunk () handle e =>
                 (r := SOME (exnMessage e);
                  TlsCertVerify.Invalid TlsAlert.InternalError))
    in
      case !r of
          SOME msg =>
            (print ("  FAIL - " ^ name ^ ": raised " ^ msg ^ "\n");
             NONE)
        | NONE => SOME v
    end

  fun tryBool name thunk =
    let
      val r = ref NONE
      val v = (thunk () handle e => (r := SOME (exnMessage e); false))
    in
      case !r of
          SOME msg =>
            (print ("  FAIL - " ^ name ^ ": raised " ^ msg ^ "\n");
             NONE)
        | NONE => SOME v
    end

  fun checkBoolThunk (name, expected, thunk) =
    case tryBool name thunk of
        NONE => check name false   (* already printed the raised line *)
      | SOME actual => check name (expected = actual)

  fun checkResultThunk (name, expected, thunk) =
    case try name thunk of
        NONE => check name false
      | SOME actual =>
          if expected = actual then check name true
          else
            let
              val () = print ("  FAIL - " ^ name ^ ": expected "
                              ^ resultName expected ^ " got "
                              ^ resultName actual ^ "\n")
            in
              check name false
            end

  (* ---- fixtures ---- *)
  val rootDer          = readFixture "root.der"
  val intermediateDer  = readFixture "intermediate.der"
  val leafDer          = readFixture "leaf.der"
  val expiredDer       = readFixture "expired-leaf.der"
  val wrongnameDer     = readFixture "wrongname-leaf.der"
  val untrustedRootDer = readFixture "untrusted-root.der"
  val untrustedLeafDer = readFixture "untrusted-leaf.der"
  val pathlenInterDer  = readFixture "pathlen-intermediate.der"
  val pathlenSubcaDer  = readFixture "pathlen-subca.der"
  val pathlenLeafDer   = readFixture "pathlen-leaf.der"
  val badsigInterDer   = readFixture "badsig-intermediate.der"

  (* The valid 3-cert chain, leaf-first. *)
  val validChain = [leafDer, intermediateDer, rootDer]

  (* The single trusted root for the valid-chain tests. *)
  val validTrust = [rootDer]

  fun run () =
    let
      val () = section "Certificate validation (A2)"

      (* ---- matchHostname unit tests (RFC 6125 wildcard rules) ---- *)
      val () = section "Certificate validation (A2) - matchHostname"

      (* Exact match. *)
      val () = checkBoolThunk ("exact match",
        true, fn () => TlsCertVerify.matchHostname {host = "www.example.com",
                                                    certName = "www.example.com"})

      (* Case-insensitive ASCII comparison. *)
      val () = checkBoolThunk ("case-insensitive match",
        true, fn () => TlsCertVerify.matchHostname {host = "WWW.EXAMPLE.com",
                                                    certName = "www.example.com"})

      (* Wildcard in leftmost label: `*.example.com` matches `x.example.com`. *)
      val () = checkBoolThunk ("wildcard matches single left label",
        true, fn () => TlsCertVerify.matchHostname {host = "x.example.com",
                                                    certName = "*.example.com"})

      (* Wildcard does NOT match the bare parent domain. *)
      val () = checkBoolThunk ("wildcard does not match parent",
        false, fn () => TlsCertVerify.matchHostname {host = "example.com",
                                                     certName = "*.example.com"})

      (* Wildcard does NOT match multi-label left. *)
      val () = checkBoolThunk ("wildcard does not match multi left labels",
        false, fn () => TlsCertVerify.matchHostname {host = "x.y.example.com",
                                                     certName = "*.example.com"})

      (* Wildcard only valid in the leftmost label. *)
      val () = checkBoolThunk ("non-leftmost wildcard is literal",
        false, fn () => TlsCertVerify.matchHostname {host = "a.b.example.com",
                                                     certName = "a.*.example.com"})

      (* Wildcard does not match empty left label. *)
      val () = checkBoolThunk ("wildcard requires a left label",
        false, fn () => TlsCertVerify.matchHostname {host = ".example.com",
                                                     certName = "*.example.com"})

      (* Mismatch on exact. *)
      val () = checkBoolThunk ("exact mismatch",
        false, fn () => TlsCertVerify.matchHostname {host = "www.other.com",
                                                     certName = "www.example.com"})

      (* ---- verifyChain fixture tests ---- *)
      val () = section "Certificate validation (A2) - verifyChain"

      (* 1. Valid 3-cert chain -> Valid. *)
      val () = checkResultThunk ("valid 3-cert chain",
        TlsCertVerify.Valid,
        fn () => TlsCertVerify.verifyChain {chain    = validChain,
                                            trust    = validTrust,
                                            hostname = "www.example.com",
                                            now      = now,
                                            sigAlgs  = sigAlgs})

      (* 1b. Valid chain, host matched via wildcard SAN (`*.example.com`). *)
      val () = checkResultThunk ("valid chain wildcard host",
        TlsCertVerify.Valid,
        fn () => TlsCertVerify.verifyChain {chain    = validChain,
                                            trust    = validTrust,
                                            hostname = "foo.example.com",
                                            now      = now,
                                            sigAlgs  = sigAlgs})

      (* 2. Expired leaf -> Invalid CertificateExpired. *)
      val () = checkResultThunk ("expired leaf",
        TlsCertVerify.Invalid TlsAlert.CertificateExpired,
        fn () => TlsCertVerify.verifyChain
          {chain    = [expiredDer, intermediateDer, rootDer],
           trust    = validTrust,
           hostname = "www.example.com",
           now      = now,
           sigAlgs  = sigAlgs})

      (* 3. Wrong hostname (SAN doesn't match) -> Invalid UnrecognizedName. *)
      val () = checkResultThunk ("wrong hostname",
        TlsCertVerify.Invalid TlsAlert.UnrecognizedName,
        fn () => TlsCertVerify.verifyChain {chain    = validChain,
                                            trust    = validTrust,
                                            hostname = "www.other.com",
                                            now      = now,
                                            sigAlgs  = sigAlgs})

      (* 4. Untrusted root (chain doesn't lead to a trust anchor). *)
      val () = checkResultThunk ("untrusted root",
        TlsCertVerify.Invalid TlsAlert.UnknownCa,
        fn () => TlsCertVerify.verifyChain
          {chain    = [untrustedLeafDer, untrustedRootDer],
           trust    = validTrust,
           hostname = "www.example.com",
           now      = now,
           sigAlgs  = sigAlgs})

      (* 5. pathLen violation: pathlen-intermediate (pathLen=0) signs another
            CA, which signs the leaf. The sub-CA link is the violation. *)
      val () = checkResultThunk ("pathLen violation",
        TlsCertVerify.Invalid TlsAlert.BadCertificate,
        fn () => TlsCertVerify.verifyChain
          {chain    = [pathlenLeafDer, pathlenSubcaDer, pathlenInterDer, rootDer],
           trust    = validTrust,
           hostname = "www.example.com",
           now      = now,
           sigAlgs  = sigAlgs})

      (* The same limit on an anchor found only in the trust store. *)
      fun underPathlen chain = TlsCertVerify.verifyChain
        {chain = chain, trust = [pathlenInterDer], hostname = "www.example.com",
         now = now, sigAlgs = sigAlgs}
      val () = checkResultThunk ("pathLen violation of an anchor that is not sent",
        TlsCertVerify.Invalid TlsAlert.BadCertificate,
        fn () => underPathlen [pathlenLeafDer, pathlenSubcaDer])

      (* 6. Bad signature on intermediate (tampered DER). *)
      val () = checkResultThunk ("bad signature on intermediate",
        TlsCertVerify.Invalid TlsAlert.DecryptError,
        fn () => TlsCertVerify.verifyChain
          {chain    = [leafDer, badsigInterDer, rootDer],
           trust    = validTrust,
           hostname = "www.example.com",
           now      = now,
           sigAlgs  = sigAlgs})

      (* 7. Signature algorithm not in the acceptable list: the leaf is
            sha256WithRsaEncryption (0x0401); supply a list that omits it. *)
      val () = checkResultThunk ("sigAlg not in acceptable list",
        TlsCertVerify.Invalid TlsAlert.BadCertificate,
        fn () => TlsCertVerify.verifyChain
          {chain    = validChain,
           trust    = validTrust,
           hostname = "www.example.com",
           now      = now,
           sigAlgs  = [rsaPssSha256]})

      (* 8. Empty chain -> Invalid BadCertificate (no leaf to validate). *)
      val () = checkResultThunk ("empty chain",
        TlsCertVerify.Invalid TlsAlert.BadCertificate,
        fn () => TlsCertVerify.verifyChain {chain    = [],
                                            trust    = validTrust,
                                            hostname = "www.example.com",
                                            now      = now,
                                            sigAlgs  = sigAlgs})

      (* 9. Wrongname leaf in a chain -> Invalid UnrecognizedName
            (chain is structurally valid; only the name check fails). *)
      val () = checkResultThunk ("wrongname leaf chain",
        TlsCertVerify.Invalid TlsAlert.UnrecognizedName,
        fn () => TlsCertVerify.verifyChain
          {chain    = [wrongnameDer, intermediateDer, rootDer],
           trust    = validTrust,
           hostname = "www.example.com",
           now      = now,
           sigAlgs  = sigAlgs})

      (* 10. A self-signed certificate made with another key, but with the
             subject, issuer and serial number of the trusted root (and a SAN
             for the host), is not the root. *)
      val bothAlgs = [rsaPkcs1Sha256, rsaPssRsaeSha256]
      val forgedDer = readFixture "forged-root.der"
      fun verify (chain, trust, sigAlgs, now) =
        TlsCertVerify.verifyChain {chain = chain, trust = trust,
                                   hostname = "www.example.com",
                                   now = now, sigAlgs = sigAlgs}
      val () = checkResultThunk ("forged copy of the root as leaf",
        TlsCertVerify.Invalid TlsAlert.DecryptError,
        fn () => verify ([forgedDer], validTrust, bothAlgs, now))
      val () = checkResultThunk ("forged copy of the root, real root sent too",
        TlsCertVerify.Invalid TlsAlert.DecryptError,
        fn () => verify ([forgedDer, rootDer], validTrust, bothAlgs, now))
      (* The same bytes in the trust store do make it an anchor. *)
      val () = checkResultThunk ("self-signed certificate that is the anchor",
        TlsCertVerify.Valid,
        fn () => verify ([forgedDer], [rootDer, forgedDer], [rsaPssRsaeSha256], now))
      val () = checkResultThunk ("root left out of the chain",
        TlsCertVerify.Valid,
        fn () => verify ([leafDer, intermediateDer], validTrust, sigAlgs, now))

      (* 11. SignatureScheme codes (RFC 8446 sec 4.2.3): PKCS#1 v1.5 is
             0x0401, not 0x0804; RSASSA-PSS goes under 0x0804 or 0x0809. *)
      val () = checkResultThunk ("PKCS#1 certificate under rsa_pkcs1_sha256",
        TlsCertVerify.Valid,
        fn () => verify (validChain, validTrust, [0wx0401], now))
      val () = checkResultThunk ("PKCS#1 certificate not under rsa_pss_rsae_sha256",
        TlsCertVerify.Invalid TlsAlert.BadCertificate,
        fn () => verify (validChain, validTrust, [0wx0804], now))
      val pssChain = [readFixture "pss-leaf.der"]
      val pssTrust = [readFixture "cv-leaf.der"]
      val () = checkResultThunk ("PSS certificate under rsa_pss_rsae_sha256",
        TlsCertVerify.Valid, fn () => verify (pssChain, pssTrust, [0wx0804], now))
      val () = checkResultThunk ("PSS certificate under rsa_pss_pss_sha256",
        TlsCertVerify.Valid, fn () => verify (pssChain, pssTrust, [0wx0809], now))
      val () = checkResultThunk ("PSS certificate not under rsa_pkcs1_sha256",
        TlsCertVerify.Invalid TlsAlert.BadCertificate,
        fn () => verify (pssChain, pssTrust, [0wx0401], now))

      (* 12. Times before 1970: valid 1969-12-31T23:59:59Z (~1) to
             1970-01-01T00:01:00Z (60), both ends included. *)
      val oldDer = readFixture "pre1970.der"
      fun old now = verify ([oldDer], [oldDer], bothAlgs, now)
      val expired = TlsCertVerify.Invalid TlsAlert.CertificateExpired
      val () = checkResultThunk ("now = ~2, before notBefore", expired, fn () => old ~2)
      val () = checkResultThunk ("now = ~1, at notBefore", TlsCertVerify.Valid, fn () => old ~1)
      val () = checkResultThunk ("now = 0", TlsCertVerify.Valid, fn () => old 0)
      val () = checkResultThunk ("now = 60, at notAfter", TlsCertVerify.Valid, fn () => old 60)
      val () = checkResultThunk ("now = 61, after notAfter", expired, fn () => old 61)
      val () = checkResultThunk ("now = ~86400", expired, fn () => old ~86400)

      (* 13. Paths made by gen-path.sh. The intermediates share one subject and
             key, so each can stand above each leaf. *)
      val () = section "Certificate validation - the path (RFC 5280)"
      fun path name = readFixture ("path/" ^ name ^ ".der")
      val anchor = readFixture "cv-leaf.der"
      fun verifyPath (chain, trust, host) =
        TlsCertVerify.verifyChain {chain = List.map path chain, trust = trust,
                                   hostname = host, now = now, sigAlgs = bothAlgs}
      val www = "www.example.com"
      fun checkPath (name, expected, chain) = checkResultThunk ("path: " ^ name,
        expected, fn () => verifyPath (chain, [anchor], www))
      val valid = TlsCertVerify.Valid
      val bad = TlsCertVerify.Invalid TlsAlert.BadCertificate
      val unsupported = TlsCertVerify.Invalid TlsAlert.UnsupportedCertificate

      val () = List.app checkPath [
        ("plain intermediate", valid, ["leaf-www", "ca-plain"]),
        (* RFC 8446 sec 4.4.2.4 *)
        ("SHA-1 intermediate", bad, ["leaf-www", "ca-sha1"]),
        ("SHA-1 PSS intermediate", bad, ["leaf-www", "ca-pss-sha1"]),
        ("MD5 intermediate", bad, ["leaf-www", "ca-md5"]),
        ("SHA-1 leaf", bad, ["leaf-sha1", "ca-plain"]),
        (* RFC 5280 sec 4.2 *)
        ("unknown critical extension in the intermediate", unsupported,
         ["leaf-www", "ca-unknown-critical"]),
        ("unknown critical extension in the leaf", unsupported,
         ["leaf-unknown-critical", "ca-plain"]),
        ("unknown critical extension two levels up", unsupported,
         ["leaf-www", "ca-under-top", "top-unknown-critical"]),
        ("unknown extension that is not critical", valid, ["leaf-www", "ca-unknown"]),
        ("critical policyConstraints", unsupported, ["leaf-www", "ca-policy-critical"]),
        ("unreadable nameConstraints", unsupported, ["leaf-www", "ca-bad-nc"]),
        ("intermediate for codeSigning only", bad, ["leaf-www", "ca-eku-code"]),
        ("intermediate for serverAuth", valid, ["leaf-www", "ca-eku-server"]),
        ("leaf keyUsage without digitalSignature", bad,
         ["leaf-no-signature", "ca-plain"]),
        (* nameConstraints, RFC 5280 sec 4.2.1.10 *)
        ("DNS name in the permitted subtree", valid, ["leaf-www", "ca-nc-dns"]),
        ("wildcard in the permitted subtree", valid, ["leaf-wildcard", "ca-nc-dns"]),
        ("DNS name outside the permitted subtree, not critical", bad,
         ["leaf-www", "ca-nc-dns-other"]),
        ("ample.com does not permit example.com", bad, ["leaf-www", "ca-nc-dns-suffix"]),
        (".www.example.com does not permit www.example.com", bad,
         ["leaf-www", "ca-nc-dns-dot"]),
        ("one DNS name of two outside the permitted subtree", bad,
         ["leaf-two", "ca-nc-dns"]),
        ("excluded DNS name, in another case", bad, ["leaf-www", "ca-nc-dns-excluded"]),
        ("wildcard that covers an excluded name", bad,
         ["leaf-wildcard", "ca-nc-dns-excluded"]),
        ("every DNS name excluded", bad, ["leaf-www", "ca-nc-dns-none"]),
        ("commonName used as the host name, permitted", valid, ["leaf-cn-only", "ca-nc-dns"]),
        ("commonName used as the host name, not permitted", bad,
         ["leaf-cn-only", "ca-nc-dns-other"]),
        ("constraint two levels up", bad, ["leaf-www", "ca-under-top", "top-nc-dns-other"]),
        ("no constraint two levels up", valid, ["leaf-www", "ca-under-top", "top-plain"]),
        ("IP address in the permitted subtree", valid, ["leaf-ip", "ca-nc-ip"]),
        ("IP address outside the permitted subtree", bad, ["leaf-ip-other", "ca-nc-ip"]),
        ("excluded IP address", bad, ["leaf-ip", "ca-nc-ip-excluded"]),
        ("IP address outside the excluded subtree", valid,
         ["leaf-ip-other", "ca-nc-ip-excluded"]),
        ("IP constraint, leaf without IP address", valid, ["leaf-www", "ca-nc-ip"]),
        ("URI constraint, leaf without URI", valid, ["leaf-www", "ca-nc-uri"]),
        ("URI constraint is not implemented: leaf with a URI", bad,
         ["leaf-uri", "ca-nc-uri"]),
        ("a permitted subtree of just a dot permits nothing", bad,
         ["leaf-www", "ca-nc-dns-root"]),
        ("constraint with an unknown name tag", unsupported, ["leaf-www", "ca-nc-bad-tag"]),
        ("more name comparisons than allowed", bad, ["leaf-many", "ca-nc-many"]),
        ("many names, no constraint", valid, ["leaf-many", "ca-plain"]),
        ("many constraints, few names", valid, ["leaf-www", "ca-nc-many"]),
        ("critical certificatePolicies, policyMappings and inhibitAnyPolicy", valid,
         ["leaf-www", "ca-policies"]),
        ("subject in the permitted directory, other case and spacing", valid,
         ["leaf-www", "ca-nc-dir"]),
        ("subject outside the permitted directory", bad, ["leaf-two", "ca-nc-dir"]),
        ("excluded directory is not implemented", bad, ["leaf-www", "ca-nc-dir-excluded"])]
      val () = checkResultThunk ("path: address in the commonName, IP constraint", bad,
        fn () => verifyPath (["leaf-ip-cn", "ca-nc-ip-excluded"], [anchor], "10.1.2.3"))
      val () = checkResultThunk ("path: address in the commonName, no constraint", valid,
        fn () => verifyPath (["leaf-ip-cn", "ca-plain"], [anchor], "10.1.2.3"))

      val () = checkResultThunk ("path: a lone * covers an excluded single label", bad,
        fn () => verifyPath (["leaf-star", "ca-nc-dns-localhost"], [anchor], "localhost"))
      val () = checkResultThunk ("path: a lone *, no constraint", valid,
        fn () => verifyPath (["leaf-star", "ca-plain"], [anchor], "localhost"))

      (* A trust anchor's own name constraints apply, sent or not. *)
      fun checkAnchor (name, expected, chain, trust) = checkResultThunk
        ("path: " ^ name, expected, fn () => verifyPath (chain, [path trust], www))
      val () = List.app checkAnchor [
        ("anchor that permits the name", valid, ["leaf-www"], "ca-nc-dns"),
        ("anchor that permits another name", bad, ["leaf-www"], "ca-nc-dns-other"),
        ("anchor that permits another name, sent too", bad,
         ["leaf-www", "ca-nc-dns-other"], "ca-nc-dns-other"),
        ("anchor that excludes the name", bad, ["leaf-www"], "ca-nc-dns-excluded"),
        ("anchor that permits another name, two levels up", bad,
         ["leaf-www", "ca-under-top"], "top-nc-dns-other"),
        ("anchor that permits another name than the commonName", bad,
         ["leaf-cn-only"], "ca-nc-dns-other"),
        ("anchor with unreadable constraints", bad, ["leaf-www"], "ca-bad-nc")]

      (* Otherwise a trust anchor is trusted as it is. *)
      val md5Root = path "md5-root"
      val () = checkResultThunk ("path: MD5-signed anchor, not sent", valid,
        fn () => verifyPath (["md5-root-leaf"], [md5Root], www))
      val () = checkResultThunk ("path: MD5-signed anchor, sent too", valid,
        fn () => verifyPath (["md5-root-leaf", "md5-root"], [md5Root], www))
      val () = checkResultThunk ("path: SHA-1-signed anchor", valid,
        fn () => verifyPath (["leaf-www", "ca-sha1"], [path "ca-sha1"], www))
      (* The server sends a cross-signed copy of a CA that is itself trusted. *)
      val () = checkResultThunk ("path: anchor preferred to its SHA-1 cross-certificate",
        valid, fn () => verifyPath (["leaf-www", "ca-sha1"], [anchor, path "ca-plain"], www))
    in
      ()
    end
end
