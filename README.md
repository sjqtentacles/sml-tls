# sml-tls

[![CI](https://github.com/sjqtentacles/sml-tls/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-tls/actions/workflows/ci.yml)

TLS 1.3 (RFC 8446) record layer, handshake messages, HKDF key schedule, and
client/server state machines for Standard ML -- a pure, **sans-IO** state
machine. The caller owns the transport: feed bytes received from the peer to
`TlsClient.step` / `TlsServer.step`, receive back the bytes to send, and put
them on the wire yourself. No sockets, no threads, no global state.

> [!WARNING]
> **Not for production security.** This is a reference / research implementation.
> Pure SML arithmetic is **not constant-time** (timing side-channel exposure on
> every RSA, AES, X25519, and ChaCha20 operation). There is no mechanized proof
> linking the HOL4 spec to the SML or CakeML code, and the library has had no
> security audit. Do not use it to protect real secrets or in any setting where a
> network adversary is present. See [`SECURITY.md`](SECURITY.md) for the full,
> honest trust boundary.

Part of the `sjqtentacles` monorepo of SML libraries. It builds on the
vendored crypto family:
[`sml-kdf`](https://github.com/sjqtentacles/sml-kdf) (HKDF),
[`sml-aead`](https://github.com/sjqtentacles/sml-aead) (AES-GCM / ChaCha20-Poly1305),
[`sml-x25519`](https://github.com/sjqtentacles/sml-x25519) (Curve25519 DH),
[`sml-codec`](https://github.com/sjqtentacles/sml-codec) (SHA-256),
[`sml-rsa`](https://github.com/sjqtentacles/sml-rsa) (RSA-PSS), and
[`sml-x509`](https://github.com/sjqtentacles/sml-x509) (certificate parsing).

## Features

- **Record layer** (`TlsRecord`): `TLSPlaintext` / `TLSCiphertext` encode and
  decode with streaming support (decode returns trailing bytes so a caller can
  parse a record stream).
- **Alert protocol** (`TlsAlert`): all RFC 8446 alert levels and descriptions,
  with an `Other` case that round-trips unmapped codes.
- **Handshake messages** (`TlsHandshake`): ClientHello, ServerHello,
  EncryptedExtensions, Certificate, CertificateVerify, Finished, and
  NewSessionTicket -- encode and decode against the RFC 8446 wire format.
  Extension framing (2-byte type / 2-byte length) is exposed as a reusable
  helper.
- **Key schedule** (`TlsKeySchedule`): the HKDF-based 1-RTT key schedule from
  RFC 8446 §7.1 -- `earlySecret`, `handshakeSecret`, `masterSecret`,
  `hkdfExpandLabel`, `deriveSecret`, traffic-key/IV expansion, and the
  Finished `verify_data` computation. Verified byte-for-byte against the
  RFC 8448 test vectors.
- **Client / server state machines** (`TlsClient` / `TlsServer`): pure
  `step : state * bytes -> state * bytes list` transitions. The opaque state
  carries the negotiated cipher suite, traffic keys, and transcript.

## Status

**533 tests passing on MLton and Poly/ML.**  Completed and interop-verified:

- Full 1-RTT handshake: ClientHello, ServerHello, EncryptedExtensions,
  Certificate, CertificateVerify (RSA-PSS, signed and verified), Finished.
- HelloRetryRequest + cookie with the §4.4.1 synthetic transcript-hash
  substitution.
- AEAD record protection (AES-128-GCM / ChaCha20-Poly1305) built into the
  state machine. `TlsRecordProtect` also does AES-256-GCM, but
  TLS_AES_256_GCM_SHA384 is not negotiated: the key schedule is SHA-256 only.
- X.509 certificate chain validation, hostname matching, validity window.
- `signature_algorithms` enforcement; 0-RTT/early_data reject; KeyUpdate;
  NewSessionTicket; full alert state machine.
- **Interop-verified against OpenSSL 3.6.0** (live TLS 1.3 handshake to
  CONNECTED, 6 real RFC-compliance bugs found and fixed by the differential),
  and later against OpenSSL 4.1.0 as client and as server (HelloRetryRequest,
  ChaCha20-Poly1305, KeyUpdate, and resumption for the server).
- **CakeML port (L0–L4):** the entire stack — crypto tower through the TLS
  state machine — is ported to and verified on the pinned CakeML v3400
  compiler.  An in-process client↔server 1-RTT handshake runs natively.
- **HOL4 formal proofs:** wire round-trips, key-schedule structure, and 8
  handshake-safety invariants machine-checked with 0 axioms / 0 cheats.
  See [`proof/PROOF_STATUS.md`](proof/PROOF_STATUS.md) for what is and is not
  proved.  See [`SECURITY.md`](SECURITY.md) for the complete trust boundary.

## Portability

Pure Standard ML using only the Basis library plus the vendored crypto
family -- no FFI, no threads. Verified on **MLton** and **Poly/ML**, with
identical, deterministic output across both.

## Building and testing

```sh
make test        # build + run the suite under MLton (default)
make test-poly   # run the suite under Poly/ML
make all-tests   # run under both
make clean
```

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
drives the RFC 8446 wire codec (records, alerts, handshake messages) and the
RFC 8448 key-schedule vectors from fixed byte constants, plus a single
sans-IO `TlsClient.startHandshake` transition. It does **not** open a
socket or run an actual client&lt;-&gt;server exchange -- see
[`test/test.sml`](test/test.sml) for the full sans-IO state-machine tests
(output is byte-identical under MLton and Poly/ML):

```
=== sml-tls demo ===

-- key schedule (RFC 8448 section 3 vectors) --
  earlySecret     = 33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a
  handshakeSecret = 1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac
  masterSecret    = 18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919

-- ClientHello encode/decode round-trip --
  encoded ClientHello message = 56 bytes
  msgType roundtrips     = true
  cipherSuites roundtrip  = true

-- TLSPlaintext record encode/decode --
  wire record = 61 bytes (5-byte header + fragment)
  contentType roundtrips  = true, trailing bytes = 0

-- Alert encode/decode round-trip --
  close_notify wire bytes = 0100
  roundtrips = true

-- TlsClient.startHandshake: one sans-IO state transition --
  bytes to send (ClientHello record) = 141
  isConnected                        = false
  negotiatedCipherSuite               = NONE (not negotiated until ServerHello)
```

## Usage

```sml
(* Client: start a 1-RTT handshake. *)
val clientPriv = (* 32-byte X25519 private key, from your RNG *)
val cfg = {
  x25519PrivateKey = clientPriv,
  p256PrivateKey = NONE,
  clientRandom = (* 32 bytes from your RNG *),
  legacySessionId = "",
  cipherSuites = [TlsHandshake.suiteTlsAes128GcmSha256],
  extensions = [],
  serverName = "www.example.com",
  trustStore = [rootCaDer],   (* DER certificates you trust; see below *)
  now = (* seconds since 1970-01-01 *),
  sigAlgs = []                (* [] means every scheme it can verify *)
} : TlsClient.clientConfig

val (cst, clientHelloRecord) = TlsClient.startHandshake cfg
(* Send clientHelloRecord on the wire. Feed whatever arrives to step, as it
   arrives, and send every string it returns: *)
val (cst', toSend) = TlsClient.step (cst, received)
(* Go on until TlsClient.isConnected cst', or until TlsClient.error cst' is
   SOME alert: then the connection has failed and must be closed. *)
```

### The trust store

`startHandshake` always checks the server's certificate chain against
`trustStore`, a list of DER certificates.

**An empty `trustStore` trusts nobody.** The handshake fails with
`unknown_ca` (alert 48) for every server. In earlier versions an empty
`trustStore` turned the check off, so any server was accepted. A program that
passed `trustStore = []` must now do one of these:

- pass the certificates it trusts: a self-signed root, or a server's own
  self-signed certificate;
- call `startHandshakeInsecure`, which skips the chain, hostname and validity
  checks. Anyone on the network path can then pose as the server. Use it for
  tests only.

Certificates between the server's and the trusted one are refused when they
are signed with MD5 or SHA-1, carry a critical extension the library does not
check, are not meant for servers (extended key usage), or issue for names
outside their name constraints. Of these rules only the name constraints hold
for a trusted certificate too.

Both functions require the server to sign the handshake with the key of the
certificate it sends.

`sigAlgs` uses the codes of RFC 8446 section 4.2.3. If you do not leave it
empty, include `0x0804` (RSA-PSS, needed for the handshake itself) and `0x0401`
if server certificates are signed with `sha256WithRSAEncryption`, as most RSA
certificates are. Earlier versions wrongly took `0x0804` for both.

```sml
(* Key schedule: verify against RFC 8448. *)
val earlySecret = TlsKeySchedule.earlySecret
  {psk = TlsKeySchedule.zeros}  (* no PSK *)
val handshakeSecret = TlsKeySchedule.handshakeSecret
  {earlySecret = earlySecret, dhe = sharedX25519Secret}
val masterSecret = TlsKeySchedule.masterSecret
  {handshakeSecret = handshakeSecret}
```

## API summary

| Structure | Function | Description |
| --- | --- | --- |
| `TlsRecord` | `encodePlaintext` / `decodePlaintext` | Wire codec for `TLSPlaintext`. |
| `TlsRecord` | `encodeCiphertext` / `decodeCiphertext` | Wire codec for `TLSCiphertext`. |
| `TlsAlert` | `encode` / `decode` | 2-byte alert body codec. |
| `TlsHandshake` | `encodeMessage` / `decodeMessage` | Handshake message framing (type + 3-byte length). |
| `TlsHandshake` | `encodeClientHello` / `decodeClientHello` | ClientHello body codec. |
| `TlsHandshake` | `encodeServerHello` / `decodeServerHello` | ServerHello body codec. |
| `TlsHandshake` | `encodeCertificate` / `decodeCertificate` | Certificate list codec. |
| `TlsHandshake` | `encodeCertificateVerify` / `decodeCertificateVerify` | CertificateVerify codec. |
| `TlsHandshake` | `encodeFinished` / `decodeFinished` | Finished verify_data codec. |
| `TlsHandshake` | `encodeNewSessionTicket` / `decodeNewSessionTicket` | NewSessionTicket codec. |
| `TlsKeySchedule` | `earlySecret` / `handshakeSecret` / `masterSecret` | The three HKDF-Extract stages. |
| `TlsKeySchedule` | `hkdfExpandLabel` | RFC 8446 HKDF-Expand-Label. |
| `TlsKeySchedule` | `deriveSecret` | RFC 8446 Derive-Secret. |
| `TlsKeySchedule` | `trafficKey` / `trafficIv` | Traffic key/IV expansion. |
| `TlsKeySchedule` | `finishedKey` / `finishedVerifyData` | Finished verify_data computation. |
| `TlsKeySchedule` | `schedule` | Full 1-RTT key schedule. |
| `TlsClient` | `startHandshake` | Produce a ClientHello record. The server's chain must lead to `trustStore`. |
| `TlsClient` | `startHandshakeInsecure` | The same without chain validation, for tests only. |
| `TlsClient` | `step` | Feed received bytes; get updated state + bytes to send. |
| `TlsServer` | `receiveClientHello` / `produceServerHello` | Server-side handshake initiation. |

## Sans-IO design

This library implements the TLS 1.3 protocol *logic* with no network I/O.
The caller is responsible for:

1. Generating randomness (client/server random, X25519 private keys).
2. Putting outgoing records on the wire.
3. Closing the connection when `error` reports an alert.

Record encryption and decryption happen inside `step`.

This makes the handshake fully deterministic and testable against fixed
RFC 8448 vectors: identical inputs produce byte-identical outputs on both
MLton and Poly/ML.

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-tls
smlpkg sync
```

Then reference the library basis from your own `.mlb`:

```
lib/github.com/sjqtentacles/sml-tls/sml-tls.mlb
```

For Poly/ML, `use` the sources listed in `sources.mlb` in order (the
vendored crypto family first, then `tls.sig` and `tls.sml`).

## License

MIT. See [LICENSE](LICENSE).
