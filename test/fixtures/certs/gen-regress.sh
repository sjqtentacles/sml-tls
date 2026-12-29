#!/bin/sh
# gen-regress.sh - fixtures for the certificate regression tests, all using the
# committed cv-key.pem. It leaves the certificates made by gen.sh alone.
#
#   forged-root.der - self-signed with OUR key, but with the subject, issuer
#                     and serial number of root.der, and SAN www.example.com
#   pre1970.der     - self-signed, valid 1969-12-31T23:59:59Z to
#                     1970-01-01T00:01:00Z, SAN www.example.com
#   pss-leaf.der    - leaf signed by cv-leaf.der with RSASSA-PSS / SHA-256,
#                     SAN www.example.com
#
# Regenerate with:  sh test/fixtures/certs/gen-regress.sh
# (needs root.pem and cv-leaf.pem; requires openssl 3.4 or later)

set -e
cd "$(dirname "$0")"

openssl req -x509 -new -key cv-key.pem -sha256 -days 36500 \
  -subj "/C=US/O=sjqtentacles/CN=sml-tls Test Root CA" \
  -set_serial "0x$(openssl x509 -in root.pem -noout -serial | cut -d= -f2)" \
  -addext "subjectAltName=DNS:www.example.com" \
  -outform DER -out forged-root.der

openssl req -x509 -new -key cv-key.pem -sha256 \
  -not_before 19691231235959Z -not_after 19700101000100Z \
  -subj "/CN=www.example.com" -set_serial 1 \
  -addext "subjectAltName=DNS:www.example.com" \
  -outform DER -out pre1970.der

openssl req -new -key cv-key.pem -subj "/CN=www.example.com" |
  openssl x509 -req -CA cv-leaf.pem -CAkey cv-key.pem -set_serial 2 -days 36500 \
    -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 \
    -extfile /dev/fd/3 -outform DER -out pss-leaf.der 3<<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:www.example.com
EXT
