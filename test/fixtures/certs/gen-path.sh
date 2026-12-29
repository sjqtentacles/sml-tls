#!/bin/sh
# gen-path.sh - fixtures for critical extensions, name constraints and weak
# signatures in a certification path. Output goes to path/, all with the
# committed cv-key.pem; the trust anchor is cv-leaf.der (CN=example.test).
#
#   ca-*.der   intermediates, all with the SAME subject, signed by the anchor,
#              so that any of them can stand above any of the leaves
#   leaf-*.der leaves signed by that intermediate
#   top-*.der  a CA signed by the anchor; ca-under-top.der is the intermediate
#              signed by it, for constraints two levels up
#   md5-root.der, md5-root-leaf.der  an MD5-signed root and a leaf below it
#
# Regenerate with:  sh test/fixtures/certs/gen-path.sh
# (needs cv-leaf.pem and cv-key.pem; requires openssl 3.x)

set -e
cd "$(dirname "$0")"
mkdir -p path
CA="/O=Path Test/CN=Path Test CA"
CABITS="basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign"
serial=100

# mk OUT SUBJECT ISSUER-PEM DIGEST-OPTIONS   (extensions on stdin)
mk () {
  serial=$((serial + 1))
  cat > .path.ext
  openssl req -new -key cv-key.pem -subj "$2" |
    openssl x509 -req -CA "$3" -CAkey cv-key.pem -set_serial $serial \
      -days 36500 $4 -extfile .path.ext -outform DER -out "path/$1.der"
}
ca () {    # ca NAME DIGEST-OPTIONS EXTRA-EXTENSION-LINES
  printf '%s\n%s\n' "$CABITS" "$3" | mk "ca-$1" "$CA" cv-leaf.pem "$2"
}
leaf () {  # leaf NAME SUBJECT DIGEST-OPTIONS EXTENSION-LINES
  printf 'basicConstraints=critical,CA:FALSE\n%s\n' "$4" |
    mk "leaf-$1" "$2" .path.pem "$3"
}
S=-sha256
PSS1="-sha1 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:20"

ca plain "$S" ""
openssl x509 -in path/ca-plain.der -out .path.pem
ca sha1 -sha1 ""
ca md5 -md5 ""
ca pss-sha1 "$PSS1" ""
ca unknown-critical "$S" "1.2.3.4=critical,DER:0500"
ca unknown "$S" "1.2.3.4=DER:0500"
ca policy-critical "$S" "policyConstraints=critical,requireExplicitPolicy:0"
ca bad-nc "$S" "2.5.29.30=critical,DER:0500"
ca eku-code "$S" "extendedKeyUsage=critical,codeSigning"
ca eku-server "$S" "extendedKeyUsage=critical,serverAuth,clientAuth"
ca nc-dns "$S" "nameConstraints=critical,permitted;DNS:example.com"
ca nc-dns-other "$S" "nameConstraints=permitted;DNS:other.com"
ca nc-dns-suffix "$S" "nameConstraints=critical,permitted;DNS:ample.com"
ca nc-dns-dot "$S" "nameConstraints=critical,permitted;DNS:.www.example.com"
ca nc-dns-excluded "$S" "nameConstraints=critical,excluded;DNS:WWW.example.com"
ca nc-dns-none "$S" "2.5.29.30=critical,DER:3006A10430028200"
ca nc-ip "$S" "nameConstraints=critical,permitted;IP:10.0.0.0/255.0.0.0"
ca nc-ip-excluded "$S" "nameConstraints=critical,excluded;IP:10.0.0.0/255.0.0.0"
ca nc-uri "$S" "nameConstraints=critical,permitted;URI:example.com"
ca nc-dir "$S" "nameConstraints=critical,permitted;dirName:good
[good]
O=Good Org"
ca nc-dir-excluded "$S" "nameConstraints=critical,excluded;dirName:good
[good]
O=Good Org"

W=subjectAltName=DNS:www.example.com
leaf www "/O=Good  ORG/CN=x" "$S" "$W"
leaf sha1 "/CN=x" -sha1 "$W"
leaf unknown-critical "/CN=x" "$S" "$W
1.2.3.4=critical,DER:0500"
leaf no-signature "/CN=x" "$S" "$W
keyUsage=critical,keyEncipherment"
leaf wildcard "/CN=x" "$S" "subjectAltName=DNS:*.example.com"
leaf cn-only "/CN=www.example.com" "$S" ""
leaf ip "/CN=x" "$S" "$W,IP:10.1.2.3"
leaf ip-other "/CN=x" "$S" "$W,IP:11.1.2.3"
leaf ip-cn "/CN=10.1.2.3" "$S" ""
leaf uri "/CN=x" "$S" "$W,URI:https://www.example.com/"
leaf two "/CN=x" "$S" "$W,DNS:www.example.org"

for t in plain nc-dns-other unknown-critical; do
  case $t in
    plain) e= ;;
    nc-dns-other) e="nameConstraints=critical,permitted;DNS:other.com" ;;
    unknown-critical) e="1.2.3.4=critical,DER:0500" ;;
  esac
  printf '%s\n%s\n' "$CABITS" "$e" |
    mk "top-$t" "/O=Path Test/CN=Path Test Top CA" cv-leaf.pem "$S"
done
openssl x509 -in path/top-plain.der -out .path.pem
echo "$CABITS" | mk ca-under-top "$CA" .path.pem "$S"

openssl req -x509 -new -key cv-key.pem -md5 -days 36500 -set_serial 99 \
  -subj "/CN=Path Test MD5 Root" -addext "keyUsage=critical,keyCertSign" \
  -outform DER -out path/md5-root.der
openssl x509 -in path/md5-root.der -out .path.pem
leaf under-md5-root "/CN=x" "$S" "$W"
mv path/leaf-under-md5-root.der path/md5-root-leaf.der

ca nc-dns-localhost "$S" "nameConstraints=critical,excluded;DNS:localhost"
ca nc-dns-root "$S" "2.5.29.30=critical,DER:3007A005300382012E"
ca nc-bad-tag "$S" "2.5.29.30=critical,DER:300FA00D300BA2096F746865722E636F6D"
ca policies "$S" "certificatePolicies=critical,1.2.3
policyMappings=critical,1.2.3:1.2.4
inhibitAnyPolicy=critical,0"
# 1000 excluded names and 1101 names: more comparisons than are allowed
copies () { awk "BEGIN { for (i = 0; i < $1; i++) printf \"$2\" }"; }
ca nc-many "$S" "2.5.29.30=critical,DER:3082138CA1821388$(copies 1000 3003820162)"
openssl x509 -in path/ca-plain.der -out .path.pem
leaf star "/CN=x" "$S" "subjectAltName=DNS:*"
leaf many "/CN=x" "$S" \
  "2.5.29.17=DER:30820CF5820F7777772E6578616D706C652E636F6D$(copies 1100 820161)"

rm -f .path.ext .path.pem
