#!/usr/bin/env bash
# TLS backend matrix against LOCAL openssl s_servers (127.0.0.1 only, test-CA certificates) driven through Azahar. No traffic leaves the machine.
# Usage: scripts/tls-harness/matrix.sh H_MBED.3dsx H_WOLF.3dsx PRIVATE_DIR   (needs openssl, grim-less; Azahar AppImage, WAYLAND_DISPLAY)
# ONLY=substring runs just the matching cases. Each case: the harness connects to 127.0.0.1:PORT while verifying the host name "chat.signal.org" against the test CA.
set -uo pipefail
HM=$1 HW=$2 W=$3; mkdir -p "$W"/{data/azahar-emu/sdmc/3ds,config/azahar-emu,cache,pki}
cp ~/.config/azahar-emu/qt-config.ini "$W/config/azahar-emu/"; cp ~/.local/share/azahar-emu/sdmc/3ds/dspfirm.cdc "$W/data/azahar-emu/sdmc/3ds/"
P=$W/pki; cd "$P"; PORT=4433
ext() { printf "subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\n" "$1" > "$P/$2.ext"; }
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -subj "/CN=tresigma test CA" -days 30 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign 2>/dev/null
openssl x509 -in ca.pem -outform DER -out ca.der
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca2.key -out ca2.pem -subj "/CN=other CA" -days 30 -addext basicConstraints=critical,CA:TRUE 2>/dev/null
leaf() { # name keyspec host [days] [cakey capem]
  local n=$1 ks=$2 host=$3 days=${4:-30}; ext "$host" "$n"
  case $ks in ed25519) openssl genpkey -algorithm ed25519 -out $n.key 2>/dev/null;; rsa) openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:2048 -out $n.key 2>/dev/null;; ec) openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -out $n.key 2>/dev/null;; esac
  openssl req -new -key $n.key -subj "/CN=$host" -out $n.csr
  openssl x509 -req -in $n.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days $days -extfile $n.ext -out $n.pem 2>/dev/null
}
leaf ed25519 ed25519 chat.signal.org; leaf rsa rsa chat.signal.org; leaf ec ec chat.signal.org; leaf wrong rsa wrong.example
# expired: re-issue with a validity window in the past (needs openssl >= 3.4 for -not_after on x509; otherwise this case is skipped)
if openssl x509 -req -in rsa.csr -CA ca.pem -CAkey ca.key -CAcreateserial -not_before 20200101000000Z -not_after 20200102000000Z -extfile rsa.ext -out rsa_expired.pem 2>/dev/null; then HAVE_EXP=1; cp rsa.key rsa_expired.key; else HAVE_EXP=0; fi
# case: name | cert | server extra args | use test CA? (1/0) | server key
CASES=(
 "ed25519 leaf, test CA|ed25519||1"
 "rsa leaf, test CA|rsa||1"
 "ecdsa P-256 leaf, test CA|ec||1"
 "rsa leaf, TLS1.2-only server|rsa|-no_tls1_3|1"
 "rsa leaf, TLS1.1-only server|rsa|-min_protocol TLSv1 -max_protocol TLSv1.1 -cipher DEFAULT:@SECLEVEL=0|1"
 "wrong hostname (cert for wrong.example)|wrong||1"
 "wrong CA pin (real Signal CA pinned, test-CA leaf)|rsa||0"
 "expired leaf (what a wrong console clock looks like)|rsa_expired||1"
)
run() { # 3dsx name
  local D=$W/data/azahar-emu/sdmc/3ds/tresigma; rm -rf "$D"; mkdir -p "$D"
  echo "127.0.0.1 $PORT" > "$D/tls_test_addr.txt"; [ "$4" = 1 ] && cp ca.der "$D/tls_test_ca.der"
  openssl s_server -accept $PORT -cert $3.pem -key $3.key -quiet $5 >/dev/null 2>&1 & local SP=$!
  sleep 1
  ( export WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-1} XDG_DATA_HOME=$W/data XDG_CONFIG_HOME=$W/config XDG_CACHE_HOME=$W/cache
    ~/.local/bin/azahar.AppImage --appimage-extract-and-run "$1" >/dev/null 2>&1 & echo $! > "$W/az.pid"
    sleep 25
    for p in $(pgrep -f "azahar|AppRun"); do tr '\0' '\n' </proc/$p/environ 2>/dev/null | grep -q "^XDG_DATA_HOME=$W/data" && kill -9 $p; done ) 2>/dev/null
  kill $SP 2>/dev/null; wait $SP 2>/dev/null
  echo "  $2: $(grep -m1 -E '^(mbedtls|wolfssl)' "$D/tls_log.txt" 2>/dev/null || echo 'NO LOG LINE (no handshake result)'); harness: $(grep -m1 'ts_connect' "$D/harness_log.txt" 2>/dev/null | cut -c1-200)"
}
for c in "${CASES[@]}"; do
  IFS='|' read -r name cert args useca <<<"$c"
  [ "$cert" = rsa_expired ] && [ $HAVE_EXP = 0 ] && { echo "SKIP $name (openssl too old)"; continue; }
  [ -n "${ONLY:-}" ] && [[ "$name" != *$ONLY* ]] && continue
  echo "CASE: $name"
  run "$HM" mbedtls "$cert" "$useca" "$args"; run "$HW" wolfssl "$cert" "$useca" "$args"
done
