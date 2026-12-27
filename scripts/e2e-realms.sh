#!/usr/bin/env bash
# End-to-end Realms tests on the emulated two-NAT lab (scripts/netns-lab.sh).
#
# Needs root, iproute2, iptables, python3, and these binaries:
#   HYRS   hysteria-rs CLI            (default target/release/hysteria-rs)
#   HYGO   official hysteria client/server built from io-nexus/hysteria
#   RVGO   official hysteria-realm-server
#
# Usage: sudo -E scripts/e2e-realms.sh <scenario>...   (or "all")
# Scenarios print one result line each: PASS/FAIL <name> <details>.
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
HYRS=${HYRS:-$HERE/target/release/hysteria-rs}
HYGO=${HYGO:-hysteria}
RVGO=${RVGO:-hysteria-realm-server}
W=${WORKDIR:-/tmp/hyrs-e2e}
TOKEN=lab-token-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')
RV=realm+http://198.51.100.10:8080
STUN=(--stun 198.51.100.10:3478 --stun 198.51.100.11:3478)
nsx() { ip netns exec "$@"; }
log() { echo "[$(date +%T)] $*" >&2; }
result() { echo "$1 $2 ${3:-}"; echo "| $2 | $1 | ${3:-} |" >> "$W/results.md"; }

bg() { # bg name ns cmd...  (log to $W/name.log, pid to $W/name.pid)
  local name=$1 ns=$2; shift 2
  ip netns exec "$ns" "$@" > "$W/$name.log" 2>&1 &
  echo $! > "$W/$name.pid"
}
stop() { [ -f "$W/$1.pid" ] && kill "$(cat "$W/$1.pid")" 2>/dev/null; rm -f "$W/$1.pid"; sleep 0.3; }
stop_hard() { [ -f "$W/$1.pid" ] && kill -9 "$(cat "$W/$1.pid")" 2>/dev/null; rm -f "$W/$1.pid"; sleep 0.3; }

infra() {
  mkdir -p "$W"; : > "$W/results.md"
  stop rv; stop stun1; stop stun2; stop echo
  bg rv hy-rv env HYSTERIA_REALM_TOKEN="$TOKEN" HYSTERIA_REALM_LISTEN=198.51.100.10:8080 "$RVGO"
  bg stun1 hy-rv "$HYRS" stun-server --listen 198.51.100.10:3478
  bg stun2 hy-rv "$HYRS" stun-server --listen 198.51.100.11:3478
  bg echo hy-a "$HYRS" echo-server --listen 127.0.0.1:17000
  sleep 1
}

rs_server_init() { # fresh Rust server identity in hy-a
  rm -rf "$W/srv" "$W/cli"
  nsx hy-a env HYSTERIA_RS_REALM_TOKEN="$TOKEN" "$HYRS" --state-dir "$W/srv" server init --rendezvous "$RV" >&2
  nsx hy-a "$HYRS" --state-dir "$W/srv" server add-device --name laptop --allow 127.0.0.1:17000 "${STUN[@]}" --out "$W/inv.txt" > "$W/pass.txt"
  nsx hy-b env HYSTERIA_RS_INVITE_PASSPHRASE="$(cat "$W/pass.txt")" "$HYRS" --state-dir "$W/cli" client import --invite "$W/inv.txt" >&2
}

rs_server_start() {
  bg rsrv hy-a "$HYRS" --state-dir "$W/srv" --log info server run "${STUN[@]}" --heartbeat-secs 3 "$@"
  for _ in $(seq 1 40); do grep -q "realm: registered" "$W/rsrv.log" && return 0; sleep 0.25; done
  log "server did not register"; tail -5 "$W/rsrv.log" >&2; return 1
}

probe() { # probe <label> [extra args]  -> JSON on stdout
  local label=$1; shift
  nsx "${PROBE_NS:-hy-b}" "$HYRS" --state-dir "$W/cli" --log warn client probe "$label" --remote 127.0.0.1:17000 --bytes 4194304 --json "$@" 2> "$W/probe.err"
}

check_probe() { # name json
  local name=$1 j=$2
  if echo "$j" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("ok") and d["sha256_sent"]==d["sha256_received"] else 1)' 2>/dev/null; then
    result PASS "$name" "$(echo "$j" | python3 -c 'import json,sys; d=json.load(sys.stdin); p=d.get("punch") or {}; print(f"route={d["route"]} peer={d["peer"]} connect={d["connect_ms"]}ms 4MiB in {d["transfer_ms"]}ms sha256 ok; local={p.get("local_candidates")} first={p.get("first_packet")} fallback={d["fallback_from"]}")')"
  else
    result FAIL "$name" "$(echo "$j" | head -c 300) $(tail -2 "$W/probe.err" | tr '\n' ' ' | head -c 300)"
  fi
}

no_tcp_path() {
  local out
  out=$(nsx hy-b python3 - <<'PY'
import socket
res=[]
for t in [("10.1.0.2",22),("198.51.100.2",22)]:
    s=socket.socket(); s.settimeout(1.5)
    try:
        s.connect(t); res.append(f"{t[0]} reachable")
    except Exception as e:
        res.append(f"{t[0]} {type(e).__name__}")
print("; ".join(res))
PY
)
  if echo "$out" | grep -q reachable; then result FAIL no-tcp-path "$out"; else result PASS no-tcp-path "client cannot open TCP to server LAN or NAT: $out"; fi
}

sc_rust_rust() {
  rs_server_init; rs_server_start || { result FAIL rust-client-rust-server "server start"; return; }
  check_probe rust-client-rust-server "$(probe laptop --route realms)"
  stop rsrv
}

sc_go_client_rust_server() {
  rs_server_init; rs_server_start || { result FAIL official-client-rust-server "server start"; return; }
  nsx hy-a "$HYRS" --state-dir "$W/srv" server export-official --name gocli --allow 127.0.0.1:17000 --stun 198.51.100.10:3478 --stun 198.51.100.11:3478 --tcp-forward 127.0.0.1:17100=127.0.0.1:17000 --out "$W/go-client.yaml" 2>/dev/null
  bg goc hy-b "$HYGO" client -c "$W/go-client.yaml" --disable-update-check
  for _ in $(seq 1 40); do grep -q "TCP forwarding listening" "$W/goc.log" && break; sleep 0.25; done
  local out
  out=$(nsx hy-b python3 - <<'PY'
import socket,os,hashlib,threading,time
d=os.urandom(4<<20)
t=time.time()
s=socket.create_connection(("127.0.0.1",17100),timeout=10)
threading.Thread(target=lambda: s.sendall(d),daemon=True).start()
b=b''
while len(b)<len(d):
    x=s.recv(65536)
    if not x: break
    b+=x
print("ok" if hashlib.sha256(b).digest()==hashlib.sha256(d).digest() else "mismatch", f"{len(b)} bytes in {int((time.time()-t)*1000)}ms")
PY
)
  local peer; peer=$(grep -o 'realm punch succeeded.*' "$W/rsrv.log" | tail -1 | sed 's/\x1b\[[0-9;]*m//g' | grep -o 'peer=[^ ]*')
  if [[ $out == ok* ]]; then result PASS official-client-rust-server "$out sha256 ok; server saw $peer"; else result FAIL official-client-rust-server "$out $(tail -3 "$W/goc.log" | tr '\n' ' ' | head -c 300)"; fi
  stop goc; stop rsrv
}

sc_rust_client_go_server() {
  rm -rf "$W/cli"
  ( cd "$W" && "$HYGO" cert --host hysteria --cert "$W/go.crt" --key "$W/go.key" --overwrite > "$W/gocert.txt" 2>&1 )
  local pin; pin=$(grep -o 'pinSHA256: [0-9a-f]*' "$W/gocert.txt" | awk '{print $2}' | head -1)
  local name=goserver-$(head -c12 /dev/urandom | od -An -tx1 | tr -d ' \n')
  cat > "$W/go-server.yaml" <<YAML
listen: $RV/$name?stun=198.51.100.10:3478&stun=198.51.100.11:3478
tls:
  cert: $W/go.crt
  key: $W/go.key
  sniGuard: disable
auth:
  type: password
  password: go-lab-password-1
YAML
  sed -i "s#realm+http://#realm+http://$TOKEN@#" "$W/go-server.yaml"
  bg gos hy-a "$HYGO" server -c "$W/go-server.yaml" --disable-update-check
  for _ in $(seq 1 40); do grep -q "realm registered" "$W/gos.log" && break; sleep 0.25; done
  nsx hy-b env HYSTERIA_RS_REALM_URI="realm+http://$TOKEN@198.51.100.10:8080/$name?stun=198.51.100.10:3478&stun=198.51.100.11:3478" HYSTERIA_RS_AUTH=go-lab-password-1 "$HYRS" --state-dir "$W/cli" client add-official --label goserver --pin "$pin" >&2
  check_probe rust-client-official-server "$(probe goserver --route realms)"
  stop gos
}

sc_direct_public() { # server with a public address, client uses the direct route only
  rm -rf "$W/srv" "$W/cli"
  nsx hy-rv "$HYRS" --state-dir "$W/srv" server init >&2
  nsx hy-rv "$HYRS" --state-dir "$W/srv" server add-device --name laptop --allow 127.0.0.1:17001 --direct 198.51.100.10:4443 --out "$W/inv.txt" > "$W/pass.txt"
  nsx hy-b env HYSTERIA_RS_INVITE_PASSPHRASE="$(cat "$W/pass.txt")" "$HYRS" --state-dir "$W/cli" client import --invite "$W/inv.txt" >&2
  bg echo2 hy-rv "$HYRS" echo-server --listen 127.0.0.1:17001
  bg rsrvd hy-rv "$HYRS" --state-dir "$W/srv" server run --listen 198.51.100.10:4443 --no-realm
  sleep 1
  local j; j=$(nsx hy-b "$HYRS" --state-dir "$W/cli" --log warn client probe laptop --remote 127.0.0.1:17001 --bytes 4194304 --json --route direct 2> "$W/probe.err")
  check_probe direct-public-address "$j"
  stop rsrvd; stop echo2
}

expect_fail() { # name expected-substring json
  local name=$1 want=$2 j=$3
  if echo "$j" | grep -q '"ok":false' && echo "$j" | grep -q -- "$want"; then
    result PASS "$name" "failed as expected: $(echo "$j" | python3 -c 'import json,sys; print(json.load(sys.stdin)["error"])' | head -c 260)"
  else
    result FAIL "$name" "expected failure containing '$want', got: $(echo "$j" | head -c 300)"
  fi
}

peer_of() { echo "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("peer",""))' 2>/dev/null; }
registrations() { grep -c "realm registered" "$W/rsrv.log" 2>/dev/null || echo 0; }

sc_restart() {
  rs_server_init; rs_server_start || return
  local before; before=$(nsx hy-a "$HYRS" --state-dir "$W/srv" server show | head -2 | tr '\n' ' ')
  check_probe restart/before "$(probe laptop --route realms)"
  stop rsrv  # SIGTERM: graceful, deregisters
  local t0; t0=$(date +%s.%N)
  rs_server_start || { result FAIL restart/graceful "no re-registration"; return; }
  local t1; t1=$(date +%s.%N)
  local after; after=$(nsx hy-a "$HYRS" --state-dir "$W/srv" server show | head -2 | tr '\n' ' ')
  [ "$before" = "$after" ] && result PASS restart/identity-kept "device id and certificate unchanged across restart" || result FAIL restart/identity-kept "$before vs $after"
  local j; j=$(probe laptop --route realms)
  check_probe "restart/graceful (re-registered in $(printf '%.1f' "$(echo "$t1 - $t0" | bc)")s, same pairing, no re-pairing)" "$j"
  stop_hard rsrv  # SIGKILL: the rendezvous still holds the old session
  t0=$(date +%s.%N)
  rs_server_start || { result FAIL restart/crash "no re-registration"; return; }
  t1=$(date +%s.%N)
  local released=""; grep -q "released the realm held by the previous run" "$W/rsrv.log" && released="old session released via persisted session id; "
  j=$(probe laptop --route realms)
  check_probe "restart/after-crash (${released}re-registered in $(printf '%.1f' "$(echo "$t1 - $t0" | bc)")s)" "$j"
  stop rsrv
}

sc_netchange() {
  rs_server_init; rs_server_start || return
  local j; j=$(probe laptop --route realms); check_probe netchange/before "$j"
  local old; old=$(peer_of "$j")
  # The server's NAT gets a new public address.
  nsx hy-natA ip addr add 198.51.100.4/24 dev wan0
  nsx hy-natA ip addr del 198.51.100.2/24 dev wan0
  local ok=0
  for _ in $(seq 1 30); do grep -q "starting a fresh realm session" "$W/rsrv.log" && ok=1 && break; sleep 0.5; done
  j=$(probe laptop --route realms)
  if [ $ok = 1 ] && [[ $(peer_of "$j") == 198.51.100.4:* ]]; then check_probe "netchange/server-public-ip ($old -> $(peer_of "$j"))" "$j"; else result FAIL netchange/server-public-ip "published=$ok $(echo "$j" | head -c 200)"; fi
  # The client moves to another network.
  nsx hy-natB ip addr add 198.51.100.5/24 dev wan0
  nsx hy-natB ip addr del 198.51.100.3/24 dev wan0
  j=$(probe laptop --route realms)
  if echo "$j" | grep -q '198.51.100.5:'; then check_probe "netchange/client-public-ip (client now 198.51.100.5)" "$j"; else result FAIL netchange/client-public-ip "$(echo "$j" | head -c 300)"; fi
  nsx hy-natA ip addr add 198.51.100.2/24 dev wan0; nsx hy-natA ip addr del 198.51.100.4/24 dev wan0
  nsx hy-natB ip addr add 198.51.100.3/24 dev wan0; nsx hy-natB ip addr del 198.51.100.5/24 dev wan0
  stop rsrv
}

sc_rendezvous_down() {
  rs_server_init; rs_server_start || return
  stop rv
  expect_fail rendezvous-down/client "rendezvous" "$(probe laptop --route realms)"
  local n; n=$(registrations)
  bg rv hy-rv env HYSTERIA_REALM_TOKEN="$TOKEN" HYSTERIA_REALM_LISTEN=198.51.100.10:8080 "$RVGO"
  local ok=0
  for _ in $(seq 1 60); do [ "$(registrations)" -gt "$n" ] && ok=1 && break; sleep 0.5; done
  [ $ok = 1 ] && check_probe "rendezvous-down/recovered (server re-registered by itself)" "$(probe laptop --route realms)" || result FAIL rendezvous-down/recovered "no re-registration"
  stop rsrv
}

sc_udp_blocked() {
  rs_server_init; rs_server_start || return
  nsx hy-natB iptables -I FORWARD 1 -p udp -j DROP
  expect_fail udp-blocked/all-udp "stun" "$(probe laptop --route realms)"
  nsx hy-natB iptables -D FORWARD -p udp -j DROP
  nsx hy-natB iptables -I FORWARD 1 -p udp -d 198.51.100.2 -j DROP
  expect_fail "udp-blocked/to-peer (STUN works, punch cannot)" "punch" "$(probe laptop --route realms --punch-timeout-secs 3)"
  nsx hy-natB iptables -D FORWARD -p udp -d 198.51.100.2 -j DROP
  # Punch packets pass, full-size QUIC packets do not: the failure is in QUIC.
  nsx hy-natB iptables -I FORWARD 1 -p udp -d 198.51.100.2 -m length --length 1150:65535 -j DROP
  expect_fail "handshake-timeout (large UDP dropped)" "quic" "$(probe laptop --route realms)"
  nsx hy-natB iptables -D FORWARD -p udp -d 198.51.100.2 -m length --length 1150:65535 -j DROP
  stop rsrv
}

sc_fallback() {
  # Server with a public address, registered in a realm too.
  rm -rf "$W/srv" "$W/cli"
  nsx hy-rv env HYSTERIA_RS_REALM_TOKEN="$TOKEN" "$HYRS" --state-dir "$W/srv" server init --rendezvous "$RV" >&2
  nsx hy-rv "$HYRS" --state-dir "$W/srv" server add-device --name laptop --allow 127.0.0.1:17001 --direct 198.51.100.10:4443 "${STUN[@]}" --out "$W/inv.txt" > "$W/pass.txt"
  nsx hy-b env HYSTERIA_RS_INVITE_PASSPHRASE="$(cat "$W/pass.txt")" "$HYRS" --state-dir "$W/cli" client import --invite "$W/inv.txt" >&2
  bg echo2 hy-rv "$HYRS" echo-server --listen 127.0.0.1:17001
  bg rsrvf hy-rv "$HYRS" --state-dir "$W/srv" server run --listen 198.51.100.10:4443 "${STUN[@]}" --heartbeat-secs 3
  sleep 1.5
  stop rv
  local j; j=$(nsx hy-b "$HYRS" --state-dir "$W/cli" --log warn client probe laptop --remote 127.0.0.1:17001 --json --route auto 2>/dev/null)
  check_probe "fallback/auto-mode (rendezvous down, direct route used)" "$j"
  j=$(nsx hy-b "$HYRS" --state-dir "$W/cli" --log warn client probe laptop --remote 127.0.0.1:17001 --json --route realms 2>/dev/null)
  expect_fail "fallback/forced-realms-never-falls-back" "realms failed at rendezvous" "$j"
  bg rv hy-rv env HYSTERIA_REALM_TOKEN="$TOKEN" HYSTERIA_REALM_LISTEN=198.51.100.10:8080 "$RVGO"
  stop rsrvf; stop echo2
}

sc_trust() {
  rs_server_init; rs_server_start || return
  check_probe trust/before "$(probe laptop --route realms)"
  stop rsrv
  nsx hy-a "$HYRS" --state-dir "$W/srv" server rotate-cert --yes >&2
  rs_server_start || return
  expect_fail "trust/rotated-cert-rejected (no downgrade, no fallback)" "certificate does not match" "$(probe laptop --route auto)"
  nsx hy-a "$HYRS" --state-dir "$W/srv" server add-device --name laptop2 --allow 127.0.0.1:17000 "${STUN[@]}" --out "$W/inv2.txt" > "$W/pass2.txt"
  local imp; imp=$(nsx hy-b env HYSTERIA_RS_INVITE_PASSPHRASE="$(cat "$W/pass2.txt")" "$HYRS" --state-dir "$W/cli" client import --invite "$W/inv2.txt" 2>&1); echo "import: $imp" >&2
  if echo "$imp" | grep -q "certificate changed"; then
    result PASS trust/import-refuses-new-cert "new fingerprint refused without --allow-cert-change"
  else
    result FAIL trust/import-refuses-new-cert "import accepted a new certificate silently"
  fi
  nsx hy-b env HYSTERIA_RS_INVITE_PASSPHRASE="$(cat "$W/pass2.txt")" "$HYRS" --state-dir "$W/cli" client import --invite "$W/inv2.txt" --allow-cert-change >&2
  check_probe "trust/after-explicit-update" "$(probe laptop2 --route realms)"
  stop rsrv
}

sc_same_nat() {
  rs_server_init; rs_server_start || return
  rm -rf "$W/cli2"
  nsx hy-a "$HYRS" --state-dir "$W/srv" server add-device --name lan --allow 127.0.0.1:17000 "${STUN[@]}" --out "$W/inv3.txt" > "$W/pass3.txt"
  nsx hy-a2 env HYSTERIA_RS_INVITE_PASSPHRASE="$(cat "$W/pass3.txt")" "$HYRS" --state-dir "$W/cli2" client import --invite "$W/inv3.txt" >&2
  local j; j=$(nsx hy-a2 "$HYRS" --state-dir "$W/cli2" --log warn client probe lan --remote 127.0.0.1:17000 --json --route realms 2>/dev/null)
  check_probe "same-nat/no-hairpin, host candidates on (peer $(peer_of "$j"))" "$j"
  stop rsrv
  rs_server_start --no-host-candidates || return
  j=$(nsx hy-a2 "$HYRS" --state-dir "$W/cli2" --log warn client probe lan --remote 127.0.0.1:17000 --json --route realms --no-host-candidates --punch-timeout-secs 3 2>/dev/null)
  expect_fail "same-nat/no-hairpin, public candidates only (expected to fail like the official client)" "punch" "$j"
  stop rsrv
}

sc_symmetric() { # both NATs map every destination to a random port
  "$HERE/scripts/netns-lab.sh" up symmetric >&2
  infra_keep=1
  stop rv; stop stun1; stop stun2; stop echo
  bg rv hy-rv env HYSTERIA_REALM_TOKEN="$TOKEN" HYSTERIA_REALM_LISTEN=198.51.100.10:8080 "$RVGO"
  bg stun1 hy-rv "$HYRS" stun-server --listen 198.51.100.10:3478
  bg stun2 hy-rv "$HYRS" stun-server --listen 198.51.100.11:3478
  bg echo hy-a "$HYRS" echo-server --listen 127.0.0.1:17000
  sleep 1
  rs_server_init; rs_server_start || return
  local j; j=$(probe laptop --route realms --punch-timeout-secs 5)
  expect_fail "symmetric-nat-both-sides (random ports; expected to fail, as documented upstream)" "punch" "$j"
  stop rsrv
  "$HERE/scripts/netns-lab.sh" up >&2
}

sc_devices() {
  rs_server_init; rs_server_start || return
  rm -rf "$W/cliB" "$W/cliC"
  local outB; outB=$(nsx hy-a "$HYRS" --state-dir "$W/srv" server add-device --name phone --allow 127.0.0.1:17000 "${STUN[@]}" --out "$W/invB.txt" 2>&1 >"$W/passB.txt")
  local idB; idB=$(echo "$outB" | grep -o 'c-[0-9a-f]*' | head -1)
  nsx hy-b env HYSTERIA_RS_INVITE_PASSPHRASE="$(cat "$W/passB.txt")" "$HYRS" --state-dir "$W/cliB" client import --invite "$W/invB.txt" >&2
  local idA; idA=$(nsx hy-a "$HYRS" --state-dir "$W/srv" server devices | awk '/laptop/{print $1}')
  # A and B transfer at the same time; each must get exactly its own bytes back.
  local ja jb
  probe laptop --route realms > "$W/pa.json" &
  local pa=$!
  PROBE_DIR=cliB nsx hy-b "$HYRS" --state-dir "$W/cliB" --log warn client probe phone --remote 127.0.0.1:17000 --bytes 4194304 --json --route realms > "$W/pb.json" 2>/dev/null &
  local pb=$!
  wait $pa $pb
  check_probe "devices/concurrent-A" "$(cat "$W/pa.json")"
  check_probe "devices/concurrent-B" "$(cat "$W/pb.json")"
  # Unauthorised target: B may only reach 127.0.0.1:17000.
  bg echo3 hy-a "$HYRS" echo-server --listen 127.0.0.1:17003
  sleep 0.3
  local j; j=$(nsx hy-b "$HYRS" --state-dir "$W/cliB" --log warn client probe phone --remote 127.0.0.1:17003 --json --route realms 2>&1)
  if echo "$j" | grep -q "target not allowed"; then result PASS devices/target-not-allowed "server refused 127.0.0.1:17003 for $idB"; else result FAIL devices/target-not-allowed "$(echo "$j" | tail -1 | head -c 300)"; fi
  stop echo3
  # A keeps a forwarded connection open, then A is revoked.
  bg fwdA hy-b "$HYRS" --state-dir "$W/cli" --log warn client forward laptop --local 127.0.0.1:17200 --remote 127.0.0.1:17000 --route realms
  sleep 1
  local live; live=$(nsx hy-b python3 - "$idA" "$HERE" "$W" <<'PY'
import socket,sys,time,subprocess
s=socket.create_connection(("127.0.0.1",17200),timeout=5)
s.sendall(b"ping"); assert s.recv(4)==b"ping"
w=sys.argv[3]
subprocess.run(["ip","netns","exec","hy-a",sys.argv[2]+"/target/release/hysteria-rs","--state-dir",w+"/srv","server","revoke",sys.argv[1]],check=True,capture_output=True)
t=time.time()
s.settimeout(1)
closed=False
while time.time()-t<6:
    try:
        s.sendall(b"x")
        d=s.recv(10)
        if not d: closed=True; break
    except Exception:
        closed=True; break
    time.sleep(0.2)
print(f"closed after {time.time()-t:.1f}s" if closed else "still open")
PY
)
  [[ $live == closed* ]] && result PASS devices/revoke-cuts-open-connection "A's forwarded TCP stream $live" || result FAIL devices/revoke-cuts-open-connection "$live"
  stop fwdA
  expect_fail devices/revoked-A-rejected "rejected our credential" "$(probe laptop --route realms)"
  check_probe "devices/B-unaffected-by-A-revocation" "$(nsx hy-b "$HYRS" --state-dir "$W/cliB" --log warn client probe phone --remote 127.0.0.1:17000 --bytes 4194304 --json --route realms 2>/dev/null)"
  # Wrong secret for a valid device ID.
  cp -r "$W/cliB" "$W/cliC"
  local ref; ref=$(python3 -c 'import json,sys,glob; r=json.load(open(glob.glob(sys.argv[1]+"/peers/*.json")[0])); print(r["auth_ref"].split(":")[1])' "$W/cliC/client")
  python3 - "$W/cliC/client/secrets/$ref.secret" <<'PY'
import sys
p=sys.argv[1]; v=open(p).read(); i,s=v.split(":",1)
open(p,"w").write(i+":"+("0" if s[0]!="0" else "1")+s[1:])
PY
  expect_fail devices/wrong-secret-rejected "rejected our credential" "$(nsx hy-b "$HYRS" --state-dir "$W/cliC" --log warn client probe phone --remote 127.0.0.1:17000 --json --route realms 2>/dev/null)"
  # The official client with a revoked device credential.
  nsx hy-a "$HYRS" --state-dir "$W/srv" server export-official --name gocli2 --allow 127.0.0.1:17000 "${STUN[@]}" --tcp-forward 127.0.0.1:17101=127.0.0.1:17000 --out "$W/go-client2.yaml" 2>"$W/exp.log"
  local idG; idG=$(grep -o 'c-[0-9a-f]*' "$W/exp.log" | head -1)
  nsx hy-a "$HYRS" --state-dir "$W/srv" server revoke "$idG" >&2
  bg goc2 hy-b "$HYGO" client -c "$W/go-client2.yaml" --disable-update-check
  sleep 4
  if grep -q "authentication error" "$W/goc2.log"; then result PASS devices/official-client-revoked-rejected "official client: $(grep -o 'authentication error[^"]*' "$W/goc2.log" | head -1)"; else result FAIL devices/official-client-revoked-rejected "$(tail -2 "$W/goc2.log" | tr '\n' ' ' | head -c 300)"; fi
  stop goc2
  stop rsrv
}

sc_signaling() { # existing application channel instead of a rendezvous
  local SIG=${SIG:-$HERE/target/release/examples/signaling}
  stop rv  # no rendezvous anywhere in this scenario
  rm -rf "$W/srv" "$W/cli"
  nsx hy-a "$HYRS" --state-dir "$W/srv" server init >&2
  nsx hy-a "$HYRS" --state-dir "$W/srv" server add-device --name laptop --allow 127.0.0.1:17000 --stun 198.51.100.10:3478 --out "$W/inv.txt" > "$W/pass.txt"
  nsx hy-b env HYSTERIA_RS_INVITE_PASSPHRASE="$(cat "$W/pass.txt")" "$HYRS" --state-dir "$W/cli" client import --invite "$W/inv.txt" >&2
  local dev; dev=$(nsx hy-b "$HYRS" --state-dir "$W/cli" client list | awk '{print $1}')
  local room; room=room-$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n')
  bg sigrelay hy-rv env HYSIG_ROOM="$room" "$SIG" relay 198.51.100.10:7000
  sleep 0.3
  bg sigsrv hy-a env HYSIG_ROOM="$room" "$SIG" server "$W/srv/server" 198.51.100.10:7000 198.51.100.10:3478
  sleep 1
  local j; j=$(nsx hy-b env HYSIG_ROOM="$room" "$SIG" client "$W/cli/client" "$dev" 198.51.100.10:7000 127.0.0.1:17000 2>"$W/sigc.err")
  if echo "$j" | grep -q '"ok":true' && echo "$j" | grep -q '"route":"signaling"'; then
    result PASS "signaling/existing-channel (no rendezvous running)" "$(echo "$j" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(f"peer={d["peer"]} connect={d["connect_ms"]}ms 4MiB sha256 ok; local={d["local_candidates"]}")')"
  else
    result FAIL "signaling/existing-channel" "$j $(tail -2 "$W/sigc.err" | tr '\n' ' ' | head -c 300)"
  fi
  stop sigsrv; stop sigrelay
  bg rv hy-rv env HYSTERIA_REALM_TOKEN="$TOKEN" HYSTERIA_REALM_LISTEN=198.51.100.10:8080 "$RVGO"
}

scenarios=("$@")
[ "${scenarios[0]:-all}" = all ] && scenarios=(no_tcp_path rust_rust go_client_rust_server rust_client_go_server direct_public restart netchange rendezvous_down udp_blocked fallback trust same_nat devices signaling symmetric)
infra
for s in "${scenarios[@]}"; do
  log "scenario $s"
  case $s in no_tcp_path) no_tcp_path ;; *) "sc_$s" ;; esac
done
stop rv; stop stun1; stop stun2; stop echo
