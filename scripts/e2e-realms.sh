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
  bg rsrv hy-a "$HYRS" --state-dir "$W/srv" --log info server run "${STUN[@]}" "$@"
  for _ in $(seq 1 40); do grep -q "realm: registered" "$W/rsrv.log" && return 0; sleep 0.25; done
  log "server did not register"; tail -5 "$W/rsrv.log" >&2; return 1
}

probe() { # probe <label> [extra args]  -> JSON on stdout
  local label=$1; shift
  nsx hy-b "$HYRS" --state-dir "$W/cli" --log warn client probe "$label" --remote 127.0.0.1:17000 --bytes 4194304 --json "$@" 2> "$W/probe.err"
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

scenarios=("$@")
[ "${scenarios[0]:-all}" = all ] && scenarios=(no_tcp_path rust_rust go_client_rust_server rust_client_go_server direct_public)
infra
for s in "${scenarios[@]}"; do
  log "scenario $s"
  case $s in no_tcp_path) no_tcp_path ;; *) "sc_$s" ;; esac
done
stop rv; stop stun1; stop stun2; stop echo
