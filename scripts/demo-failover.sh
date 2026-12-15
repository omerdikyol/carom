#!/usr/bin/env bash
# A 25-second failover demo you can run yourself: `make demo`.
# Two upstream proxies (two more carom instances), one front proxy that
# routes over both, a local web server as the destination. We kill one
# upstream while requests keep flowing, then bring it back.
set -u
BIN="${BIN:-bin/carom}"
export CAROM_ADMIN_TOKEN=demo   # the admin API gets a token, as carom doctor recommends
D="$(mktemp -d)"; PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null; rm -rf "$D"; }
trap cleanup EXIT
say() { printf '\n\033[1m$ %s\033[0m\n' "$*"; sleep 0.8; }
bg() { "$@" >/dev/null 2>&1 & PIDS+=($!); }

( cd "$D" && python3 -m http.server 19099 --bind 127.0.0.1 >/dev/null 2>&1 & echo $! > "$D/web.pid" ); PIDS+=($(cat "$D/web.pid" 2>/dev/null || true))
bg "$BIN" -listen 127.0.0.1:19001 -upstream direct
UP_A=${PIDS[${#PIDS[@]}-1]}
bg "$BIN" -listen 127.0.0.1:19002 -upstream direct
cat > "$D/front.json" <<JSON
{"listen":"127.0.0.1:1080","admin":"127.0.0.1:19090","groups":{"main":{
  "upstreams":["socks5://127.0.0.1:19001","socks5://127.0.0.1:19002"],
  "strategy":"roundrobin","cooldown":"3s","threshold":1,
  "probe_interval":"500ms","probe_target":"127.0.0.1:19099"}}}
JSON
bg "$BIN" -config "$D/front.json" -allow-open
sleep 1.5

hit() { # n requests through the front proxy, print the success count
  local ok=0; for _ in $(seq "$1"); do
    curl -s -m 3 -o /dev/null -x socks5h://127.0.0.1:1080 http://127.0.0.1:19099/ && ok=$((ok+1))
  done; echo "$ok/$1 requests succeeded"
}
snap() { "$BIN" top -admin http://127.0.0.1:19090 -once | sed -n '/^group/,$p'; }

say "carom doctor -config front.json"
"$BIN" doctor -config "$D/front.json" | grep -v '^$'
say "carom top   # both upstreams closed, traffic split between them"
hit 10 >/dev/null; snap
say "kill upstream A (127.0.0.1:19001) and keep sending requests"
kill "$UP_A"; sleep 0.3
hit 20
say "carom top   # A's breaker is open, B carries everything"
snap
say "bring A back"
bg "$BIN" -listen 127.0.0.1:19001 -upstream direct
sleep 4.5
hit 10
say "carom top   # the probe found A again and a trial request closed its breaker"
snap
