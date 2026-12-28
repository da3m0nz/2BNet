#!/usr/bin/env bash
# Full-system test on Linux, run as root. Two network namespaces:
#   client (the user's computer) -- 10.9.0.0/24 -- server (SSH server + "internet")
# The "internet" is a set of addresses that exist only inside the server
# namespace, plus a direct route to them, so a leak would really succeed.
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d); PIDS=()
cleanup() {
  set +e
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  kill ${L1:-} ${L2:-} 2>/dev/null;   pkill -f "$T/2bnet" || true
  ip netns del bnc 2>/dev/null || true; ip netns del bns 2>/dev/null || true
  pkill -9 -u bnettest 2>/dev/null; sleep 0.2; userdel bnettest 2>/dev/null || true
  rm -rf "$T" /var/lib/2BNet /etc/netns/bnc
}
trap cleanup EXIT; trap 'exit 1' TERM INT
ip netns del bnc 2>/dev/null || true; ip netns del bns 2>/dev/null || true # left by a killed run
C="ip netns exec bnc"; S="ip netns exec bns"
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; exit 1; }
yes_() { if eval "$2" >/dev/null 2>&1; then pass "$1"; else fail "$1"; fi; }
no_() { if eval "$2" >/dev/null 2>&1; then fail "$1"; else pass "$1"; fi; }

mkdir -p /etc/netns/bnc; echo "nameserver 8.8.4.4" >/etc/netns/bnc/resolv.conf
ip netns add bnc; ip netns add bns
go build -o "$T/internet" ./test/internet
if ! ip link add vc netns bnc type veth peer name vs netns bns 2>/dev/null; then
  "$T/internet" link bnc vc bns vs & PIDS+=($!)
  sleep 0.5
fi
$C ip addr add 10.9.0.2/24 dev vc; $S ip addr add 10.9.0.1/24 dev vs
IP6=; [ -e /proc/net/if_inet6 ] && IP6=1 || echo "note: this kernel has no IPv6, skipping those checks"
if [ $IP6 ]; then $C ip -6 addr add fd09::2/64 dev vc nodad; $S ip -6 addr add fd09::1/64 dev vs nodad; fi
for n in "$C" "$S"; do $n ip link set lo up; done
$C ip link set vc up; $S ip link set vs up
$C ip route add default via 10.9.0.1
for a in 203.0.113.80 203.0.113.53; do $S ip addr add $a/32 dev lo; done
if [ $IP6 ]; then $C ip -6 route add default via fd09::1; $S ip -6 addr add 2001:db8::80/128 dev lo nodad; fi

go build -tags with_gvisor -ldflags "-X main.traceURL=http://203.0.113.80/cdn-cgi/trace -X main.leakUDPAddr=203.0.113.80:9999 -X main.leakSTUNAddr=203.0.113.80:3478 -X main.udpgwRetry=1s -X main.udpgwProbeAddr=203.0.113.53:53 -X main.leakIPv6Addr=[2001:db8::80]:80 -X main.leakDNSAddr=10.9.0.1:53 -X main.blocklistURL=http://203.0.113.80/list" -o "$T/2bnet" .
UDPGW=${UDPGW:-$T/udpgw}; [ -x "$UDPGW" ] || bash server/install-udpgw.sh build "$UDPGW"
useradd -M -s /usr/sbin/nologin bnettest; echo 'bnettest:correct horse' | chpasswd
mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$T/hk1"; ssh-keygen -q -t ed25519 -N '' -f "$T/hk2"
sshd_start() {
  $S /usr/sbin/sshd -D -e -f /dev/null -h "$1" -o Port=2222 -o ListenAddress=10.9.0.1 -o PasswordAuthentication=yes \
    -o UsePAM=no -o PidFile=none -o AllowTcpForwarding="${2:-yes}" 2>>"$T/sshd.log" & SSHD=$!; PIDS+=($SSHD); sleep 0.5
}
sshd_stop() { kill $SSHD; pkill -u bnettest || true; pkill -f 'sshd: bnettest' || true; sleep 0.3; }
$S ip addr add 10.9.0.3/24 dev vs; ssh-keygen -q -t ed25519 -N '' -f "$T/hk3"
$S /usr/sbin/sshd -D -e -f /dev/null -h "$T/hk3" -o Port=2223 -o ListenAddress=10.9.0.3 -o PasswordAuthentication=yes \
  -o UsePAM=no -o PidFile=none 2>>"$T/sshd2.log" & PIDS+=($!)
sshd_start "$T/hk1"
$S "$T/internet" >"$T/internet.log" & PIDS+=($!)
sleep 0.5

WEB="curl -sf -m 4 http://203.0.113.80/"
yes_ "baseline: internet reachable directly, as the client" "$C $WEB | grep -q 'from 10.9.0.2'"
[ -z $IP6 ] || yes_ "baseline: IPv6 reachable directly" "$C curl -sf -m 4 'http://[2001:db8::80]/'"
yes_ "baseline: UDP reachable directly" "$C $T/internet udp 203.0.113.80:9999"

unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY # of the machine that runs the test

# --- drive the real app through its HTTP API ---
export HOME="$T/home" XDG_CONFIG_HOME="$T/home/.config" BNET_PRINT_URL=1 BNET_TEST_KEYRING=1; mkdir -p "$XDG_CONFIG_HOME"
start_app() {
  : >"$T/url"; $C "$T/2bnet" >"$T/url" 2>"$T/app.err" & APP=$!; PIDS+=($APP)
  for _ in $(seq 50); do [ -s "$T/url" ] && break; sleep 0.1; done
  URL=$(cat "$T/url"); BASE=${URL%%/\?*}; rm -f "$T/jar"; $C curl -sf -c "$T/jar" -o /dev/null "$URL"
}
api() { $C curl -s -m 25 -b "$T/jar" ${2:+-d "$2"} "$BASE/api/$1"; }
state() { api state | python3 -c 'import json,sys; s=json.load(sys.stdin)["status"]; print(s["state"], s.get("error",""), s.get("detail",""))'; }
wait_state() { local s; for _ in $(seq "${2:-60}"); do s=$(state); [[ $s == $1* ]] && return 0; sleep 0.25; done; echo "state is '$s', wanted '$1'"; cat "$T/app.err" "$T/sshd.log" | tail -20; return 1; }
ID=
get() { python3 -c "import json,sys; v=json.load(sys.stdin); print($1)"; }
leaks() { # waits for the leak test and prints name=result pairs
  for _ in $(seq 100); do
    api state | get '"wait" if v["leak"]["running"] or not v["leak"]["checks"] else " ".join(c["name"]+"="+c["result"] for c in v["leak"]["checks"])' >"$T/leaks"
    grep -q wait "$T/leaks" || break; sleep 0.25
  done
  cat "$T/leaks"
}
profile() { echo "{\"id\":\"$ID\",\"name\":\"one\",\"host\":\"10.9.0.1\",\"port\":2222,\"user\":\"bnettest\",\"password\":\"$1\",\"dns\":\"203.0.113.53\"}"; }
start_app

no_ "API refuses requests without the cookie" "$C curl -sf $BASE/api/state"
no_ "API refuses a foreign Origin" "$C curl -sf -b $T/jar -H 'Origin: http://127.0.0.1:1' $BASE/api/state"
no_ "API refuses a foreign Host" "$C curl -sf -b $T/jar -H 'Host: evil.test' $BASE/api/state"
no_ "launch link works only once" "$C curl -s -c - -o /dev/null '$URL' | grep -q bnet_ui"
yes_ "ping gets 3 of 3 replies" "api ping '{\"host\":\"10.9.0.1\",\"port\":2222}' | grep -q '\"recv\":3'"

ID=$(api profile "$(profile wrong)" | get 'v["id"]')
FP=$(api connect '{}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["trust"]["fingerprint"])')
[ "$FP" = "$(ssh-keygen -lf "$T/hk1.pub" | cut -d' ' -f2)" ] && pass "first connection shows the real fingerprint" || fail "fingerprint"
api trust "{\"fingerprint\":\"$FP\"}" >/dev/null
sleep 2; wait_state "idle auth" || fail "wrong password is reported"; pass "wrong password is reported"
yes_ "network is untouched after a failed login" "$C $WEB"
no_ "password is not on disk" "grep -rq 'wrong' $T/home"

api profile "$(profile 'correct horse')" >/dev/null
api connect '{}' >/dev/null; wait_state connected || fail "connected"; pass "connected"
yes_ "web traffic exits from the server" "$C $WEB | grep -qv 'from 10.9.0.2'"
yes_ "DNS resolves through the tunnel" "$C dig +short +time=5 +tries=1 @8.8.4.4 site.test | grep -q 203.0.113.80"
yes_ "DNS over TCP resolves too" "$C dig +tcp +short +time=5 +tries=1 @8.8.4.4 site.test | grep -q 203.0.113.80"
yes_ "AAAA answers are empty" "[ -z \"\$($C dig +short +time=5 +tries=1 @8.8.4.4 site.test AAAA)\" ]"
no_ "UDP cannot leave" "$C $T/internet udp 203.0.113.80:9999"
[ -z $IP6 ] || no_ "IPv6 cannot leave" "$C curl -sf -m 4 'http://[2001:db8::80]/'"
no_ "a program bound to the real network card cannot leave" "$C curl -sf -m 3 --interface vc http://203.0.113.80/"
no_ "DNS bound to the real network card cannot leave" "$C dig +time=2 +tries=1 -b 10.9.0.2 @10.9.0.1 site.test"
$C curl -sf -m 30 http://203.0.113.80/big | sha256sum >"$T/a"; $S curl -sf http://203.0.113.80/big | sha256sum >"$T/b"
yes_ "20 MB download arrives intact" "cmp $T/a $T/b"
sleep 3
api state | python3 -c '
import json,sys; v=json.load(sys.stdin); s=v["status"]
assert s["server_ping"]>=0 and s["net_ping"]>=0, s
assert s["down"]>20_000_000 and s["exit_ip"]=="203.0.113.80", s
assert s["session"] and s["profile"]==v["active"], s
p=v["profiles"][0]; assert p["today"]["down"]>20_000_000 and p["today"]==p["month"], p' && pass "live ping, traffic, exit IP and usage"
L=$(leaks); [ "$L" = "ip=pass dns=pass ipv6=pass udp=pass bypass=pass bypass_dns=pass" ] && pass "leak test passes" || fail "leak test: $L"
$C nft list table inet bnet >"$T/rules"; $C nft delete table inet bnet; api leaktest '{}' >/dev/null; sleep 0.3
L=$(leaks); [[ $L == *"bypass=fail bypass_dns=fail" ]] && pass "leak test notices a missing kill switch" || fail "leak test missed it: $L"
$C nft -f "$T/rules"

# --- UDP through the real badvpn-udpgw ---
[ "$(api state | get 'v["status"]["udp"]')" = False ] && pass "UDP is off without udpgw" || fail "udp on?"
udpgw_start() { $S "$UDPGW" --listen-addr 127.0.0.1:7300 --loglevel warning >>"$T/udpgw.log" 2>&1 & GW=$!; PIDS+=($GW); }
wait_udp() { for _ in $(seq 40); do [ "$(api state | get 'v["status"]["udp"]')" = $1 ] && return 0; sleep 0.25; done; return 1; }
$C "$T/internet" udppersist 203.0.113.80:9999 & GAME=$!; sleep 0.5
udpgw_start; wait_udp True && pass "a newly installed udpgw is found without reconnecting" || fail "udpgw not found"
wait $GAME && pass "a program that was already sending gets through" || fail "old socket stays blocked"
WHO=$($C $T/internet udpwhoami 203.0.113.80:9999 || true)
[[ $WHO == *:* && $WHO != 10.9.0.2:* ]] && pass "UDP works and exits from the server" || fail "udp: $WHO"
for i in 1 2 3; do # more flows in total than the relay has IDs
  $C "$T/internet" udpload 203.0.113.80:9999 200 2>&1 || fail "200 parallel UDP flows, round $i"
done; pass "3 x 200 parallel UDP flows, each gets its own data"
$C "$T/internet" udpload 203.0.113.80:9999 500 >"$T/over" 2>&1 || true
no_ "500 flows at once overload the relay but never mix data" "grep -q 'another socket' $T/over"
no_ "UDP bound to the real network card still cannot leave" "$C dig +time=2 +tries=1 -b 10.9.0.2 @10.9.0.1 site.test"
no_ "QUIC is still refused" "$C $T/internet udp 203.0.113.80:443"
L=$(leaks); [[ $L == *"udp=pass"* && $L != *fail* ]] && pass "leak test accepts UDP from the server's address" || fail "leak: $L"
kill $GW; wait_udp False && pass "a stopped udpgw is noticed" || fail "udp still on"
no_ "UDP is blocked again" "$C $T/internet udp 203.0.113.80:9999"
$C "$T/internet" udppersist 203.0.113.80:9999 & GAME=$!; sleep 0.5
udpgw_start; wait_udp True && pass "and picked up when it returns" || fail "udpgw not back"
wait $GAME && pass "a program that never stopped sending recovers too" || fail "old socket stays blocked"

# --- ad blocking and direct sites, switched while connected ---
# Every name in this internet has the same address, as behind a CDN.
look() { $C dig +short +time=5 +tries=1 @8.8.4.4 "$1" ${2:-A}; }
from() { $C curl -skf -m 5 --resolve "$1:443:203.0.113.80" --resolve "$1:80:203.0.113.80" "${2:-http}://$1/" ${3:-}; } # who does the site see?
SERVER_SEES=$(from site.test)
yes_ "ads resolve while blocking is off" "look x.ads.test | grep -q 203"
api settings '{"ad_block":true,"ad_allow":[],"direct_on":false,"direct":[]}' >/dev/null
for _ in $(seq 40); do [ "$(api state | get 'v["status"]["ad_rules"]')" = 2 ] && break; sleep 0.25; done
[ "$(api state | get 'v["status"]["ad_rules"]')" = 2 ] && pass "ad list is loaded, without its bad lines" || fail "ad list"
no_ "the list was not fetched past the tunnel" "grep -q 'list for 10.9.0.2' $T/internet.log"
yes_ "ads are blocked, with subdomains" "[ -z \"\$(look ads.test)\$(look a.b.ads.test)\" ]"
yes_ "a tracker behind an alias is blocked" "[ -z \"\$(look metrics.site.test)\" ]"
yes_ "other names still resolve" "look site.test | grep -q 203 && look nads.test | grep -q 203"
yes_ "browsers are told to use the system's DNS" "$C dig +time=5 +tries=1 @8.8.4.4 use-application-dns.net | grep -q NXDOMAIN"
sleep 1; [ "$(api state | get 'v["status"]["ad_hits"]')" -ge 3 ] && pass "blocked requests are counted" || fail "ad_hits"
yes_ "a bad site name is refused" "api settings '{\"direct\":[\"no spaces\"]}' | grep -q domain"
api settings '{"ad_block":true,"ad_allow":["ads.test"],"direct_on":true,"direct":["https://bank.test/login"]}' >/dev/null
yes_ "exceptions resolve" "look x.ads.test | grep -q 203"
[ "$(from www.bank.test)" = "$SERVER_SEES" ] && pass "without a lookup first, even a direct site stays in the tunnel" || fail "direct without lookup"
look www.bank.test >/dev/null
[ "$(from www.bank.test)" = "from 10.9.0.2" ] && pass "a direct site sees the real address (HTTP)" || fail "direct http: $(from www.bank.test)"
[ "$(from www.bank.test https)" = "from 10.9.0.2" ] && pass "a direct site sees the real address (HTTPS)" || fail "direct https"
[ "$(from site.test)$(from site.test https)" = "$SERVER_SEES$SERVER_SEES" ] && pass "another site on the same address stays in the tunnel" || fail "shared address leaks"
[ "$($C curl -skf -m 5 https://203.0.113.80/)" = "$SERVER_SEES" ] && pass "a connection without a name stays in the tunnel" || fail "nameless leaks"
no_ "other programs cannot use the opening" "$C setpriv --reuid bnettest --clear-groups curl -sf -m 3 --interface vc http://203.0.113.80/"
$C curl -skf -m 30 --resolve www.bank.test:443:203.0.113.80 https://www.bank.test/big | sha256sum >"$T/a"
yes_ "20 MB through a direct connection arrive intact" "cmp $T/a $T/b"
api settings '{"ad_block":false,"direct_on":false,"direct":["bank.test"]}' >/dev/null; sleep 0.3
[ "$(from www.bank.test)" = "$SERVER_SEES" ] && pass "switched off, the site is back in the tunnel" || fail "direct off"
no_ "and the firewall is closed for its address again, even for root" "$C curl -sf -m 3 --interface vc http://203.0.113.80/"
api leaktest '{}' >/dev/null; sleep 0.3; L=$(leaks); [[ $L != *fail* && $L == *bypass=pass* ]] && pass "leak test passes again" || fail "leak: $L"
yes_ "ads resolve again" "look x.ads.test | grep -q 203"

# --- second profile ---
ID2=$(api profile '{"name":"two","host":"10.9.0.3","port":2223,"user":"bnettest","password":"correct horse","dns":"203.0.113.53"}' | get 'v["id"]')
yes_ "the connected profile cannot be deleted" "api profile/delete '{\"id\":\"$ID\"}' | grep -q busy"
yes_ "ping is refused while connected" "api ping '{\"host\":\"10.9.0.3\",\"port\":2223}' | grep -q busy"
api select "{\"id\":\"$ID2\"}" >/dev/null
FP=$(api connect '{}' | get 'v["trust"]["fingerprint"]')
[ "$FP" = "$(ssh-keygen -lf "$T/hk3.pub" | cut -d' ' -f2)" ] && pass "new server's key is read through the current tunnel" || fail "fingerprint 2"
probe() { while :; do $C curl -s -m 1 "$@" http://203.0.113.80/ || true; sleep 0.05; done; }
probe >"$T/during" & L1=$!; probe --interface vc >"$T/bound" & L2=$!; sleep 0.5
yes_ "old tunnel still works while the key is being checked" "$C $WEB | grep -qv 'from 10.9.0.2'"
api trust "{\"fingerprint\":\"$FP\"}" >/dev/null; sleep 1
wait_state connected || fail "switch"; [ "$(api state | get 'v["status"]["profile"]')" = "$ID2" ] && pass "switched to the second server" || fail "switch"
yes_ "traffic uses the second server" "grep -q 'Accepted password' $T/sshd2.log && $C $WEB"
kill $L1 $L2; wait $L1 $L2 2>/dev/null || true
yes_ "requests got through during the switch" "grep -q from $T/during"
no_ "none of them showed the real address" "grep -q 'from 10.9.0.2' $T/during || grep -q from $T/bound"
api select "{\"id\":\"$ID\"}" >/dev/null; api connect '{}' >/dev/null; sleep 1; wait_state connected || fail "switch back"
yes_ "an unused profile can be deleted" "api profile/delete '{\"id\":\"$ID2\"}' | grep -q true"

# --- kill switch ---
sshd_stop; wait_state reconnecting || fail "lost server is noticed"; pass "lost server is noticed"
no_ "internet is blocked while the server is down" "$C $WEB"
sshd_start "$T/hk1"; wait_state connected 100 || fail "reconnects by itself"; pass "reconnects by itself"
yes_ "traffic flows again" "$C $WEB"
wait_udp True && pass "UDP is back after the reconnect" || fail "no udp after reconnect"

kill -9 "$APP"; sleep 1
yes_ "tunnel survives a crash of the app" "$C $WEB | grep -qv 'from 10.9.0.2'"
start_app; wait_state connected || fail "restarted app attaches to the running tunnel"; pass "restarted app attaches to the running tunnel"

pkill -9 -f "$T/2bnet --helper"; sleep 1
no_ "internet stays blocked when the helper is killed" "$C $WEB"
wait_state blocked || fail "app reports the block"; pass "app reports the block"
api profile "$(profile 'correct horse')" >/dev/null # the test keyring lives in memory
api connect '{}' >/dev/null; wait_state connected || fail "can connect again from the blocked state"; pass "can connect again from the blocked state"
yes_ "traffic flows after that" "$C $WEB"

sshd_stop; sshd_start "$T/hk2"
wait_state "blocked hostkey" 100 || fail "changed host key stops the connection"; pass "changed host key stops the connection"
no_ "and the internet stays blocked" "$C $WEB"
api disconnect '{}' >/dev/null; wait_state idle || fail "unblock works"; pass "unblock works"
yes_ "direct connection is back" "$C $WEB | grep -q 'from 10.9.0.2'"

sshd_stop; sshd_start "$T/hk1" no
api connect '{}' >/dev/null; sleep 1; wait_state "idle forwarding" || fail "server without forwarding is reported"; pass "server without forwarding is reported"
yes_ "network is untouched after that" "$C $WEB"
sshd_stop; sshd_start "$T/hk1"
api connect '{}' >/dev/null; wait_state connected
api quit '{}' >/dev/null; sleep 1
yes_ "quit restores the direct connection" "$C $WEB | grep -q 'from 10.9.0.2'"
no_ "quit leaves no process behind" "pgrep -f $T/2bnet"
echo "all passed"
