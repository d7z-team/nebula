#!/usr/bin/env bash
# Run with sudo and an absolute path to a freshly built nebula binary.
set -euo pipefail
binary=$(realpath "${1:?usage: tun.sh /path/to/nebula}")
if [[ ${2:-} != isolated ]]; then
  exec unshare --mount --net --propagation private bash "$0" "$binary" isolated
fi
mount -t tmpfs tmpfs /run
if [[ ! -c /dev/net/tun ]]; then
  echo "/dev/net/tun is required" >&2
  exit 1
fi
export XDG_RUNTIME_DIR=/run/nebula
lab=$(mktemp -d)
cd "$lab"
cleanup() {
  for ns in a b site exit lan wan; do
    for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
  done
  wait || true
  if [[ $1 != 0 ]]; then cat ./*.log >&2 || true; fi
  cd /
  rm -rf "$lab"
}
trap 'cleanup $?' EXIT
ip link add br0 type bridge
ip link set br0 up
for ns in a b site exit lan wan; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
done
pki() { "$binary" pki "$@"; }
pki keygen -out root.key
pki root -name "Test Root" -key root.key -path-len 2 -out root.pem
pki keygen -out ca.key
pki request -key ca.key -out ca.csr
pki issue -role ca -name "Test Cluster" -cluster -network lab -path-len 1 -permit-ips '10.13.0.0/24,fd13::/64' -anycast-pools '10.13.0.192/27' -ca root.pem -ca-key root.key -in ca.csr -approved-key "$(pki inspect -in ca.key -fingerprint)" -out cluster.pem
fingerprint() { openssl x509 -in "$1" -outform DER | openssl dgst -sha256 | sed 's/^.*= //'; }
cluster_pin=$(fingerprint cluster.pem)
i=0
for ns in a b site exit; do
  i=$((i+1))
  ip link add "v-$ns" type veth peer name eth0 netns "$ns"
  ip link set "v-$ns" master br0
  ip link set "v-$ns" up
  ip -n "$ns" addr add "192.0.2.$i/24" dev eth0
  ip -n "$ns" link set eth0 up
  mkdir -p "$ns/pki"
  cp root.pem "$ns/pki"
  key="$ns/pki/node.key"
  pki keygen -out "$key"
  pki request -key "$key" -out "$ns.csr"
  id=$(pki inspect -in "$key" -fingerprint)
  echo "$id" > "$ns.id"
  pki issue -role node -ca root.pem -ca-key root.key -in "$ns.csr" -approved-key "$id" -out "$ns/pki/node.pem"
  routes=()
  if [[ $ns == site ]]; then routes=(-routes '172.30.0.0/24,2001:db8:42::/64' -anycast-ips '10.13.0.200'); fi
  if [[ $ns == exit ]]; then routes=(-routes '0.0.0.0/0,::/0'); fi
  pki issue -role grant -ipv4 "10.13.0.$i" -ipv6 "fd13::$i" "${routes[@]}" -ca cluster.pem -ca-key ca.key -in "$ns.csr" -approved-key "$id" -out "$ns.leaf"
  cat "$ns.leaf" cluster.pem > "$ns/pki/grant.pem"
  cat > "$ns/node.yml" <<YAML
interface: {mode: tun}
transport:
  listen: {udp: ["192.0.2.$i:4242"], tcp: ["192.0.2.$i:4242"]}
YAML
  if [[ $ns == site ]]; then echo "anycast_ips: [10.13.0.200]" >> "$ns/node.yml"; fi
  if [[ ${#routes[@]} != 0 ]]; then
    IFS=, read -r prefix4 prefix6 <<< "${routes[1]}"
    printf 'routes:\n  advertise:\n    - "%s"\n    - "%s"\n' "$prefix4" "$prefix6" >> "$ns/node.yml"
  fi
done
cat > a/node.yml <<YAML
management: true
interface: {mode: tun, route_table: 200}
transport:
  listen: {udp: ["192.0.2.1:4242"]}
  socket_mark: 42
static_peers:
  - tcp://192.0.2.3:4242
routes:
  accept:
    - prefix: 172.30.0.0/24
      via: 10.13.0.3
    - prefix: "2001:db8:42::/64"
      via: fd13::3
    - prefix: 0.0.0.0/0
      via: 10.13.0.4
    - prefix: "::/0"
      via: fd13::4
YAML
for ns in b exit; do
  printf 'static_peers:\n  - udp://192.0.2.3:4242\n' >> "$ns/node.yml"
done
for spec in 'site lan 172.30.0 2001:db8:42' 'exit wan 198.51.100 2001:db8:99'; do
  read -r gw host v4 v6 <<< "$spec"
  ip -n "$gw" link add lan0 type veth peer name lan0 netns "$host"
  for item in "$gw 1" "$host 2"; do
    read -r ns suffix <<< "$item"
    ip -n "$ns" addr add "$v4.$suffix/24" dev lan0
    ip -n "$ns" -6 addr add "$v6::$suffix/64" dev lan0 nodad
    ip -n "$ns" link set lan0 up
  done
  ip netns exec "$gw" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  ip -n "$host" route add 10.13.0.0/24 via "$v4.1"
  ip -n "$host" -6 route add fd13::/64 via "$v6::1"
done
for fam in -4 -6; do ip -n a "$fam" rule add pref 100 not fwmark 42 lookup 200; done
start() {
  local i
  ip netns exec "$1" "$binary" serve -c "$lab/$1/node.yml" > "$1.log" 2>&1 &
  nodepid=$!
  for ((i=0;i<300;i++)); do
    if grep -q "^ready " "$1.log"; then return; fi
    kill -0 "$nodepid"
    sleep .05
  done
  return 1
}
ping_from() { ip netns exec "$1" ping -n -c 1 -W 3 "$2" >/dev/null; }
# Each service logs readiness before its contact goroutine completes.
wait_log() {
  local i
  for ((i=0;i<300;i++)); do
    if grep -q "$2" "$1.log"; then return; fi
    sleep .05
  done
  return 1
}
# Bring the contact online after the client has observed a failed attempt.
start a
apid=$nodepid
wait_log a '^connect tcp://'
ip netns exec a "$binary" status --ip 172.30.0.2 > status.log
grep -Fxq 'Route: 172.30.0.0/24 via 10.13.0.3' status.log
grep -q "^Discovered gateway: none$" status.log
for ns in site exit b; do start "$ns"; done
wait_log a '^connected .* at tcp://192[.]0[.]2[.]3:4242$'
wait_log b '^connected '
ping_from a 172.30.0.2
ip netns exec a "$binary" status --ip 172.30.0.2 > status.log
grep -Eq '^Preferred path: (tcp|udp) ' status.log
ping_from b 10.13.0.3
ping_from a 10.13.0.3
ping_from a 10.13.0.200
ip netns exec b python3 -u -c 'import socket
s=socket.socket(socket.AF_INET6);s.bind(("fd13::2",8080));s.listen();print("ready")
c,_=s.accept()
with c:
 while data:=c.recv(10): c.sendall(data)' > tcp.log &
serverpid=$!
wait_log tcp '^ready$'
ip netns exec a python3 -u -c 'import pathlib,socket,time
with socket.create_connection(("fd13::2",8080),6) as c:
 c.sendall(b"cold");assert c.recv(4,socket.MSG_WAITALL)==b"cold";print("connected")
 for _ in range(600):
  if pathlib.Path("resume").exists(): break
  time.sleep(.1)
 else: raise TimeoutError("waiting for reload")
 c.sendall(b"warm");assert c.recv(4,socket.MSG_WAITALL)==b"warm"' > session.log &
clientpid=$!
wait_log session '^connected$'
for dst in 172.30.0.2 2001:db8:42::2 198.51.100.2 2001:db8:99::2; do ping_from a "$dst"; done
for ns in lan wan; do for dst in 10.13.0.1 fd13::1; do ping_from "$ns" "$dst"; done; done
ip -n a route get 192.0.2.3 mark 42 | grep -q 'dev eth0'
ip -n a route get 198.51.100.2 | grep -q 'dev nebula0'
# A malformed replacement leaves the active credentials usable.
echo invalid > a/pki/grant.pem
kill -HUP "$apid"
wait_log a '^reload .*failed=\["credentials: .*ready=true'
ping_from a fd13::2
pki issue -role grant -ipv4 10.13.0.1 -ipv6 fd13::1 -ca cluster.pem -ca-key ca.key -in a.csr -approved-key "$(cat a.id)" -out renewed.leaf
cat renewed.leaf cluster.pem > a/pki/grant.pem
kill -HUP "$apid"
wait_log a '^reload applied=\["credentials"\].*failed=\[\].*ready=true'
: > resume
wait "$clientpid"
wait "$serverpid"
# Tear down and rebuild underlay sessions with the full-tunnel rules already installed.
kill -TERM "$apid"
wait "$apid"
if ip -n a link show nebula0 2>/dev/null; then exit 1; fi
# Both CRL fetches run while the full-tunnel routing policy is active.
mkdir publish
: > index
echo 01 > number
cat > crl.cnf <<'CONF'
[ca]
default_ca = signer
[signer]
database = index
crlnumber = number
certificate = cluster.pem
private_key = ca.key
default_md = default
default_crl_days = 1
CONF
pki keygen -out extra.key
pki request -key extra.key -out extra.csr
cat cluster.pem root.pem > issuer-chain.pem
pki issue -role ca -name Extra -path-len 0 -permit-ips '10.13.0.0/25,fd13::/65' -ca issuer-chain.pem -ca-key ca.key -in extra.csr -approved-key "$(pki inspect -in extra.key -fingerprint)" -out a/pki/extra.pem
echo 01 > extra-number
sed -e 's/= number/= extra-number/' -e 's/cluster.pem/a\/pki\/extra.pem/' -e 's/ca.key/extra.key/' crl.cnf > extra.cnf
openssl ca -batch -config extra.cnf -gencrl -out publish/extra.crl
openssl ca -batch -config crl.cnf -gencrl -out publish/cluster.crl
ip netns exec b python3 -u -m http.server 8081 --bind :: --directory publish > crl-http.log 2>&1 &
wait_log crl-http 'Serving HTTP'
cat >> a/node.yml <<YAML
revocation:
  interval: 1s
  crls:
    - issuer: "$(fingerprint a/pki/extra.pem)"
      issuer_file: pki/extra.pem
      via: mesh
      url: "http://[fd13::2]:8081/extra.crl"
    - issuer: "$cluster_pin"
      url: "http://192.0.2.2:8081/cluster.crl"
YAML
start a
wait_log a '^connected .* at tcp://192[.]0[.]2[.]3:4242$'
ping_from a 198.51.100.2
wait_log a 'extra.crl accepted number 1'
# Replace the host object while the tunnel is active.
openssl ca -batch -config crl.cnf -gencrl -out next.crl
mv next.crl publish/cluster.crl
wait_log a 'cluster.crl accepted number 2'
grep -q 'fd13::1 ' crl-http.log
grep -q '192[.]0[.]2[.]1 ' crl-http.log
echo "Linux TUN: host and mesh CRL polling, cold IPv6 TCP, dual-stack site/default routes, marked TCP/UDP, reload and cleanup passed"
