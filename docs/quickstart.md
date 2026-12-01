# 用 waysplice serve 连接两个节点

通过浏览器签发并下载节点配置，可直接从[签发工作台](admin.md)开始。

在仓库根目录运行 PKI 指南“签发证书”一节的命令，保留该终端和 `$lab` 变量。以下示例需要本机有 Python 3 和 curl。Bob 通过 Alice 的物理入口加入集群，把本机 TCP 28080 上的请求发往 Alice 的集群地址；Alice 再将请求转给本机 HTTP 服务。[签发证书](pki.md#签发证书)

```sh
minimal="$PWD/examples/config/minimal.yml"
cd "$lab"
for n in alice bob; do
  mkdir -p "$n/pki"
  cp root.pem "$n/pki/"
  cp "$n.pem" "$n/pki/node.pem"
  cp "$n.key" "$n/pki/node.key"
  cp "$n.grant" "$n/pki/grant.pem"
done
cp "$minimal" alice/node.yml
cat >> alice/node.yml <<'YAML'
transport:
  listen:
    udp:
      - "127.0.0.1:4242"
forwards:
  mesh_to_host:
    - protocol: tcp
      listen: ":8080"
      target: "127.0.0.1:18080"
YAML
cat > bob/node.yml <<'YAML'
revocation: {required: false}
static_peers:
  - udp://127.0.0.1:4242
transport:
  listen:
    udp:
      - "127.0.0.1:0"
forwards:
  host_to_mesh:
    - protocol: tcp
      listen: "127.0.0.1:28080"
      target: "[fd13::1]:8080"
YAML
./waysplice serve -check -c alice/node.yml
./waysplice serve -check -c bob/node.yml
pwd
```

在三个终端进入上面输出的目录，分别运行以下三个进程。用独立目录作为 HTTP 根目录，签发材料仅供本机使用。

```sh
mkdir -p www && echo hello > www/index.html && python3 -m http.server 18080 --bind 127.0.0.1 --directory www
```

```sh
./waysplice serve -c alice/node.yml
```

```sh
./waysplice serve -c bob/node.yml
```

`ready` 表示本机监听已经就绪。Bob 输出 `connected` 确认已与入口建链后，运行 `curl http://127.0.0.1:28080/`，应得到 `hello`。请求经 Bob 的宿主监听口进入用户态网络，再由 Alice 转发到 HTTP 服务；用 Ctrl-C 停止进程。跨机器部署时填写实际可达的入口地址。[服务配置](serve.md)
