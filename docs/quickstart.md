# 用 nebula serve 连接两个节点

通过浏览器签发并下载节点配置，可直接从[签发工作台](admin.md)开始。

在仓库根目录完成 PKI 指南中的签发命令，保留同一终端中的 `$lab`。先用最小配置校验 Alice 的凭据，再为两端配置一条可实际访问的服务。以下示例把 Alice 的集群 TCP 8080 映射到本机 HTTP 服务，Bob 只配置 Alice 的物理入口地址。两者使用同一普通根和集群 CA。[签发证书](pki.md#签发证书)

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
./nebula serve -check -c alice/node.yml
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
./nebula serve -check -c alice/node.yml
./nebula serve -check -c bob/node.yml
pwd
```

在三个终端进入上面输出的目录，分别运行以下三个进程。用独立目录作为 HTTP 根目录，签发材料仅供本机使用。

```sh
mkdir -p www && echo hello > www/index.html && python3 -m http.server 18080 --bind 127.0.0.1 --directory www
```

```sh
./nebula serve -c alice/node.yml
```

```sh
./nebula serve -c bob/node.yml
```

`ready` 表示本机监听已经就绪。Bob 输出 `connected` 确认已与入口建链后，运行 `curl http://127.0.0.1:28080/`，应得到 `hello`。请求经 Bob 的宿主监听口进入用户态网络，再由 Alice 转发到 HTTP 服务；用 Ctrl-C 停止进程。跨机器部署时填写实际可达的入口地址。[服务配置](serve.md)
