# nebula serve 配置参考

`nebula serve -c node.yml` 读取一个 YAML 文档，默认路径为当前目录的 `node.yml`。配置中的相对文件路径以 YAML 所在目录为基准。时长使用 Go 的单位，例如 `500ms`、`4s`、`5m`。运行 `nebula serve -check -c node.yml` 可离线校验证书、配置和路由。实际启动时才绑定监听并接入所选网卡。[最小配置](../examples/config/minimal.yml) · [部署场景](serve.md)

## 节点配置

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `pki.root_ca` | `pki/root.pem` | 一张普通根 CA |
| `pki.cert`、`pki.key` | `pki/node.pem`、`pki/node.key` | 根直签的节点叶和对应私钥 |
| `pki.grant` | `pki/grant.pem` | 同钥授权叶、逐级站点 CA、集群 CA，按此顺序拼接，服务使用独立安装的普通根验证该链并固定集群 CA |
| `static_peers` | 空列表 | 主动拨号并持续重试的物理端点，每项为 `udp://IP:端口` 或 `tcp://IP:端口`，IPv6 加方括号。手填端点获准在节点 TLS 认证和集群标记核对后接收本机授权；验证双方完整授权后才登记邻居。多个端点可指向同一成员。按协议和地址族最多保持两条出向路径。已知成员的两个位置都在用时，其余同类入口作为备用，空出位置后再试。 |
| `management` | `false` | 在 Linux 启用同用户 Unix 管理接口。默认路径与 `status` 一致；也可用 `serve --socket /绝对路径` 显式开启并选址。 |
| `relay` | `false` | 在已有认证邻接间为其他成员建立中继电路。端点可隐藏。 |
| `max_circuits` | `512` | 本机始发、终止和中继的在建与已建电路总数，零使用默认值。 |
| `circuits_per_neighbor` | 总量的一半，向上取整 | 每个认证邻居的入站电路上限，零使用默认值。单骨干需要集中承载时可设为总量。变更电路上限需重启。 |
| `bytes_per_second` | `0` | 本机发送和中继的合计字节速率，零表示不限速。 |
| `anycast_ips` | 空列表 | 本机启用并通告的服务 VIP，每项须获本机授权。节点在 TUN 或 netstack 上配置这些地址；external 模式交给宿主安装。 |
| `broadcast` | `false` | 向有效发现视图中的成员尽力分发 IPv4 广播。 |
| `multicast.enabled`、`multicast.groups` | `false`、空列表 | 开启组播，列出本机订阅的具体组地址。普通组投递给已知订阅者，全节点组投递给已知成员。 |
| `transport.listen.udp`、`.tcp` | 省略整个 `listen` 时在支持的 IPv4、IPv6 通配地址监听 UDP 4242 | 各为 IP:端口列表，每种协议、地址族最多一个。显式提供 `listen` 后只监听列出的套接字。仅向外拨 TCP 时可在 `listen` 下写 `udp: []`；UDP 入口需要同地址族监听 |
| `transport.advertise.udp`、`.tcp` | 无显式通告地址 | 发布可达的物理 IP:端口列表，物理地址位于成员网段及 VIP 池之外 |
| `transport.hide_endpoints` | `false` | 隐藏成员介绍中的本机物理端点；直接相连的邻居仍能看到对端套接字地址 |
| `transport.socket_mark` | `0` | Linux 外层套接字及宿主侧 CRL、续约请求的 fwmark；配合系统策略路由 |
| `transport.alpn` | `nebula-mesh` | TLS/QUIC 的 ALPN，1 至 255 字节；互联节点使用相同值 |
| `transport.curve_preferences` | Go TLS 默认 | TLS 密钥交换组名列表，可用名称为 CurveP256、CurveP384、CurveP521、X25519、X25519MLKEM768、SecP256r1MLKEM768、SecP384r1MLKEM1024、MLKEM1024，以 Go 的字符串拼写为准 |
| `dial_timeout` | `4s` | 连接拨号超时 |
| `probe.interval`、`probe.failure_threshold` | `2s`、`3` | 路径探测目标间隔、关闭路径所需的连续失败次数 |
| `interface.mode` | `netstack` | `netstack` 提供用户态双栈及端口映射；`tun` 接入 Linux 主机；`external` 供嵌入应用调用 `service.Start` 并通过 `Options.OpenInterface` 交付设备；`none` 仅运行节点传输和发现等能力 |
| `interface.name`、`interface.route_table` | `nebula0`、主路由表 | 仅用于 Linux TUN。导入 IPv4 或 IPv6 的默认路由时须指定独立路由表，并为对应地址族配置宿主策略规则 |
| `interface.mtu` | `1300` | 网卡 MTU，以字节计，最小 1280，最大为节点收包上限。适用于 tun、netstack 和 external |
| `routes.advertise` | 空列表 | 本机实际提供的下游 CIDR，须在本机授权内。 |
| `routes.accept` | 空列表 | 每项填写集群许可内的目的 `prefix`，可选的 `via` 为其他节点的 IPv4 或 IPv6 集群主地址。相同前缀只填一次，重叠时按最长本地前缀。省略网关则自动选路，指定网关则仅使用它对该目的有效的签名通告。三个 IP 接口模式共用此策略。IPv4 和 IPv6 默认出口分别配置。变更前缀或网关需重启，仅调整顺序无需重启。 |
| `forwards.mesh_to_host`、`forwards.host_to_mesh` | 空列表 | 仅限 netstack。每项必填 `protocol`（tcp/udp）、`listen`、`target`。宿主监听和目标用明确 IP:端口；集群监听可选单个主地址或已启用的 VIP。`:端口` 同时监听两个主地址，端口为 1–65535。显式 IP 监听可填端口 0 自动分配，实际端口见 `nebula status`。目标端口须非零。IPv6 端口地址形如 `"[fd13::2]:53"` |

启动后用 Ctrl-C 或 SIGTERM 停止。Unix SIGHUP 或管理接口 `POST /reload` 可更新原路径的节点叶、私钥和授权，也会更新吊销名单并刷新已有远程订阅。替换信任锚、修改文件路径、连接入口、传输、接口、中继和路由、VIP、组投递、端口映射或探测参数，需要重启。日志中的 `restart_required` 列出与启动配置不同的静态 YAML 字段。普通根、集群 CA 及 CRL 签发者在启动时固定。有订阅时，授权换签发链需随新配置重启。[重载操作与日志](serve.md#在线重载)

## 在线续约

以下两个字段独立可选。取值为节点经宿主网络可达的 HTTPS 基址，可带反向代理路径前缀。用户信息、查询串和片段会导致配置校验失败。客户端使用系统信任验证入口证书，每次请求超时 15 秒，重定向会作为错误报告。修改地址后重启节点。

```yaml
renewal:
  identity: https://identity.example.org/nebula
  grant: https://pki.example.org/nebula
```

身份请求使用普通根和节点证书；授权请求还绑定集群 CA 和授权叶。到每张叶有效期约三分之二时错峰发起，两个角色分别重试。重载会立即重新检查到期窗口。服务用户需能在对应叶文件的父目录创建和替换文件。成功后新握手使用新凭据，运行时同时更新序列号与到期时间。[签发端设置](admin.md#在线续约)

## 吊销

整个 `revocation` 段可省略。节点按证书链认证，远程吊销信息仅从已配置的来源获取。本地拒绝规则可以单独启用。

| `revocation` 下的字段 | 缺省值 | 用法与生效方式 |
| --- | --- | --- |
| `deny_peers` | 空列表 | 按 PeerID 拒绝节点公钥，包含同钥续签。SIGHUP 重读配置中的列表 |
| `deny_certificates` | 空列表 | 每项为仅含一张 PEM 证书的路径。按完整 DER 匹配身份或授权链上的证书。SIGHUP 重读列表和文件 |
| `interval` | `5m` | 所有订阅共用的轮询间隔。启动、定时轮询及重载均触发拉取，同一来源复用在途请求 |
| `cache_dir` | `state/crl` | 已验签名单的缓存目录，每个节点独占。显式配置优先。省略时，命令优先用 `$STATE_DIRECTORY/crl`，Go 宿主优先用 `Options.StateDir` 下的 `crl/`；缺省回落到部署目录下的 `state/crl`。 |
| `crls[].issuer` | 必填 | 直属签发者证书的 DER SHA-256，小写十六进制。用于选取本机链上的验签 CA，或与链外的 `issuer_file` 核对。 |
| `crls[].issuer_file` | 链外 CA 必填 | 补充签发者的单张 PEM 公共证书，须符合 `issuer` 指纹。 |
| `crls[].min_number` | `0` | 节点可接受的最低 CRL 编号，使用十进制。Admin 从签发者当前的名单填写，手写时可省略。 |
| `crls[].url` | 必填 | 可以直接取得完整签名名单的 HTTP(S) 地址，包括签发服务的 `/v1/crls/{id}` 和静态文件。直接 GET，禁止重定向，超时 15 秒，上限 16 MiB。 |
| `crls[].via` | `host` | 本机根和自身授权链使用宿主网络和 DNS。导出配置省略默认的 `host`。补充来源可选 `mesh`，以分发服务的集群主地址访问，支持 netstack、TUN 或提供 `DialMesh` 的 external 宿主。 |

每个签发者可配置一个来源。节点校验签发者、签名、有效时间和名单的更新顺序，按证书的直接签发者和序列号执行吊销。所有已订阅的完整名单与手动拒绝规则共同生效。调整来源、签发 CA 或轮询间隔后重启。[名单更新规则](pki.md#在-go-中接收和查询-crl) · [首次启动、断网与恢复](serve.md#证书吊销)
