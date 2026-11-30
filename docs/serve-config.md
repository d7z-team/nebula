# waysplice serve 配置参考

`waysplice serve -c node.yml` 读取一个 YAML 文档，拒绝未知字段。命令默认读取当前目录的 `node.yml`，Linux 安装包的服务读取 `/etc/waysplice/node.yml`。配置里的相对路径以 `node.yml` 所在目录为基准。时长写作 `500ms`、`4s`、`5m` 等。`waysplice serve -check -c node.yml` 离线校验证书、配置、路由和已有 CRL 缓存。实际启动时才绑定监听、接入网卡和下载远程名单。[最小配置](../examples/config/minimal.yml) · [Linux 服务](serve.md#安装-linux-服务)

## 节点配置

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `pki.root_ca` | `pki/root.pem` | 一张普通根 CA |
| `pki.cert`、`pki.key` | `pki/node.pem`、`pki/node.key` | 根直签的节点叶和对应私钥 |
| `pki.grant` | `pki/grant.pem` | 按顺序拼接同钥授权叶、各级站点 CA（如有）、集群 CA。服务从 `pki.root_ca` 取得普通根验证该链。 |
| `static_peers` | 空列表 | 主动拨号并持续重试的物理端点，每项为 `udp://IP:端口` 或 `tcp://IP:端口`，IPv6 加方括号。手填端点获准在节点 TLS 认证和集群标记核对后接收本机授权；验证双方完整授权后才登记邻居。多个端点可指向同一成员。按协议和地址族最多保持两条出向路径。已知成员的两个位置都在用时，其余同类入口作为备用，空出位置后再试。 |
| `management` | `false` | 在 Linux 启用同用户 Unix 管理接口。默认路径与 `status` 一致；也可用 `serve --socket /绝对路径` 显式开启并选址。 |
| `relay` | `false` | 在已有认证邻接间为其他成员建立中继电路。端点可隐藏。 |
| `path_policy.default` | `auto` | 本机到其他成员的默认连接方式，可选 `auto`、`direct-only`。 |
| `path_policy.peers` | 空映射 | 按成员的集群 IPv4 或 IPv6 主地址配置例外，可选 `auto`、`direct-only`、`relay-only`。 |
| `max_circuits` | `512` | 本机始发、终止和中继的在建与已建电路总数，零使用默认值。 |
| `circuits_per_neighbor` | 总量的一半，向上取整 | 每个认证邻居的入站电路上限，零使用默认值。单骨干需要集中承载时可设为总量。变更电路上限需重启。 |
| `bytes_per_second` | `0` | 本机发送和中继的合计字节速率，零表示不限速。 |
| `anycast_ips` | 空列表 | 本机启用并通告的服务 VIP，每项须获本机授权。节点在 TUN 或 netstack 上配置这些地址；external 模式交给宿主安装。 |
| `broadcast` | `false` | 向有效发现视图中的成员尽力分发 IPv4 广播。 |
| `multicast.enabled`、`multicast.groups` | `false`、空列表 | 开启组播，列出本机订阅的具体组地址。普通组投递给已知订阅者，全节点组投递给已知成员。 |
| `transport.listen.udp`、`.tcp` | 省略整个 `listen` 时在支持的 IPv4、IPv6 通配地址监听 UDP 4242 | 各为 IP:端口列表，每种协议、地址族最多一个。显式提供 `listen` 后只监听列出的套接字。仅向外拨 TCP 时可写 `listen: {}`。向静态 UDP 入口拨号需要同地址族的 UDP 监听。 |
| `transport.advertise.udp`、`.tcp` | 无显式通告地址 | 发布可达的物理 IP:端口列表，物理地址位于成员网段及 VIP 池之外 |
| `transport.hide_endpoints` | `false` | 隐藏成员介绍中的本机物理端点；直接相连的邻居仍能看到对端套接字地址 |
| `transport.socket_mark` | `0` | Linux 外层套接字及宿主侧 CRL、续约请求的 fwmark；配合系统策略路由 |
| `transport.alpn` | `waysplice-mesh` | TLS/QUIC 的 ALPN，1 至 255 字节；互联节点使用相同值 |
| `transport.curve_preferences` | Go TLS 默认 | TLS 密钥交换组名列表，可用名称为 CurveP256、CurveP384、CurveP521、X25519、X25519MLKEM768、SecP256r1MLKEM768、SecP384r1MLKEM1024、MLKEM1024，以 Go 的字符串拼写为准 |
| `dial_timeout` | `4s` | 连接拨号超时 |
| `probe.interval`、`probe.failure_threshold` | `2s`、`3` | 路径探测目标间隔、关闭路径所需的连续失败次数 |
| `interface.mode` | `netstack` | `netstack` 提供用户态双栈及端口映射；`tun` 接入 Linux 主机；`external` 供嵌入应用调用 `service.Start` 并通过 `Options.OpenInterface` 交付设备；`none` 仅运行节点传输和发现等能力 |
| `interface.name`、`interface.route_table` | `waysplice0`、主路由表 | 仅用于 Linux TUN。导入 IPv4 或 IPv6 的默认路由时须指定独立路由表，并为对应地址族配置宿主策略规则 |
| `interface.mtu` | `1300` | 网卡 MTU，以字节计，最小 1280，最大为节点收包上限。适用于 tun、netstack 和 external |
| `routes.advertise` | 空列表 | 本机提供的下游 CIDR，须在本机授权内。站点转发由 Linux TUN 所在的系统网络栈或外部 VPN 宿主负责。[站点网关](serve.md#linux-主机与站点网关) |
| `routes.accept` | 空列表 | 每项填写集群许可内的目的 `prefix`，可选的 `via` 为其他节点的 IPv4 或 IPv6 集群主地址。相同前缀只填一次，重叠时按最长本地前缀。省略网关则自动选路，指定网关则仅使用它对该目的有效的签名通告。三个 IP 接口模式共用此策略。IPv4 和 IPv6 默认出口分别配置。变更前缀或网关需重启，仅调整顺序无需重启。 |
| `forwards.mesh_to_host`、`forwards.host_to_mesh` | 空列表 | 仅限 netstack。每项必填 `protocol`（tcp/udp）、`listen`、`target`。宿主监听和目标用明确 IP:端口；集群监听可选单个主地址或已启用的 VIP。`:端口` 同时监听两个主地址，端口为 1–65535。显式 IP 监听可填端口 0 自动分配，实际端口见 `waysplice status`。目标端口须非零。IPv6 端口地址形如 `"[fd13::2]:53"` |

TCP 和 UDP 转发拨号均以 15 秒为上限。每个 TCP 监听器最多同时占用 128 条连接，包含正在拨号的连接，双向空闲 5 分钟后释放。

原路径的本机凭据、手动吊销名单和 `path_policy` 支持在线重载。配置了证书服务或签发者规则时，更换授权签发链需要重启。其他启动配置变更也需重启，重载报告的 `restart_required` 列出检测到的变化。[重载操作与日志](serve.md#在线重载)

## 路径策略

```yaml
path_policy:
  default: auto
  peers:
    10.13.0.8: relay-only
    fd13::9: direct-only
```

`auto` 优先尝试直连，失败时可建中继电路，建立后按路径健康度选路。`direct-only` 允许 UDP 和 TCP 直连。`relay-only` 只允许经已认证的中继电路。限定方式不可用时，目标暂不可达。

任一主地址的规则作用于整个成员，可在目标离线时预配。两个主地址都有规则时，取允许方式的交集。仅直连和仅中继同时命中时，没有可用路径。任播实例和下游网关选定后，同样按该成员的策略建链。中继节点用自己的 `relay` 配置启用转发。[查询路径](serve.md#查询正在运行的节点)

## 证书服务

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `pki.service` | 空 | 证书服务在宿主网络上的 HTTPS 基址，可包含反向代理路径。普通根和授权链上的签发者默认共用此地址。 |
| `pki.issuers_file` | 空 | Admin 随部署包生成的签发者设置，包含地址例外、补充站点证书路径和已知名单编号。在线模式要求每个选中的 CA 都有有效服务地址。安装时保留包内目录结构。 |
| `pki.renew` | 空列表 | 选择 `identity`、`grant` 或两者。续约身份用普通根的证书服务地址，续约授权用直属签发者的地址。 |

纯离线部署显式设置 `revocation.mode: offline` 并省略这三项。节点使用系统信任验证 HTTPS，并通过签发者证书验证下载的名单。每次请求超时 15 秒。修改地址、签发者配置或续约角色后重启。[签发端设置](admin.md#证书服务) · [启动和断网时的行为](serve.md#证书吊销)

## 在线续约

```yaml
pki:
  service: https://pki.example.org/waysplice
  renew:
    - identity
    - grant
```

每张叶在有效期约三分之二时错峰发起续约，两个角色分别重试。重载会重新检查到期窗口。服务用户需能在对应叶文件的父目录创建和替换文件。成功后新握手使用新凭据，状态同时更新序列号与到期时间。[续约许可](admin.md#在线续约) · [恢复方法](serve.md#在线续约恢复)

## 吊销

在线模式要求身份链和授权链上每张非根证书的直接签发者都有有效 CRL。未登记的站点及缺少有效名单的站点无法建立路径。

| `revocation` 下的字段 | 缺省值 | 用法与生效方式 |
| --- | --- | --- |
| `mode` | `required` | 在线逐级检查 CRL。纯离线部署填 `offline`，校验证书和本地拒绝规则。切换模式需重启。 |
| `deny_peers` | 空列表 | 按 PeerID 拒绝节点公钥，包含同钥续签。SIGHUP 重读配置中的列表 |
| `deny_certificates` | 空列表 | 每项为仅含一张 PEM 证书的路径。按完整 DER 匹配身份或授权链上的证书。SIGHUP 重读列表和文件 |
| `interval` | `5m` | 所有订阅共用的轮询间隔。启动、定时轮询及重载均触发拉取，同一来源复用在途请求 |
| `cache_dir` | `state/crl` | 已验签名单的缓存目录，每个节点独占。显式配置优先。省略时，命令优先用 `$STATE_DIRECTORY/crl`，Go 宿主优先用 `Options.StateDir` 下的 `crl/`；缺省回落到部署目录下的 `state/crl`。 |

每个签发者可配置一个来源。节点校验签发者、签名、有效时间和名单的更新顺序，按证书的直接签发者和序列号执行吊销。所有已订阅的完整名单与手动拒绝规则共同生效。调整来源、签发 CA 或轮询间隔后重启。[名单更新规则](pki.md#在-go-中接收和查询-crl) · [首次启动、断网与恢复](serve.md#证书吊销)
