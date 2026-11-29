# 运行节点

已有凭据时，将[最小配置](../examples/config/minimal.yml)复制为 `node.yml`。在同目录的 `pki/` 下放入 `root.pem`、`node.pem`、`node.key` 和含完整授权链的 `grant.pem`。服务以独立安装的普通根验证授权链，并将链末尾的集群 CA 固定到本次运行。先校验，再启动。

```sh
nebula serve -check -c node.yml
nebula serve -c node.yml
```

启动日志中的 `ready` 表示本机节点和接口已就绪，并列出公钥指纹和双栈地址。入口连接在后台建立。该配置使用用户态网络，在系统支持的地址族上监听 UDP 4242，等待成员接入。主动加入的一侧填写入口的物理地址。例如：

```yaml
static_peers:
  - udp://192.0.2.10:4242
  - tcp://[2001:db8::10]:443
```

手填地址获准在 TLS 身份认证与集群标记核对后接收本机授权；响应方通过完整成员验证后登记为邻居。TCP 入口可经过字节透传隧道。若入口被重定向，持同一普通根所签有效节点证书且能完成集群标记核对的接收方可能看到本机授权，完整授权校验仍决定能否入网。入口离线时进程会重试。已有认证邻接后，访问其他成员的服务只需目的集群 IP。[签发到两节点互访](quickstart.md) · [完整配置参考](serve-config.md)

## 查询正在运行的节点

Linux 上在 `node.yml` 写入 `management: true` 并启动服务，以服务用户运行以下命令。查询使用进程中已加载的凭据、吊销策略和路径快照。

```sh
nebula status
nebula status --ip 172.30.0.8
nebula status --socket /run/nebula-edge/nebula.sock --ip fd13::2 --json
```

默认地址为 `$XDG_RUNTIME_DIR/nebula.sock`。缺少绝对运行目录时使用系统临时目录下的 `nebula-<有效 UID>/nebula.sock`。父目录由服务用户拥有、权限为 0700，套接字权限为 0600，服务端通过 Linux 对端凭据校验有效 UID。不同实例可分别用 `nebula serve -c node.yml --socket /绝对路径` 直接启用指定地址。同一路径已有服务时，新实例报告启动错误。崩溃遗留的空闲套接字会在下次启动时回收。

`Credentials ready` 和 `Authorized until` 显示本机授权状态。`Node expires` 和 `Grant expires` 分别对应两张叶。启用在线续约时，`Renewal` 行给出各自的在途状态、下次尝试时间及最近的错误。已就绪的节点可以有零个直连邻居。查询下游 IP 时，`Route` 显示命中的本机前缀，以及 `auto` 或配置的网关主地址。即使网关离线，仍能核对这条规则。`Discovered gateway` 显示当前候选网关的公钥指纹，`Preferred path` 显示到它的首选已建路径。已发现网关但尚未建链时显示 `no established path`。查询只读取本地记录；自动选路下，各业务流可使用不同网关。

### Unix HTTP API

| 方法和路径 | 含义 |
| --- | --- |
| `GET /status` | 节点状态、双栈地址、邻居与路径数、中继状态、实际转发监听及目标、已加载身份和授权的序列号与到期时间、各角色的 `renewals` 状态、手动吊销数量及各 CRL 的更新情况。可加 `?ip=172.30.0.8` 查询目的地址。 |
| `GET /paths` | 各条已建路径的传输、跃点、测量值和授权状态。 |
| `POST /reload` | 与 SIGHUP 共用重载流程。JSON 结果列出已应用、未变、失败和需要重启的字段。单项失败也会返回已完成的其他操作。远程 CRL 拉取异步完成。 |
| `PUT /relay/drain` | 请求体 `{"enabled":true}` 排空中继，已有电路可继续使用。`false` 恢复新电路准入，重启后恢复默认值。 |

```sh
sock=/run/nebula-edge/nebula.sock
curl --unix-socket "$sock" http://localhost/paths
curl --unix-socket "$sock" -X POST http://localhost/reload
curl --unix-socket "$sock" -X PUT --json '{"enabled":true}' http://localhost/relay/drain
```

## 作为 systemd 服务运行

启用在线续约的实例可以把 `pki.cert` 和 `pki.grant` 指向服务账户可写目录中的证书，例如 `/var/lib/nebula-edge/credentials/node.pem` 和同目录的 `grant.pem`。先将当前两张凭据安装到这两个路径。根和私钥可继续从原有只读目录加载。

安装二进制到 `/usr/local/bin/nebula`，创建系统用户和组 `nebula`。以实例 `edge` 为例，将配置和凭据放在 `/etc/nebula/edge/`，授予服务用户读取权限。此服务单元提供可写状态目录，已验签的名单自动保存在 `/var/lib/nebula-edge/crl/`。运行和状态目录由 systemd 创建。在该实例的 `node.yml` 中启用 `management: true` 后，即可执行下面的状态查询。[服务单元](../examples/systemd/nebula@.service)

```sh
sudo install -m 0644 examples/systemd/nebula@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nebula@edge
sudo -u nebula /usr/local/bin/nebula status --socket /run/nebula-edge/nebula.sock
sudo systemctl reload nebula@edge
journalctl -u nebula@edge
```

默认单元适用于普通端口的 netstack。TUN 实例需允许服务用户访问 `/dev/net/tun`，并通过 `systemctl edit nebula@edge` 为该实例添加下列配置，重启后生效。宿主转发和策略路由按部署配置。

```ini
[Service]
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
```

## 自动发现与中继

A 和 B 可以各自只连接 H。访问一个未知的成员主地址会触发有界的邻居查询，节点验证签名介绍并尝试建链。若 A、B 无法直连，在 H 的配置中设置 `relay: true`。需要更多跃点时，每个中间节点都需允许中继并拥有实际的认证邻接。隐藏端点的成员也可通过这种方式接收连接或提供中继。

服务节点用 `anycast_ips` 启用证书授权的 VIP；多个节点可提供同一个地址。普通客户端按需发现实例，活跃流沿用有效绑定。下游路由采用自动选择时，回包优先沿用仍符合导入规则的入站网关。规则指定 `via` 时，回包也走指定网关。端口映射可在本机已启用的 VIP 上监听。IPv4 广播和 IP 组播由各节点选择启用，覆盖本地有效的发现视图。组投递受队列容量限制。

## 用户态端口映射

默认的 `netstack` 模式可在普通用户权限下提供 TCP 和 UDP 服务。一个节点的所有映射共用一个用户态栈。宿主监听写明确的地址，如 `127.0.0.1` 或 `0.0.0.0`。集群监听的 `:port` 表示本机两个认证主地址，也可指定其中一个。目标填写具体的 IP 和端口。IPv6 用方括号括起，集群目标使用无区域标识的地址。

```yaml
forwards:
  mesh_to_host:
    - protocol: tcp
      listen: ":8443"
      target: "127.0.0.1:443"
  host_to_mesh:
    - protocol: udp
      listen: "127.0.0.1:5300"
      target: "[fd13::2]:53"
```

每个已绑定的监听在 `nebula status --json` 的 `forwards` 中占一项。`direction`、`protocol`、`listen`、`target` 分别给出方向、协议、实际监听地址和转发目标。监听配置为 `127.0.0.1:0` 时，`listen` 包含已分配的端口。

第一条让集群成员通过本节点的 8443 访问宿主服务。第二条让本机应用通过 UDP 5300 访问远端集群服务。目标看到转发端的源地址。TCP 保留半关闭，允许服务在请求方结束写入后继续响应。UDP 按客户端地址和端口维护独立套接字，每个监听默认容纳 1024 个会话，双向空闲两分钟后释放。取消转发会关闭活动套接字并唤醒阻塞的收发。仅需发现、传输或中继的节点可设置 `interface.mode` 为 `none`。

### 通过任播地址提供 DNS

例如在集群成员网段 `10.13.0.0/24` 中预留任播池 `10.13.0.192/27`。由站点签发时，先把该池或包含目标 VIP 的子段委派给签发站点。给两台 DNS 节点分配各自的主地址，分别在集群授权中允许同一精确地址 `10.13.0.200`。两台宿主机各运行一个监听 `127.0.0.1:5353`、同时支持 UDP 和 TCP 的 DNS 服务。将以下片段加入两台服务节点各自的配置：

```yaml
anycast_ips:
  - 10.13.0.200
forwards:
  mesh_to_host:
    - protocol: udp
      listen: "10.13.0.200:53"
      target: "127.0.0.1:5353"
    - protocol: tcp
      listen: "10.13.0.200:53"
      target: "127.0.0.1:5353"
```

部署后，已入网的 TUN 客户端可以用 `dig @10.13.0.200 example.org` 查询。使用 netstack 的客户端可在本机开放回环端口：

```yaml
forwards:
  host_to_mesh:
    - protocol: udp
      listen: "127.0.0.1:1053"
      target: "10.13.0.200:53"
    - protocol: tcp
      listen: "127.0.0.1:1053"
      target: "10.13.0.200:53"
```

```sh
dig @127.0.0.1 -p 1053 example.org
dig +tcp @127.0.0.1 -p 1053 example.org
```

客户端只需可达的入网入口，`anycast_ips` 和 `routes.accept` 均可留空。节点按已发现的有效通告为流选择实例。DNS 进程的健康需要用实际查询检查。实例离线后，应用需重新建立 TCP 连接才能使用其他实例。

## Linux 主机与站点网关

仅接入主机时设置 `interface.mode` 为 `tun`。进程需要可访问的 `/dev/net/tun` 和所在网络命名空间的 `CAP_NET_ADMIN`。默认接口名为 `nebula0`，配置来自授权的双栈地址和来自集群 CA 的成员网段。默认 MTU 为 1300，受节点收包上限约束；可用 `interface.mtu` 调整，双栈下限为 1280。网卡为进程所有，关闭时内核回收接口及其路由。

向站点 LAN 转发时，在 CA 和网关授权中许可下游前缀。站点网关声明自己承载的网段：

```yaml
interface:
  mode: tun
routes:
  advertise:
    - 172.30.0.0/24
    - "2001:db8:42::/64"
```

客户端填写可联系的任意成员，并导入自己需要的网段：

```yaml
static_peers:
  - udp://192.0.2.3:4242
interface:
  mode: tun
routes:
  accept:
    - prefix: 172.30.0.0/24
      via: 10.13.0.3
    - prefix: "2001:db8:42::/64"
```

此例中，IPv4 目的只经集群主地址为 `10.13.0.3` 的站点。另一客户端可为同一目的网段填写另一站点的主地址。网关选择跟随已认证的主地址归属，管理员重新分配该地址时应一起核对客户端规则。即使另一站点通告同一网段，前者离线或撤回该目的的通告时，该流量也会停止。访问该网段时会通过已有邻居查找指定网关，上线并恢复通告后可再次使用。指定网关可以通告覆盖该目的的更大前缀，本机仅导入配置的范围。

IPv6 规则省略了 `via`，按签名通告自动选择可用的最长匹配。自动选择要求本机接受范围覆盖网关通告的整个前缀。例如接受 `172.30.0.0/16` 可以使用网关通告的 `172.30.0.0/24`。仅接受 `/24` 时，网关仅通告上级 `/16` 无法匹配。宿主只安装明确导入的目的网段。网关开启 Linux IP 转发并放行相应流量，LAN 配置经网关到成员网段的回程路由或按部署配置 SNAT。

配置默认出口时，先确认签发链允许相应地址族的默认前缀，再把它明确授权给出口节点。新建集群 CA 默认允许委派双栈默认前缀，站点 CA 可以缩小范围。出口节点在 `routes.advertise` 中宣告它，客户端在 `routes.accept` 中导入它，节点通过签名通告发现网关。仅接收路由的客户端沿用自己的普通成员授权。IPv4 用 `0.0.0.0/0`，IPv6 用 `::/0`；只导入其中一个时，Linux TUN 同样需要独立路由表。下面是双栈全隧道客户端的配置片段。

```yaml
interface:
  mode: tun
  route_table: 200
transport:
  socket_mark: 42
routes:
  accept:
    - prefix: 0.0.0.0/0
    - prefix: "::/0"
```

在客户端的网络命名空间配置策略规则；表号、优先级和 mark 需与已有规则协调。以下配置让未标记流量查表 200，外层连接继续走宿主管理的物理路由。若物理接口启用了严格 IPv4 反向路径过滤，也要让来自入口的包通过宿主反向路由校验，例如为物理网段保留主表规则。用实际入口 IP 检查选路。查询入口时带上外层 mark；另用不带 mark 的 `ip route get` 检查业务目的是否经 TUN。停用部署后用相同参数执行 `ip rule del` 回收宿主规则。

```sh
ip -4 rule add pref 100 not fwmark 42 lookup 200
ip -6 rule add pref 100 not fwmark 42 lookup 200
ip -4 route get 192.0.2.3 mark 42
ip -6 route get 2001:db8:99::2
```

## 在线重载

在 Unix 上向运行中的 `nebula serve` 进程发送 `kill -HUP PID`。进程先更新手动吊销名单，复查受影响的会话，再从启动时的路径读取节点证书、私钥和集群授权。可以同时提交这些更新。每组独立生效，文件无效时保留该组上一次有效内容。换证沿用同一节点公钥和双栈主地址。符合策略的在用会话继续使用原握手凭据。

每次处理信号会输出一行本地结果。下面这条日志中，凭据已经生效，监听地址会在重启后更新。

```text
reload applied=["credentials"] unchanged=["revocation.manual"] failed=[] restart_required=["transport.listen"] ready=true crl_started=0 crl_inflight=0
```

`failed` 列出读取或校验失败的项目和原因。修正对应文件后可再次发送信号。`ready` 表示本机在当前策略下能否使用自己的身份。配置了远程 CRL 时，`crl_started` 是本次发起的请求数，`crl_inflight` 是复用的在途请求数。随后每个来源分别记录更新、未变或失败的结果。其他系统可通过重启服务应用文件变更。[配置生效范围](serve-config.md#节点配置)

### 在线续约恢复

每个已配置续约地址的角色各有一项状态。Linux 上启用管理接口后用 `nebula status --json` 查看 `renewals`，嵌入应用可从 `Service.Status` 读取同一组结果。修复原因后，运行中的服务会在 `next_attempt` 重试；也可重载以立即重新检查续约窗口。手动换证并重载后，服务按新凭据安排续约，忽略旧凭据仍在途的续约结果。

| 状态 | 处理 |
| --- | --- |
| `scheduled` | 已排定下一次检查，`pending` 表示请求正在执行。 |
| `retrying` | 检查签发服务连通性和可用性；签名器锁定时在签发端解锁。 |
| `needs_review` | 签发端拒绝续约或返回相同的证书时，核对该角色的服务地址、许可、批准截止和签发链到期时间。已过期的凭据由管理员重新核验签发。 |
| `install_failed` | 签发服务已返回响应。本机保留当前凭据并记录具体错误。核对文件是否被替换、目录写权限、签发链和另一张叶的有效性。手动安装核验通过的凭据后重载；若进程因凭据过期无法启动，先替换部署文件再启动。 |

## 证书吊销

要在本机隔离一张已签发的节点证书或集群授权，将该证书的单张 PEM 文件加入配置。例如，从待吊销的 Alice 部署包提取第一张证书（授权叶），保存到验证节点的配置目录。以下命令中的路径指向已解压的 Alice 部署包。

```sh
mkdir -p incidents
openssl x509 -in /path/to/alice/pki/grant.pem -out incidents/alice-grant.pem
```

```yaml
revocation:
  deny_certificates:
    - incidents/alice-grant.pem
```

若 Alice 的节点私钥泄漏，在她的节点证书上运行 `nebula pki inspect -fingerprint -in /path/to/alice/pki/node.pem`，将所得公钥指纹加入 `revocation.deny_peers`，即可一并拒绝同钥续签的证书。

保存名单后触发在线重载。汇总中的 `applied` 包含 `revocation.policy` 时，进程已复查本机和在用会话；本机被吊销时显示 `ready=false`。每台节点分别执行自己的名单。

远程订阅按签发者启用。Admin 导出时，只为普通根和本机授权链上已填写下载地址的 CA 生成订阅，并加入部署中明确选择的补充签发者。链上来源须通过宿主网络可达，链外来源也可经集群网络拉取。只需本机拒绝规则时，可以省略 `revocation.crls`。[在工作台发布名单](admin.md#让验证节点收到新名单)

以下配置订阅普通根和另一个站点 CA。将占位符替换为各自的证书指纹，可用 `openssl x509 -in ca.pem -outform DER | openssl dgst -sha256` 读取。HTTPS 使用系统信任库，名单始终由配置的 CA 验签。

```yaml
revocation:
  interval: 5m
  crls:
    - issuer: ROOT_CA_DER_SHA256
      url: https://pki.example.org/root.crl
    - issuer: FIELD_CA_DER_SHA256
      issuer_file: pki/ca-field.pem
      via: mesh
      url: "http://[fd13::10]:8080/field.crl"
```

首次启动时，节点须拿到自身路径上已配置的每一份有效名单。缺少有效缓存时，节点在就绪前下载并验签该名单；已有有效缓存时，节点用缓存启动并立即在后台刷新。补充来源也在后台刷新。补充来源初次拉取或到期时，仅依赖该签发者的路径暂停授权，收到有效名单后自动复核。每份名单的 `nextUpdate` 也约束已有会话。分发站失联或扣留更新时，节点可能继续接受一份仍有效的旧名单，最长到其签署的到期时间。默认轮询间隔为五分钟，分发中断时仍以已接受名单与证书的有效期限为界。首次安装以通过验签及最低编号检查的名单为历史起点。后续完整名单如遗漏已撤销序列号，同样保留原名单并沿用原到期时间。工作台导出的配置自动带入签发者的已知名单编号，节点在后续更新和重启时检查编号单调性。

在已启用管理接口的节点上，用 `nebula status` 核对每个来源：

| 要确认什么 | 查看或执行 |
| --- | --- |
| 节点已接受哪一版名单？ | `number` 是已验签名单的编号。结合 `state`（`awaiting`、`valid`、`expired`）和 `last_error` 核对来源。 |
| 这份名单何时到期？ | `next_update` 来自签发者写入 CRL 的到期时间。节点按配置的 `revocation.interval` 轮询来源。 |
| 如何立即检查新名单？ | 发送 SIGHUP 或调用 Unix 接口 `POST /reload`。拉取在后台完成，同一来源复用在途请求；随后用 `nebula status` 核对编号。 |

离线 `-check` 验证凭据、手动规则及已有缓存，提示仍需下载的名单。状态目录由每个节点独占，备份或迁移时一同保留，以延续已接受的最高编号。缓存验签失败会报告文件路径，应从可信备份恢复，或从签发端重新导出当前部署配置后重建缓存。[离线签发 CRL](pki.md#离线签发-crl) · [字段参考](serve-config.md#吊销)
