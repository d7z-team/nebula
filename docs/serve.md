# 运行节点

从 Admin 导出的 ZIP 解压后即可作为节点部署目录。通过 CSR 签发时，把原节点私钥放到 `pki/node.key`。手动部署需安装 `pki/root.pem`、`pki/node.pem`、`pki/node.key` 和 `pki/grant.pem`。授权文件从授权叶开始，经站点 CA 到集群 CA 为止。默认在线部署需配置签发者的 HTTPS 证书服务；离线示例显式使用本地拒绝规则。先校验，再启动。[证书服务配置](serve-config.md#证书服务) · [离线最小配置](../examples/config/minimal.yml)

```sh
waysplice serve -check -c node.yml
waysplice serve -c node.yml
```

启动日志中的 `ready` 表示本机节点和接口已就绪，并列出公钥指纹和双栈地址。入口连接在后台建立。该配置使用用户态网络，在系统支持的地址族上监听 UDP 4242，等待成员接入。主动加入的一侧填写入口的物理地址。例如：

```yaml
static_peers:
  - udp://192.0.2.10:4242
  - tcp://[2001:db8::10]:443
```

手填地址获准在 TLS 身份认证与集群标记核对后接收本机授权；响应方通过完整成员验证后登记为邻居。TCP 入口可经过字节透传隧道。若入口被重定向，持同一普通根所签有效节点证书且能完成集群标记核对的接收方可能看到本机授权，完整授权校验仍决定能否入网。入口离线时进程会重试。已有认证邻接后，访问其他成员的服务只需目的集群 IP。[签发到两节点互访](quickstart.md) · [完整配置参考](serve-config.md)

## 查询正在运行的节点

Linux 上在 `node.yml` 写入 `management: true` 并启动服务，以服务用户运行以下命令。查询读取运行中节点的凭据、吊销策略和路径快照。

```sh
waysplice status
waysplice status --ip 10.13.0.8
waysplice status --ip fd13::2 --json
```

安装包的 `serve` 和 `status` 共用编译时配置的 `/run/waysplice/waysplice.sock`，运行 `sudo waysplice status` 即可查询。普通源码构建默认使用 `$XDG_RUNTIME_DIR/waysplice.sock`，缺少绝对运行目录时使用系统临时目录下的 `waysplice-<有效 UID>/waysplice.sock`。为另一实例选址时，启动和查询都传入同一个 `--socket /绝对路径`。套接字父目录须由服务账户拥有，权限为 0700。套接字权限为 0600，服务端通过 Linux 对端凭据校验有效 UID。崩溃遗留的空闲套接字会在下次启动时回收。

`Credentials ready` 显示本机凭据在当前策略下是否可用。`Authorized until` 还受 CA 和吊销清单期限约束，叶证书实际到期时间分别见 `Node expires` 和 `Grant expires`。启用在线续约时，`Renewal` 行给出各自的在途状态、下次尝试时间及最近的错误。已就绪的节点可以有零个直连邻居。

`Transit enabled` 表示本机是否启用了中继转发。当前占用见 `Transit circuits`。查成员主地址时，`Path policy` 显示配置策略，已知归属且生效模式不同时也显示生效模式。`Preferred path` 显示首选已建路径，`udp` 和 `tcp` 表示直连，`relay` 后列出中继跃点。尚未识别成员时显示 `peer not discovered`，已知成员但未建链时显示 `no established path`。

查下游 IP 时，`Route` 显示命中的本机前缀和网关设置，路径信息对应 `Discovered gateway`。指定网关离线时仍可查看它的配置策略。查任播地址时，`Observation` 列出本机已知的成员通告等记录。自动选网关和任播实例时，各业务流可使用不同成员。状态查询读取本机记录。

### Unix HTTP API

| 方法和路径 | 含义 |
| --- | --- |
| `GET /status` | 节点状态、路径计数、实际转发端口、凭据、续约与吊销状态。加 `?ip=10.13.0.8` 查看目的地址诊断。已知对端时 `path_policy` 含 `effective`，有首选已建路径时返回 `preferred_path`。 |
| `GET /paths` | 各条已建路径的传输、跃点、测量值和授权状态。 |
| `POST /reload` | 与 SIGHUP 共用重载流程。JSON 结果列出已应用、未变、失败和需要重启的字段。单项失败也会返回已完成的其他操作。远程 CRL 拉取异步完成。 |
| `PUT /relay/drain` | 请求体 `{"enabled":true}` 排空中继，已有电路可继续使用。`false` 恢复新电路准入，重启后恢复默认值。 |

```sh
sock=/run/waysplice/waysplice.sock
sudo curl --unix-socket "$sock" http://localhost/paths
sudo curl --unix-socket "$sock" -X POST http://localhost/reload
sudo curl --unix-socket "$sock" -X PUT --json '{"enabled":true}' http://localhost/relay/drain
```

## 安装 Linux 服务

| 发行版 | 安装命令 |
| --- | --- |
| Debian / Ubuntu | `sudo apt install ./waysplice_1.2.3-1_amd64.deb` |
| Fedora | `sudo dnf install ./waysplice-1.2.3-1.x86_64.rpm` |
| Arch Linux | `sudo pacman -U ./waysplice-1.2.3-1-x86_64.pkg.tar.zst` |
| Alpine | `sudo apk add --allow-untrusted ./waysplice_1.2.3-r1_x86_64.apk` |

软件包安装 `/usr/bin/waysplice` 和 `/etc/waysplice/node.yml`，默认配置使用 netstack、UDP 4242 和本机管理接口。安装后先将节点的配置和 `pki/` 目录交付到 `/etc/waysplice/`，保留相对路径，节点私钥设为仅 root 可读。如果用导出的 `node.yml` 替换默认文件，在新配置中写入 `management: true` 以使用状态查询。服务以 root 运行，默认将已验签的名单缓存到 `/var/lib/waysplice/crl/`。[部署包交付](admin.md#签发与交付)

```sh
sudo env STATE_DIRECTORY=/var/lib/waysplice waysplice serve -check -c /etc/waysplice/node.yml
```

**systemd** 使用单个 `waysplice.service`。校验通过后启用服务。[服务单元](../packaging/waysplice.service)

```sh
sudo systemctl enable --now waysplice.service
sudo waysplice status
sudo systemctl reload waysplice.service
sudo journalctl -u waysplice.service
```

**Alpine** 使用 OpenRC 管理同名服务。[OpenRC 脚本](../packaging/waysplice.openrc)

```sh
sudo rc-service waysplice start
sudo rc-update add waysplice default
sudo waysplice status
sudo rc-service waysplice reload
```

升级时包管理器按各自的配置保护规则处理 `node.yml`。升级后重启服务，使用 systemd 时先执行 `sudo systemctl daemon-reload`。卸载前停止并取消开机启动，凭据和状态目录可用于恢复部署。

## 自动发现与中继

A 和 B 可以各自只连接 H。访问一个未知的成员主地址会触发有界的邻居查询，节点验证签名介绍并尝试建链。若 A、B 无法直连，在 H 的配置中设置 `relay: true`。需要更多跃点时，每个中间节点都需允许中继并拥有实际的认证邻接。隐藏端点的成员也可通过这种方式接收连接或提供中继。

如果 A 和 B 之间应当始终经中继，在两端的 `path_policy.peers` 里对彼此设为 `relay-only`，并保留各自到 H 的直连。同一个成员如果还是本机的静态入口，禁止直连也会切断经该邻居访问其他成员的路径。[路径策略配置](serve-config.md#路径策略)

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

每个已绑定的监听在 `waysplice status --json` 的 `forwards` 中占一项。`direction`、`protocol`、`listen`、`target` 分别给出方向、协议、实际监听地址和转发目标。监听配置为 `127.0.0.1:0` 时，`listen` 包含已分配的端口。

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

仅接入主机时设置 `interface.mode` 为 `tun`。进程需要可访问的 `/dev/net/tun` 和所在网络命名空间的 `CAP_NET_ADMIN`。默认接口名为 `waysplice0`，配置来自授权的双栈地址和来自集群 CA 的成员网段。默认 MTU 为 1300，受节点收包上限约束；可用 `interface.mtu` 调整，双栈下限为 1280。网卡为进程所有，关闭时内核回收接口及其路由。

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

在 Unix 上向运行中的 `waysplice serve` 进程发送 `kill -HUP PID`。进程重读路径策略、手动吊销名单，以及启动时路径中的节点证书、私钥和集群授权。每组独立生效，校验失败时保留该组上一次有效内容。应用路径变更时关闭不再允许的会话，后续流量按新策略建链。换证沿用同一节点公钥和双栈主地址。符合策略的在用会话继续使用原握手凭据。

每次处理信号会输出一行本地结果。下面这条日志中，凭据已经生效，监听地址会在重启后更新。

```text
reload applied=["credentials"] unchanged=["path_policy" "revocation.manual"] failed=[] restart_required=["transport.listen"] ready=true crl_started=0 crl_inflight=0
```

`failed` 列出读取或校验失败的项目和原因。修正对应文件后可再次发送信号。`ready` 表示本机在当前策略下能否使用自己的身份。配置了远程 CRL 时，`crl_started` 是本次发起的请求数，`crl_inflight` 是复用的在途请求数。随后每个来源分别记录更新、未变或失败的结果。其他系统可通过重启服务应用文件变更。[配置生效范围](serve-config.md#节点配置)

### 在线续约恢复

`pki.renew` 中的每个角色各有一项状态。Linux 上启用管理接口后用 `waysplice status --json` 查看 `renewals`，嵌入应用可从 `Service.Status` 读取同一组结果。修复原因后，运行中的服务会在 `next_attempt` 重试；也可重载以立即重新检查续约窗口。手动换证并重载后，服务按新凭据安排续约，忽略旧凭据仍在途的续约结果。

| 状态 | 处理 |
| --- | --- |
| `scheduled` | 已排定下一次检查，`pending` 表示请求正在执行。 |
| `retrying` | 检查签发服务连通性和可用性；签名器锁定时在签发端解锁。 |
| `needs_review` | 核对该角色的服务地址、许可、批准截止和签发链期限。证书已过期时，由管理员按对应流程[重新签发](admin.md#调整配置和权限)。 |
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

若 Alice 的节点私钥泄漏，在她的节点证书上运行 `waysplice pki inspect -fingerprint -in /path/to/alice/pki/node.pem`，将所得公钥指纹加入 `revocation.deny_peers`，即可一并拒绝同钥续签的证书。

保存名单后触发在线重载。汇总中的 `applied` 包含 `revocation.policy` 时，进程已复查本机和在用会话；本机被吊销时显示 `ready=false`。每台节点分别执行自己的名单。

节点通过宿主网络从配置的证书服务取得签名名单。跨站点授权须在部署中登记相应签发者并取得有效 CRL。新站点由管理员选择、重新导出并交付，安装后重启节点。[配置示例](serve-config.md#证书服务) · [在工作台发布名单](admin.md#让验证节点收到新名单)

在线模式首次启动时，节点须拿到自身证书链上全部签发者的有效名单。缺少有效缓存时，节点在就绪前下载并验签该名单；已有有效缓存时，节点用缓存启动并立即在后台刷新。补充来源也在后台刷新。补充来源初次拉取或到期时，仅依赖该签发者的路径暂停授权，收到有效名单后自动复核。每份名单的 `nextUpdate` 也约束已有会话。分发站失联或扣留更新时，节点可能继续接受一份仍有效的旧名单，最长到其签署的到期时间。默认轮询间隔为五分钟，分发中断时仍以已接受名单与证书的有效期限为界。首次安装以通过验签及最低编号检查的名单为历史起点。后续完整名单如遗漏已撤销序列号，同样保留原名单并沿用原到期时间。工作台导出的配置自动带入签发者的已知名单编号，节点在后续更新和重启时检查编号单调性。

在已启用管理接口的节点上，用 `waysplice status` 核对每个来源：

| 要确认什么 | 查看或执行 |
| --- | --- |
| 节点已接受哪一版名单？ | `number` 是已验签名单的编号。结合 `state`（`awaiting`、`valid`、`expired`）和 `last_error` 核对来源。 |
| 这份名单何时到期？ | `next_update` 来自签发者写入 CRL 的到期时间。节点按配置的 `revocation.interval` 轮询来源。 |
| 如何立即检查新名单？ | 发送 SIGHUP 或调用 Unix 接口 `POST /reload`。拉取在后台完成，同一来源复用在途请求；随后用 `waysplice status` 核对编号。 |

离线 `-check` 验证凭据、手动规则及已有缓存，提示仍需下载的名单。状态目录由每个节点独占，备份或迁移时一同保留，以延续已接受的最高编号。缓存验签失败会报告文件路径，应从可信备份恢复，或从签发端重新导出当前部署配置后重建缓存。[离线签发 CRL](pki.md#离线签发-crl) · [字段参考](serve-config.md#吊销)
