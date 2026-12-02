# 将节点嵌入 Go 应用

| 宿主已有的输入 | 接入方式 |
| --- | --- |
| 节点部署文件 `node.yml` | `service.Start` 负责加载凭据、静态入口、网络接口、续约与吊销检查。 |
| 自行管理的凭据、套接字与拓扑 | `waysplice.New` 创建节点，通过 API 更新本机视图和信任策略。[节点 API](#从节点-api-接入) |
| CA 签发工作目录 | 通过 `pki/authority` 在宿主中提供节点续约和签名吊销清单。[嵌入证书服务](#嵌入证书服务) |

## 从部署文件运行

Go 应用可以直接加载 Admin 导出或手写的 `node.yml`。`service.Start` 与命令 `waysplice serve` 使用相同的凭据、发现、路由、转发及签名 CRL 规则。传入控制实例生命周期的 context。本机接口和监听就绪后调用返回，已配置的物理入口在后台连接。离线校验可单独调用 `service.Check(ctx, path, opts)`。运行 `go run ./examples/service` 可启动一个临时节点并查询，带 `-c /path/to/node.yml` 可使用自己的部署。[完整示例](../examples/service/main.go) · [部署配置](serve-config.md)

```go
svc, err := service.Start(ctx, path, service.Options{Diagnostics: os.Stderr})
if err != nil {
    return err
}
defer svc.Close()
status, err := svc.Status(ctx, netip.Addr{})
if err != nil {
    return err
}
log.Print(status.Node.Peer)
for _, f := range status.Forwards {
    log.Printf("%s %s %s -> %s", f.Direction, f.Protocol, f.Listen, f.Target)
}
return svc.Wait()
```

`Wait` 等待后台任务和设备释放，返回父 context 的取消原因或运行故障。宿主主动调用 `Close` 会等待相同的清理过程，同一实例可重复关闭。`Reload` 应用路径策略、本机凭据和手动吊销名单的更新，并报告需要重启的设置。Unix 命令将 SIGHUP 转交给这个方法。[重载范围](serve.md#在线重载)

节点从已验证证书路径取得 CRL 分发点，首次在线校验后可通过 `Service.Status` 查询各签发者的状态与名单编号。[模式与缓存](serve-config.md#吊销)

同进程调用 `Service` 的管理方法。独立的 Linux 客户端导入 `gopkg.d7z.net/waysplice/service/localapi`。使用会话默认套接字时可用 `localapi.Client{}`，连接自定义地址或安装包中的服务时填写 `localapi.Client{SocketPath: path}`。客户端与 `Service` 均提供 `Status(ctx, ip)`、`Paths(ctx)`、`Reload(ctx)` 和 `SetRelayDraining(ctx, enabled)`。[套接字路径与权限](serve.md#查询正在运行的节点) · [本机 HTTP 接口](serve.md#unix-http-api)

### 接入宿主 VPN 接口

在部署文件中设置 `interface.mode: external`，通过 `service.Options.OpenInterface` 接入平台创建的设备。回调取得已验证的双栈主地址（前缀保留主机位）、已启用的任播地址、应安装的路由以及 MTU。宿主按这些值配置系统 VPN 后返回 `io.ReadWriteCloser`。每次读写对应一个完整的 IPv4 或 IPv6 包，首字节为 IP 头。设备须支持并发写和关闭，`Close` 必须能唤醒阻塞的读写。回调成功后由服务关闭设备，回调失败时由宿主清理尚未交付的资源。

Android 宿主可包装 VPN 文件描述符，iOS 宿主可将 packet flow 桥接为整包读写。平台负责 VPN 授权、路由安装及物理网络选择。全隧道部署通过 `SocketControl` 在绑定或连接前将物理 UDP、TCP 和宿主侧续约、CRL（含 DNS）套接字排除在隧道外。使用该回调时，YAML 的 `transport.socket_mark` 留空。[接口契约](../service/service.go) · [双向收发与设备重启测试](../service/external_test.go)

需要通过宿主 VPN 访问集群 HTTP 证书服务时，提供 `service.Options.DialMeshTCP`。该回调必须遵守 context，只经 VPN 拨号，失败时返回错误；物理网络的选择仍由 `SocketControl` 负责。省略时使用外部 HTTPS 入口。原生 TUN 和 netstack 模式自动提供集群拨号能力。

## 嵌入证书服务

在签发端导入 `gopkg.d7z.net/waysplice/pki/authority`。调用 `authority.Open(dir)` 独占签发工作目录，按需用 `ws.Unlock(id, password)` 解锁签发密钥。将 `ws.CertificateHandler()` 挂载到节点可达的集群 HTTP 或外部 HTTPS 入口。HTTP 必须由集群套接字承载，或经 TCP 映射终止在同机回环监听。采用路径前缀时，用 `http.StripPrefix` 或反代在转发时去掉前缀，签发前设置带前缀的对外地址，续约角色使用相应的基址列表。

`ws.ManagementHandler(token, issuerAddress)` 验证 Bearer 凭据后提供签发、撤权和解锁。用 `crypto/rand` 生成 32 字节令牌，通过私有渠道交付其十六进制文本。第二个参数是节点证书服务的监听地址，未挂载时传空字符串。两个处理器共享工作目录及本进程中已解锁的签名器。获取 `CertificateHandler()` 时开始名单维护。关闭时先停止 HTTP 服务，等待在途请求结束，再调用 `ws.Close()`。[可运行的 HTTPS 示例](../examples/authority/main.go) · [命令行部署](admin.md#证书服务) · [证书服务协议](mesh.md#证书服务协议)

## 从节点 API 接入

每个 `Node` 独立持有凭据、拓扑和会话。在 `Options.Auth` 配置根 CA、固定的集群 CA、节点证书和同钥授权链，在 `Options.Topology` 填入宿主批准的成员。节点可直接收发 IP，也可接入宿主的 gVisor 栈。[凭据加载](#热加载与宿主授权) · [双栈网关](../examples/gateway/main.go)

在仓库根目录运行以下命令。示例为 Alice 和 Bob 各生成一份节点证书和同钥集群授权，通过 IPv4 回环上的 QUIC 连接传送 IPv6 包。

```sh
go run ./examples/quickstart
```

Bob 按 Alice 的 `PeerID` 预连接并确认首选路径为 UDP 直连。首行显示 Go 实际协商的密钥交换组。运行 `go run ./examples/quickstart -hybrid` 时，两端都要求 `X25519MLKEM768`，输出如下。[预连接用法](integration.md#在首个业务包前预连接)

```text
connected to Alice over udp with X25519MLKEM768
IPv6 fd13::2 -> fd13::1 (40 bytes)
```

Bob 在自己的 IP 端口上调用 `tx.WriteIP(waysplice.PeerID{}, packet)`，由节点根据包的目的地址 `fd13::1` 选择 Alice。Alice 通过 `Deliver` 收到整包并核对字节。[双节点通信](../examples/quickstart/main.go) · [凭据与节点创建](../examples/demo/nodes.go)

## 节点生命周期

下面的函数以已有成员的物理 UDP 端点接入网络。`New` 成功时接管套接字和监听器，构造失败时由调用方关闭。取消服务 context 会触发已启动节点的关闭，显式调用 `Close` 会等待后台任务退出。

```go
func serve(serviceCtx context.Context, opts waysplice.Options, ep waysplice.Endpoint) error {
    socket, err := net.ListenPacket("udp4", "0.0.0.0:4242")
    if err != nil {
        return err
    }
    opts.Transport.UDP4 = socket
    node, err := waysplice.New(serviceCtx, opts)
    if err != nil {
        socket.Close()
        return err
    }
    defer node.Close()
    if err := node.Start(); err != nil {
        return err
    }

    dialCtx, cancel := context.WithTimeout(serviceCtx, 5*time.Second)
    _, err = node.ConnectEndpoint(dialCtx, ep)
    cancel()
    if err != nil {
        return err
    }
    <-serviceCtx.Done()
    return serviceCtx.Err()
}
```

需要接收启动后的第一个 IP 包时，在 `Start` 前调用 `OpenIPPort`。初始路径策略也可在这时安装。连接、网络查询和写包都需要节点已启动。已取消的调用不会启动新的拨号。重复启动返回 `ErrNodeAlreadyStarted`。后台收发或认证回调可以通知宿主退出，由外层 goroutine 调用 `Close` 并等待任务结束。

## 选择本机安全策略

| 宿主目的 | 配置或操作 | 对本机连接与收发的影响 |
| --- | --- | --- |
| 为同一成员换证 | `ReloadCertificates(ctx, set)` 校验并替换整组本机凭据。 | 新握手和签名使用新凭据。已建立的会话仍按其实际握手证书授权，每条路径的 `PathStatus.LocalNodeSerial` 和 `LocalGrantSerial` 可用于核对。 |
| 撤回对证书或公钥的信任 | 更新 `Options.Auth.CheckChain` 读取的宿主策略，再调用 `Revalidate(ctx)`。 | 本机复查凭据、会话和实例冲突，清空发现缓存，关闭失权路径。可用 `ControlStatus()` 和 `Paths()` 核对结果。[按公钥撤权示例](#热加载与宿主授权) |
| 调整网关、VIP、邻接或中继权限 | 用 `ApplyTopology(ctx, view)` 安装完整的本地视图。 | 失去授权的路径、电路和排队包会被清理。移除一个远端的成员条目会收回其静态授权，有效集群凭据仍可在路径允许时使用该成员自己的主地址。 |
| 限制本机到成员的路径 | 用 `ApplyPathPolicy` 设置主地址规则，或用 `SetPeerPathPolicy` 按公钥身份附加限制。 | 本机关闭与新策略冲突的路径。[路径策略](#选择直连或中继) |
| 限制哪些网关可代表某个源网段 | 网关的集群授权和本机拓扑共同限定地址收发范围。在 `Options.InboundPolicy` 按认证成员与包地址进一步筛选。 | 策略在合规入站 IP 包交付前逐包执行，适用于已有会话。[下一跳与回程](addressing.md#下一跳与回程) |
| 控制物理地址披露 | 创建节点时设置 `Options.Transport.HideEndpoints`；以 `Member.Restricted` 和双向 `Links` 限定直连邻居。 | 本机的签名介绍省略端点，响应会合查询时只回复记录。直连邻居仍可看到实际套接字地址。 |
| 选择可传播的物理地址 | 用 `Options.Transport.AllowAdvertiseEndpoint` 按来源、地址和观测者筛选候选端点。 | 获准端点随本机签名介绍传播。其他成员可能缓存先前的介绍直到到期。 |
| 限制主动联系的物理地址 | 用 `Options.Transport.AllowOutboundEndpoint` 筛选 TCP、QUIC 拨号、备用路径探测和 UDP 打洞目的地。 | `ConnectEndpoint` 遇到拒绝返回 `ErrPathPolicy`，自动拨号继续选择候选或获准中继。已有会话由成员路径策略控制。 |

复核期间，新会话登记和新握手授权写入会返回可重试的 `ErrPolicyUpdating`，既有路径继续承载流量。拓扑更新、换证和复核串行执行，宿主应在证书检查回调外发起这三种操作。回调可以查询节点状态，并应响应 context 取消。

`Revalidate` 和 `ApplyTopology` 在提交前遇到上下文取消时返回错误，宿主可重新发起调用。提交后，即使上下文取消，也会等到提交时已登记的握手授权帧写完或写入失败，再返回成功。各节点分别生效，已交给传输层的字节仍可能稍后到达。[握手与撤权边界](mesh.md#证书生命周期与宿主授权)

`New` 和 `ApplyTopology` 各自保存一份私有拓扑。如果宿主也要为不同节点准备可独立修改的视图，为每份视图创建自己的 `Members` 切片，用 `member.Clone()` 复制要放入的成员。这样可以在一份视图中修改邻接、端点或下游前缀，其他视图继续使用各自的值。[多节点示例](../examples/demo/nodes.go)

`New` 静态校验本机凭据并固定信任根和集群 CA。`Start` 后的首次准入会检查两条证书路径。宿主可设置 `Auth.AllowUnknownRevocation` 允许状态未知；已知撤销会拒绝。有效拓扑也可撤回本机成员资格。[凭据示例与授权钩子](#热加载与宿主授权)

### 只通告指定物理端点

例如网关绑定了管理网监听器，同时为其他成员提供固定的公网入口。将入口加入 `AdvertiseEndpoints`，只授权显式通告来源即可。

```go
opts.Transport.AdvertiseEndpoints = []waysplice.Endpoint{publicEndpoint}
opts.Transport.AllowAdvertiseEndpoint = func(c waysplice.EndpointCandidate) bool {
    return c.Source == waysplice.EndpointFromConfig
}
```

若还接受可信邻居报告的 NAT 映射，可额外允许 `c.Source == waysplice.EndpointFromObservation && c.Observer == trustedPeer`。所有收到签名介绍的成员都能读取其中的端点。`AllowAdvertiseEndpoint` 和 `AllowOutboundEndpoint` 都可能被并发调用，回调应及时返回。[端点过滤示例](../examples/discovery/main.go) · [端点来源和顺序](mesh.md#发现选路与中继)

## 热加载与宿主授权

在 `pki.Issuer.CRLURLs` 填写该 CA 的完整名单 URI 列表，新签证书即携带标准分发点。`pki.VerifyNode(chain, root, usage, at)` 返回身份公钥指纹和验证通过的路径。Go 调用方可用 `pki.GenerateKey` 或提供已有的 `crypto.Signer`，用 `Issuer.IssueCA`、`IssueNode` 和 `IssueGrant` 签发凭据。`IssueCA` 按身份或授权分支自动设置严格的 EKU。`CAProfile.MaxPathLen` 的零值只允许签叶证书，正数允许相应层数的下级 CA。CA 证书的签名算法可通过 `CAProfile.SignatureAlgorithm` 指定，零值由 Go 按签发密钥选择。[站点 CA 示例](../examples/pki/main.go)

集群 HTTP 的拨号能力通过 `Auth.DialMeshTCP` 提供。宿主负责确保返回的连接始终走集群，创建网络栈后再启动节点。证书客户端通过 `Node.DialCertificateTCP` 检查当前集群、就绪状态及已有认证路径，不为下载名单发起依赖该名单的新握手。

```go
var network *waysplicegvisor.Network
opts.Auth.DialMeshTCP = func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
    return network.DialTCP(ctx, address)
}
node, err := waysplice.New(ctx, opts)
if err != nil {
    return err
}
defer node.Close()
network, err = waysplicegvisor.NewNetwork(node, waysplicegvisor.Options{}, waysplice.RouteTable{})
if err != nil {
    return err
}
defer network.Close()
if err := node.Start(); err != nil {
    return err
}
```

用 `tls.LoadX509KeyPair` 将节点叶、普通身份中间证书和私钥读入 `LocalCertificates.Node`。用 `pki.ParseCertificatesPEM` 读取授权链，把每个证书的 `Raw` 按授权叶、站点 CA、集群 CA 的顺序放入 `LocalCertificates.Grant`。更新其中一项后，将整组材料传给 `node.ReloadCertificates(ctx, set)`。验证失败会保留原凭据。已经建立的连接按当次握手的身份和授权复查；`node.Paths()` 分别给出 `NodeSerial`、`GrantSerial` 和本端的对应序列号。

宿主用 `Options.Auth.CheckChain` 检查通过验证的证书路径。`Purpose` 区分 `NodeIdentity` 与 `ClusterGrant`。返回错误会拒绝该路径，非零时间可缩短有效期，零时间沿用证书链的期限。撤回单张证书可匹配 DER 指纹或签发者和序列号。

私钥泄露时，按 `check.Member` 拒绝该公钥，可同时覆盖同钥续证、入站及出站握手，以及本机接收的签名介绍。宿主负责保存并分发决定，在创建节点前载入，运行中更新后调用 `Revalidate`。[本机生效范围](integration.md#选择本机安全策略)

```go
var denied sync.Map // waysplice.PeerID keys
opts.Auth.CheckChain = func(ctx context.Context, check waysplice.ChainCheck) (time.Time, error) {
    if _, found := denied.Load(check.Member); found {
        return time.Time{}, errors.New("member key withdrawn")
    }
    return time.Time{}, ctx.Err()
}

// Apply a host decision to a running node.
denied.Store(peerID, struct{}{})
if err := node.Revalidate(ctx); err != nil {
    return err
}
```

## 跨机器连接

通信双方在 `waysplice.New` 前设置相同的 `opts.Transport.ALPN`，默认值为 `waysplice-mesh`。共享端口的分流器使用同一个值。通过 TCP 字节透传入口拨号时，TLS 握手由两端节点完成。[共享端口配置](portshare.md#接入与关闭)

`opts.Transport.CurvePreferences` 为空时使用 Go 的默认 TLS 密钥交换组。若本节点要求混合密钥交换，可在 `New` 前限定允许的组。

```go
opts.Transport.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
```

此设置同时用于入站和出站 TCP、QUIC 及中继端到端握手。Go 在双方都支持的组中按内部顺序选择，交集为空时握手失败。中继相邻节点的连接逐跳协商，电路两端单独协商端到端组。用 `node.Paths()` 中各路径的 `TLSGroup` 查看实际结果。在仓库根目录运行 `go run ./examples/quickstart -hybrid` 可查看两端限定混合组后的协商结果。[示例源码](../examples/quickstart/main.go)

`Options.Transport.UDP4`、`UDP6` 用于对应地址族的 QUIC 监听、拨号和打洞。`TCP4`、`TCP6` 接收入站 TCP。只需出站 TCP 时可将传输配置留空，节点使用 `net.Dialer`；自有网络栈可提供 `DialTCP`，返回的连接须支持设置和清除读写截止时间。UDP 和 TCP 可绑定相同端口号，与网站共用这些端口时，将 `portshare` 的 mesh 分支交给节点。[与网站共享监听端口](portshare.md#接入与关闭)

| 已知信息 | 连接方式 |
| --- | --- |
| 入口的物理地址和端口 | 用 `ConnectEndpoint(ctx, ep)` 连接，`ep.Network` 填 `udp` 或 `tcp`。成功后返回该端点通过认证的成员 ID。 |
| 入口指纹和物理地址 | `ConnectPeerEndpoint(ctx, id, ep)` 在 TLS 握手中固定预期身份。外层可经 TCP 字节透传。目标仍须获准接收本机授权。 |
| 对端的一个虚拟主地址 | `ConnectPeer(ctx, primary)` 先查本机归属，未知时经已有认证邻居查询签名介绍，再与精确匹配该主地址的成员建链。 |
| 对端的公钥指纹 | 用 `ConnectPeerID(ctx, id)` 等待与该身份的获准路径。要持续维护该邻居，在拓扑中为两端配置双向 `Links`。 |

若管理员只指定物理入口，创建节点前填入 `Auth.TrustedEndpoints`，再用 `ConnectEndpoint` 主动拨该端点。这个许可只覆盖显式直拨；对端须通过 TLS 节点身份和集群标记核对才能接收本机授权，完整授权通过后才登记会话。也可以用 `Auth.TrustedEntrypoints` 固定获准接收授权的公钥。本机也可通过拓扑中的 `Member.ID` 或已验证且有效的签名介绍认可对端。

`Member.Endpoints`、`Options.Transport.AdvertiseEndpoints` 和 `ConnectEndpoint` 使用集群成员网段和 VIP 池之外的物理单播地址，端口须非零。监听器可绑定通配地址，通告时填写对端可达的具体地址。

并发的 `ConnectEndpoint` 按物理端点共享拨号，`ConnectPeer` 和 `ConnectPeerID` 按完整成员身份共享拨号。任一调用方取消 context 只结束自己的等待。`ConnectEndpoint` 成功表示本机已注册直连。邻居也完成注册后，其他成员才能通过这条邻接查询新节点。期间遇到 `ErrPeerUnavailable` 可在调用方的截止时间内重试。[按地址发现的示例](../examples/discovery/main.go)

按需连接失去最后一条路径后，可以再次调用连接 API，也可以向成员主地址写包来触发建链。要持续维护物理入口，首次用 `ConnectEndpoint(ctx, ep)` 取得已认证成员的 ID，此后用 `EndpointDialNeeded(peer, ep)` 判断是否需要重拨。服务模式通过 `static_peers` 自动完成这项工作。[服务配置](serve.md)

设置 `Topology.Automatic` 后，宿主可只提供本机 `Member`。本机 `Transit` 决定是否作为动态中继。将本机提供的前缀、服务 VIP 和组订阅写入成员条目，客户端将每个下游目的写入 `Topology.AcceptRoutes`，其中 `ImportedRoute.Prefix` 指定网段，可选的 `Via` 填网关的集群主地址。用 `node.DownstreamGateway(dst)` 可在本地查看命中规则和候选网关，尚无候选时返回零 ID。网卡适配器从节点读取自动导入的前缀，额外的 `RouteTable` 可用于宿主指定的静态网关。主地址或服务可经现有邻居按需查询。显式拓扑通过成员条目及双向链路指定邻接关系。[服务端配置](serve-config.md)

### 在首个业务包前预连接

游戏匹配完成、已知对端 `PeerID` 时，可在加载阶段调用 `node.ConnectPeerID(ctx, peerID)`。成功返回表示本机已有到该成员的认证路径。同一对节点上的多个游戏端口可以复用这条会话。如果业务要求开局时使用 UDP 直连，连接成功后读取 `path, ok := node.PreferredPath(peerID)`，在 `ok && path.Transport == "udp"` 时开始发送。这个检查反映查询时的首选路径，后续可能随网络情况变化。[可运行示例](../examples/quickstart/main.go)

向已知成员发送首个单播包时，`IPPort.WriteIP` 成功只表示本机已接受该包入队。若由首包触发建链，握手期间排队的多帧状态可能在路径就绪后集中送达。预连接把这段等待提前到加载阶段。

### 按地址发现成员和下游网关

`LookupPeer(primary)` 返回本机记录的主地址归属。已确认的实例冲突可以在路径断开、介绍过期后继续保留这项绑定。要确认有可用路径，调用 `PreferredPath(peerID)`。只知道陌生的主地址或下游单播地址时，用 `ResolveIP` 查询签名介绍。

```go
matches, err := node.ResolveIP(ctx, netip.MustParseAddr("172.30.0.42"))
if err != nil {
    return err
}
for _, m := range matches {
    log.Printf("gateway %v serves %v, valid until %v", m.Peer, m.Prefix, m.ValidUntil)
}
```

| 查询目的 | API | 返回哪些成员 |
| --- | --- | --- |
| 查找主地址所有者、自动模式的 VIP 实例或已知网关 | `ResolveIP(ctx, dst)` | 命中本机有效的签名介绍时直接返回，否则查询邻居。主地址精确匹配；下游地址返回每个网关最具体的匹配前缀。 |
| 已有默认出口，寻找新加入的站点网关 | `RefreshIP(ctx, dst)` | 对下游单播地址或自动模式的服务 VIP 发起或加入一轮查询。结果包含本节点自身匹配的通告，以及本轮收到的有效应答。邻居也可用缓存的签名介绍应答。 |

两者都按前缀长度降序、再按成员身份排序。一次查询受邻接和时间预算限制，某网关本轮缺席时，其有效缓存仍可供 `ResolveIP` 使用。同一地址的并发网络查询共享请求，各调用方可以独立取消等待。[可运行示例](../examples/discovery/main.go)

`IPMatch.Addresses` 给出签名授权中的两个主地址。显式拓扑下，宿主可据此核准网关、通过 `ApplyTopology` 安装路由权限，然后用 `ConnectPeerID(ctx, peer)` 建链。自动拓扑下，发送下游包时传入 `port.WriteIP(waysplice.PeerID{}, packet)`，节点会应用本机的导入规则、固定网关与流绑定。[网关实例](../examples/gateway/main.go) · [组地址与任播交付](addressing.md)

两个成员共用外层 NAT，而其中一个成员还在内层网关之后时，中间网段上的成员可能无法经公网地址回连。如果宿主知道内层网关面向中间网段的映射，例如 UDP `100.64.0.2:45001`，可以将它加入内层成员的 `Options.Transport.AdvertiseEndpoints`。采用默认通告策略时，中间网段的成员便可从签名介绍取得该地址并尝试直连。[NAT 场景重放](testing.md#运行测试) · [发现与选路机制](mesh.md#发现选路与中继)

## 排查重复地址与实例

同一 IPv4 或 IPv6 出现在两条静态成员配置中时，`Topology.Validate` 和 `ApplyTopology` 会报告重复地址及两个完整的 `PeerID`。安装失败时当前拓扑继续生效。运行中遇到来自其他公钥的竞争地址声明，可以按该主地址查看本机证据。

两个运行实例使用同一节点公钥时，用 `node.InstanceConflicts()` 枚举本机已确认的冲突，包括已经失去最后一条路径的成员。`Retained` 是保留的实例，`ConfirmedAt` 是探活确认时间。`Selected` 表示已选定实例、正在等待准入，`EvidenceTruncated` 表示证据已超出容量，需要人工复核。选定实例获得路径后，此项从快照消失。

在实际转发业务的节点调用 `node.InspectIP(ip)`，按公钥标识、双栈地址、实例及 `NodeSHA256`、`GrantSHA256` 核对实际出示的两张证书。查询 VIP 时按本机拓扑及自动模式下的有效签名介绍关联成员；查询下游地址时，签名介绍按通告的最长匹配前缀返回，路径和拓扑记录按本机配置的最长匹配前缀返回。实际发包时还要检查该会话的集群授权。结果只涵盖本机见过的信息，可与其他观察节点及签发台账对照。[可运行示例](../examples/discovery/main.go)

| 来源 | 含义 |
| --- | --- |
| `topology` | 本机批准的主地址、任播实例或下游网关。 |
| `introduction` | 签名成员披露的端点和下游前缀。`discovered` 表示已缓存。相同签名记录的重放保留原接收时间。 |
| `session` | `accepted` 表示可用的认证路径。`incumbent at collision` 记录冲突发生时的首选路径，`instance conflict` 记录被拒绝的竞争实例。直连记录包含本机观察到的远端地址，中继记录列出成员路径。 |
| `conflict` | 竞争握手之后原实例仍成功应答探活。`retained` 是保留方，`held out` 是被隔离方；`selected` 表示本机已经选定、等待接入。此行的两个时间分别是整起争议的首次观测和探活确认时间；单次握手的观测时间见 `session` 行。 |

近期观测合并保留十分钟、最多 256 条，已确认的本机约束另行保存。每个冲突保留最多 16 组实例、握手证书及用途，超出后仍隔离竞争路径，由管理员明确选择保留方。新建节点会生成新的本机实例标识，冲突观测和处置决定仅保存在原节点内存中。分区期间不同观察节点可能接纳不同实例。持有相同私钥且主动伪装相同实例标识的运行方需要管理员从密钥和签发记录排查。

确定需要撤回的节点证书或集群授权后，更新宿主 `Options.Auth.CheckChain` 读取的策略，然后调用 `node.Revalidate(ctx)`。节点按握手实际出示的证书链和用途复查。原实例曾以客户端和服务端两种角色建立路径时，只撤回一种用途仍可能留下有效凭据。复查后仅剩一个获准实例时，可向该实例恢复交付。如果已选实例在重连前失去授权，且仍有多个获准实例，该成员的发送队列暂停接收新包，`WriteIP` 返回 `ErrInstanceConflict`。宿主可从 `InspectIP` 列出的有效候选中重新选择。

同一凭据误部署两次时，先停止错误副本，核实正确设备的 `ControlStatus().Instance`，再在观察节点调用 `node.ResolveInstanceConflict(peer, keep)`。用 `PreferredPath(peer)` 返回的 `PathStatus.Instance` 核对恢复后的路径。若私钥已经泄露，宿主应按公钥撤权并换钥。[按公钥撤权示例](#热加载与宿主授权)

## 选择直连或中继

`Options.PathPolicy` 在启动前配置默认连接方式和集群主地址例外。`ApplyPathPolicy` 支持运行中替换整组规则。任一主地址的规则适用于已验证的整个双栈成员。两条地址规则并存时取允许方式的交集。

`SetPeerPathPolicy(peerID, mode)` 以公钥身份附加限制，也可在发现前预设。`Auto` 清除附加限制，`DirectOnly` 只许直连，`RelayOnly` 只许中继，`Blocked` 同时阻止建链和接收该成员的签名介绍。用 `PeerPathPolicy` 或 `PeerPathPolicyByIP` 查询配置和叠加拓扑后的生效模式。[邻接与中继许可](mesh.md#发现选路与中继)

```go
if err := node.ApplyPathPolicy(waysplice.PathPolicy{
    Peers: map[netip.Addr]waysplice.PathMode{peerIP: waysplice.RelayOnly},
}); err != nil {
    return err
}
if err := node.ConnectPeer(ctx, peerIP); err != nil {
    return err
}
peerID, _, _ := node.PeerPathPolicyByIP(peerIP)
if path, ok := node.PreferredPath(peerID); ok {
    next := path.Peer
    if len(path.Circuit) > 0 {
        next = path.Circuit[1]
    }
    log.Printf("next=%s transport=%s circuit=%v", next, path.Transport, path.Circuit)
}
```

`PreferredPath` 只读取本机已建立且获准承载一般流量的会话并返回独立快照。尚未建链或已失去全部路径时返回 `false`。直连的下一跳就是对端，`Endpoint` 为当前连接地址。中继的 `Circuit` 从本机到对端按顺序列出成员，`Endpoint` 为零值。在自动拓扑中检查下游 IP 时，用 `DownstreamGateway(dst)` 读取本机命中的导入规则和候选网关，再用 `PreferredPath` 检查到该网关的路径。若需排查某个包实际选用的成员和路径，查看 `ObserveTransmit`。

### 拨号、探活与容量参数

`Options` 中以下参数取零时使用默认值。

| 参数 | 默认值 | 作用范围 |
| --- | --- | --- |
| `MaxInboundHandshakes` | 256 | 所有地址族共用的入站直连建链名额。TCP 在 TLS 握手前占用，QUIC 在 TLS 握手后占用，两者均在会话注册或建链失败时释放。[共享端口容量](portshare.md#容量和部署边界) |
| `MaxCircuits` | 512 | 本机发起、终止和转发的电路合计占用，含正在建立的电路。用 `ControlStatus().Circuits` 读取当前占用。 |
| `MaintenanceInterval` | 2 秒 | 重试拓扑中的离线邻居，清理过期路径和发现记录。 |
| `Probe.Interval` | 继承 `MaintenanceInterval` | 本机对每条已建路径发起探活的目标间隔。 |
| `Probe.FailureThreshold` | 3 | 本机连续多少次探活失败后关闭该路径。成功一次就清零。 |
| `DialTimeout` | 4 秒 | 拨号、握手、控制交换和传输写入的基础超时。中继建链按剩余跳数计算预算。 |

例如，`opts.Probe.Interval = 5 * time.Second` 让本机每 5 秒调度一次路径探活，离线邻居仍按默认的 2 秒重试。实际摘除时间还受探活排队、超时和底层连接状态影响。依赖探活维持空闲 UDP 路径时，应为 NAT 映射和双方协商的 QUIC 空闲超时留出余量。quic-go 的默认空闲超时为 30 秒。[中继示例](../examples/relay/main.go)

### 中继额度、权重与排空

骨干承载的并发电路数取决于通信的成员对数。例如 208 个接入节点各连接 4 个服务，每对保持一条电路，经过同一骨干就占 832 个名额。以下示例为骨干设置 1024 个名额。[容量验收](testing.md#中继容量验收)

```go
opts.MaxCircuits = 1024
opts.InboundCircuitLimits = waysplice.InboundCircuitLimits{
    Default: 16,
    ByPeer:  map[waysplice.PeerID]int{backboneID: 0},
}
opts.RelayWeights = map[waysplice.PeerID]uint16{backboneID: 8}
```

原始 Go 节点的每邻居零额度仅受总量约束。`service.Start` 和 `waysplice serve` 默认给每个入站邻居总量一半的名额，可通过 YAML 调整。[服务配置](serve-config.md#节点配置)

每个入站电路从开始建链起占用直接邻居的额度，包括在本机终止的电路。示例将普通邻居限制在 16 条，指定骨干的零值覆盖允许它使用本机总容量。本机始发电路只计入总量。`RelayStatus().InboundCircuits` 给出各邻居的当前占用，`RejectedCapacity`、`RejectedPeerLimit`、`RejectedDraining` 分别累计本机因总量、邻居额度和排空而拒绝的次数。

回程流量经同一骨干汇聚时，本机只能看到一个入向邻居。示例为它设置 8 倍字节权重，其他邻居默认为 1。本机拓扑条目的 `BytesPerSecond` 限制 IP 包与中继流共用的字节速率（字节/秒）。零值允许使用全部可用带宽，中继仍按邻居调度并限制每对邻居的并发写入。[调度与计量](mesh.md#数据交付与整形)

计划维护时调用 `SetTransitDraining(true)`，等待 `RelayStatus().TransitCircuits` 降到零。排空期间停止接纳新中转电路，既有电路仍可承载新操作，以本机为终点的连接仍可建立。宿主决定等待期限，通过 `SetTransitDraining(false)` 恢复接纳。立即撤回转发授权可用 `ApplyTopology` 撤销 `Transit`。[可运行示例](../examples/relay/main.go)

### 让节点通过已连接的邻居提供中继

在 `A — R1 — H — R2 — B` 中，H 可以只与 R1、R2 建立物理连接，同时为 A、B 转发流量。

1. 在 H 调用 `New` 前设置 `Options.Transport.HideEndpoints = true`。分发给其他节点的拓扑保留 H 的双栈主地址和邻接，留空 H 的 `Member.Endpoints`。按主地址或获授权的下游地址查询 H，仍会返回 H 的签名身份、匹配前缀和有效期。
2. 各跳宿主在自己的拓扑中批准电路的双向 `Links`，并为 R1、H、R2 设置 `Transit`。将 H 标为 `Restricted`，它的 `Links` 只列 R1、R2。在 H 的本地视图填入这两个邻居的可达物理端点。接收入站的邻居也必须允许 H 的连接。如果邻居本身受限，需要在它的私有视图批准 H 的物理来源。
3. H 启动后会维护这两个邻居，也可调用 `ConnectPeerID` 等待邻接就绪。其他成员可以复用 H 主动建立的双向会话。期望 A 到 B 始终使用中继时，在 A、B 对彼此的集群主地址设置 `RelayOnly`。撤回 H 的 `Transit` 会拆除经 H 的电路，获准以 H 为终点的连接仍可建立。

H 收到会合请求时只回复签名介绍。H 主动拨号、打洞和探测备线时，`Restricted` 与双向 `Links` 将直连范围限定到获准邻居。直接邻居能从套接字看到 H 的物理地址，此前已分发的签名记录也可能缓存至到期。[三节点示例](../examples/relay/main.go) · [五节点故障重放](testing.md#重放故障)

## IP 收发与网关

每个节点可附加一个 IP 端口。`OpenIPPort(waysplice.IPPortOptions{Deliver: receive})` 将完整 IP 包和经过认证的端到端发送方 ID 交给 `receive(from, packet)`。端口回调可并发，在节点和端口锁外运行。在回调外关闭节点。`WriteIP(waysplice.PeerID{}, packet)` 能解析主地址和组地址；自动模式也可凭目的 IP 访问远端 VIP 或已导入的下游网段。宿主可传入选定成员的 ID，或用 `ResolveNextHop` 为当前包选择实例或网关。[下一跳与回程](addressing.md#下一跳与回程)

```go
gateway, ok := node.LookupPeer(gatewayPrimary)
if !ok {
    return waysplice.ErrPeerUnavailable
}
err := port.WriteIP(gateway, packet)
switch {
case errors.Is(err, waysplice.ErrQueueFull):
    log.Printf("send queue full: %+v", port.Stats())
case errors.Is(err, waysplice.ErrPathPolicy), errors.Is(err, waysplice.ErrAddressUnauthorized):
    log.Printf("check path and address authorization via %v", gateway)
case errors.Is(err, waysplice.ErrPeerUnavailable):
    log.Printf("check membership of %s", gateway)
}
return err
```

| 需要确认的结果 | 查看位置 | 能确认的事实 |
| --- | --- | --- |
| 本机是否接纳写入 | `WriteIP` 的返回值 | 单播成功表示已复制入队。组投递可能只有部分接收者入队，合法空组也可返回 nil。本机收包上限同样约束写入大小。 |
| 包在发送队列中发生了什么 | `Stats()`、`ClearPending(peerID)` | `Queued` 只计等待包；清空操作返回移除的等待包数，并尝试取消在途包。等待期间因撤权或拥塞的丢弃可查拒绝计数。 |
| 已出队的这次提交是否成功 | `ObserveTransmit(result)` | 拨号失败或等待带宽时被取消，`Transport` 可以为空。包超过所选路径的对端收包上限时，结果带有所选传输和 `ErrPacketTooLarge`。回调可能并发，应及时返回。 |
| 远端业务是否处理了请求 | 对端应用回执 | 用请求 ID 和预期成员关联回执。传输接受一个包后，远端仍可能丢弃它。 |

异步上限示例可用 `go test -v -run '^ExampleIPPort_WriteIP$' .` 运行。[可执行示例](../example_test.go)

网关示例在外层使用 TLS/TCP。客户端用 `RefreshIP` 发现网关、用 `ApplyTopology` 批准下游前缀，在 gVisor 中为站点前缀和默认出口安装路由。两个下游的 IPv4 和 IPv6 UDP 回显可核对实际出口。[双栈网关源码](../examples/gateway/main.go)

通过 `waysplicegvisor.NewEndpoint` 独占节点 IP 端口，再用 `CreateNIC` 加入用户态网络栈。注册失败调用 `Endpoint.Close`，成功后用 `RemoveNIC` 拆卸。`Options.MaxIPSize` 默认 65535 字节，可设为 1280～65535。双栈 NIC 的默认 MTU 取 1300 字节与该上限的较小值。用 `node.RecommendedMTU(gateway, destination.Is6(), int(ep.MTU()))` 按路径估算路由 MTU。建链前取节点和 NIC 上限的较小值，建链后再考虑对端收包上限和 QUIC 数据报预算。[适配器](../waysplicegvisor/endpoint.go) · [路径 MTU](mesh.md#路由-mtu)

访问下游失败时，沿报文方向检查以下设置。

1. 在集群 CA 设置下游路由委派上限。为网关签发集群授权时，通过 `Enrollment.Scope.RoutedPrefixes` 或 CLI `-routes` 批准下游 IPv4、IPv6 前缀。
2. 网关通过本机成员的 `RoutedPrefixes` 启用相应前缀。自动模式下客户端用 `AcceptRoutes` 导入前缀；显式拓扑下客户端批准网关成员的前缀，并将下游路由指向该网关。
3. 网关的 mesh NIC 和 LAN NIC 都有地址，两个 NIC 对相应地址族均启用 `SetNICForwarding`。
4. 下游主机把去往 mesh 网段的路由指向网关 LAN 地址。示例中的回显服务会核对它看到的客户端源地址。

接管 Linux 宿主默认路由时，将外层 TCP/UDP 端点留在可达的物理路由上，避免隧道递归。公网出口应具备返回客户端地址的上游路由，或由宿主按需配置 SNAT。

网关回包进入 gVisor 栈之前，`waysplicegvisor.Options.ObserveReceive(from, packet)` 会提供端到端认证的发送方和完整只读 IP 包。宿主可在这里记录业务流对应的入站网关，再在 `ResolveNextHop` 中使用该绑定。回调可能并发，需在返回后使用包内容时应先复制。[网关示例](../examples/gateway/main.go)

`Options.InboundPolicy` 在会话、拓扑和证书地址授权通过后执行。比如接收端仅允许某个网关转发来自获准 LAN 的流量时，可以在构造节点前设置以下附加过滤。回调使用的策略数据应支持并发读取。

```go
opts.InboundPolicy = func(peer waysplice.PeerID, src, dst netip.Addr) bool {
    return peer == gatewayID && allowedLAN.Contains(src) && dst == serviceIP
}
```

`Topology.Network` 默认为固定集群 CA 中的网络名；独立加载拓扑时可显式填写，加载时检查名称一致。

用 `waysplice.NewRouteTable(node.Cluster(), routes)` 构造静态网关选择，传给 `waysplicetun.Open` 或 `waysplicegvisor.NewNetwork`。TUN 在节点启动后调用 `device.Run(ctx)`，取消或关闭设备会唤醒读循环。用户态栈提供 `ListenTCP`、`ListenUDP`、`DialTCP` 和 `DialUDP`，可与宿主的 `net.Listener` 或 `net.PacketConn` 通过 `portmap.ServeTCP(ctx, listener, dial, portmap.TCPOptions{})`、`portmap.ServeUDP` 双向组合。每个节点同时挂接一个 IP 端口。需要按流选择任播实例时，可向用户态栈的 `Options.ResolveNextHop` 提供应用自己的选择器。返回 `ErrNextHopRequired` 会继续查静态表，未命中时交给自动发现。[TUN](../waysplicetun/tun.go) · [用户态网卡](../waysplicegvisor/network.go) · [转发 API](../portmap/portmap.go)

已有 `*waysplicegvisor.Network` 时，可将 `DialContext` 直接交给标准库的 HTTP 客户端。地址使用具体的 mesh IP 和端口，IPv6 使用方括号。支持 `tcp`、`udp` 及其 `4`、`6` 地址族形式。传入的 context 约束建连过程，连接建立后的读写超时由调用方设置。[用户态拨号示例](../examples/netstack/main.go)

```go
transport := &http.Transport{DialContext: network.DialContext}
defer transport.CloseIdleConnections()
client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
resp, err := client.Get("http://[fd13::2]:8080/health")
if err != nil {
    return err
}
defer resp.Body.Close()
```

## 运行状态

| 排查的问题 | 查看位置 |
| --- | --- |
| 节点是否已经启动、具备本机成员资格 | `ControlStatus().Started` 表示已启动收发。`Ready` 表示本机凭据和成员视图有效，有 CRL 分发点时，`Start` 启动在线复核，通过后才就绪。`AuthorizedUntil` 给出本机三个用途、证书链和宿主授权共同限定的截止时刻；`NodeExpires` 和 `GrantExpires` 分别是本机身份和集群授权的叶证书到期时刻。 |
| 哪个入口停止接收连接 | `ControlStatus().ListenerErrors` 按 `udp4`、`udp6`、`tcp4`、`tcp6` 记录异常退出的入口。TCP 遇到暂时性错误会退避重试。共享 UDP 的物理套接字读取遇到永久错误时，两个打开的分支都能取得底层错误。 |
| 是否因入站建链名额耗尽而拒连 | 比较两次 `ControlStatus().RejectedInboundHandshakes` 的差值，可得这段时间因本节点名额已满而拒绝的连接数。共享端口丢包和 QUIC 传输层拒绝连接发生在节点接入之前。 |
| 拨号为何失败 | 先看本次连接返回的错误。`ControlStatus().LastError` 保留最近的建链错误，`DialFailures` 累计失败的端点拨号。 |
| 到成员有哪些可用路径 | `PathCounts()` 返回直连邻居数、直连路径数和中继路径数。`Paths()` 列出每条已建路径的传输、双方节点证书和授权叶的序列号、授权截止时间及探测数据。`PreferredPath(peerID)` 返回一般流量当前会选的路径。 |
| 某个包是否发出 | `IPPort.Stats()` 提供排队和丢包计数，`ObserveTransmit` 给出已出队包的本地提交结果。远端处理情况由应用回执确认。[发送诊断](#ip-收发与网关) |

## gVisor 的 IPv4 网关构建

本项目使用 gVisor 的 `go` 分支。当前固定版本 `83df8eae069e` 在 IPv4 单播转发复制报文后，仍从先前取得的原包头读取 TTL。使用该版本构建 IPv4 转发网关时，可应用仓库补丁，在复制前保存 TTL。在宿主应用的模块根目录执行以下命令，将 `/path/to/gvisor-ipv4-ttl.patch` 换成补丁的实际路径。[上游转发实现](https://github.com/google/gvisor/blob/83df8eae069e6c607672f779f63f3538815cc037/pkg/tcpip/network/ipv4/ipv4.go#L788-L835) · [IPv4 转发补丁](../patches/gvisor-ipv4-ttl.patch)

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor /path/to/gvisor-ipv4-ttl.patch
go test -mod=vendor -race ./...
```

广播、组播和任播服务的 NIC 掩码、订阅和服务 socket 配置见[集群地址与 IP 交付](addressing.md#gvisor-接入)。
