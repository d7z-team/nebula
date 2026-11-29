# 测试与故障重放

从仓库根目录运行。端到端测试在进程内创建独立的 gVisor 主机、网段和 NAT 网关。外层网络承载实际的 QUIC 或 TCP 会话；内层网络通过节点的虚拟网卡收发业务。测试同时检查物理端点、认证路径和业务回执。[虚拟网络](../e2e/network_test.go) · [节点与业务栈](../e2e/mesh_test.go)

## 运行测试

日常格式化、静态检查、单元测试和竞态检查见[仓库验证约定](../AGENTS.md#验证)。

常规 CI 在 Linux、macOS 和 Windows 上运行全包测试与自带凭据的示例。Linux 作业还运行竞态检查、共享端口、原生 TUN、带补丁的 gVisor 网关及内嵌面板测试。`cross-compile` 和 `mobile` 检查目标平台能否编译。`chaos` 在定时或手动运行时执行固定场景与种子重放。[CI 工作流](../.github/workflows/test.yml)

双进程测试经同一入口发现对端，验证首个 UDP 请求及 TCP 半关闭后的应答。Linux 上分别使用默认套接字和显式 `--socket` 获取转发端口及到入口的路径。端口映射用例覆盖监听短暂故障和阻塞写入时取消。静态入口重连用例用虚拟时钟检查退避上限及恢复后的重试间隔。[双进程测试](../cmd/nebula-tls/main_test.go) · [端口映射](../portmap/portmap_test.go) · [重连](../service/transport_test.go)

quic-go 的 `failed to sufficiently increase receive buffer size` 表示物理套接字缓冲区小于期望值。Linux 可用 `sysctl net.core.rmem_max net.core.wmem_max` 查看上限。gVisor 等虚拟套接字也可能产生 `connection doesn't allow setting of receive buffer size`。测试失败的具体断言位于 `--- FAIL` 下方。[quic-go 缓冲区说明](https://github.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes)

## 本机管理与面板

修改签发、授权替换、撤权或部署包，从 `pki/authority` 的管理处理器和配套测试开始。修改部署字段时，同时核对共享的配置模型、Admin 导出与节点加载。面板监听和静态资源入口在 `internal/admin`，Vue 源码在 `internal/admin/web`。节点状态和重载在 `service`，本机 HTTP 客户端在 `service/localapi`。[管理处理器](../pki/authority/http.go) · [配置模型](../internal/deploycfg/config.go) · [节点加载](../service/config.go)

```sh
go test -race ./pki/authority ./internal/admin ./service/... ./cmd/nebula-tls
```

| 场景 | 验收行为 |
| --- | --- |
| 服务启动与重载 | 对冷启动和缓存重启统计 CRL 请求，检查分发站断网时的就绪状态。延迟补充站点的 HTTPS 响应期间连续重载，核对在途请求合并与会话撤权。凭据文件不完整时，手动吊销仍能独立生效。[订阅](../service/revocation_test.go) · [重载](../service/reload_test.go) |
| 证书签发与撤权 | 核对同一身份在不同集群的授权、地址和部署分别生效。确认范围变化时要求重新预览，重复确认返回原回执。外部名单齐备后才完成交接，归档保留当时的有效入口。[工作目录](../pki/authority/admin_test.go) · [多集群](../pki/authority/clusters_test.go) · [生命周期](../pki/authority/lifecycle_test.go) |
| 在线续约 | 从外部签发的身份启动。HTTPS 反代丢失已签身份响应时，客户端继续更新授权，并重试取回同一身份。重启核对两张叶的期限，并确认跨越续签的撤权预览覆盖新旧序列号。[端到端用例](../pki/authority/renewal_test.go) |
| CA 私钥解锁 | 核对 OpenSSL 双向读写。签名器锁定时，管理 API 返回 423 和待解锁的签发者。解锁后重试原请求，核对失败事务已回滚，并验证并发确认只更新一次 CRL。[密钥与事务测试](../pki/authority/signing_key_test.go) |
| 本机管理 | 核对 Unix 套接字权限和异常退出后的恢复。双进程测试查询节点状态，部署验收通过同一管理接口验证热重载和中继排空。[监听测试](../service/internal/localsocket/socket_linux_test.go) · [命令](../cmd/nebula-tls/main_test.go) · [部署验收](../pki/authority/admin_test.go) |
| 浏览器 | 验证签发、续签、退出和重新入群，以及窄屏下从失效授权链接返回证书树。核对证书服务地址、双栈转发、任播和继承入口，比较导出 ZIP 与首次签发响应的 SHA-256。[浏览器验收](../internal/admin/web/tests/admin.spec.ts) |

### 前端开发与构建

前端使用 Node.js 22.22+（22.x）或 24.11+，CI 使用 Node.js 24。生产资源由 Vite 写入 `internal/admin/web/dist`，Git 只保留该目录的占位文件。`make build` 安装锁定依赖、运行严格类型检查并打包，最后生成内嵌面板的 `build/nebula-tls`。只构建 Go 库、节点命令或运行 Go 测试可直接使用 Go 工具链。

本地开发时，从仓库根目录启动一个使用临时签发目录的后端。需要保留测试数据时，后续启动沿用同一个 `--dir`。

```sh
devdir=$(mktemp -d)
go run ./cmd/nebula-tls admin --dir "$devdir" --listen 127.0.0.1:8380
```

在第二个终端从仓库根目录启动 Vite，再打开 `http://127.0.0.1:5173`。Vite 将同源的 `/api/` 请求转给上述 Admin。

```sh
cd internal/admin/web
npm ci
npm run dev
```

在 `internal/admin/web/` 中运行 `npm run format` 格式化源码、测试和配置，`npm run format:check` 只检查格式，`npm run check` 检查 TypeScript 和 Vue 模板。从仓库根目录运行以下命令，浏览器测试会用临时工作目录启动真实的 Admin 进程。

```sh
make build
cd internal/admin/web
npx playwright install chromium
npm test
```

可用 `CHROME_BIN` 指定已有 Chromium 可执行文件，或用 `NEBULA_BIN` 指定要验收的已打包命令。[Playwright 验收用例](../internal/admin/web/tests/admin.spec.ts)

## 构建 Linux 安装包

使用 Linux、Go 1.27.4 或更高版本及上述 Node.js 工具链。nFPM 由 Makefile 使用固定版本调用。以下命令为 amd64 和 arm64 各生成 APK、DEB、RPM 和 Arch 包，输出到 `build/packages/`。

```sh
make package VERSION=1.2.3
cd build/packages
sha256sum --check SHA256SUMS
```

打包作业将八个包和校验文件上传为 CI 制品。`vX.Y.Z` 标签使用对应版本和发布号 1，分支构建使用 `0.0.0` 和工作流运行编号。二进制交叉编译为目标架构，nFPM 按构建机架构执行。解包检查 ELF 架构、默认配置和服务文件，再在同架构环境中用 `nebula-tls version` 和 `nebula-tls status -h` 核对链接时写入的版本与套接字路径。[打包配置](../packaging/nfpm.yaml) · [构建作业](../.github/workflows/packages.yml) · [安装步骤](serve.md#安装-linux-服务)

## 嵌入式服务

`TestExternalDeviceRecovery` 对真实认证邻居收发整包，检查物理套接字回调、设备中断、故障返回和重新启动。运行 `go test -race -count=5 -run TestExternalDeviceRecovery ./service` 可重复这一场景。另用 `go run ./examples/service` 启动临时回环部署，读取状态和分配的端口后退出。CI 针对 Android、iOS 的 arm64 目标交叉编译宿主 API；系统 VPN 的权限、路由安装和平台桥接需在目标设备验证。

## Linux 原生 TUN

在有 `/dev/net/tun`、iproute2、util-linux、ping、OpenSSL、Python 3 和网络命名空间权限的 Linux 上运行。脚本在独立网络和挂载命名空间内启动四个节点和两个下游网络，验证冷发现、双栈站点与默认路由、换证期间同一业务 TCP 连接的收发、外层重连、全隧道下宿主 HTTPS 证书服务的轮询和设备清理。[部署说明](serve.md#linux-主机与站点网关)

```sh
go build -o /tmp/nebula-tls ./cmd/nebula-tls
sudo bash e2e/linux/tun.sh /tmp/nebula-tls
```

## 按问题选择测试

| 现象 | 从哪里开始 |
| --- | --- |
| 有端点但连不上 | 用 `TestTCPFallbackOnInitialDial` 检查 UDP 黑洞后的 TCP 回退，用 `TestOutboundEndpointPolicyWithRelay` 核对出站策略和中继路径。[传输回退](../mesh_test.go) · [端点拨号](../dial_test.go) |
| 已建连接在 UDP 中断或恢复时断流 | `TestHealthSwitchesTransportAndRecovers` 在同一条业务 TCP 连接上核对三次回执，覆盖 UDP 直连、双向 UDP 中断后的 TCP 回退，以及 UDP 恢复且延迟更低时的回切。[传输切换](../e2e/chaos_test.go) |
| 共享端口集中接入时拒连或丢包 | `TestSharedListenersInboundHandshakes` 检查 TCP 与 QUIC 共用名额时的拒绝计数和后续重连。`TestUDPBranchCloseWithBacklog` 检查分支满时的报文保留顺序、关闭时释放积压，以及另一分支的收发。[节点接入](../portshare_test.go) · [分支收发](../portshare/raw_test.go) |
| 动态中继撤回和恢复 | `TestChaosAutomaticRelayWithdrawal` 在隐藏端点的两跳中继上切换中继许可，验证业务电路关闭和恢复。 |
| 大量邻居探活滞后或 TCP 路径翻倍 | `TestMaintenanceProbesWholeHub` 验证四个探活名额在同一轮持续处理邻居。`TestInboundTCPCanaryAndExplicitDial` 核对唯一 TCP 候选的后台探测和显式拨号。[邻接测试](../interconnect_test.go) |
| 调长探活间隔后发现记录过期、断线或误摘路径 | `TestSlowProbeRenewsIntroductionAndReconnects` 检查签名介绍提前续期和常驻邻居重连。`TestProbeFailureThresholdAfterRecovery` 在 QUIC 上先恢复短暂丢包，再验证连续失败达到阈值时摘除路径。[探活测试](../interconnect_test.go) |
| 换址或切换地址族后断流 | `TestNATPaths` 和 `TestGatewayLayouts` 覆盖不同的映射、过滤及多层 NAT。`TestChaosMobileHandover` 和 `TestDualUnderlayFamilyFailover` 在既有业务连接上检查回执。[NAT](../e2e/nat_test.go) · [移动换址](../e2e/chaos_test.go) · [双栈切换](../e2e/mesh_test.go) |
| 整形期间切路或建邻失败 | `TestChaosRelayOnlyWhileShaping` 检查在途包和后续包的路径；`TestColdCircuitAcrossSlowHops` 在延迟中继上交付首包。[发送队列](../addressing_test.go) · [中继与邻接](../interconnect_test.go) |
| 多个站点通告同一网段 | `TestChaosPinnedGatewayWithdrawal` 通过实际 IP 交付验证网关离线、不同入站来源、撤回及恢复时的固定出站选择。[自动选路测试](../automatic_test.go) |
| 撤回中继路径或关闭流时阻塞 | `TestCircuitWithdrawalWhileOpening` 在下游握手停顿时撤回路径，核对拨号返回、名额释放和邻接复用。`TestQUICStreamCloseDuringWrite` 检查关闭流能唤醒阻塞写入，同一连接的其他流仍可读到完整响应和 EOF。[电路生命周期](../circuit_capacity_test.go) · [QUIC 流关闭](../wire_test.go) |
| 查询缺少端点或网关前缀 | `TestAdvertRetainsUsableNATMapping` 检查 NAT 观测的筛选。`TestGatewayIntroductionBudget` 检查签名介绍接近大小上限时能否保留固定端点和已授权前缀。`TestRefreshIPWithCachedDefault` 比较本轮应答和有效缓存。`TestColdPrimaryDiscovery` 验证另一个邻居用完查询额度后仍能完成首次按 IP 连接。[地址发现](../lookup_test.go) |
| TLS 密钥交换组不符或无法建链 | `TestTLSAdmissionAndPeerIdentity` 检查无共同组时的握手拒绝，`TestMixedTLSCredentials` 核对 TCP 和 QUIC 两端的协商结果，`TestChaosRelayPartition` 在中继分区恢复前后核对端到端组。[握手准入](../policy_integration_test.go) · [直连](../e2e/mesh_test.go) · [中继恢复](../e2e/chaos_test.go) |
| 握手、换证或撤权异常 | `TestGrantDisclosure` 检查 TCP 和 QUIC 的授权交换。`TestGrantWriteRechecksPolicy` 和 `TestRevalidateDuringGrantWrite` 分别覆盖校验中和写入中提交新策略。`TestNodeAndGrantProof` 验证同钥续证，`TestRenewalRecoveryStatus` 核对暂时失败、需人工处理、安装冲突，以及手动换证后迟到响应的处理。[握手](../authentication_test.go) · [证书](../pki/boundaries_test.go) · [续约恢复](../service/renewal_test.go) |
| 撤权后仍有业务或查询应答 | `TestMemberWithdrawalIsolation` 在三个节点间核对业务回执、双向重连及重启后的入口认证。`TestLookupReplyAfterRequesterWithdrawal` 检查下游晚到的有效介绍在转发处停止。`TestRevalidateConcurrentSessionAdmission` 核对复查期间新建会话在策略提交或取消后的状态。[端到端隔离](../e2e/chaos_test.go) · [查询](../lookup_test.go) · [会话复查](../policy_integration_test.go) |
| 主地址重复或同一密钥出现多个实例 | `TestInspectAddressClaims` 核对竞争声明。`TestInstanceConflictWhileProbesBusy` 和 `TestInstanceConflictRecovery` 分别覆盖满载时的冲突复核和选定实例后的交付。`TestRelayTCPWithDuplicateInstance` 检查既有 TCP 连接。[实例诊断](../instance_test.go) · [中继长连接](../e2e/addressing_test.go) |
| VIP 或下游地址交付失败 | 任播示例验证排空期间的新旧连接，网关测试核对双栈回包、IPv4 TTL 和 IPv6 Hop Limit。[任播](../examples/anycast/main.go) · [网关](../e2e/forwarding_test.go) · [gVisor 构建](integration.md#gvisor-的-ipv4-网关构建) |
| 协议互通异常 | 查看帧的预期字节与共享端口的 mesh、网站分流测试。[线协议](../wire_test.go) · [端口复用](../portshare_test.go) |

## 重放故障

先跑全包测试覆盖根包路由、整形及 `pki/authority` 的多集群续约和撤权，再按故障类型运行扩展测试。[多集群测试](../pki/authority/clusters_test.go)

扩展故障场景用 `-extended` 启用。`-portshare` 让虚拟节点通过共享分支收发 TCP 和 UDP。按 CI 的混沌作业先执行独占端口的固定场景，再运行共享端口的整套扩展测试。

```sh
go test -race -count=1 -timeout=5m -run '^TestChaos' ./e2e -args -extended
go test -race -count=1 -timeout=5m ./e2e -args -extended -portshare
```

复现单个问题时，可按拨号、NAT 或中继拓扑选择用例。

```sh
go test -race -count=10 -run '^(TestConnectEndpointSharesDial|TestPeerPolicyChangeDuringDirectDial|TestGroupSendUsesInboundPathWhileWaitingForDialSlot)$' .
go test -race -count=5 -run '^(TestColdCircuitAcrossSlowHops|TestChaosRelayOnlyWhileShaping|TestChaosDefaultExitWithdrawal)$' .
go test -v -count=1 -run '^TestNATPaths$/^(port|destination-specific)$' ./e2e
go test -race -v -count=1 -run '^TestChaos(HiddenTransit|RelayPartition)$' ./e2e -args -extended
```

`TestSeededChaos` 每个种子生成八步故障序列，每步在既有 TCP 连接上核对业务回执。以下命令覆盖定时和手动 CI 使用的十个种子。复现失败时只运行对应的种子，`-v` 会显示步号和动作。[混沌场景](../e2e/chaos_test.go)

```sh
(
  set -e
  replay=$(mktemp -d)
  trap 'rm -rf "$replay"' EXIT
  go test -c -o "$replay/mesh.test" ./e2e
  for seed in 1 2 3 4 5 6 7 8 9 10; do
    "$replay/mesh.test" -test.v -test.run '^TestSeededChaos$' -test.timeout 3m -extended -seed "$seed"
  done
)
```

## 中继容量验收

`TestRelayCapacity` 在两台中继之间建立唯一的物理邻接，常规测试由 8 个源节点连接 9 个目的节点，共 72 条端到端认证电路。以下命令使用 16 个源和 32 个目的，分别在 TCP 和 QUIC 邻接上达到默认的 512 条上限。满载时检查探活、未缓存的 IP 查询和双向 IP 交付，再撤回一台中继的转发权并等待所有节点释放电路。日志中的堆占用是全部 50 个节点同进程运行时一次 GC 后的采样。[容量用例](../circuit_capacity_test.go)

```sh
go test -v -count=1 -run '^TestRelayCapacity$' . -args -full-relay-capacity
```

`TestRelayFairness` 比较两个邻居分别通过八条和一条电路发包时的交付份额。等权用例覆盖 TCP 和 QUIC，加权用例验证 3:1 配置，并在竞争结束后核对独占吞吐。`TestRelaySlowExit` 使一个出口阻塞，核对其他入向或出向邻居的进展及撤权后的资源释放。[公平转发测试](../relay_fairness_test.go)

按需规模测试启用默认维护与探活，连接 208 个源和 4 个服务，共 832 条电路。单骨干和双骨干分别经 TCP、QUIC 运行。接入中继为回程骨干配置权重 8，每个源最多同时提交一个 8 KiB 包。该配置下检查每个源有业务交付、64 次短请求均在期限内完成、原电路持续存活。可追加 `-backbone-weight 1` 对照等权部署，或用 `-relay-flight 8` 测量发送方深积压。日志报告短请求完成数和 p95（含超时样本）、每个源交付字节的分布、意外关闭数、观测到的最大探活间隔和负载期采样的进程堆峰值。堆采样包含整套测试节点。[规模用例](../relay_fairness_test.go)

```sh
go test -v -count=1 -run '^TestRelayScale$' . -args -relay-scale
```

## 性能对照

在同一台机器上用相同的 Go 版本和并行度比较两个工作树。以下基准将准备拓扑或建立会话的时间排除在计时之外。

```sh
go test -run '^$' -bench '^BenchmarkPacketAuthorization$' -benchtime=200ms -benchmem -count=5 -cpu=1 .
go test -run '^$' -bench '^BenchmarkMeshIP$' -benchtime=500x -benchmem -count=5 -cpu=2 .
go test -run '^$' -bench '^BenchmarkPathStatus$' -benchmem .
```

`BenchmarkMeshIP` 分别经独占 UDP、两端共享 UDP 和 TCP 逐包发送 1 KiB 的内层 IPv4 包，每次等对端收到后再发下一个。可比较每包分配次数、字节数以及交付延迟的 p95、p99。`BenchmarkPathStatus` 分别在连接 16 和 128 个 TCP 对端后读取完整路径状态。[基准代码](../mesh_test.go)

`BenchmarkPacketAuthorization` 使用收发双方的公钥 ID、双栈主地址和业务授权，测量内层包的地址检查，分别覆盖成员主地址、VIP、下游地址，以及在 128 名组播订阅者中查找目的成员。比较查询实现时使用相同拓扑和目的成员，再用 `BenchmarkMeshIP` 测量完整收发路径。[地址授权基准](../addressing_test.go)
