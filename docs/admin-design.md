# 节点管理和签发工作台

| 组件 | 职责 |
| --- | --- |
| `cmd/nebula/main.go`、`cmd/internal/<子命令>` | 分派命令、解析参数、处理进程信号。 |
| `service` | 加载 YAML 和凭据，创建节点及网络接口，维护入口邻接、凭据续约和 CRL 订阅。启动与 `-check` 共用配置校验。 |
| `service/localapi` | 通过同 UID 的 Unix 连接管理节点。`nebula status` 使用此客户端，返回与嵌入实例相同的状态结构。套接字监听及 UID 校验在 `service/internal/localsocket`。 |
| `internal/deploycfg` | 部署字段、静态端点、接口和转发校验及 CRL 来源。工作台导出和节点加载共用。 |
| `internal/admin` | 组装回环管理面板与可选的节点签发监听；支持单独运行签发监听。 |
| `pki/authority` | 管理一个集群的签发工作目录，调用 `pki` 签发和验签，用 `deploycfg.Deployment` 生成部署配置。 |
| `internal/admin/web` | Vue 面板及浏览器验收。Go 二进制内嵌构建产物。 |

## 节点状态与重载

`GET /status` 汇总节点的邻居、路径和已绑定的转发监听，并读取续约进度和吊销状态。管理循环串行应用本地重载、换证和 CRL 更新。续约响应只应用于发起请求时的凭据组合。HTTP 拉取在后台运行，每个节点同时最多执行一次续约，每个 CRL 来源同时最多有一次拉取。节点重复收到与已验签快照逐字节相同的 DER 时复查有效期和最低编号，收到其他内容时重新验签并核对名单连续性。嵌入应用和 Unix HTTP 接口调用同一组管理方法。[管理 API](serve.md#unix-http-api)

## 签发工作目录

`nebula admin` 在签发工作目录的 `workspace.db` 中用 bbolt 事务保存 CA、签发密钥、成员和地址分配记录。运行节点按部署配置读取凭据，在自己的状态目录按签发者缓存验签后的 CRL（DER 文件）。`issuer.go` 在事务内解析和维护签发者，`member.go` 核对凭据，`lifecycle.go` 处理授权变更和撤权交接，`crl.go` 统一处理名单签署、导入和上级同步，`deployment.go` 将凭据及部署设置打成 ZIP。工作目录持久化公共成员凭据。现场生成的节点私钥随首次 ZIP 返回给申请方。[证书生命周期](admin-pki-review.md) · [部署打包](../pki/authority/deployment.go)

每个本地 CA 的 `signers` 记录保存一段 PKCS#8 PEM，PEM 类型区分明文和密文。面板实例仅在内存中复用已解锁的签名器。操作需要锁定的 CA 时，事务回滚，HTTP 423 的 JSON 字段 `Issuer` 标识需解锁的 CA。`POST /api/issuers/{id}/unlock` 接收 `Password` 并核对密钥与 CA 公钥。成功后客户端重试原请求，撤权继续校验原预览令牌。外部 CA 由签发记录中缺少私钥标识。[密钥处理](../pki/authority/signing_key.go) · [工作台操作](admin.md#ca-私钥口令)

`inventory.go` 为证书树提供成员与签发者摘要。成员历史详情和单个 CA 的吊销序列号按需读取；同一事务内复用解析后的证书和撤权索引。[工作目录查询](../pki/authority/inventory.go)

## 节点签发接口

`authority.Open(dir)` 独占工作目录。宿主将 `Workspace.RenewalHandler()` 挂载在节点可达的 HTTPS 服务或反代后，可用 `Unlock(id, password)` 解锁加密的 CA。受信管理端可单独挂载 `ManagementHandler()`。宿主关闭 HTTP 服务并等待在途请求退出后调用 `Close()`。节点服务在数据库事务外下载订阅的外部完整 CRL，提交前核对当前来源、签发者及名单连续性，并在同一事务中应用相关待撤权决定。获取 `RenewalHandler()` 会启动该工作目录的名单维护任务，多次挂载共用同一任务，`Close()` 会取消并等待它退出。内置客户端的超时、响应限长和禁止重定向规则由运行节点与签发端共用。[PKI HTTP 客户端](../internal/pkihttp/client.go)

两个处理器共用数据库及进程内解锁的签名器，每次写操作独立提交事务。反向代理应将节点服务路径转发给 `RenewalHandler()`。`ManagementHandler()` 提供签发、撤权和解锁权限，由宿主限制谁能访问。[嵌入示例](../examples/authority/main.go)

| 节点请求 | 内容 |
| --- | --- |
| `POST /v1/challenge` | 返回 JSON 字符串。随机挑战有效两分钟，只使用一次，服务重启后重新申请。 |
| `POST /v1/renew/identity` | JSON 的 `node` 和 `csr` 分别为 base64 编码的节点叶 DER 和签名 PKCS#10 DER。返回新的或仍适用的节点 PEM。 |
| `POST /v1/renew/grant` | 同一请求结构，目标为当前授权叶。返回授权叶及其到集群 CA 的有序 PEM 链。 |
| `GET /v1/crls/{id}` | 按签发者的工作目录 ID 返回已配置分发的签名 CRL（DER）。 |

CSR 的 Nebula 扩展签名覆盖角色、挑战、签发域、实际身份证书和目标叶。身份请求的签发域是普通根，授权请求的签发域是集群 CA，证书引用均使用完整 DER 的 SHA-256。服务端核验持钥证明，按工作目录中的权限和有效签发链签发。在写事务中复查撤权、归档、批准截止时间和当前版本。CA 锁定返回 503，资格或证明无效返回 403。代理终止 TLS 时可见请求及响应中的证书，应作为受信基础设施运行；签发端独立校验请求签名。身份续约只携带根域和节点身份。[协议编码](../internal/pkihttp/request.go) · [签发处理](../pki/authority/renewal.go) · [PKCS#10](https://www.rfc-editor.org/rfc/rfc2986#section-4) · [一次性挑战的参考设计](https://www.rfc-editor.org/rfc/rfc8555#section-6.5)

如果签发事务已提交而响应丢失，节点可持上一个自动续约版本重新申请挑战。在原版本仍有效、许可和吊销检查均通过时，签发端返回同一份已签结果，签发历史只增加一次。[恢复测试](../pki/authority/renewal_test.go)

## 部署配置与预览

成员记录保存节点自己的入口；导出时与集群默认入口合并，归档时保存当时的有效配置。工作台和 `serve` 共用 `deploycfg` 的路由与监听校验。导出器从已验证的授权链生成授权 PEM，再按签发者配置生成 CRL 订阅及所需的链外公共证书。[工作台操作](admin.md) · [节点配置](serve-config.md)

浏览器通过同源回环 API 操作工作台。Vue 视图位于 `internal/admin/web/src/views`，表单和部署预览位于 `internal/admin/web/src/components`。文件树读取首次签发返回的 ZIP，预览文本时加载只读 Monaco 编辑器，导出直接交付同一 Blob。哈希路由记录选中的证书、详情标签和操作。创建、续签和导入复用同一组弹窗表单。离开预览后释放首次收到的 ZIP，重访预览时按成员重新读取可导出的部署包。浏览器历史只保存导航位置。[部署预览](../internal/admin/web/src/components/BundlePreview.vue)
