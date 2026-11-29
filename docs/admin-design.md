# 节点管理和签发工作台

| 组件 | 职责 |
| --- | --- |
| `cmd/nebula/main.go`、`cmd/internal/<子命令>` | 分派命令、解析参数、处理进程信号。 |
| `service` | 加载 YAML 和凭据，创建节点及网络接口，维护入口邻接和 CRL 订阅。启动与 `-check` 共用配置校验。 |
| `service/localapi` | 通过同 UID 的 Unix 连接管理节点。`nebula status` 使用此客户端，返回与嵌入实例相同的状态结构。套接字监听及 UID 校验在 `service/internal/localsocket`。 |
| `internal/deploycfg` | 部署字段、静态端点、接口和转发校验及 CRL 来源。工作台导出和节点加载共用。 |
| `internal/admin` | 管理一个集群的签发工作目录，调用 `pki` 签发和验签，用 `deploycfg.Deployment` 生成部署配置。 |
| `internal/admin/web` | Vue 面板及浏览器验收。Go 二进制内嵌构建产物。 |

## 节点状态与重载

`GET /status` 在节点锁内统计已登记的邻居和路径，向订阅循环读取 CRL 状态和手动吊销数量。转发状态取自已绑定的监听套接字。逐路径诊断由 `GET /paths` 提供。SIGHUP、HTTP 重载和远程 CRL 安装在同一循环中串行处理，同一来源的并发拉取请求合并。Unix HTTP 处理器委托给同一实例的管理方法，嵌入应用可直接调用。[管理 API](serve.md#unix-http-api)

## 签发工作目录

`nebula admin` 在签发工作目录的 `workspace.db` 中用 bbolt 事务保存 CA、签发密钥、成员和地址分配记录。运行节点按部署配置读取凭据，在自己的状态目录按签发者缓存验签后的 CRL（DER 文件）。`issuer.go` 在事务内解析和维护签发者，`member.go` 核对凭据，`lifecycle.go` 处理授权变更和撤权交接，`deployment.go` 将凭据及部署设置打成 ZIP。工作目录持久化公共成员凭据。现场生成的节点私钥随首次 ZIP 返回给申请方。[证书生命周期](admin-pki-review.md) · [部署打包](../internal/admin/deployment.go)

每个本地 CA 的 `signers` 记录保存一段 PKCS#8 PEM，PEM 类型区分明文和密文。面板实例仅在内存中复用已解锁的签名器。操作需要锁定的 CA 时，事务回滚，HTTP 423 的 JSON 字段 `Issuer` 标识需解锁的 CA。`POST /api/issuers/{id}/unlock` 接收 `Password` 并核对密钥与 CA 公钥。成功后客户端重试原请求，撤权继续校验原预览令牌。外部 CA 由签发记录中缺少私钥标识。[密钥处理](../internal/admin/signing_key.go) · [工作台操作](admin.md#ca-私钥口令)

`inventory.go` 为证书树提供成员与签发者摘要。成员历史详情和单个 CA 的吊销序列号按需读取；同一事务内复用解析后的证书和撤权索引。[工作目录查询](../internal/admin/inventory.go)

## 部署配置与预览

成员记录保存节点自己的入口；导出时与集群默认入口合并，归档时保存当时的有效配置。工作台和 `serve` 共用 `deploycfg` 的路由与监听校验。导出器从已验证的授权链生成授权 PEM，再按签发者配置生成 CRL 订阅及所需的链外公共证书。[工作台操作](admin.md) · [节点配置](serve-config.md)

浏览器通过同源回环 API 操作工作台。Vue 视图位于 `internal/admin/web/src/views`，表单和部署预览位于 `internal/admin/web/src/components`。文件树读取首次签发返回的 ZIP，预览文本时加载只读 Monaco 编辑器，导出直接交付同一 Blob。哈希路由记录选中的证书、详情标签和操作。创建、续签和导入复用同一组弹窗表单。离开预览后释放首次收到的 ZIP，重访预览时按成员重新读取可导出的部署包。浏览器历史只保存导航位置。[部署预览](../internal/admin/web/src/components/BundlePreview.vue)
