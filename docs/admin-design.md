# 节点管理与签发服务设计

| 组件 | 职责 |
| --- | --- |
| `cmd/nebula/main.go`、`cmd/internal/<子命令>` | 分派命令、解析参数、处理进程信号。 |
| `service` | 加载 YAML 和凭据，创建节点及网络接口，维护入口邻接、凭据续约和 CRL 订阅。启动与 `-check` 共用配置校验。 |
| `service/localapi` | 通过同 UID 的 Unix 连接管理节点。`nebula status` 使用此客户端，返回与嵌入实例相同的状态结构。套接字监听及 UID 校验在 `service/internal/localsocket`。 |
| `internal/deploycfg` | 工作台与节点共用的部署模型、路由和转发校验。节点侧 `service` 负责解析和获取 CRL 来源。 |
| `internal/admin` | 装配回环面板及独立的节点签发监听，管理 HTTP 进程生命周期。 |
| `pki/authority` | 管理共享同一个普通根的多集群签发工作目录，调用 `pki` 签发和验签，用 `deploycfg.Deployment` 生成部署配置。 |
| `internal/admin/web` | Vue 面板及浏览器验收。Go 二进制内嵌构建产物。 |

## 节点状态与重载

嵌入应用和 Unix HTTP 接口调用同一组 `service.Service` 管理方法。管理循环串行应用本地重载、换证和远程 CRL 更新。HTTP 请求在后台执行，每个节点同时最多执行一次续约，每个 CRL 来源最多有一次在途拉取。续约结果只应用于发起请求时的凭据组合。相同的已验签 CRL 复查有效期和最低编号，更新的名单另做验签和连续性检查。[管理 API](serve.md#unix-http-api)

## 签发工作目录

`pki/authority` 将 CA、签发密钥、公共成员凭据和地址分配保存在工作目录的 bbolt 数据库 `workspace.db` 中。现场生成的节点私钥随首次部署包交付。运行节点从部署目录加载凭据，并在自己的状态目录缓存已验签的 CRL。[工作目录](../pki/authority/store.go) · [部署打包](../pki/authority/deployment.go)

每个本地 CA 的 `signers` 记录保存一段 PKCS#8 PEM，PEM 类型区分明文和密文。面板实例仅在内存中复用已解锁的签名器。操作需要锁定的 CA 时，事务回滚，HTTP 423 的 JSON 字段 `Issuer` 标识需解锁的 CA。`POST /api/issuers/{id}/unlock` 接收 `Password` 并核对密钥与 CA 公钥。成功后客户端重试原请求，撤权继续校验原预览令牌。外部 CA 由签发记录中缺少私钥标识。[密钥处理](../pki/authority/signing_key.go) · [工作台操作](admin.md#ca-私钥口令)

Admin 写出的 `ENCRYPTED PRIVATE KEY` 使用 PBES2 和 AES-256-CBC，密钥由 PBKDF2-HMAC-SHA256 配合 16 字节随机盐派生，迭代 600,000 次。导入相同格式时也支持 HMAC-SHA1。[OpenSSL 转换命令](admin.md#ca-私钥口令)

`inventory.go` 为证书树提供成员与签发者摘要。成员历史详情和单个 CA 的吊销序列号按需读取；同一事务内复用解析后的证书和撤权索引。普通根直属下级是集群 CA，站点沿父链定位所属集群。集群 ID 用于管理和索引，握手与授权续约按集群 CA 的证书指纹区分。[工作目录查询](../pki/authority/inventory.go)

## 多集群数据归属

| 记录 | 归属 |
| --- | --- |
| 根身份、CSR、身份历史及续约许可 | PeerID |
| 集群 CA、默认入口及补充吊销检查 | 集群 CA 记录 |
| 当前授权、授权历史、续约许可及部署 | PeerID 与集群 |
| 地址占用和保留期 | 集群与 IP |
| 已归档和待撤权状态 | 根身份、集群成员或对应 CA |

管理 API 对授权、授权历史和部署用 `?cluster=<ID>` 明确选定集群。集群默认值通过 `PUT /api/cluster/{cluster}/defaults` 保存。撤权请求的授权目标也包含集群 ID。签发、续签和导出都在事务内核对该授权的签发链。导出的 ZIP 使用所选集群的 CA 和部署默认值。[存储与事务](../pki/authority/member.go) · [管理接口](../pki/authority/http.go)

## 签发与撤权事务

身份和授权各自保存当前证书和完整 DER 历史。直属签发者与序列号标识一个版本。重新核验过期身份时，工作台按到期时刻验证原身份，按当前时间验证签发者、吊销清单和新身份。重新入群时发出新授权并重新检查主地址占用。[签发与历史](../pki/authority/member.go)

退出集群会撤回该成员仍有效的登记授权，包括旧签发者签出的版本。退役身份会同时撤回工作目录中仍有效的身份和各集群的活动授权。停用 CA 由上级撤回所选 CA，归档其分支。修改授权时比较各有效版本的签发者、名称、地址、路由和 VIP，计算需要撤销的版本及应从部署配置中清理的宣告和监听。[操作入口](admin.md#删除与吊销)

确认撤权时在写事务中重新计算预览。范围、版本或替换所依据的部署设置变化时返回 HTTP 409 和新预览。对每个本地签发者批量更新一份完整 CRL，将名单、归档或替换及回执一起提交。用相同令牌重试可以读取已记录的结果。[决策事务](../pki/authority/lifecycle.go)

需要外部签发者时，事务登记所缺序列号、已签名单编号和待切换的授权，锁定受影响的凭据。新授权的地址从签发时开始预留，当前授权保留到所有必需名单齐备。只撤换授权时，等待期间仍可续签独立的节点身份。完成撤权后，工作目录保留最后的部署配置，按该集群中登记过的证书最晚到期时间保留退役地址。历史的吊销时间来自当前 CRL，回执保留执行时采用的编号。[外部交接测试](../pki/authority/lifecycle_test.go)

## 节点签发接口

`authority.Open(dir)` 独占工作目录。宿主把 `Workspace.CertificateHandler()` 挂载到节点可达的 HTTPS 入口，使用 `Unlock(id, password)` 为加密 CA 解锁。受信管理入口可挂载 `ManagementHandler()`，由宿主控制签发、撤权和解锁权限。两个处理器共享数据库和已解锁的签名器。宿主先停止 HTTP 服务并等待在途请求退出，再调用 `Close()`。[嵌入示例](../examples/authority/main.go)

第一次调用 `CertificateHandler()` 即启动名单维护，`Close()` 取消并等待任务退出。工作目录在事务外下载外部完整 CRL，提交前核对来源与签发者并校验名单连续性，在同一事务中完成相关待撤权决定。签发端和运行节点共用 HTTP 客户端的超时、响应限长和重定向策略。[名单维护](../pki/authority/crl.go) · [HTTP 客户端](../internal/pkihttp/client.go)

| 节点请求 | 内容 |
| --- | --- |
| `POST /v1/challenge` | 返回 JSON 字符串。随机挑战有效两分钟，只使用一次，服务重启后重新申请。 |
| `POST /v1/renew/identity` | JSON 的 `node` 和 `csr` 分别为 base64 编码的节点叶 DER 和签名 PKCS#10 DER。返回新的或仍适用的节点 PEM。 |
| `POST /v1/renew/grant` | 同一请求结构，目标为当前授权叶。返回授权叶及其到集群 CA 的有序 PEM 链。 |
| `GET /v1/crls/{fingerprint}` | 按 CA 证书 DER 的小写十六进制 SHA-256 返回本目录持钥 CA 的签名完整 CRL（DER）。未知或外部 CA 返回 404。 |

CSR 的 Nebula 扩展签名覆盖角色、挑战、签发域、实际身份证书和目标叶。身份请求的签发域是普通根，授权请求的签发域是集群 CA，证书引用均使用完整 DER 的 SHA-256。服务端核验持钥证明，按工作目录中的权限和有效签发链签发。身份按 PeerID 查找，授权先用签名内的集群 CA 指纹定位集群，再选取该 PeerID 在集群内的成员记录。在写事务中复查撤权、归档、批准截止时间和当前版本。CA 锁定返回 503，资格或证明无效返回 403。代理终止 TLS 时可见请求及响应中的证书，应作为受信基础设施运行；签发端独立校验请求签名。身份续约只携带根域和节点身份。[协议编码](../internal/pkihttp/request.go) · [签发处理](../pki/authority/renewal.go) · [PKCS#10](https://www.rfc-editor.org/rfc/rfc2986#section-4) · [一次性挑战的参考设计](https://www.rfc-editor.org/rfc/rfc8555#section-6.5)

如果签发事务已提交而响应丢失，节点可持上一个自动续约版本重新申请挑战。在原版本仍有效、许可和吊销检查均通过时，签发端返回同一份已签结果，签发历史只增加一次。[恢复测试](../pki/authority/renewal_test.go)

## 部署配置与预览

工作目录在同一事务中解析授权链、部署默认值和签发者地址。首次签发在提交前校验部署并生成 ZIP。导出时合并本节点入口与集群默认值，归档时保存当时的有效入口。工作台与运行节点共用 `deploycfg` 的路由和监听校验。导出器从已验证的授权链和在线设置生成 PEM 与 CRL 订阅配置。[工作台操作](admin.md) · [节点配置](serve-config.md#证书服务)

浏览器文件树读取首次签发返回的 ZIP，预览文本时加载只读 Monaco 编辑器，导出交付同一 Blob。哈希路由保存证书位置、详情标签和操作。离开预览后释放首次收到的 ZIP，重访时读取该成员当前可导出的部署包。[部署预览](../internal/admin/web/src/components/BundlePreview.vue)
