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

`nebula admin` 在签发工作目录的 `workspace.db` 中用 bbolt 事务保存 CA、签发密钥、成员和地址分配记录。运行节点按部署配置读取凭据，在自己的状态目录按签发者缓存验签后的 CRL（DER 文件）。`issuer.go` 在事务内解析和维护签发者，`member.go` 核对凭据，`lifecycle.go` 处理授权变更和撤权交接，`deployment.go` 将凭据及部署设置打成 ZIP。首次签发、地址预留和 ZIP 编码在同一事务完成。工作台持久化公共成员凭据，首次生成的节点私钥通过部署包交付。[证书生命周期](admin-pki-review.md) · [部署打包](../internal/admin/deployment.go)

`inventory.go` 为证书树提供成员与签发者摘要。成员历史详情和单个 CA 的吊销序列号按需读取；同一事务内复用解析后的证书和撤权索引。[工作目录查询](../internal/admin/inventory.go)

## 部署配置与预览

集群 CA 保存共用物理入口，每个成员保存自己的入口。导出 YAML 和归档时均按节点入口、集群默认入口的顺序合并；同一协议、IP 和端口只保留一项。节点表单保留本地显式入口，归档记录保存退出时的有效列表。端口映射作为 `deploycfg.Deployment` 的一部分保存、校验和导出，`serve` 按同一套地址和冲突规则展开监听。每个 CA 保存一份 CRL 下载地址及访问网络，导出时取成员自己的签发链和显式选择的补充来源。[工作台操作](admin.md) · [节点配置](serve-config.md)

浏览器通过同源回环 API 操作工作台。Vue 视图位于 `internal/admin/web/src/views`，表单和部署预览位于 `internal/admin/web/src/components`。文件树读取首次签发返回的 ZIP，预览文本时加载只读 Monaco 编辑器，导出直接交付同一 Blob。关闭预览时释放该部署包。[部署预览](../internal/admin/web/src/components/BundlePreview.vue)
