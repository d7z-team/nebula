# 仓库约定

Waysplice 是嵌入 Go 应用的三层网络库。节点负责认证、发现、选路与数据传输。宿主应用提供拓扑和信任策略，通过库的 API 与钩子应用变更。[接入指南](docs/integration.md)

## 开发约定

- 节点行为和 IP 收发在根包 `waysplice`。与宿主服务共用监听端口时，`portshare` 负责分流，`meshwire` 定义共享套接字接口。gVisor、Linux TUN 和端口映射分别在 `waysplicegvisor`、`waysplicetun` 和 `portmap`。
- TLS 使用节点证书认证身份，握手后另行验证集群授权。修改握手或授权交换时核对协议说明。[协议说明](docs/mesh.md)
- `yamux/` 是独立 Go 模块，根模块通过 `go.mod` 使用其发布版本。修改流复用器时同步核对根模块使用的版本。
- `service` 管理节点部署与生命周期，`service/localapi` 提供本机管理接口的客户端和类型。`pki/authority` 管理签发工作目录和证书服务，`internal/admin` 承载本机面板。命令参数和进程信号在 `cmd/` 处理。[维护入口](docs/testing.md#本机管理与面板)
- Go 注释（含 Go doc）和 `README.md` 使用英文，其余项目文档使用中文。
- 公开 API 的用法变更时，同步更新对应指南和 `examples/` 下的示例，并运行受影响的示例。[示例入口](README.md#examples)

## 验证

- 从仓库根目录运行 `make fmt`、`make lint` 和 `make check`。涉及并发、节点生命周期或网络收发路径时，加跑 `make race`。
- `make chaos` 运行固定故障场景、共享端口扩展场景和十个故障种子。
- 改动 NAT 穿透、中继或共享端口时，从 `e2e/` 选择对应场景。原生 TUN 验收和故障种子重放见[测试指南](docs/testing.md)，gVisor 网关的补丁验证见 [CI 的 gateway 作业](.github/workflows/test.yml)。

## 约束

### 代码注释
- **禁止无意义注释**：严禁注释显而易见的逻辑（如 `// 定义状态`、`// 渲染列表`）。
- **代码自解释**：用语义化命名和组件拆分代替注释；仅在复杂业务规则、正则或 Hack 处简述 **Why**。

### 页面布局与文案

- **布局承载说明**：通过视觉层级、图标、占位符和空状态引导交互，杜绝大段界面说明文字。
- **极简微文案**：仅在关键风险操作（如删除）或易歧义表单旁保留简短提示（如 Tooltip）。

### 文档约束
- **非必要不建文档**：严禁主动生成总结、变更记录或教程类 `.md` 文件（如 `SUMMARY.md`），除非明确要求。
- **极简对齐代码**：编写必要文档（如 `README`）时仅列核心指令、架构与踩坑点，禁止大段废话。
