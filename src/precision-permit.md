# 迁移包的执行许可

学习方发布 `pangea.precise/4` 后，摘要只标识迁移内容。即使 CLI 传了 `--approve`，普通网关仍拒绝这类包。信任边界在拥有设备连接的宿主进程。`startGatewaySession` 和 `VerificationHarness` 都支持以下两种互斥配置，CLI、Worker、计划文件和工具回显均无权设置。

## 专用真机会话

宿主注入 `authorizePrecision(event)`，可返回 Promise。每次新建会话只能申请一次。Worker 只可读取状态和提交整个 `/precision/run` 请求。网关在宿主重新解析收到的包、输入和目标，在内部执行，拒绝外部直接调用 SSH、HTTP、注册清理、换用旧版操作等接口。旧会话为历史工程保留原行为，不能把它的令牌或另一条通用命令通道同时交给受限 Worker。

1. `phase: 'admit'` 提供 `subject, environment, plan, topo, request`。宿主应从独立审批记录匹配操作、环境、目标、参数和资源范围，并确认实际连接身份。`subject` 包含会话 `session`、随机 `nonce`、操作摘要 `operation`、实际拓扑路由摘要 `route`、节点 `targets`、学习输入的 `topo` 与 `request` 摘要、`change`、`instanceBound`。`binding` 是这些字段的联合摘要。宿主必须校验业务审批，再回传本次 `binding`。照抄请求并无条件允许会使管控失效。
2. 未获授权返回 `false`。许可必须包含 `binding` 和 `expiresAt`，有效期采用 Unix 毫秒时间戳，最长 24 小时。纯查询还需 `mode: 'query', readOnly: true`，要求宿主用真实只读凭据或等效权限限制。查询标签来自源工程，不能证明工具没有副作用。
3. 变更要求可信宿主事先配置 `exclusiveTargets`，覆盖绑定节点，并在许可中提供 `exclusive: true, leaseId`。`mode: 'isolated'` 要求实际专用隔离资源。`mode: 'guarded'` 要求独占所操作的资源且每次变更都能观测到本任务的独有实例。两种模式均需可核实的变更前后状态和配对恢复。`offline: true`、缺少状态检查的变更和任意任务动作均不能接入真机会话。
4. 每次业务指令下发前，宿主收到 `phase: 'query' | 'change' | 'observe' | 'cleanup'`，附 `subject, mode, expiresAt, leaseId, target, command`。只有明确返回 `true` 才继续。宿主必须复核有效租约、实际目标、渲染后的完整指令和允许的作用范围，无法确认时拒绝。固定宿主预检沿用原有独立通道，不能由 Worker 指定。
5. 恢复需要独立保存的 `recoveryKey` 和原环境。宿主通过原有 `VerificationHarness` 接管接口读取已签名的 v3 日志。`phase: 'resume'` 附 `subject, previous, environment`，须从原审批与外部租约重新确认授权，返回相同 `binding, mode, leaseId` 和新有效期。每条观测与恢复命令仍会复核。禁止换租约接管，过期不自动续期。

`recoveryPoll` 默认设为 `{ attempts: 3, intervalMs: 200 }`，范围为 1 到 6 次，每次间隔 0 到 2000 毫秒。只有完整观测仍显示上一步状态才会重查。每次重查包含全部保护资源。已观察到冲突、无法排除在途变更或恢复可能重复时，保留日志与锁，不重发变更。即使业务命令返回成功，也不能据此认定未生效。离线系统无法提供真实租约，部署方需要在可信宿主上接入审批与资源管理服务。

专用任务只能使用宿主固定的安全预检。自定义预检、进程或注入检查不能与专用迁移会话混用。

## 仅用于隔离测试的 SSH 回环

宿主启动自己拥有的临时 SSH 替身，再传入 `precisionReplay: { digest: operationDigest(plan), targets: [...ids] }`。目标集合必须与会话节点完全一致，只接受 `127.0.0.1` 或 `::1` 的 1024 到 65535 端口，禁止 HTTP 和跳板。宿主必须确认端口对应本次隔离替身，不能指向真实 SSH 服务、端口转发或代理。回环地址本身不能证明隔离。

宿主向配套客户端声明 `loopback-hosted`。客户端提交整个 `/precision/run` 请求，宿主核对摘要和目标，在内部完成执行与清理。回环令牌也不能直接发送命令或注册恢复动作。旧版回环握手不兼容，需同时升级 CLI 与宿主。有状态操作依旧需要 `exclusiveTargets`。原工程没有可靠观测的操作仅在无独占目标的隔离替身上复演，可保留原清理流程，也可无清理。纯内存对照可用 `runOperation` 配合 `transport.simulated === true`，此接口不签发网关权限。
