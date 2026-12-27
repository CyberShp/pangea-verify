# pangea-verify

Clean-room multi-node live verification harness and self-evolving test knowledge engine for PANGEA.

## 精准学习与独立执行

学习端使用本机 OpenCode CLI 和已配置的模型。可设置 `PANGEA_PRECISION_OPENCODE` 和 `PANGEA_PRECISION_MODEL`，命令行也可用 `--model provider/model`。学习前确认所选模型允许处理工程源码。OpenCode 会把工具读取的文件和对照反馈交给模型，本机保留会话。学习阶段保留完整 Topo 和选中资料，不做脱敏。对照、回显和学习记录仅供专家本机使用，内网工程应连接获准处理原始资料的内网模型。

指定工程、用例子目录和 Topo JSON，每次学习一种部署形态。OpenCode 自行搜索按原始字节暂存的各类文件（包括配置、模板、无扩展名文件及二进制资源），跳过版本管理元数据、符号链接及非常规文件，追踪工厂、注册表、上下文、实际发送点和解析函数，选择入口和替换位置，生成独立声明式步骤、隔离计算或动态流程，并根据对照差异修正。学习者最多 16 轮，独立外部复核最多 6 轮。没有静态分析回退。可用 `--entry 模块.函数`、`--boundary 模块.类.方法` 提供提示，用 `--journal 绝对路径` 保存轮次、工具、候选和差异。

受控回放需要 Python 3.10+ 和可独立导入的 Python 工程（标准库运行环境）。支持可导入的函数、类方法、包入口和显式注入的发送回调，可对照包括嵌套值的结果字典。可替换函数、实例方法或静态方法，提取参数中嵌套的目标和最终命令，支持文本、字节及约定的元组和字典回显。动态流程支持受限的分支和循环。交互式命令和必须在写入回显后才能构造的恢复动作仍需要适配。对照通过只说明所测样本一致，仍需审查实际截获点以及未覆盖的路径。

**受信任的隔离实验环境**可用以下命令试运行仓库自带的虚构工程。第二种拓扑把 central.json 换为 distributed.json 并另选输出目录。

```sh
node bin/cli.mjs learn-precision --project tests/fixtures/precision/automation --scripts features/xnet --topo tests/fixtures/precision/central.json --trusted-comparison --out ./example-central
```

- 默认由 OpenCode 阅读本机私有快照，只生成阅读稿和本地候选资料。指定 `--trusted-comparison` 才自动合成样本并在独立子进程实际加载原工程，替换指定发送函数后采集对照。每组输入使用新的进程。只在经过审查、没有设备访问权限的隔离环境运行可信工程。Python 审计钩子只辅助拦截意外外联和写入，不能隔离恶意代码。
- 也可传 `--validation reference.json` 复用专家机采集的原工程对照。用 `tools/precision_capture.py` 加 `--project`、`--entry`、`--boundary`、`--vectors` 可独立采集。样本格式见测试目录，需包含每次发送和清理的回显。不能用新实现的输出填充对照。业务条件与解析异常分别比较，并对照实际请求、顺序和输出字段。
- v2 的可执行附件要求本机受控回放。仅导入历史对照可生成阅读稿，不能代替新的差分测试。开发期间会改变拓扑顺序、角色、设备名和回显字段，并中断每笔写入。候选锁定后，第二个 OpenCode 会话只读原始资料，独立选择入口、发送点和动态路径，提供额外的输入和原始回显。该会话与作者可能使用同一模型。复核失败不向作者回传考题。
- v2 在运行前解析动态索引、字典键和唯一字段选择，同一条记录的字段共用选择结果。每次写入由网关验证并先登记对应恢复动作，再执行命令，退出时倒序恢复。目标重复、选择不唯一、证据不足或复核有分歧会拒绝执行或发布相关操作。旧版操作保留本机兼容性，不能以旧报告发布新版操作。
- `validation/` 保留依赖指纹、调用位置、对照报告和本地输入。CLI 产物仍属于本地草稿，不可直接复制到共享目录。由团队知识库在提交前检查待审副本，隐藏识别到的账号、密码和 IP。敏感内容涉及审核范围或可执行附件时拒发，需参数化后重新验证。其中 `SKILL.md` 和 `references/commands.md` 用于审查。只有对照通过才生成 `operation.json`。合成回显能检查迁移，无法替代真实设备证据。不会晋升为 verified 能力卡。

消费端用已批准的操作摘要、当前 Topo、业务请求和一份处于只读初始状态的独占网关会话。主机负责预检、权限、资源独占及结束审计。写入前会登记恢复，收尾走同一网关。摘要应来自已审阅的可信版本。导出副本不会自动查询停用状态。

```sh
node bin/cli.mjs run-precision --operation operation.json --topo site.json --request request.json --config gateway.json --approve "$APPROVED_DIGEST"
```

`node --test tests/precision.test.mjs` 覆盖两种部署、改坏后的差分拒绝、受限消费进程、回环 SSH 真实网关、错业务和恢复失败。运行端无需 Python 或原工程。

## Architecture

- **Multi-Node Topology & Credential Vault** (`src/topology.js`, `src/credentials.js`): Arbitrary node graphs (`host`, `controller`, `switch`, `bmc`, `jump`), `jump_via` SSH bastion tunneling, encrypted secrets (`DPAPI` on Windows, `AES-256-GCM` on Linux/macOS), deterministic `topo-adapter` scripts, and strict separation between `protected` management plane and `test_resources` target whitelist.
- **Phase-Gated Safety Harness** (`src/harness.js`, `src/safety-policy.js`, `src/transport-ssh.js`, `src/transport-http.js`): Enforces `preflight -> probe_readonly -> armed -> teardown_audit`. Mutating operations on whitelisted test resources are physically locked until `register-cleanup` is registered. Signs every SSH (`exec`, `bg`, `interactive` PTY) and controlled HTTPS REST action into an immutable `transcript.jsonl` ledger.
- **Four-Gate Knowledge Pack Engine** (`src/knowledge.js`): Organizes reusable atomic `CapabilityCard`s behind a compact `catalog.json` index, enforcing de-binding literal checks, mandatory cleanup pairing, live transcript promotion proof, and read-only batch execution with mismatch feedback logging.
- **Read-Only Code & Legacy Python Distiller** (`src/code-index.js`, `tools/py_ast_index.py`): Zero-dependency Python `ast` indexer (never imports or executes target code) plus source CLI/inject-point scanner for white-box command lookup.
- **Dual-Mode Agent Drivers**:
  - **Mode A (Interactive Trainer)**: Standard stdio MCP server (`src/mcp-server.js`, `pangea-verify mcp`) + trainer SOP (`skills/trainer/SKILL.md`) for chat-based topology onboarding, command distillation, live trial, and verified card promotion.
  - **Mode B (Autonomous Batch Runner)**: ACP worker adapter (`src/runner-acp.js`) consuming read-only verified knowledge & code maps with single-worker repair continuation and Gate-4 feedback logging.

## Quick Verification

```bash
npm install
npm test
```

## CLI Usage

```bash
# Start stdio MCP server for interactive training (DSH / OpenCode / CodeAgent)
node bin/cli.mjs mcp --store ~/.pangea-verify/topologies.json --pack /path/to/knowledge-pack --data-root /path/to/runtime-data

# Read-only AST index of legacy Python automation
node bin/cli.mjs index-py --root /path/to/legacy-auto --topo-only true

# Scan target source CLI macros & inject points into Knowledge Pack code-maps
node bin/cli.mjs index-cli --root /path/to/target-src --pack /path/to/knowledge-pack --name storage-core
```
### 恢复回显的发布条件

对于有写入的操作，学习器在每条恢复命令上分别调整回显并回放原脚本。仅支持忽略正文、严格文本相等、去除首尾空白后的文本相等。宿主按有限对照估计规则，无法证明所有输入等价。出现控制流程差异、无法表示的判定或独立复核缺口，禁止发布可执行操作。网关保存传输原始结果，另行检查恢复回显，失败后继续剩余恢复。旧操作缺少回显规则时，仅保留原有独立运行语义，不应用于新任务。配套插件的写操作发布和导出均要求恢复回显证据。
回显比较的预期值可以是常量，也可以由已绑定的输入及写入前已获得的回显计算。预期表达式使用同一组纯表达式操作，禁止引用将来的变量。执行时在登记恢复之前计算并校验结果，网关只接收有界字符串。未知格式、输入变化造成的匹配差异和无法预先确定的恢复条件会中止学习或阻止执行。

## Hybrid precision migration

A trusted project, a relative scenario directory and a scrubbed topology are the learning inputs. OpenCode locates the entry and transport. It can submit ordinary bounded steps, steps with explicit isolated Python calculations, or a Python decision function plus a host-owned action table. Expert-side capture can run trusted Python from the supplied project. Review and isolate that project before consenting. Use a model provider approved to receive the selected material.

The version 3 operation embeds the module and pins the runtime ABI. The worker runs on macOS arm64 with the pinned Homebrew CPython 3.14.6 installation and the macOS sandbox launcher. Other operating systems and missing runtimes fail closed. No dependencies are installed at execution time. Only the host holds the gateway session. The host resolves targets, permits transitions and single-word parameters, enforces action budgets, registers paired recovery before each write and verifies acknowledgements. Host cleanup survives a worker exit. Host or machine failure and ambiguous device outcomes require separate recovery procedures.

Compare against the original in a local validation directory, repeat isolated execution, review from an independent session and lock the artifact before hidden tests. Failed candidates are local diagnostics. Readers receive an executable attachment only after the checks and maintainer review. Review the full source, action effects, limits and any recovery policy before granting a digest. Matching samples do not prove equivalence outside their coverage. The digest requires a trusted publication channel.


### 由原工程决定操作性质

精准学习时可用 `--topic` 说明业务目标。桌面端沿用专题字段。OpenCode 必须明确给每个动作标记 query（查询）、task（一次性业务）或 change（临时变更）。固定步骤仅能声明查询。变更和动态流程使用隔离 Python 的 act 接口。工具和参数模板由 Agent 从原工程提取。宿主检查完整性、设备范围、单参数边界、资源身份、预算及恢复，不根据动作词推断用途。旧包保留原版本校验，缺失完整回执协议的网关不得执行新语义包。

* 在可信原工程副本上拦截末端传输。复杂项目可声明专家本地适配器，使用原方法和明确的依赖替身。保留调用位置、被省略的初始化和修饰器、回显与实际结果。替身可能影响并发、重试或外部依赖的行为，应检查本地报告。
* 同一目标与资源必须有可核对的基线。创建时证明不存在，覆盖时核对旧值。新建对象的子变更可复用同一个已登记的撤销。宿主先登记、再发命令，在会话中逆序回收。仅对明确未生效且经原工程对照的非零码撤销本笔登记。原始输出、标准错误和退出状态可以单独交给解析器。
* 逐笔中断测试、原工程差分与独立会话对原始动作的性质复核均在专家本地进行。审查不通过的操作不得导出。提交时检查正文与可执行附件，凭据、IP 和真实环境信息不应随包共享。
* 只有授权的测试环境才能发起变更。基线与变更之间不能保证外部互斥，无法确认所有权、共享引用、必须持久保留的变更或缺少安全回收路径时停止。恢复记录属于存活的宿主会话，不保证整机或宿主异常退出后的恢复。离线差分不证明真机兼容或完整覆盖所有分支。


### 可恢复变更

新学习通路要求变更声明同一目标的资源标识、基线查询、完整生效值、成对撤销，可声明依赖和受保护对象的查询。学习时逐笔比对原始交互，执行故障注入和独立复核。旧包不会因此自动获得新协议的保障。

仅可信宿主可以为 VerificationHarness 配置 exclusiveTargets 和持久保管的 recoveryKey。必须先在外部确保独占，拓扑声明、资源名字和观察差异都不足以证明所有权。共享环境无可靠独占时禁止自动执行这类写入。网关在下发前持久记录，收到不确定结果后重新读回，无法区分迟到写、外部改动、查询失败时保留待处理记录。宿主重启使用相同密钥、数据目录及锁定的目标，先 pendingRecoveries(dataRoot)，再 recoverTask({dataRoot,verifyId,resolved_topology,digest})。禁止在未解决遗留记录时复用目标。没有目标端常驻进程，离线期间不能自动接管。

### 原工程额外观测与结构化参数

新流程允许固定参数向量、参数类型和同目标来源绑定。参数值不是程序、环境变量或另一组选项。路径类型只校验语法和根范围，实际设备、符号链接和真实独占由宿主确认。原业务没有前置查询时，学习会话可跨所选脚本目录发现同项目的其他观测入口。必须用不同资源参数在原工程中独立重放查询、复核固定动作和返回解析，再由独立会话用不同参数复验。原工程无依据、查询失败、身份不符、受保护对象变化或归属冲突时不授权写入或撤销。源片段、测试向量和本地审核记录不能进入成员包。

额外读取单独记录在 observe 通道，业务调用、确认和清理逐笔复核。只有预期完整、成功的可区分状态才可以用作额外基线。可选的 JSON 身份字段和实例字段须精确匹配，只有经过独立审核的易变标量可以排除。真实写入和恢复仍依赖外部可信授权、实际隔离、相同的目标与已审批的操作摘要。无目标常驻代理。

### 精准迁移和现场执行

新版 pangea.precise/4 记录原工程迁移结果。隔离对照通过不授予设备权限。专用会话、逐次许可、回环隔离和恢复约束见 [宿主接入](src/precision-permit.md)。

受信任的本地原工程对照可复用快照中的虚拟环境或通过 PANGEA_PRECISION_WHEELHOUSE 指定本机 wheel 目录。在线解析需显式设置 PANGEA_PRECISION_WHEELS=online 和 PANGEA_PRECISION_UV 的绝对路径。不要把私有工程依赖名发到公开软件源。依赖解析及未满足的声明仅记录在专家侧。静态声明无法覆盖动态安装脚本，导入和实际执行仍需通过隔离检查。

### 离线迁移的证据和限制

采集进程在导入受信任项目之前初始化解释器配置，每个样本使用独立临时目录。OpenCode 自己决定入口、适用范围、依赖、查询或变更及复原方式。独立复核会话可以在封卷前对自己的输入执行原工程检查，封卷后不得根据候选错误改答案。宿主按真实调用的次序比较每次动作、结果、异常和回显。独立复核不能替代设备手册或证明原工程本身正确。

原生返回对象可使用 `lifecycle.use` 的 `property` 获取属性及后续公开数据字段。声明 `lifecycle.release="source"` 可按源程序的条件执行原生释放流程。动态调用通过 `phase="cleanup"` 标明清理阶段，全部写入必须标记 `offline=true`。此类包不允许混入宿主变更登记。失败分支独有的观察和清理必须在实际进程捕获中出现，并由独立挑战再次覆盖。每个新清理动作还会进行回显和退出码扰动。若递交的标签、原工程事件、异常和访问能力不一致，则拦截发布。

`describeRehearsal` 只返回操作摘要、参数和本机计算能力。`rehearseOperation` 从头重建模拟调用，不接收目标传输。用户每次提供上一条模拟回复，直到解析完成、拒绝、清理失败或请求下一步。令牌绑定版本、输入与已走过的步骤，不是访问凭据。一次复演最多 256 次回显，模拟输入整体不超过 768 KiB。回环 SSH 联测中的 `source_phase` 只标记原脚本的清理阶段。真正的进程崩溃恢复仍须通过宿主的持久化记录和独立状态核验。

独立 Python 操作模块仅支持 `darwin-arm64-cpython-3.14.6-isolated/1`，使用固定隔离启动路径。不要用本地 PATH 的解释器替代。声明式操作不需要这个模块。Windows 和其他平台的读者可用已配置的内网服务复演已发布的迁移包，源工程及专家侧取证保持在本地。

### 引文核查与进程记录

复核者可以用 `file` 和 `lines:[首行,末行]` 引用本次独立会话中已经读到的原文。每段最多 16 行，建议不超过 1600 字符。核验工具检查逐行内容和原文件摘要。锁定的复核结论、挑战输入和预期不能借补引文修改。读取过的源码、行号、引文、测试材料及实际回显保留在专家本机。学习前请确认模型获准访问选定资料。

依赖发现优先读取工程声明及已有隔离环境。工程根目录的静态 `PKG-INFO` 可作为后备声明。无法静态确定的依赖不会执行构建脚本。默认离线，依赖无法解析时仍须真实导入原始入口后才能给出通过结论。

标有 `channel: "transcript"` 的迁移包只生成进程记录，内置模拟器根据用户输入的回显复演。原工程对照同时核对参数边界、工作目录、标准输入与输出映射、阶段顺序和结果。即使回环 SSH 也不接收这种包。不得删除限制字段或把模拟结论升为设备执行资格。旧版组件不支持该通道，请配套更新团队服务与成员端。

独立 CLI 在标准输入上读取一份 UTF-8 JSON，请求整体最多 1 MiB。操作来自经审核发布的导出文件，`approve` 填审核时展示的操作摘要。该值用于版本核对，不授予执行权限。`topo`、`request` 由试验人员填写模拟值，先传空数组 `answers`。

```sh
node bin/cli.mjs rehearse-precision < rehearsal.json
```

首次状态 `waiting` 返回当前目标、命令和 `pending.token`。进程记录包另有 `pending.process`。将 `{"token":"上轮令牌","reply":{"stdout":"模拟输出","stderr":"","exit_code":0}}` 追加到 `answers` 后再提交完整请求。每轮都从头复演，输入和回显前缀必须一致。`completed` 表示得到解析结果，`failed` 表示操作失败并附带失败类别。运行端仍要检查 JSON 业务状态。格式或版本不合法时 CLI 返回非零退出码。离线副本无法接收停用通知，请按团队规定复核当前版本。

