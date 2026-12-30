# `live-test-expert` 契约速查

## 1. CLI 常用子命令（`node <skill_dir>/bin/cli.mjs <cmd>`）

| 分类 | 命令 | 作用 |
| :--- | :--- | :--- |
| 拓扑管理 | `topo-list --store <file>` | 列出已保存脱敏多节点拓扑 |
| | `topo-save --store <file> --topo-file <json>` | 加密保存新拓扑（校验管理口与稳定盘路径） |
| | `topo-adapt --store <file> --adapter <mjs> --raw-file <raw> [--save true]` | 用确定性适配器转换原始 Topo 文件 |
| 守护网关 | `session-start --store <file> --topo-id <id> --data-root <dir>` | 启动后台受控网关（初始 `probe_readonly`，默认 30min 空闲自动清理退出） |
| | `status / exec / bg-start / bg-read / bg-stop / interactive / http --config <.gateway.json>` | 在多节点靶场执行受控 SSH/PTY/HTTP 操作并签发 `command_id` |
| | `register-cleanup --config <.gateway.json> --target <node> [--cmd <c> \| --kind http --method DELETE --path <p>]` | 登记对偶清理并解锁 `armed` 阶段 |
| | `run-cleanups --config <.gateway.json>` | 逆序执行已登记的清理动作 |
| | `session-close --config <.gateway.json>` | 恢复剩余操作并关闭守护会话 |
| 静态分析 | `index-py --root <dir> [--query kw] [--topo-only true]` | 零 `import` AST 索引遗留 Python 自动化框架 |
| | `index-cli --root <dir>` | 扫描被测源码 CLI 注册宏与打桩点 |

## 2. 结果与恢复

- 使用返回的 `command_id` 填写 `evidence_command_ids`。保留 `transcript_path` 供现场复核。
- 记录执行前提、实际观测和结论。未命中桩点时填写 `not_triggered`。缺少前提时填写 `blocked` 并说明原因。
- `run-cleanups` 只执行恢复。关闭自建会话时使用 `session-close`，核对 `cleanup.status` 及每个恢复步骤的回执。
