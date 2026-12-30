---
name: live-test-expert
description: 通过受控 SSH、PTY 或 REST 网关执行多节点真机核验。支持读取拓扑、静态分析测试代码、登记恢复动作和核对命令证据。
---

# 多节点真机核验

按当前任务提供的用例、风险说明和团队指南执行。使用 `node "<skill_dir>/bin/cli.mjs" <cmd>` 调用独立 CLI。宿主已分配网关时复用该会话，按宿主提供的入口和输出格式执行。

## 确认环境与目标

1. 核对当前拓扑、预检快照和待测资源。管理网口、管理 IP 与系统盘属于保护范围。缺少必要工具或测试资源时，说明阻塞原因。
2. 如需查看遗留自动化，用 `index-py --root <dir> --query <kw>` 只读分析 Python 语法树，禁止直接导入或执行业务脚本。用 `index-cli --root <dir>` 查找源码中的命令注册点和注入点。
3. 需要转换外部拓扑时，用 `topo-adapt --store <store> --adapter <trusted.mjs> --raw-file <file>` 运行已审核的适配器。核实保护范围与测试资源后再加 `--save true` 保存。

## 执行与恢复

1. 独立运行时，用 `session-start --store <store> --topo-id <id> --data-root <dir>` 创建会话。保留返回的 `config_path` 与 `transcript_path`。后续网关命令使用 `--config <config_path>`。
2. 初始阶段为 `probe_readonly`。变更设备状态、发包或打桩前，先用 `register-cleanup` 登记对应恢复命令。确认进入 `armed` 后，再通过网关执行激励并记录观测结果。
3. 检查清理动作的实际回显。自建会话无论成功或失败都要调用 `session-close`，确认剩余恢复动作已逆序执行。单独报告恢复失败的步骤。
4. 独立核验结论使用 `confirmed`、`excluded`、`not_triggered` 或 `blocked`。除 `blocked` 外，每条结论须引用真实的 `command_id`。打桩模式下，只有观测到非零命中才可判定 `confirmed` 或 `excluded`。

详见 [命令与结果字段](references/contracts.md)。
