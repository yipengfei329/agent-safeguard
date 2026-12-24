# 自动脱敏与严格阻断双模式及规则引擎优化（0.4.0）

日期：2026-12-24。插件 0.4.0，桌面 0.4.0；本机验证环境为 macOS arm64、Node 22+、Claude Code 2.1.355。所有测试样本与基准数据均为本地合成虚构值，未读取或引用任何真实项目密钥、IP、设备标识或 `local/` 私有配置。

## 1. 双模式处置机制（Schema 3）

Schema 3（[config/dual-mode.json](../config/dual-mode.json)）在 `policy` 中引入顶层 `mode: "redact" | "block"`，规则 `action` 支持 `"inherit" | "redact" | "block" | "observe"`（同时完整向下兼容 Schema 1 与 Schema 2 配置）：

| 维度 | 自动脱敏模式（`mode: "redact"`） | 严格阻断模式（`mode: "block"`） |
| --- | --- | --- |
| 已验证工具输出命中（`tool.result`） | 本地精准替换为实例级安全代号并复检通过后返回，Claude **不中断继续执行当前轮次** | 整份结果扣留在本机，**立即暂停当前轮次**，等待下一条安全可信用户消息恢复 |
| 压缩后自动文件回填（`prompt.attachment`） | 按 `Read` 规则本地脱敏并附加提示后回填 | 省略命中的文件附件（`{text: null}`） |
| 代号防回写门禁（`tool.input` 含已分配代号） | 拒绝执行该次写入/命令（保护磁盘原文件），**不暂停整轮**，提示 Claude 改用非敏感行局部 `Edit` 或环境变量 | 拒绝执行并暂停当前轮次 |
| 结构无法局部替换（敏感 JSON 键、重复键 JSON、未验证外部句柄/二进制） | 仅扣留该次工具结果（不返回半成品或原文），普通命中不暂停整轮 | 扣留整份结果并暂停当前轮次 |
| 显式固定 `action: "block"` 规则或引擎扫描异常/超时（`inspection.failed`） | 扣留结果并立即暂停当前轮次（保持失败关闭门禁） | 扣留结果并立即暂停当前轮次 |
| 用户消息命中（`user.prompt`） | 拒绝提交该消息，修改后可重发 | 拒绝提交该消息，修改后可重发 |

### 1.1 全检测器脱敏映射与局部豁免

- **实例内一致性代号**：仅保存在当前插件实例有界内存中（上限 4,096 项，不落盘、不写日志、无反向解析接口）：
  - `ip` → `[IP_n]`（规范化 IPv4 与对应 IPv4-mapped IPv6 共用代号，保留 `excludeCidrs` 局部豁免）
  - `builtin: credentials` → 私钥块替换为 `[PRIVATE_KEY_n]`；16 类平台高确定性 Token、连接串 `:password@` 密码段及共享值提取器识别的密码/密钥字面量替换为 `[SECRET_n]`（保留字段名、外层引号、连接串协议/用户名/主机及非敏感代码结构）
  - `builtin: device-identifiers` → 物理网卡 MAC（`:` 与 `-` 规范化共用代号）及序列号/UDID/deviceId 替换为 `[DEVICE_n]`（保留已标记平台模拟器的局部 UUID 豁免）
  - `builtin: personal-environment` → 主机名与计算机名字段值替换为 `[HOST_n]`
  - `domain` → 连同左侧子域名标签整体替换为 `[DOMAIN_n]`，支持可选 `excludeSuffixes` 排除公开子域
  - `exact` → `personal.local-identity` 替换为 `[IDENTITY_n]`，其余自定义精确规则替换为 `[CUSTOM_n]`（重叠匹配按最长跨度合并，例如 `Host.local` 与 `Host` 合并为单个 `[IDENTITY_1]`）；`exact` 与 `builtin` 均支持可选 `excludeValues` 局部豁免。
- **复检门禁**：任何原始 `block` 规则均在脱敏替换前先行判定（阻断优先级高于脱敏）；替换完成后连同脱敏提示再次通过同一引擎快照复检，存在任何残留命中即整份扣留（`redaction.residual`）。

### 1.2 已通过本机真实请求路径验证的工具载体

基于 Claude Code 2.1.355 实测工具返回结构与本地 HTTP Messages API 记录器（[scripts/e2e-dual-mode.py](../scripts/e2e-dual-mode.py)）：

- 同步 `Bash`（标准 `stdout`/`stderr` 成功输出，以及 `isError: true` 错误输出通过 `deny` 分支保留 `tool_result.is_error: true`；含 `persistedOutputPath`、`backgroundTaskId` 等外部/后台未验证字段的结果仍扣留）。
- `Read` 文本文件结果（去除原始 `ref` 与 `text` 缓存后返回脱敏 `file.content`，宿主重新生成行号视图，请求体与 `.jsonl` 会话记录均无原文）。
- `Grep`（`content` / `files_with_matches` / `count`）与 `Glob` 文件列表结果。
- `Edit` 与 `Write` 成功结果（清理返回负载中的 `originalFile` 与 `structuredPatch` 上下文行，磁盘原文件中的真实密钥保持不变，会话 `.jsonl` 与后续模型请求不留原文）。
- 纯文本 `MCP` 内容块（`content: [{type: "text", text: ...}]`）与压缩后宿主 `engine` 来源的 `file` 文本附件。

### 1.3 CLI 与桌面切换方式

```sh
# 从旧版规则生成 Schema 3 双模式草稿（不覆盖原文件，0600 权限）
npm run rules -- migrate local/rules.json local/dual-mode-draft.json --mode redact
npm run rules -- validate local/dual-mode-draft.json
npm run rules -- apply local/dual-mode-draft.json --user

# 在自动脱敏模式与严格阻断模式之间切换（自动备份上一版，新会话生效）
npm run rules -- set-mode redact --user
npm run rules -- set-mode block --user
```

桌面端 0.4.0 在「规则」页顶部提供「自动脱敏模式 / 严格阻断模式」切换卡片与底部实时脱敏预览沙盒。

## 2. 规则引擎性能优化与实测数据

1. **单遍共享字段词法扫描**：当 `credentials`、`device-identifiers`、`personal-environment` 同时启用时，共享同一次 `typeFieldOffsets` 解析与单遍字段正则扫描，避免对同一大源码重复做三遍词法遍历，并在非重复源码路径上仅切片当前行上下文，消除冗余长字符串分配。
2. **预编译分块原生多模式匹配**：`exact`（区分/不区分大小写）与 `domain` 在 `compile()` 阶段预编译为分块原生正则预过滤索引，无命中大文本零 `toLowerCase()` 全量字符串拷贝，1,000 条规则可在毫秒级过滤。
3. **预编译 `Uint32Array` 网段二分表**：`cidrs` 与 `excludeCidrs` 在加载期合并相邻/重叠区间并编译为紧凑 `Uint32Array`，单次 IP 匹配零对象分配。
4. **ASCII 快速 UTF-8 计数与稀疏偏移归一化**：纯 ASCII 文本免 `TextEncoder.encode` 分配；含 ANSI / `\uXXXX` 转义文本仅记录转义片段的稀疏偏移表，二分反查原始跨度，消除百万级逐字符数组构建。

### 原生 `$.tool.call` 完整路径实测（Claude Code 2.1.355，`npm run bench:recovery`）

48 组负载（输出大小 10 KiB / 100 KiB / 1 MiB / 4 MiB − 1 KiB，规则数 8 / 100 / 1000，并发 1 / 4，预热 5 轮、采样 20 轮）**48 / 48 组全部完成（`blocked: 0`，0 超时）**。代表性分位数（`p50 / p95 / p99`，单位 ms）：

| 输出大小 | 规则数 | 并发 | clean（ms） | IP 脱敏含复检（ms） |
| --- | ---: | ---: | --- | --- |
| 10 KiB | 8 | 1 | `0 / 1 / 1` | `1 / 1 / 1` |
| 100 KiB | 8 | 1 | `0 / 1 / 1` | `2 / 3 / 4` |
| 100 KiB | 1000 | 1 | `4 / 4 / 5` | `9 / 10 / 11` |
| 1 MiB | 8 | 1 | `3 / 3 / 4` | `21 / 22 / 22` |
| 1 MiB | 1000 | 1 | `6 / 7 / 9` | `29 / 31 / 38` |
| 1 MiB | 8 | 4 | `11 / 12 / 13` | `85 / 162 / 180` |
| 4 MiB − 1 KiB | 8 | 1 | `10 / 11 / 11` | `106 / 123 / 128` |
| 4 MiB − 1 KiB | 1000 | 1 | `16 / 19 / 19` | `145 / 174 / 176` |

密集跨语言唯一字段源码（`dense-source.test.ts`，1 MiB、6 条启用规则、单并发）完整原生往返 `p50 / p95 / p99` 为 `97 / 104 / 112 ms`；共享提取器混合字段样本（`assignment-values.test.ts`，1 MiB、单并发）为 `37 / 40 / 40 ms`。以上均为本机实测观测，不替代不同硬件与高系统负载下的运行预算（超限或超时仍按失败关闭扣留）。

## 3. 安全边界提醒

- 脱敏与扣留仅作用于本插件实际接管的会话入口与已验证工具返回结构；图片/PDF 二进制默认按 `onUnsupportedContent` 策略处理，不代表二进制图像内容已被 OCR 脱敏。
- 工具外部副作用（如命令已执行、网络请求出口 IP）无法由结果脱敏撤销；模型在拦截前已知悉的上下文无法撤回。
- 插件未安装、被禁用、`--safe-mode` 跳过加载或宿主进程异常降级不属于检测器内部可控制的失败关闭范围。已运行中的旧会话需重启或新建会话加载新规则快照。
