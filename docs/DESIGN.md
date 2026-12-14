# claude-privacy-suite v0.1 设计

日期：2026-12-14
状态：v0.1.0 本地实现；兼容性及核验范围见 [COMPATIBILITY.md](COMPATIBILITY.md)
许可证：MIT，零运行时依赖（只用 Node 内置模块）

## 目标

把现有三层隐私配置（官方开关、Mihomo 进程级断网、请求侧最小化）收成一个可安装、可验证、可审计的开源工具，并补上上游两个项目都没做好的两件事：

1. 请求发出前真正删掉身份元数据，并在转发前回读验证；验证失败就不发。
2. Hook 内部出错时默认拒绝，而不是放行；工具输出尽量做替换，而不是只追加警告。

## 前提检验（Attack the Premise）

上游共同的假设是"改写客户端/追加警告就等于保护"。审计证据否定了这个假设：
- khasky 的 guard 异常时继续原 fetch，且无法证明补丁命中了真实 cli.js。
- datumbrain 的 PostToolUse 只追加警告，官方文档已支持 `updatedToolOutput`，原始输出仍可能进入模型上下文。

因此本项目的验收标准不是"规则命中"，而是"可观察的请求/输出里确实不含目标字段"，并保留验证脚本供第三方复跑。

## 威胁模型

防护对象：
- Claude Code 向模型端点发送非必要身份元数据（设备 ID、归属/实验性 header）。
- 用户提示或工具输出中的秘密被无意发送给模型提供方或第三方 MCP。
- 进程级误连 Anthropic 遥测/错误上报/功能开关域名。

不在防护范围（README 必须明说）：
- 提示、代码、工具结果本身仍会发给模型提供方，这是功能前提。
- 网络路径、DNS、TLS 元数据、服务端日志。
- 已被其他进程读取或已发送的数据。
- Bash 的任意 shell 语义；静态检查存在盲区。
- 恶意本地软件、已被攻陷的机器。

## 数据形状（先定形状）

### PrivacyConfig（用户级，`~/.claude-privacy/config.json`）

```json
{
  "version": 1,
  "mode": "enforce",
  "prompt": { "secrets": "block", "pii": "warn" },
  "tools": {
    "sensitivePaths": "ask",
    "denyCommands": ["env", "printenv"],
    "allowPaths": []
  },
  "output": { "redact": true, "fallback": "warn" },
  "proxy": {
    "listen": "127.0.0.1:3426",
    "upstream": "http://127.0.0.1:3425",
    "stripHeaders": ["x-anthropic-billing-header", "x-claude-code-wiggly-dove"],
    "stripMetadata": ["user_id"],
    "maxBodyBytes": 33554432,
    "failClosed": true,
    "scanSecrets": true
  },
  "rules": { "pii": false, "extra": [] }
}
```

规则：只读用户级配置；项目内 `.claude-privacy.json` 默认忽略（不可信仓库不能改安全策略）。`mode: "advise"` 时只警告不阻断，供排障。

### Hook 输入/输出（官方 JSON over stdin/stdout）

- UserPromptSubmit 输入含 `prompt`；阻断时输出 `decision: "block"`、不含匹配值的 `reason` 及 `hookSpecificOutput.suppressOriginalPrompt: true`。
- PreToolUse 输入含 `tool_name`、`tool_input`；输出 `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny|ask","permissionDecisionReason":"..."}}`。无命中返回 `{}`，不跳过原生权限检查。
- PostToolUse 输入含 `tool_response`；支持的版本输出 `hookSpecificOutput.updatedToolOutput`（保留结构），不支持时退回 `additionalContext` 警告。
- 任何内部错误：prompt/pre 输出拒绝；post 输出"扫描失败，勿复述"警告。stdout 只输出 JSON，诊断走 stderr。

### 规则

```json
{ "id": "aws-access-key", "kind": "secret", "pattern": "\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b" }
```

自写一小套高置信规则（AWS、GitHub PAT、私钥块、Bearer/JWT、Slack、通用 key 赋值），不打包 200 条 Gitleaks 规则；如后续引入 Gitleaks 数据，保留其 MIT 归属并单列目录。

## 组件

```
bin/claude-privacy.mjs      CLI: init | install | doctor | proxy | hook <event>
src/config.mjs              读取/校验配置，默认值，路径展开
src/scan.mjs                规则扫描，返回 {matches, redacted}
src/paths.mjs              环境展开、realpath canonical、敏感路径与 allowlist
src/proxy.mjs               HTTP 转发 + 请求体最小化 + SSE 透传 + 默认出站秘密拒发
src/hooks/prompt.mjs        UserPromptSubmit
src/hooks/pre-tool.mjs      PreToolUse: 路径/命令策略
src/hooks/post-tool.mjs     PostToolUse: 输出替换/警告
src/rules/builtin.json      自写规则
templates/settings.snippet.json
templates/hooks.snippet.json
templates/mihomo-rules.yaml
templates/UPSTREAM-AUDIT.md 网络来源项目审计模板
scripts/verify.mjs          合成请求 + 本地回显上游的端到端验证
test/*.test.mjs             node:test
```

代理不解析 SSE，响应逐块透传；只缓冲请求体，超过上限直接 413（fail-closed）。改写后重新序列化并再次解析，确认 `metadata.user_id` 不存在；否则按 `failClosed` 返回 502 或原样转发并记一条无敏感值的告警。默认开启的 `proxy.scanSecrets` 在转发前扫描最终正文（含 JSON 解码内容），命中或扫描失败一律空 502，不受 `failClosed:false` 绕过；可显式关闭。

## 不变量

1. 代理日志永不包含请求体、header 值、提示或匹配到的秘密。
2. 配置只从用户级路径读取；项目配置不生效。
3. 扫描/转发内部异常时，prompt 与 pre-tool 拒绝；代理在验证失败时默认拒发。
4. 规则命中只报告规则 ID 与位置，不回显秘密。
5. 零第三方运行时依赖；安装脚本不执行网络下载。

## 验证（Prove It Works）

- `node --test`：规则正反例、路径匹配、配置校验、代理变换（本地回显上游断言字段消失）、hook 决策 JSON；junction、驱动器相对路径、Read 有界预扫和缺失客户端能力时的代理 502。
- `npm run verify`：起本地回显上游 + 代理，构造带 `metadata.user_id`、归属 header 的请求，断言上游收到时两者都不存在，且响应体逐字节一致。
- 真实集成：隔离 HOME，临时 `--settings` 指向代理，上游为本地 Messages 模拟服务；`claude -p` 必须返回 `LOOPBACK_OK`。另跑 `--restricted` 核验三个 hook。`doctor` 只做离线检查，不证明上游可达。`--fallback` 清空 hook PATH，必须由代理在出站时拒发。
- Hook 实测：喂入含假 AWS key 的 prompt JSON，断言 block；喂入含秘密的 PostToolUse，断言输出被替换（或不支持时警告），但警告本身不视为 Read/Grep 的保护。
- 独立代码审查通过后才发布。

## 借鉴与许可边界

- 借鉴 datumbrain（MIT）：三层分离、非交互 ask→deny、稳定规则 ID、opt-in PII、输出替换语义。复制任何代码/规则数据时保留 MIT 与 Gitleaks 归属；v0.1 计划全部自写，不复制。
- khasky（GPL-3.0-only）：只借鉴"请求侧最小化"的问题意识，不复制函数、正则、夹具、文档结构。
- 不复制两个项目的品牌、名称、图片。

## 发布

仓库名 `claude-privacy-suite`，公开 MIT。先本地完成实现与审查，再由 uu 创建远端并推送 v0.1.0。
