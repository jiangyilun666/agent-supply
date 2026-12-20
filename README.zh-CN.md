# agent-supply V1.0.0（中文说明）

> 英文主文档：[README.md](README.md)

> **在线 Demo（MCP 工具投毒检测）**：[https://aetherj.xin/mcp-tool-poisoning-audit/](https://aetherj.xin/mcp-tool-poisoning-audit/) —— 用真实 `agent-supply` 输出展示「声明 vs 实际」、污点/数据流与可验签回执；Demo 仓库：[mcp-tool-poisoning-audit](https://github.com/jiangyilun666/mcp-tool-poisoning-audit)。

## 一句话定位

`agent-supply` 是一个**零运行时依赖**的 Python 静态供应链检查工具：对 AI Agent 技能目录做 AST 策略审计与有界静态污点/数据流分析，对依赖做仿冒包（typosquatting）与离线漏洞通告匹配，并可生成（可选 Ed25519 签名的）Supply Attestation。

## 解决什么问题

- **不轻信清单声明**：技能 `manifest.json` 声称“不执行 shell、不联网”，但源码可能 `import subprocess` 或调用 `requests`。工具直接解析源码，把实际能力与声明权限对比，并给出 `sandbox_policy_hint`。
- **发现“数据从外部输入流向危险操作”**：例如 `input()` 进入 `eval`/`exec`/`__import__`、`os.system`、外发网络请求、带污点路径的文件写删，或 `pickle`/`marshal`/不安全的 `yaml.load`；`__import__("sub"+"process")`、`getattr(os, "sys"+"tem")` 这类动态构造的 sink 也会告警。
- **依赖风险**：`audit-deps` 基于 568 个包的基线做 Levenshtein + 前后缀仿冒检测与依赖混淆检查，并可用**用户自备的离线通告快照**匹配已精确 pin 的版本。
- **可核对的审计记录**：`attest` 生成确定性、可规范化的 `attestationVersion 1` 文档（含被审计文件 SHA-256、发现、结论），可用现有密钥文件做 Ed25519 签名，`verify-attestation` 用固定公钥校验。

## 专业词汇注释

| 术语 | 白话解释 | 精确含义 |
| --- | --- | --- |
| AST（抽象语法树） | 把 Python 源码解析成树状结构来“读代码”，而不是运行它 | Python 标准库 `ast` 生成的语法树；本工具只做静态遍历，不导入、不执行被审计代码 |
| 静态污点分析 / 数据流 | 追踪“不可信的数据”有没有流到危险操作 | 在 AST 上为每个函数建立摘要，记录 source（外部输入）→ 传播（赋值、拼接、调用、容器、循环等）→ sink（危险调用）的流；静态、有界、尽力而为，不是证明 |
| 跨文件调用图 | 记录“哪个函数调用了哪个函数”的图 | 解析本地模块与相对导入后，得到函数/方法/模块节点与调用边（`callgraph` 命令输出）；第三方库调用不解析 |
| Typosquatting / 仿冒包 | 名字长得像热门包的恶意包，例如 `reqeusts` 冒充 `requests` | 对不在 568 包基线中的依赖计算 Levenshtein 距离，并识别 `mcp-*`、`*-ai`、`*-sdk`、`*-server` 等前后缀仿冒模式 |
| 依赖混淆（dependency confusion） | 内部私有包名被公共源上的同名包“抢注” | 对 `internal-*`、`corp-*` 等私有风格包名，检查其解析源是否为公共/默认索引 |
| Supply Attestation | 一份“我审计了什么、结论如何”的机器可读记录 | `attestationVersion 1` JSON：`skill.files`（manifest 与被审计 `.py` 的 SHA-256）、`verdict`、`summary`、`findings`、`attestationDigest`，可选顶层 `signature` |
| Ed25519 参考签名 | 用纯 Python 实现的 Ed25519 做签名/验签，方便测试与协议参考 | 仓库自带的 RFC 8032 实现（`ed25519.py`）；**非常量时间、非生产级**，生产请用 cosign / `cryptography` / HSM |
| 离线 OSV 通告快照 | 用户自己提供的一份本地漏洞通告 JSON，工具不联网查询 | OSV 格式（`affected[].ranges[].events[]`）或紧凑格式的本地快照；只匹配 PyPI 生态、`ECOSYSTEM` 范围、精确 pin 的版本；不是实时威胁情报 |
| fail-closed（失败即拒绝） | 拿不准、校验不过时按“不通过”处理 | 校验失败、签名/摘要不符、未签名、格式异常或超过上限时返回失败/错误，而不是默认放行 |
| manifest（技能清单） | 技能目录里的 `manifest.json` 声明文件 | 描述名称、版本、`publisher_did`、权限（file_read/file_write/network_access/shell_execution）与依赖；仅支持 JSON |
| `sandbox_policy_hint` | 给运行时沙箱的最小权限策略提示 | 由 manifest 声明与 AST 检测能力生成的 `version: 1` 结构，供 `agent-sandbox` 等下游参考；不是强制策略 |
| Receipt（本地收据） | 对签名结果的本地记录 | 绑定 payload 摘要、发布者 DID 与 Ed25519 签名的本地 JSON；公开透明性需自行提交 Rekor/SCITT |
| DID | 去中心化标识符，这里用来标识发布者 | 仅做字符串允许列表校验（`--trust-policy`），不解析 DID 文档、不做密钥找回 |
| canonical JSON（规范化 JSON） | 让同一份数据只有一种字节序列 | `json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))`；摘要/签名都基于它 |
| 参考级加密（reference-grade） | 可用于测试/离线校验/协议参考，但不保证生产强度 | 纯 Python 大整数运算与分支不是常量时间；密钥按测试/参考用途对待 |

## 示例

### 安装与版本

```bash
python -m pip install -e ".[dev]"
agent-supply --version        # agent-supply 1.0.0
```

### CLI（在仓库根目录运行）

```bash
# 1) 技能目录审计：安全示例通过，撒谎示例退出码 1
agent-supply audit examples/safe-skill
agent-supply audit examples/lying-skill

# 2) 静态污点/数据流与本地调用图（不执行 skill 代码）
agent-supply dataflow examples/safe-skill
agent-supply dataflow examples/safe-skill --json
agent-supply callgraph examples/safe-skill

# 3) 依赖仿冒与依赖混淆检查（退出码 1 表示有仿冒包）
agent-supply audit-deps examples/requirements/insecure-requirements.txt

# 4) 离线通告匹配：--advisories 需要自备本地 JSON 快照（仓库未附带通告文件）
agent-supply audit-deps requirements.txt --advisories advisories.snapshot.json

# 5) 参考密钥对 + 签名 Supply Attestation + 用固定公钥校验
agent-supply keygen --private-key demo.key --public-key demo.pub
agent-supply attest examples/safe-skill \
  --issued-at 2026-12-17T00:00:00Z --signing-key demo.key --out signed.json
agent-supply verify-attestation signed.json --public-key demo.pub   # 退出码 0
agent-supply attest examples/safe-skill --issued-at 2026-12-17T00:00:00Z --json
```

未签名（不带 `--signing-key`）的 attestation 仍可生成；`verify-attestation` 对未签名文档返回退出码 `1` 并明确提示 `unsigned`。`--json` 输出为 ASCII-only JSON（非 ASCII 字符转义为 `\uXXXX`），在旧代码页终端重定向也安全。

### 最小 Python 用法

```python
from agent_supply import (
    analyze_dataflow,
    audit_skill_dir,
    build_supply_attestation,
    sign_supply_attestation,
    verify_supply_attestation,
)

report = audit_skill_dir("examples/safe-skill")
print(report.ok, report.summary())  # True {'errors': 0, 'warnings': 0, 'info': 1}

flow = analyze_dataflow("examples/safe-skill")
print(flow.ok, flow.summary(), len(flow.findings))  # True {...} 0

attestation = build_supply_attestation("examples/safe-skill", issued_at="2026-12-17T00:00:00Z")
signed = sign_supply_attestation(attestation, "demo.key")  # 返回签名副本，不修改输入
result = verify_supply_attestation(signed, "demo.pub")  # 需要先运行上面的 keygen
print(result.valid, result.signed, result.key_id)  # True True sha256:...
```

## 能力清单

- AST 策略审计 + `sandbox_policy_hint`（`audit`）。
- 有界静态污点/数据流分析 + 跨文件调用图（`dataflow` / `callgraph`），发现码：
  `taint-flow-to-dynamic-code`、`taint-flow-to-shell`、`taint-flow-to-network`（error）、
  `taint-flow-to-file-write`（warning）、`cross-file-taint-flow`（error，带调用链）、
  `dynamic-code-execution`（warning）。
- 仿冒包/依赖混淆/未知包基线审计（`audit-deps`）。
- 离线通告匹配（`audit-deps --advisories`），记录 `source`、`retrieved_at`、`sha256:<hex>` 摘要。
- Supply Attestation（`attest` / `verify-attestation`，可选 Ed25519 签名，摘要与签名域分离）。
- 发布者 DID 信任策略与本地 Receipt、Ed25519 参考签名（`sign` / `verify` / `verify-receipt`）。
- CycloneDX 风格 SBOM（`sbom`）与 MCP `server.json` 声明策略（`audit <server.json>`）。

## 诚实边界

- **不执行 skill 代码**：只解析源码，不导入、不运行、不安装依赖；通过审计不等于安全。
- **静态且有界**：最多 500 个文件、单文件 2 MiB、24 条污点流、8 帧调用链、每函数 128 个 sink 命中、200 条发现、8 轮不动点；语法错误/过大/非 UTF-8 直接报错（退出码 2）。
- **仍会漏什么**：native 扩展与非 Python 代码；编码/混淆载荷（工具只跟踪“值”，不解码、不解释生成代码）；无法静态解析的反射（`vars()`/`globals()`/`__dict__`、`operator.attrgetter`、`functools.partial`、动态属性链）；实例属性与闭包自由变量；类体与类属性上的 lambda；通过 `.get`/`pop`/迭代/解包/参数/返回值传递的可调用对象；未建模的第三方库语义；超出上述上限的流。生成器 `yield`/`yield from` 被保守地并入返回摘要（可能过度近似）。此外“每个函数参数都是潜在外部入口”（包括私有辅助函数）是刻意保守的设定，可能带来误报。
- **参考加密**：Ed25519 是非常量时间的参考实现，密钥按测试/参考用途对待；生产签名请用 cosign、`cryptography` 或 HSM。
- **签名证明什么**：只证明持有被固定私钥者对 `"agent-supply-v1:attestation:" + attestationDigest` 签名，且正文/摘要自签名后未被改动；**不证明**审计结论真实、完整，不证明签名者运行了本工具，也不证明 skill 安全（签名者可以签任何内容）。公钥的保管与固定由验证方负责；`verify-attestation` 只信任你传入的公钥文件，不查 DID、不查吊销、不证明新鲜度；没有时间戳/透明日志。
- **通告快照**：仅反映用户提供的离线文件，不校验 feed 签名、不跟踪更新；未 pin 或版本不可解析时只给 `advisory-unverifiable` 警告，不猜测。
- **建议**：把本工具当作静态筛查与证据链的一环，不作为唯一防线；运行时仍需 `agent-sandbox` 等拦截，公开透明性可结合 Rekor/SCITT/独立见证。

## 与 ATS 兄弟 / OMNI 的真实链接

以下均为独立项目，`agent-supply` 与它们**没有运行时依赖**，也不导入它们的代码；衔接只在格式层面（Supply Attestation 与 evidence pack）或演示脚本通过命令行/源码路径调用。

- [omni-guard](https://github.com/jiangyilun666/omni-guard) — 策略守卫与审计事件生产者；其 evidenceId 公式提交到 agent-supply 的 `attestationDigest`（作为 `supplyDigest`）。
- [omni-receipt](https://github.com/jiangyilun666/omni-receipt) — 收据链与 evidence pack 校验器；evidence pack 携带（可选签名的）Supply Attestation，并用固定公钥校验摘要与 Ed25519 签名。
- [omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo) — 端到端演示仓库，把 agent-supply、omni-guard、omni-receipt 串成一个故事；独立项目，无运行时依赖。
- [omni](https://github.com/jiangyilun666/omni) — 该工具家族的伞形项目。
- [agent-contract](https://github.com/jiangyilun666/agent-contract) — 独立的契约/形式化验证项目，不是 agent-supply 的依赖。

## 验证（本轮实际运行）

环境：Python 3.11.2，Windows，2026-12-19，仓库 `agent-supply/`：

- `python -m pytest -q` → **544 passed**，覆盖率 **97.77%**（阈值 95%）。
- `python -m ruff check .` → 通过；`python -m ruff format --check .` → 50 files already formatted。
- `python -m mypy` → 23 个源文件无问题。
- `PYTHONPATH=src python examples/run_demos.py` → 退出码 0。
- 版本：`agent-supply 1.0.0`。
