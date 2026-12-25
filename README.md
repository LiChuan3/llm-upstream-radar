# LLM Upstream Radar（大模型上游反作弊与诚实度实时雷达）

**Zero-dependency Python 3.10+ real-time anti-fraud monitoring dashboard** for auditing LLM API resellers, relays, and reverse-proxy upstreams (`/v1/responses` & `/v1/messages`).

零外部依赖（纯 Python 标准库 + SQLite WAL + 原生 SVG 仪表盘），面向大模型 API 中转站与重度调用方，**7×24 小时自动监测上游常见的计费造假、砍缓存、假首字与偷换模型手段**，并自动留存脱敏原始 HTTP/SSE 证据包供对质。

---

## 检测能力矩阵（7 维反作弊）

| 维度 | 检测的常见上游作假手法 | 主动金丝雀探针 | 被动日志法医（可选，0 探针费用） |
|---|---|---|---|
| **1. Token 放大 / 翻倍虚报** | 返回前对 `usage` 乘以固定或随机系数（如 `1.5×–3.2×`），甚至递归改写 `attribution` | 固定 10-token `instructions` + 110-token 输入要求精确输出 `1..40`（122 tokens）；用 **OAuth 免疫指标** `nonInstIn`、`userMsgIn`、精确 `output_tokens`、两次相同输入随机跳变、`total != in + out`、`Vary: Host` + 字母序重排 `usage` 精准抓包 | 按源统计流式 `upstream_bytes / output_tokens`（BPT）中位数与 `<150` / `<100` 占比，监控 `>=900K` 超大异常输入 |
| **2. 伪随机砍缓存 / 丢缓存** | 后台实际命中缓存，返回 `usage` 前按 `Uniform(a%, b%)` 现场摇骰子截断 `cached_tokens` 并把差额挪进高价未缓存输入；或强制 0% 缓存 / 固定低位保底（如 `2%` / `5%`） | 同段 ~6.6K 静态长文本 + 同一个 `prompt_cache_key` 间隔 1.2s **4 连打**，直接抓 `0%` 丢缓存、`cached_tokens` 忽增忽减随机横跳与非 128 对齐人工保底 | 对近 24h 热缓存（`≥50K`）自动画 **1% + 0.2% 精细直方图**，自动扫描任意 2% 宽 `[a%, a+2%)` 垂直断崖矩形、计算皮尔逊 $\chi^2$ 均匀性检验与同会话 45s 缓存回退次数，并在页面红柱高亮 |
| **3. 假首字 / 空白占位帧** | 为刷低 TTFT 或绕过首字超时，在真正思考/生成前先吐纯空格/零宽字符 `delta` 帧、伪造空白 `assistant` `message` 占位项，或秒回 SSE 壳后长卡顿 | 逐帧毫秒计时 `headersMs → firstSseMs → firstAnyDeltaMs → firstMeaningfulMs`，精确统计**首真字之前**的空白/零宽 `delta`、空白 `assistant message` 占位项及卡顿间隔 | 统计 `first_effective - response_headers` P50 与 `>15s` 占比 |
| **4. 协议 DNA & 隐藏注入纯度** | 混入脏池/套壳网关，返回非原生 `response.id`（`resp_ft_*`、`resp_syn*`），偷加 `+3.5K～+10K` 隐藏系统提示词，或偷换 `response.model` | 检查 `response.id` 前缀、模型回显一致性、`reasoning.encrypted_content` 长度；额外发 1 次无 `instructions` 纯度探针区分 0 注入纯源、OAuth 包装与重度脏池 | 关联记录异常源与错误率 |
| **5. 模型指纹 JSD（防偷换模型）** | 挂羊头卖狗肉，用低成本/旧版模型冒充旗舰模型 | 复现 *One Token Is Enough* 6 组单 Token 行为分布电池（`1-100 英/中`、`color`、`animal`、`1-10`、`letter`）× `N=8`，绘制跨源以 2 为底的 **JSD 距离热力矩阵**（`≤0.30` 同模，`>0.48` 预警） | — |
| **6. 推理档位缩放 & 防降智** | 传 `reasoning.effort: high` 却偷偷降成 `low`/`0` 思考，或无视 `max_output_tokens` 刷输出费用 | 确定性数论硬题（中国剩余定理，答案 `1136`）对比 `low` vs `high` 的正确率、推理 Token 缩放与加密思维链长度；同步测试 `max_output_tokens=32` 遵从度 | — |
| **7. 脱敏证据库 & 候选 Key 试测** | 上游狡辩“无复现记录”或采购新上游前验货 | 任一 `CRITICAL`/`WARN` 自动保存脱敏原始 HTTP 头、SSE 帧时间线与 `response.completed` JSON，支持页面一键下载；内置「新上游候选 Key 临时体检」（纯内存执行，绝不落盘存储 Key） | 自动打包直方图与命中流水快照 |

---

## 快速开始（Quick Start）

### 1. 准备配置

```bash
git clone https://github.com/LiChuan3/llm-upstream-radar.git
cd llm-upstream-radar
cp providers.example.json providers.json
```

编辑 `providers.json`，填入需要监测的上游 `baseUrl`、`models` 和 API Key（支持 `${ENV_VAR}` 环境变量引用，避免明文落盘）。

### 2. 启动服务（无需 `pip install`）

```bash
# 本地开发模式（仅监听 127.0.0.1:8088，无需额外依赖）
python3 server.py

# 或开启内置 HTTP Basic Auth（推荐公网或局域网访问）
RADAR_BASIC_USER=admin RADAR_BASIC_PASS=change-me python3 server.py
```

打开浏览器访问 `http://127.0.0.1:8088` 即可查看实时检测面板，或直接使用「新上游候选 Key 临时体检」输入任意候选上游地址与 Key 进行一次性验货。

---

## 生产部署（独立子域名 + 复用现有 Admin 账号密码）

项目附带了开箱即用的生产模板：

- [deploy/llm-upstream-radar.service.example](deploy/llm-upstream-radar.service.example)：独立 `systemd` 守护单元（`ProtectSystem=strict`、`MemoryMax=384M`、`CPUQuota=60%`、只读隔离生产数据目录）。
- [deploy/nginx.conf.example](deploy/nginx.conf.example)：独立子域名 HTTPS 反代模板，直接指向现有管理后台的 `auth_basic_user_file /etc/nginx/.htpasswd_admin` 并向后端注入 `X-Radar-Auth-User $remote_user`（需配合 `RADAR_TRUST_PROXY_USER=1`），实现与现有 Admin 面板完全一致的账号密码登录。

---

## 环境变量说明

| 变量 | 默认值 | 说明 |
|---|---|---|
| `RADAR_PROVIDERS_FILE` | `providers.json` | 上游配置文件路径 |
| `RADAR_DATA_DIR` | `./data` | 独立 SQLite (`radar.db`) 数据目录 |
| `RADAR_HOST` / `RADAR_PORT` | `127.0.0.1` / `8088` | 监听地址与端口 |
| `RADAR_TRUST_PROXY_USER` | `0` | 设为 `1` 时信任反代 Nginx 校验后传入的 `X-Radar-Auth-User` |
| `RADAR_BASIC_USER` / `RADAR_BASIC_PASS` | 空 | 内置 HTTP Basic Auth 账号密码 |
| `RADAR_API_KEY` | 空 | 可选的机器访问 `x-api-key` / `Bearer` 密钥 |
| `RADAR_PASSIVE_INTERVAL` | `300` (5 min) | 被动日志扫描周期（秒） |
| `RADAR_ACTIVE_INTERVAL` | `7200` (2 h) | 主动金丝雀 + 假首字 + 4K 缓存连打周期（秒） |
| `RADAR_FINGERPRINT_INTERVAL` | `43200` (12 h) | 深度指纹 JSD 矩阵 + 推理能力周期（秒） |
| `RADAR_PASSIVE_LEDGER_DB` | 空 | 可选：只读挂接网关 SQLite 账本路径（`?mode=ro`） |
| `RADAR_PASSIVE_STREAM_LOG` | 空 | 可选：只读挂接网关 `stream_lifecycle.jsonl` 路径 |
| `RADAR_TZ_OFFSET_HOURS` | `8` | 展示时区偏移（默认 UTC+8） |

---

## 运行单元测试

```bash
python3 -m unittest discover -s tests -v
```

## 安全与只读保证

- 所有 API Key 在日志、数据库、前端接口与下载证据中均自动脱敏（`sk-xxx...yyyy`）并二次正则清洗。
- 仅做只读监测与取证，绝不自动修改上游路由、账户余额或配置文件。
- 临时体检接口 `/api/adhoc-test` 仅允许公网 `https://` 地址（拒绝本机/私网/保留 IP 防 SSRF），且临时 Key 仅在内存中用于当次请求，绝不写入磁盘或数据库。

## License

[MIT](LICENSE)
