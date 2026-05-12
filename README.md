# Aegis Lib

Aegis Lib 是 Aegis 系统的 Agent 能力库，负责封装服务器探针侧的采集、探测、安全巡检和协议模型。服务端工程 `aegis-go` 通过 Go module 引用本库，不在服务端工程里直接编写 Agent 采集逻辑。

第一版 Agent 只支持 Linux。

## 项目定位

`aegis-lib` 不是独立服务端，也不直接承担 SQLite、API、认证和事件查询职责。它只提供可复用的 Agent 侧能力：

- Linux 主机基础指标采集。
- Linux 主机资产快照采集。
- HTTP/HTTPS、TCP、ICMP/Ping 服务探测。
- 安全巡检规则执行。
- 文件防篡改能力的基础接口。
- Agent 与 Server 通信所需的数据结构和协议封装。
- Agent 运行时调度、缓存、重试和本地状态管理能力。

`aegis-go` 负责接收这些数据、鉴权、入库、聚合和提供 API。

## 工程关系

```text
+----------------------+        import / replace        +----------------------+
| aegis-go             |  ---------------------------->  | aegis-lib            |
|                      |                                 |                      |
| - REST API           |                                 | - Linux 指标采集      |
| - SQLite             |                                 | - 服务探测            |
| - 探针 Token 管理    |                                 | - 安全巡检            |
| - WebSocket 接入     |                                 | - 协议模型            |
| - 事件中心           |                                 | - Agent 运行时        |
+----------------------+                                 +----------------------+
```

本地开发阶段，`aegis-go` 建议使用：

```go
replace aegis-lib => ../aegis-lib
```

## 技术栈

| 层级 | 技术 |
| --- | --- |
| 语言 | Go |
| 支持系统 | Linux |
| 调用方 | `aegis-go` 或独立 Agent 命令 |
| 指标采集 | Linux `/proc`、`/sys`、系统命令兜底 |
| 服务探测 | Go 标准库优先，必要时按平台扩展 |
| 通信协议 | JSON 消息模型，服务端可通过 WebSocket/HTTP 使用 |
| 日志 | 预留接口，由调用方注入 |
| 配置 | 结构体配置，由调用方加载 YAML 后传入 |

## 设计原则

- 库内不直接绑定服务端数据库。
- 库内不直接读取 `aegis-go` 的 `config.yaml`。
- 库内不持有管理员 JWT 逻辑。
- 每探针独立 Token 由服务端生成和校验，库只负责携带和使用 Token。
- Linux 采集优先使用 Go 原生读取系统文件，减少外部命令依赖。
- 对外暴露稳定结构体和接口，隐藏平台细节。
- 所有采集结果包含时间戳、主机标识、采集耗时和错误信息。

## 核心模块规划

### 1. Agent 运行时

负责组织 Agent 生命周期：

- 初始化 Agent 配置。
- 加载或生成本地 Agent ID。
- 保存服务端地址、探针 Token、采集间隔等运行参数。
- 启动心跳、指标采集、服务探测、安全巡检任务。
- 处理服务端下发任务。
- 统一错误恢复和重试。

### 2. 主机信息采集

第一版 Linux 主机信息：

- 主机名。
- 操作系统名称和版本。
- Kernel 版本。
- 架构。
- 启动时间。
- 内网 IP、网卡信息。
- CPU 型号和核心数。
- 内存总量。

### 3. 指标采集

第一版指标范围：

- CPU 使用率、核心数、Load Average。
- 内存总量、已用、可用、使用率。
- Swap 总量、已用、使用率。
- 磁盘分区、容量、已用、使用率、inode。
- 网络接口收发字节数、包数量、错误数。
- TCP/UDP 连接统计。
- 进程数量。

指标采集只产出结构化结果，不负责持久化。`aegis-go` 接收后写入 SQLite，并默认保留 3 天。

### 4. 服务探测

第一版探测类型：

- HTTP/HTTPS：URL、方法、Header、超时、状态码、响应时间、关键字匹配、证书过期时间。
- TCP：地址、端口、连接超时、连接耗时。
- ICMP/Ping：目标地址、发送次数、平均延迟、丢包率。

服务端保存探测任务，Agent 通过协议接收任务并执行，执行结果由库统一返回。

### 5. 安全巡检

第一版先规划接口和基础规则：

- 用户列表和异常用户。
- 最近登录记录。
- SSH 配置检查。
- 计划任务检查。
- 系统服务检查。
- 高危端口监听检查。
- 可疑进程检查。

巡检结果需要包含规则 ID、规则名称、风险等级、命中详情、修复建议和采集错误。

### 6. 资产快照

资产快照用于服务端建立主机资产视图：

- 端口列表。
- 进程列表。
- 用户列表。
- 系统服务。
- 计划任务。
- 网络接口。
- 磁盘挂载。
- 软件包信息，后续按发行版扩展。

资产快照数据量可能较大，库内应支持按模块采集，服务端按需下发任务。

### 7. 文件防篡改

第一版不做完整实时防篡改，只保留能力接口：

- 文件 Hash 计算。
- 目录遍历。
- 文件元信息采集。
- 关键路径快照。
- 后续扩展 inotify 监听。

## 包结构规划

建议目录结构：

```text
.
├── agent/
│   ├── config.go
│   ├── runtime.go
│   └── identity.go
├── collector/
│   ├── host.go
│   ├── metric.go
│   ├── asset.go
│   └── linux/
├── probe/
│   ├── http.go
│   ├── tcp.go
│   └── ping.go
├── security/
│   ├── check.go
│   ├── rule.go
│   └── linux/
├── tamper/
│   ├── hash.go
│   └── snapshot.go
├── protocol/
│   ├── message.go
│   ├── heartbeat.go
│   ├── metric.go
│   ├── probe.go
│   └── security.go
├── transport/
│   ├── client.go
│   └── websocket.go
├── internal/
│   └── linuxfs/
├── go.mod
└── README.md
```

说明：

- `protocol` 放服务端和 Agent 都需要理解的数据结构。
- `collector` 放通用采集接口，Linux 实现放到 `collector/linux`。
- `security` 放安全巡检抽象和 Linux 规则实现。
- `transport` 放 Agent 连接服务端的客户端能力，但不绑定服务端实现。
- `internal/linuxfs` 放读取 `/proc`、`/sys` 的内部工具。

## 协议模型草案

### 心跳

```json
{
  "type": "heartbeat",
  "agent_id": "agent-xxx",
  "timestamp": 1710000000,
  "host": {
    "hostname": "prod-01",
    "os": "linux",
    "kernel": "6.x",
    "arch": "amd64"
  },
  "agent": {
    "version": "0.1.0"
  }
}
```

### 指标上报

```json
{
  "type": "metric_sample",
  "agent_id": "agent-xxx",
  "timestamp": 1710000000,
  "cpu": {},
  "memory": {},
  "disks": [],
  "networks": []
}
```

### 探测结果

```json
{
  "type": "probe_result",
  "agent_id": "agent-xxx",
  "task_id": "task-xxx",
  "probe_type": "http",
  "success": true,
  "latency_ms": 30,
  "error": ""
}
```

## 对外接口规划

建议第一版对外暴露：

```go
type AgentConfig struct {
    AgentID         string
    ServerURL       string
    Token           string
    HeartbeatPeriod time.Duration
    MetricPeriod    time.Duration
}

type Runtime interface {
    Start(ctx context.Context) error
    Stop(ctx context.Context) error
}

type MetricCollector interface {
    Collect(ctx context.Context) (*MetricSample, error)
}

type ProbeRunner interface {
    Run(ctx context.Context, task ProbeTask) (*ProbeResult, error)
}

type SecurityChecker interface {
    Check(ctx context.Context, task SecurityCheckTask) (*SecurityCheckResult, error)
}
```

实际代码实现时应按 Go 习惯拆分为小接口，避免一次性暴露过大的 Facade。

## 第一阶段实现顺序

1. 定义 `protocol` 包中的心跳、指标、探测、巡检结构体。
2. 实现 Linux 主机信息采集。
3. 实现 Linux CPU、内存、磁盘、网络基础指标采集。
4. 实现 HTTP/TCP 探测。
5. 实现 Agent Runtime 的心跳和指标定时任务。
6. 实现 WebSocket 客户端连接和重连。
7. 补充安全巡检和资产快照采集。

## 当前实现状态

当前已完成第一版库代码骨架和基础逻辑：

- `protocol`：心跳、指标、探测、资产、安全巡检、文件快照等协议结构。
- `agent`：Agent 配置、ID 生成/加载、定时心跳和指标上报 Runtime。
- `collector/linux`：Linux 主机信息、CPU、内存、Swap、磁盘、网络、连接数、进程数、资产快照采集。
- `probe`：HTTP/HTTPS、TCP、基于系统 `ping` 命令的 ICMP 探测。
- `security/linux`：SSH 配置、空密码用户、敏感文件权限、可疑 Cron、高危端口监听等基础巡检。
- `tamper`：目录文件快照和 SHA256 Hash 计算。
- `transport`：HTTP JSON 上报客户端；WebSocket JSON 文本帧客户端，支持连接、Token Header 和发送失败后的重连重试。

编译验证：

```bash
/usr/local/go/bin/go test ./...
```

## 初期边界

- 第一版只支持 Linux。
- 不直接写 SQLite。
- 不提供服务端 API。
- 不实现完整前端。
- 不负责告警通知。
- 不保存管理员账号和 JWT。
- 不做跨平台抽象的完整实现，但接口设计要保留 macOS/Windows 后续扩展空间。
