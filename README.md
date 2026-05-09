# codexproxy

本地 HTTP 代理，用来把 Codex / OpenAI 相关请求按路径转发到不同上游。

典型用途：

- 反向代理模式：`openai_base_url = "http://127.0.0.1:8787/v1"`
- 正向代理模式：`HTTPS_PROXY=http://127.0.0.1:8787`，不改默认账号链路
- 大部分请求继续走原始目标站点
- 只有 `Responses` 或你指定的接口改走远端 AxonHub / LLM router / data residency gateway
- 可按路径把 `Authorization` 覆盖成上游专用 key

## 设计

- 普通 HTTP 请求：按 host + 路径前缀路由
- 可按路径覆盖或丢弃 `Authorization`
- 流式响应：原样透传，适合 `text/event-stream`
- WebSocket：仅在该路由允许时透明转发
- `Responses` WebSocket 也可以在本地桥接成上游 HTTP/SSE
- `forward` 模式支持标准 HTTP proxy / `CONNECT`
- 可对指定 HTTPS 主机做 MITM 解密，再按路径分流

## 两种模式

### 1. reverse

旧模式，适合你明确控制 `openai_base_url` 的场景：

- 客户端把 `openai_base_url` 改到本地代理
- 代理把 `/v1/...` 改写到上游指定前缀
- 这是当前最简单的 OpenAI-compatible 反向代理方案

### 2. forward

新模式，适合你说的“透明处理”：

- 客户端不改 `openai_base_url`
- 只把 `HTTPS_PROXY` / `ALL_PROXY` 指向本地代理
- 对普通目标站点直接做标准转发
- 只有你指定的 HTTPS 主机才做 MITM 解密
- 解密后再按路径分流，例如只把 `/responses` 改发到 AxonHub，其他请求仍然出到原站

## 快速开始

1. 复制配置：

```bash
cp config.example.json config.json
```

2. 修改 `config.json`：

- `proxyMode`: `reverse` 或 `forward`
- `defaultTarget`: `reverse` 模式下的默认上游
- `defaultRewritePrefixTo`: `reverse` 模式下默认把 `/v1/...` 改写到哪个上游前缀，比如 `/backend-api/codex`
- `routes`: 需要分流的 HTTP 路径
- `routes[].hosts`: 可选，限制该路由只匹配哪些主机；支持 `*.chatgpt.com`
- `forwardHeaders`: 要保留转发的请求头；设为 `["*"]` 表示默认全部透传
- `bridgeStatePath`: 可选，持久化 `Responses` WebSocket 桥接状态，便于按 `previous_response_id` 跨连接恢复
- `bridgeStateMaxEntries`: 可选，限制桥接状态条数，默认 512
- `mitm`: 仅 `forward` 模式使用；用于指定要解密检查路径的 HTTPS 主机，以及本地 CA 证书位置

如果 Codex 发来的请求体是压缩的，`Content-Encoding` 也必须保留转发。
如果你希望“除了按路由改写 `Authorization` 之外，其他 header 都不要动”，直接用 `["*"]`。

单个 `route` 还支持：

- `authMode`: `pass` / `override` / `drop`
- `upstreamApiKey`: 当 `authMode = "override"` 时使用
- `allowWebsocket`: 是否允许 WebSocket 升级
- `bridgeWebsocketToHttp`: 本地接收 `Responses` WebSocket，再转成上游 HTTP/SSE
- `stripHeaders`: 该路由发往上游前主动删除的请求头
- `dropPreviousResponseIdOnBridge`: 桥接到 HTTP 上游前删除 `previous_response_id`，默认随 `bridgeWebsocketToHttp` 开启
- `autoReferenceFunctionCallOutputOnBridge`: 对 `function_call_output` 自动补 `item_reference`，默认随 `bridgeWebsocketToHttp` 开启
- `matchWebsocket`: 仅匹配 WebSocket 或仅匹配非 WebSocket 请求
- `rewritePrefixTo`: 把本地收到的前缀改写成上游前缀
- `decodeRequestCompression`: 先在本地解压请求体再转发，适合 HTTP-only 上游不认识 `zstd` 的情况

全局还支持：

- `debug`: 打开逐请求调试日志

3. 启动代理：

```bash
go run .
```

如果要强制打开调试：

```bash
CODEXPROXY_DEBUG=1 go run .
```

4. 在 Codex `config.toml` 里设置：

`reverse` 模式：

```toml
openai_base_url = "http://127.0.0.1:8787/v1"
```

注意：本代理内部配置里的 `prefix` 仍然要写完整路径，比如 `/v1/responses`。

`forward` 模式：

```bash
export HTTPS_PROXY=http://127.0.0.1:8787
export HTTP_PROXY=http://127.0.0.1:8787
export ALL_PROXY=http://127.0.0.1:8787
```

同时需要把本地 MITM CA 证书导入你实际运行 Codex 的信任链，否则被拦截的 `chatgpt.com` / `api.openai.com` HTTPS 请求会因为证书不受信而失败。

## Debug 模式

`debug = true` 或 `CODEXPROXY_DEBUG=1` 时，每个请求都会打印：

- 入站方法、路径、命中的路由、目标上游
- 是否是 WebSocket 升级
- 入站请求头摘要
- 出站目标 URL
- `Authorization` 是透传、覆盖还是丢弃
- 上游响应状态码和耗时

敏感头会脱敏，`Authorization` 不会打印真实值。

## 配置示例

如果你希望透明处理：

- 客户端正常走自己的默认账号和域名
- 所有非 `responses` 请求继续发往原站
- `chatgpt.com/backend-api/codex/responses` 和 `api.openai.com/v1/responses` 改走远端 AxonHub
- 这两个 `responses` 请求发往上游前去掉 `Chatgpt-Account-Id`
- `responses` 的 WebSocket 也在本地桥接到 AxonHub 的 HTTP/SSE
- 如果上游 HTTP 不支持 `previous_response_id`，则在桥接时主动删除它
- 如果上游 HTTP 要求 `function_call_output` 必须带 `item_reference`，则在桥接时自动补齐

那么 `config.json` 可以类似：

```json
{
  "listen": {
    "host": "127.0.0.1",
    "port": 8787
  },
  "proxyMode": "forward",
  "bridgeStatePath": "/tmp/codexproxy-responses-ws-state.json",
  "bridgeStateMaxEntries": 512,
  "mitm": {
    "enabled": true,
    "hosts": ["chatgpt.com", "*.chatgpt.com", "api.openai.com"],
    "caCertPath": "/tmp/codexproxy-ca/cert.pem",
    "caKeyPath": "/tmp/codexproxy-ca/key.pem"
  },
  "routes": [
    {
      "hosts": ["chatgpt.com"],
      "prefix": "/backend-api/codex/responses",
      "rewritePrefixTo": "/v1/responses",
      "target": "https://axonhub.example.com",
      "authMode": "override",
      "upstreamApiKey": "AXONHUB_RESPONSES_KEY",
      "allowWebsocket": true,
      "bridgeWebsocketToHttp": true,
      "stripHeaders": ["Chatgpt-Account-Id"],
      "decodeRequestCompression": true
    },
    {
      "hosts": ["api.openai.com"],
      "prefix": "/v1/responses",
      "rewritePrefixTo": "/v1/responses",
      "target": "https://axonhub.example.com",
      "authMode": "override",
      "upstreamApiKey": "AXONHUB_RESPONSES_KEY",
      "allowWebsocket": true,
      "bridgeWebsocketToHttp": true,
      "stripHeaders": ["Chatgpt-Account-Id"],
      "decodeRequestCompression": true
    }
  ]
}
```

## 关于 WebSocket 和“转换”

当前版本已经支持针对 `Responses` 的本地桥接：

1. 本地接受客户端发来的 `response.create` WebSocket 消息。
2. 支持在流式 turn 进行中接收 `response.cancel`，并中止当前上游 HTTP/SSE 请求。
3. 去掉 WebSocket 包装层，转成上游 `POST /v1/responses`。
4. 强制 `stream=true`，读取上游 `text/event-stream`。
5. 将每条 SSE `data:` 事件原样写回客户端 WebSocket。
6. 如果上游返回普通 JSON，则包装成一条 `response.completed` 事件回给客户端。
7. 自动补齐 `OpenAI-Beta: responses=experimental`，并保留 `/responses/*subpath`，例如 `/responses/compact`。

这个桥接适合“客户端使用 Responses WebSocket，但上游只有 HTTP/SSE”的场景。

当前限制：

- 不支持 `response.append`
- 这是 `Responses WS -> HTTP/SSE` 适配，不是 `Realtime` 双向协议桥接
- HTTP bridge 同一时刻只处理一个活动中的 response turn；如果客户端在上一个 turn 结束前再次发送 `response.create`，代理会返回本地 `error` 事件
- 如果启用了 `dropPreviousResponseIdOnBridge`，多轮连续性会退化为“每个桥接 turn 独立请求”
- `autoReferenceFunctionCallOutputOnBridge` 只能补格式引用，不能替代真正的上游会话状态

为了降低这类错误：

- 代理会持久化 `response_id -> replay_input / function_call` 映射
- 遇到 `function_call_output` 时，会优先从当前输入、内存态、持久化态补 `function_call` 与 `item_reference`
- 这能缓解类似 `No tool call found for function call output with call_id ...` 的偶发丢上下文问题

## AxonHub 兼容性判断

AxonHub 之类的服务能不能“正确处理 websocket”，关键不在本地代理，而在远端是否满足这些条件：

- 它真的暴露了 WebSocket 升级端点
- 它接受 OpenAI 兼容的路径和头，比如 `Authorization`、`OpenAI-Beta`
- 它支持长连接和双向帧转发
- 如果走 TLS，它要支持 `wss`

如果远端只是普通 OpenAI-compatible HTTP 网关，那 `Responses` 没问题，但 `Realtime`/WebSocket 就不该路由过去。

## 已知限制

- 还没做基于 Host/SNI 的多租户路由
- 还没加请求/响应日志脱敏
- 还没做主动健康检查和重试策略

## 建议

如果你的目标只是让 Codex 的 `Responses` 走远端服务，当前版本已经够用。

如果你还要把本地与远端的鉴权进一步解耦，下一步可以补：

- 从环境变量读取 `upstreamApiKey`
- 按路径支持多个 key 别名而不是明文写在配置里
- 请求日志和敏感头脱敏
