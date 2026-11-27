# RabbitMQ Topology & Config for VS Code

Inspect `definitions.json`, `rabbitmq.conf`, `advanced.config` and `enabled_plugins` in VS Code with zero network calls. Broker exports and config files often hide default `guest` accounts, plaintext passwords, disabled TLS verification, non-durable queues, missing dead-letter exchanges and unbounded queue lengths. This extension parses RabbitMQ topology and configuration locally in plain JavaScript with no broker connection and no subprocess execution.

![RabbitMQ Topology & Config showing parsed exchanges, queues, bindings, vhosts and security findings](https://github.com/theluckystrike/zovo-rabbitmq-topology-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- RabbitMQ broker definition exports (`definitions.json`, `*rabbitmq*definitions*.json`).
- Sysctl-style broker configs (`rabbitmq.conf`, `rabbitmq*.conf`).
- Erlang term configs (`advanced.config`, `enabled_plugins`).

## The free part

- Summary bar: shows total exchanges, queues, bindings, vhosts, users or directives and static security findings.
- Topology table: lists every exchange, queue, binding, vhost, user, policy and config directive with scope, routing or value and risk status.
- Exchanges & Queues view: lists exchange types, queue durability, quorum vs classic type, dead-letter exchange (`x-dead-letter-exchange`) and message TTL (`x-message-ttl`).
- Bindings & Routing view: maps source exchanges to destination queues or exchanges with vhost and routing key.
- Security & Hygiene view: flags default `guest` users, `loopback_users.guest = false`, plaintext passwords, wildcard admin permissions, weak or disabled TLS (`verify_none`), non-durable or auto-delete queues, missing DLX, missing TTL or max-length limits, classic queues without quorum mode and unrouted exchanges.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown topology and security hygiene audit for one file or a folder, compare two RabbitMQ configs in Markdown, or export Markdown and CSV topology inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Broker `definitions.json` exports and `rabbitmq.conf` files spread exchanges, bindings, queue arguments, permissions and TLS directives across hundreds of lines. A local topology inspector puts routing, durability and credential findings on one screen without connecting to a live RabbitMQ management API.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-rabbitmq-topology-viewer/](https://vscode.zovo.one/extensions/zovo-rabbitmq-topology-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), view all Zovo extensions at [vscode.zovo.one](https://vscode.zovo.one/), or check [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [Large JSON Viewer](https://open-vsx.org/extension/zovo/zovo-json-tree-viewer), [YAML Tree & Schema Inspector](https://open-vsx.org/extension/zovo/zovo-yaml-tree-inspector), [Kafka Log Viewer](https://open-vsx.org/extension/zovo/zovo-kafka-log-viewer).
