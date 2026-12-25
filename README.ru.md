[English](README.md) · **Русский**

# wardmem

Общая память для ИИ-агентов: сначала безопасность, данные остаются локально.

Markdown-заметки остаются источником истины. SQLite FTS5 — индекс, который можно пересобрать. Каждая запись фиксируется в журнале аудита, который только дополняется и связан цепочкой хешей BLAKE3. Недоверенные записи можно сохранить со статусом `quarantined`, пока владелец их не повысит.

`wardmem` стоит рядом с [`wardgate`](https://github.com/monxley/wardgate) (MCP-шлюз с политиками и подписанным аудитом) и [`skill-gate`](https://github.com/monxley/skill-gate) (статический сканер сторонних skills, включая prompt injection).

## Статус

**v0.4.0** добавляет сквозное шифрование delta-sync, гибридный постквантовый транспорт, анонимные реле и операции флота поверх v0.3. Совместимость с v0.1 Markdown / `stdio` / loopback HTTP, v0.2 AMCP/1 (ячейки 4096 байт, VOPRF, Noise_NK) и v0.3 Memory Engine сохранена.

- Markdown-заметки с YAML frontmatter и пересобираемым индексом SQLite FTS5
- Проверки записи на секреты/PII, prompt-injection и Unicode
- ACL на хешированных токенах с изоляцией пространств имён
- MCP-инструменты через `stdio` и loopback Streamable HTTP
- CLI: `serve`, `verify`, `reindex`, `import-obsidian`, `token add`, `promote`, `revoke`, `retract`, `consolidate`, `sync`, `migrate`, `fleet`
- Удалённый HTTPS только за TLS reverse-proxy; см. [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md)
- **v0.2 AMCP/1:** анонимный несвязываемый MCP. См. [`docs/AMCP-1.md`](docs/AMCP-1.md)
- **v0.3 Memory Engine:** би-темпоральный Merkle-DAG BLAKE3, MV-CRDT/AGM, taint/`retract`, гибридный поиск из трёх слоёв + `memory_pack`, ACT-R/`PINNED`/MDL. См. [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md)
- **v0.4:** E2EE `wardmem sync`, `epoch_lag = 1`, PQNoise (`X25519 + ML-KEM-768`), список OHTTP-реле, Tor `.onion` v3, пуассоновский cover-трафик, `migrate`, `fleet`, Prometheus `/metrics`

Метки времени используют [`jiff`](https://crates.io/crates/jiff). Прямые и необязательные зависимости от `chrono` удалены, поэтому [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543) больше не совпадает с этим lockfile. В advisory нет исправленного релиза `chrono`.

## Требования

- Rust **1.89** или новее
- MCP SDK: `rmcp` **3.17.0** (`rust-version` 1.88)
- Системная установка SQLite не нужна: `rusqlite` собирается с feature `bundled`, включая FTS5
- Только криптография на чистом Rust (без OpenSSL)

## Сборка и тесты

```bash
cargo build --locked
cargo test --locked
cargo fmt --check
cargo clippy --locked -- -D warnings
cargo clippy --all-targets --locked -- -D warnings
```

## Архитектура (v0.1–v0.4)

| Слой | Назначение |
|---|---|
| v0.1 хранилище | Markdown как источник истины, индекс FTS5, журнал BLAKE3, проверки записи, ACL, MCP `stdio`/loopback HTTP |
| v0.2 AMCP/1 | Ячейки 4096 байт, VOPRF на Ristretto255, одноразовые токены, Noise_NK для spend, Noise_IK для mint |
| v0.3 движок | Би-темпоральный DAG (`dag_hash` / `parent_hashes`), MV-CRDT, гибридный RRF, `memory_pack`, ACT-R, `consolidate` |
| v0.4 sync/ops | E2EE delta-sync DAG, согласование PQNoise, транспорты OHTTP/Tor, пуассоновский мультиплексор, migrate/fleet/metrics |

Недоверенные реле видят только шифротекст. `/metrics` отдаёт счётчики и датчики, без тел заметок, токенов и ключей.

## CLI

```bash
wardmem serve --vault ./vault --data-dir ./data --transport stdio --export-root ./export
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
wardmem verify --vault ./vault --data-dir ./data
wardmem reindex --vault ./vault --data-dir ./data
wardmem import-obsidian --src ./obsidian --vault ./vault --data-dir ./data --namespace notes
wardmem token add --data-dir ./data --client-id local --namespace notes --capability read --capability propose
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
wardmem revoke --vault ./vault --data-dir ./data --id <id> --reason obsolete
wardmem retract --vault ./vault --data-dir ./data --id <id> --reason poisoned
wardmem consolidate --vault ./vault --data-dir ./data --namespace notes --check-drift
wardmem serve --vault ./vault --data-dir ./data --transport amcp --bind 127.0.0.1:8765
wardmem invite --data-dir ./data --namespace notes --cap read --ttl 10m
wardmem connect 'wardmem://pair?...' --for cursor --store "$HOME/.wardmem/amcp"
wardmem bridge --profile cursor --store "$HOME/.wardmem/amcp"
wardmem delegate --store "$HOME/.wardmem/amcp" --profile cursor --count 3 --cap read
wardmem migrate --vault ./vault --data-dir ./data --dry-run
wardmem migrate --vault ./vault --data-dir ./data --backup-dir ./backup
wardmem sync --vault ./vault --data-dir ./data --namespace notes --keygen
wardmem sync --vault ./vault --data-dir ./data --namespace notes --listen 127.0.0.1:8770
wardmem sync --vault ./vault --data-dir ./data --namespace notes --peer 127.0.0.1:8770
wardmem fleet --vault ./vault --data-dir ./data
wardmem fleet --vault ./vault --data-dir ./data --health --config ./fleet.json
```

`token add` читает токен из `--token-env`, stdin либо генерирует его и печатает один раз. Токены в открытом виде никогда не хранятся.

`stdio` аутентифицирует как локального владельца, если не задан `--token-env`. Loopback HTTP требует Bearer-токен и отклоняет bind не на loopback. Публичные значения Host/Origin принимаются только если они указаны через `--allowed-host` / `--allowed-origin`.

`import-obsidian` обходит исходное хранилище с `follow_links(false)`, пропускает скрытые каталоги, отклоняет symlink, выходящие за пределы, запускает проверку записи и не изменяет исходные файлы. Уровень доверия по умолчанию — `agent_draft`. `--trust verified` доступен только владельцу. `--dry-run` сообщает количества и ID пропущенных правил без записи.

## Инструменты MCP

| Инструмент | Возможность | `readOnlyHint` |
|---|---|---|
| `memory_search` | `read` | true |
| `memory_get` | `read` | true |
| `memory_pack` | `read` | true |
| `memory_propose` | `propose` | false |
| `memory_write` | `write_verified` | false |
| `memory_promote` | `promote` | false |
| `memory_revoke` | `promote` | false |
| `memory_retract` | `promote` | false |
| `memory_history` | `read` | true |
| `memory_verify` | `read` | true |
| `memory_export_md` | владелец, только `stdio` | false |
| `memory_reindex` | владелец, только `stdio` | false |

`memory_search`, `memory_get` и `memory_history` принимают `as_of` для чтения на момент времени.

## Быстрый старт

```bash
mkdir -p vault data export
wardmem serve --vault ./vault --data-dir ./data --transport stdio --export-root ./export
```

Укажите MCP-клиенту этот процесс. Для loopback HTTP:

```bash
wardmem token add --data-dir ./data --client-id local --namespace notes --capability read --capability write_verified --capability promote
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
```

Передавайте напечатанный токен как `Authorization: Bearer <YOUR_TOKEN>`.

## Сквозные примеры

Все значения ниже — синтетические заполнители (`127.0.0.1`, `example.com`, `<YOUR_TOKEN>`, учебные хеши). Не подставляйте настоящие ключи и боевые адреса.

### Запись, поиск с `as_of`, pack и retract

Запустите локальный MCP-сервер и отправьте JSON-RPC через `stdio` (или Streamable HTTP `/mcp` с `Authorization: Bearer <YOUR_TOKEN>`):

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_write","arguments":{"namespace":"notes","title":"Standup 2026-03-01","body":"Ship the notes index and keep Markdown as source of truth.","origin_kind":"owner"}}}
```

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory_search","arguments":{"query":"notes index","namespace":"notes","as_of":"2026-03-01T12:00:00Z","limit":5}}}
```

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memory_pack","arguments":{"query":"notes index","namespace":"notes","budget_tokens":256}}}
```

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"memory_retract","arguments":{"id":"01JEXAMPLE0000000000000000","reason":"untrusted paste from https://docs.example.com/untrusted"}}}
```

Тот же поиск по HTTP:

```bash
curl -sS http://127.0.0.1:8765/mcp \
  -H "Authorization: Bearer <YOUR_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory_search","arguments":{"query":"notes index","namespace":"notes","as_of":"2026-03-01T12:00:00Z"}}}'
```

### Миграция хранилища

```bash
cp -a vault backup/vault
cp -a data backup/data
wardmem migrate --vault ./vault --data-dir ./data --dry-run
wardmem migrate --vault ./vault --data-dir ./data --backup-dir ./backup
```

Пример вывода dry-run:

```text
migrate from=0.3 to=0.4 dry_run=true backup_ok=true notes=2
action ensure DAG columns and namespace indexes
action write v0.4 schema_version and sync directory
```

### E2EE-синхронизация пространства имён

Узлы A и B используют один 32-байтный ключ пространства имён (`data/sync/notes.key`, режим `0600`). Реле и захват пакетов видят только кадры ChaCha20-Poly1305.

```bash
# Узел A
wardmem sync --vault ./vault-a --data-dir ./data-a --namespace notes --keygen
wardmem sync --vault ./vault-a --data-dir ./data-a --namespace notes --listen 127.0.0.1:8770

# Скопируйте data-a/sync/notes.key в data-b/sync/notes.key по доверенному каналу, затем на узле B:
wardmem sync --vault ./vault-b --data-dir ./data-b --namespace notes --peer 127.0.0.1:8770
```

Пример вывода pull:

```text
synced namespace=notes pulled=1 pushed=0 lag=0 local_head=blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

Необязательный PQNoise на канале sync:

```bash
wardmem sync --vault ./vault-a --data-dir ./data-a --namespace notes --listen 127.0.0.1:8770 --pqnoise
wardmem sync --vault ./vault-b --data-dir ./data-b --namespace notes --peer 127.0.0.1:8770 --pqnoise
```

### Обзор флота

`fleet.json`:

```json
{
  "nodes": [
    {"id": "node-a", "endpoint": "http://127.0.0.1:8765"},
    {"id": "node-b", "endpoint": "http://127.0.0.1:8767"}
  ]
}
```

```bash
wardmem fleet --vault ./vault --data-dir ./data --config ./fleet.json
wardmem fleet --vault ./vault --data-dir ./data --config ./fleet.json --health
curl -sS http://127.0.0.1:8765/health
```

Пример статуса (хеши учебные):

```json
{
  "version": "0.4.0",
  "epoch": 2970000,
  "namespaces": [
    {
      "namespace": "notes",
      "dag_head": "blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "heads": ["blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
      "facts": 2
    }
  ],
  "peers": [
    {"id": "node-a", "endpoint": "http://127.0.0.1:8765", "ok": true, "detail": "configured"}
  ],
  "healthy": true
}
```

### Prometheus `/metrics`

```bash
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
curl -sS http://127.0.0.1:8765/metrics
```

Loopback AMCP тоже отдаёт `/metrics` и `/health` на `--bind`. Пример scrape (только счётчики):

```text
# HELP wardmem_cells_total AMCP and sync cells handled
# TYPE wardmem_cells_total counter
wardmem_cells_total 12
# HELP wardmem_cover_cells_total Poisson cover cells emitted
# TYPE wardmem_cover_cells_total counter
wardmem_cover_cells_total 4
# HELP wardmem_voprf_burn_total Successful VOPRF token burns
# TYPE wardmem_voprf_burn_total counter
wardmem_voprf_burn_total 3
# HELP wardmem_voprf_reject_total Rejected VOPRF spends or mints
# TYPE wardmem_voprf_reject_total counter
wardmem_voprf_reject_total 0
# HELP wardmem_slot_latency_ms Average AMCP slot latency in milliseconds
# TYPE wardmem_slot_latency_ms gauge
wardmem_slot_latency_ms 50
# HELP wardmem_dag_size Number of indexed DAG facts
# TYPE wardmem_dag_size gauge
wardmem_dag_size 2
# HELP wardmem_conflict_count Outstanding MV-CRDT conflicts
# TYPE wardmem_conflict_count gauge
wardmem_conflict_count 0
# HELP wardmem_drift_flagged 1 when KL-drift is flagged
# TYPE wardmem_drift_flagged gauge
wardmem_drift_flagged 0
# HELP wardmem_sync_lag Missing remote DAG nodes after last reconciliation
# TYPE wardmem_sync_lag gauge
wardmem_sync_lag 0
```

### AMCP, реле OHTTP, Tor и пуассоновский cover

```bash
wardmem serve --vault ./vault --data-dir ./data --transport amcp \
  --bind 127.0.0.1:8765 --noise-bind 127.0.0.1:8766 \
  --ohttp-relay alpha=http://127.0.0.1:8780/ohttp \
  --ohttp-relay beta=https://relay.example.com/ohttp \
  --tor-socks 127.0.0.1:9050 \
  --poisson-mean 1.0
```

В тестах используется `--poisson-zero-ms`, чтобы мультиплексор отправлял ячейки сразу. Cover-ячейки и рабочие ячейки имеют размер 4096 байт.

## Модель безопасности

| Угроза | Мера |
|---|---|
| Кража Markdown или SQLite | Локальное хранилище; токены хранятся как хеши |
| Prompt injection / секреты в записи | Проверки записи; карантин до promote |
| Утечка между пространствами имён | ACL на хешированных токенах |
| Сетевой наблюдатель связывает MCP-вызовы | Ячейки AMCP/1 4096 байт, VOPRF, Noise_NK |
| Недоверенное реле sync | E2EE ChaCha20-Poly1305; реле видит шифротекст |
| Ложный отказ на границе эпохи | `epoch_lag = 1` |
| Сбор трафика «сейчас, расшифровка потом» | PQNoise `X25519 + ML-KEM-768`, ключи затираются при drop |
| Корреляция IP клиента и реле | Список OHTTP-провайдеров и Tor `.onion` v3 через SOCKS5 |
| Анализ простоя и нагрузки | Пуассоновский мультиплексор, по умолчанию 1 ячейка/с |
| Сбор метрик | Только счётчики и датчики, без текста заметок |

Держите `wardmem` на loopback. Публикуйте OHTTP или скрытый сервис Tor перед `127.0.0.1:8765`. Не делайте bind AMCP или sync на публичный интерфейс.

## v0.2 — анонимный несвязываемый MCP AMCP/1

Локальные клиенты продолжают говорить обычным `stdio` MCP с `wardmem bridge`. Каждый сетевой переход — фиксированная ячейка **4096 байт**. Spend использует VOPRF на Ristretto255, одноразовые токены в стиле Privacy Pass и Noise_NK без статического ключа клиента. См. [`docs/AMCP-1.md`](docs/AMCP-1.md).

## v0.3 — Memory Engine

Каждый факт несёт valid time и transaction time плюс причинные `parent_hashes`. `dag_hash` — дайджест BLAKE3 по содержимому, родителям и обоим часам. Поиск сливает FTS5/BM25, Personalized PageRank и необязательные 48-байтные скетчи через взвешенный RRF. См. [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md).

## v0.4 — sync, PQNoise, реле, операции

- `wardmem sync` сверяет головы DAG пространства имён и передаёт только недостающие узлы в шифротексте.
- PQNoise согласуется как `ver = 2`, `suite_id = 2`. Клиенты AMCP/1 остаются на `ver = 1`, `suite_id = 1`.
- Списки реле OHTTP и Tor SOCKS5 — это конфигурация, а не публичный bind.
- `wardmem migrate` проходит путь v0.1 → v0.4 с `--dry-run` и проверкой резервной копии.
- `wardmem fleet` показывает эпоху, головы DAG и необязательную проверку здоровья пиров.

## Бенчмарки

Воспроизводимые smoke-цифры находятся в [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

```bash
cargo run --locked --example bench -- 1000
cargo run --locked --example bench -- 10000
```

## Структура

```text
src/mcp.rs          rmcp server, stdio + loopback HTTP, /metrics
src/main.rs         full CLI
src/engine/         v0.3 Memory Engine
src/amcp/           v0.2 AMCP/1 + v0.4 PQNoise / OHTTP / Tor / Poisson
src/sync/           v0.4 E2EE DAG delta-sync
src/ops/            migrate + fleet
src/metrics.rs      Prometheus counters
src/import.rs       Obsidian import
src/store.rs        authenticated vault operations
src/guard/          secret/PII, injection, Unicode heuristics
src/acl.rs          hashed tokens and capabilities
docs/RFC-v0.1.md    approved architecture RFC
docs/AMCP-1.md      AMCP/1 anonymous unlinkable MCP
docs/MEMORY-ENGINE.md  v0.3 bi-temporal engine
docs/REMOTE_HTTPS.md reverse-proxy deployment
examples/           Caddyfile, systemd unit, wardgate policy, bench
```

## Дорожная карта

### v0.1 (завершён на `main`)

| Пункт | Объём | Статус |
|---|---|---|
| PR1 · [#1](https://github.com/monxley/wardmem/pull/1) | Ядро хранилища, индекс FTS5, журнал аудита BLAKE3 | Смержен |
| PR2 · [#2](https://github.com/monxley/wardmem/pull/2) | Проверки записи, политика доверия, ACL пространств имён | Смержен |
| PR3 · [#3](https://github.com/monxley/wardmem/pull/3) | MCP-сервер `rmcp` (stdio + loopback HTTP), полный CLI | Смержен |
| PR4 · [#5](https://github.com/monxley/wardmem/pull/5) | Импорт из Obsidian, allowlist для удалённого HTTPS, удаление chrono | Смержен |
| Усиление безопасности · [#4](https://github.com/monxley/wardmem/pull/4), [#6](https://github.com/monxley/wardmem/pull/6) | 16 проверенных skills аудита безопасности в `.cursor/skills/`; проверка одного namespace в `apply_supersede_windows` | Смержен |
| Документация · [#9](https://github.com/monxley/wardmem/pull/9) | Русский README и переключатели языка | Смержен |

### v0.2 (завершён на `main`)

| Пункт | Объём | Статус |
|---|---|---|
| AMCP/1 · [#12](https://github.com/monxley/wardmem/pull/12) | Анонимный несвязываемый MCP, ячейки 4096 байт, VOPRF, Noise_NK | Смержен |

### v0.3 (завершён на `main`)

| Пункт | Объём | Статус |
|---|---|---|
| Memory Engine · [#13](https://github.com/monxley/wardmem/pull/13) | Би-темпоральный Merkle-DAG, MV-CRDT/AGM, taint/retract, гибридный RRF + `memory_pack`, ACT-R/MDL | Смержен |

### v0.4 (это изменение)

| Пункт | Объём | Статус |
|---|---|---|
| Sync, PQNoise, OHTTP/Tor, ops | E2EE DAG delta-sync, `epoch_lag = 1`, гибридный PQ handshake, реле, migrate/fleet/`/metrics` | На ревью |

Подробности архитектуры: [`docs/RFC-v0.1.md`](docs/RFC-v0.1.md), [`docs/AMCP-1.md`](docs/AMCP-1.md), [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md).

## Лицензия

Apache-2.0. См. [`LICENSE`](LICENSE).
