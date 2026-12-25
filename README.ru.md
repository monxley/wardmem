[English](README.md) · **Русский**

# wardmem

Общая память для ИИ-агентов: сначала безопасность, данные остаются локально.

Markdown-заметки остаются источником истины. SQLite FTS5 — индекс, который можно пересобрать. Каждая запись фиксируется в журнале аудита, который только дополняется и связан цепочкой хешей BLAKE3. Недоверенные записи можно сохранить со статусом `quarantined`, пока владелец их не повысит.

`wardmem` стоит рядом с [`wardgate`](https://github.com/monxley/wardgate) (MCP-шлюз с политиками и подписанным аудитом) и [`skill-gate`](https://github.com/monxley/skill-gate) (статический сканер сторонних skills, включая prompt injection).

## Статус

**v0.1 завершён.** В крейте есть ядро хранилища, проверки записи, ACL пространств имён, MCP-сервер на `rmcp`, полный CLI, импорт из Obsidian и loopback HTTP с необязательными allowlist Host/Origin для reverse-proxy.

- Markdown-заметки с YAML frontmatter и пересобираемым индексом SQLite FTS5
- Проверки записи на секреты/PII, prompt-injection и Unicode
- ACL на хешированных токенах с изоляцией пространств имён
- MCP-инструменты через `stdio` и loopback Streamable HTTP
- CLI: `serve`, `verify`, `reindex`, `import-obsidian`, `token add`, `promote`, `revoke`
- Удалённый HTTPS только за TLS reverse-proxy; см. [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md)

Локальные векторы отложены до v0.2. Сборка по умолчанию — только FTS5.

Метки времени используют [`jiff`](https://crates.io/crates/jiff). Прямые и необязательные зависимости от `chrono` удалены, поэтому [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543) больше не совпадает с этим lockfile. В advisory нет исправленного релиза `chrono`.

## Требования

- Rust **1.89** или новее
- MCP SDK: `rmcp` **3.17.0** (`rust-version` 1.88)
- Системная установка SQLite не нужна: `rusqlite` собирается с feature `bundled`, включая FTS5

## Сборка и тесты

```bash
cargo build --locked
cargo test --locked
cargo fmt --check
cargo clippy --locked -- -D warnings
cargo clippy --all-targets --locked -- -D warnings
```

## CLI

```bash
wardmem serve --vault ./vault --data-dir ./data --transport stdio --export-root ./export
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
wardmem verify --vault ./vault --data-dir ./data
wardmem reindex --vault ./vault --data-dir ./data
wardmem import-obsidian --src ./obsidian --vault ./vault --data-dir ./data --namespace notes
wardmem token add --data-dir ./data --client-id local --namespace borisoff --capability read --capability propose
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
wardmem revoke --vault ./vault --data-dir ./data --id <id> --reason obsolete
```

`token add` читает токен из `--token-env`, stdin либо генерирует его и печатает один раз. Токены в открытом виде никогда не хранятся.

`stdio` аутентифицирует как локального владельца, если не задан `--token-env`. Loopback HTTP требует Bearer-токен и отклоняет bind не на loopback. Публичные значения Host/Origin принимаются только если они указаны через `--allowed-host` / `--allowed-origin`.

`import-obsidian` обходит исходное хранилище с `follow_links(false)`, пропускает скрытые каталоги, отклоняет symlink, выходящие за пределы, запускает проверку записи и не изменяет исходные файлы. Уровень доверия по умолчанию — `agent_draft`. `--trust verified` доступен только владельцу. `--dry-run` сообщает количества и ID пропущенных правил без записи.

## Инструменты MCP

| Инструмент | Возможность | `readOnlyHint` |
|---|---|---|
| `memory_search` | `read` | true |
| `memory_get` | `read` | true |
| `memory_propose` | `propose` | false |
| `memory_write` | `write_verified` | false |
| `memory_promote` | `promote` | false |
| `memory_revoke` | `promote` | false |
| `memory_history` | `read` | true |
| `memory_verify` | `read` | true |
| `memory_export_md` | владелец, только `stdio` | false |
| `memory_reindex` | владелец, только `stdio` | false |

## Бенчмарки

Воспроизводимые smoke-цифры находятся в [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

```bash
cargo run --locked --example bench -- 1000
cargo run --locked --example bench -- 10000
```

## Структура

```text
src/mcp.rs          rmcp server, stdio + loopback HTTP
src/main.rs         full CLI
src/import.rs       Obsidian import
src/store.rs        authenticated vault operations
src/guard/          secret/PII, injection, Unicode heuristics
src/acl.rs          hashed tokens and capabilities
docs/RFC-v0.1.md    approved architecture RFC
docs/REMOTE_HTTPS.md reverse-proxy deployment
examples/           Caddyfile, systemd unit, wardgate policy, bench
```

## Дорожная карта

| PR | Объём |
|---|---|
| PR1 | Хранилище, frontmatter, FTS5, журнал аудита с цепочкой хешей |
| PR2 | Проверки секретов/PII/injection, правила доверия, ACL пространств имён |
| PR3 | MCP-сервер (`rmcp`), stdio + loopback HTTP, полный CLI |
| PR4 | Удалённый HTTPS Bearer, импорт из Obsidian, smoke/бенчмарк |

Подробности архитектуры: [`docs/RFC-v0.1.md`](docs/RFC-v0.1.md).

## Лицензия

Apache-2.0. См. [`LICENSE`](LICENSE).
