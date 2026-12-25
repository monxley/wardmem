[English](README.md) · **Русский**

# wardmem

Общая память для ИИ-агентов: сначала безопасность, данные остаются локально.

Markdown-заметки остаются источником истины. SQLite FTS5 — индекс, который можно пересобрать. Каждая запись фиксируется в журнале аудита, который только дополняется и связан цепочкой хешей BLAKE3. Недоверенные записи можно сохранить со статусом `quarantined`, пока владелец их не повысит.

`wardmem` стоит рядом с [`wardgate`](https://github.com/monxley/wardgate) (MCP-шлюз с политиками и подписанным аудитом) и [`skill-gate`](https://github.com/monxley/skill-gate) (статический сканер сторонних skills, включая prompt injection).

## Статус

**v0.3 Memory Engine** построен поверх v0.2 AMCP/1. Совместимость с v0.1 Markdown / `stdio` / loopback HTTP и с v0.2 AMCP/1 (ячейки 4096 байт, VOPRF, Noise_NK) сохранена. См. [`docs/AMCP-1.md`](docs/AMCP-1.md) и [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md).

- Markdown-заметки с YAML frontmatter и пересобираемым индексом SQLite FTS5
- Проверки записи на секреты/PII, prompt-injection и Unicode
- ACL на хешированных токенах с изоляцией пространств имён
- MCP-инструменты через `stdio` и loopback Streamable HTTP
- CLI: `serve`, `verify`, `reindex`, `import-obsidian`, `token add`, `promote`, `revoke`, `retract`, `consolidate`
- Удалённый HTTPS только за TLS reverse-proxy; см. [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md)
- **v0.2 AMCP/1:** анонимный несвязываемый MCP
- **v0.3 Memory Engine:** би-темпоральный Merkle-DAG BLAKE3, MV-CRDT/AGM, taint/`retract`, гибридный поиск из трёх слоёв + `memory_pack`, ACT-R/`PINNED`/MDL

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
wardmem retract --vault ./vault --data-dir ./data --id <id> --reason poisoned
wardmem consolidate --vault ./vault --data-dir ./data --namespace notes --check-drift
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

### v0.1 (завершён на `main`)

| Пункт | Объём | Статус |
|---|---|---|
| PR1 · [#1](https://github.com/monxley/wardmem/pull/1) | Ядро хранилища, индекс FTS5, журнал аудита BLAKE3 | ✅ Смержен |
| PR2 · [#2](https://github.com/monxley/wardmem/pull/2) | Проверки записи, политика доверия, ACL пространств имён | ✅ Смержен |
| PR3 · [#3](https://github.com/monxley/wardmem/pull/3) | MCP-сервер `rmcp` (stdio + loopback HTTP), полный CLI | ✅ Смержен |
| PR4 · [#5](https://github.com/monxley/wardmem/pull/5) | Импорт из Obsidian, allowlist для удалённого HTTPS, удаление chrono | ✅ Смержен |
| Усиление безопасности · [#4](https://github.com/monxley/wardmem/pull/4), [#6](https://github.com/monxley/wardmem/pull/6) | 16 проверенных skills аудита безопасности в `.cursor/skills/`; проверка одного namespace в `apply_supersede_windows` | ✅ Смержен |
| Документация · [#9](https://github.com/monxley/wardmem/pull/9) | Русский README и переключатели языка | ✅ Смержен |

### v0.2 (завершён на `main`)

| Пункт | Объём | Статус |
|---|---|---|
| AMCP/1 · [#12](https://github.com/monxley/wardmem/pull/12) | Анонимный несвязываемый MCP, ячейки 4096 байт, VOPRF, Noise_NK | ✅ Смержен |

### v0.3 (это изменение)

| Пункт | Объём | Статус |
|---|---|---|
| Memory Engine | Би-темпоральный Merkle-DAG, MV-CRDT/AGM, taint/retract, гибридный RRF + `memory_pack`, ACT-R/MDL | На ревью |

### Ранее запланированное

Эти пункты остаются справочными.

**Релиз v0.1.0**

- Git-тег для завершённого дерева v0.1 на `main`
- Воспроизводимые релизные бинарники и контрольные суммы для Linux x86_64 и aarch64
- Руководство по развёртыванию на VPS: `systemd` с bind на `127.0.0.1` и необязательный Caddy HTTPS спереди

Примеры loopback `systemd` и Caddy уже есть в [`examples/wardmem.service`](examples/wardmem.service), [`examples/Caddyfile`](examples/Caddyfile) и [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md). Тегированный релиз, опубликованные бинарники и полное руководство по VPS ещё запланированы.

**v0.2**

- AMCP/1: анонимный несвязываемый MCP (`docs/AMCP-1.md`)
- Локальные эмбеддинги / векторный поиск и гибридное ранжирование FTS5 + векторы остаются в плане
- Необязательные инструменты CLI/MCP для seed-импорта и экспорта с проверками изоляции пространств имён
- Более строгие пресеты политик `wardgate` и документация по проверке аудита
- Плановая проверка резервного копирования и восстановления

Подробности архитектуры: [`docs/RFC-v0.1.md`](docs/RFC-v0.1.md).

## Лицензия

Apache-2.0. См. [`LICENSE`](LICENSE).
