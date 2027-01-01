[English](README.md) · **Русский**

# wardmem

**Общая память для ИИ-агентов: сначала безопасность, данные остаются локально.** Заметки остаются обычным Markdown, который можно читать и править. Каждая запись попадает в журнал аудита с цепочкой хешей BLAKE3, секреты отклоняются при записи, а заметки из недоверенных источников ждут в карантине, пока их не одобрит владелец или оркестратор.

[![CI](https://github.com/monxley/wardmem/actions/workflows/ci.yml/badge.svg)](https://github.com/monxley/wardmem/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/monxley/wardmem)](https://github.com/monxley/wardmem/releases/latest)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/monxley/wardmem)

## Минимальная установка за 2 минуты

Поставьте бинарник релиза и сверьте его с `SHA256SUMS` либо соберите набор **core** через Cargo.

```bash
# Linux x86_64. Другие файлы: wardmem-linux-x86_64-musl, wardmem-linux-aarch64,
# wardmem-macos-arm64, wardmem-macos-x86_64, wardmem-windows-x86_64.exe
tag=v0.8.0
asset=wardmem-linux-x86_64
curl -fsSLO "https://github.com/monxley/wardmem/releases/download/${tag}/${asset}"
curl -fsSLO "https://github.com/monxley/wardmem/releases/download/${tag}/SHA256SUMS"
grep "  ${asset}\$" SHA256SUMS | sha256sum -c -
chmod +x "$asset"
sudo install -m 0755 "$asset" /usr/local/bin/wardmem
```

```bash
cargo install wardmem --locked
```

`cargo install wardmem --locked` собирает только **core**: локальное хранилище, MCP через stdio и loopback HTTP, роли/ACL, карантин, журнал аудита и поиск FTS. Бинарники GitHub Release собираются с `--all-features`. Из git (Rust 1.89+): `cargo install --git https://github.com/monxley/wardmem --locked`.

`wardmem --version` печатает `wardmem 0.8.1`.

Укажите MCP-клиенту (Cline или любому клиенту с блоком `mcpServers`) stdio:

```json
{
  "mcpServers": {
    "wardmem": {
      "command": "wardmem",
      "args": [
        "serve",
        "--vault", "/home/you/.wardmem/vault",
        "--data-dir", "/home/you/.wardmem/data",
        "--transport", "stdio"
      ]
    }
  }
}
```

Используйте абсолютные пути. Если клиент не находит `wardmem`, задайте полный путь (`~/.cargo/bin/wardmem` после `cargo install`). Сервер сам создаёт каталоги vault и data.

Без токена stdio стартует с ролью **Agent** в пространстве `default`. Agent может читать и вызывать `memory_propose`; предложенные заметки ждут проверки. Список пространств расширяется повторяемым `--stdio-namespace notes`. Роль Owner включайте через `--owner` только для доверенного локального администратора: сессия печатает предупреждение в stderr. Подробности: [`docs/ROLES.md`](docs/ROLES.md).

## Проверенное поведение v0.7.0

Проверки stdio после чистой установки из [`scripts/release-smoke-0.7.0.sh`](scripts/release-smoke-0.7.0.sh). Без токена процесс работает как Agent в `default`: `memory_propose` даёт `PROPOSED`, а `memory_write` отклоняется. `--owner` печатает предупреждение в stderr и пишет `ACTIVE`. `WARDMEM_STDIO_ROLE=owner` завершает запуск с ошибкой.

![Сессия Agent без токена: memory_propose возвращает PROPOSED, memory_write отклоняется как unauthorized](docs/assets/wardmem-v070-agent-propose.png)

Сессия Agent без токена: чтение в `default` проходит, `memory_propose` возвращает `belief_state: PROPOSED`, а `memory_write` — `unauthorized`.

![Сессия Owner: предупреждение в stderr и memory_write возвращает ACTIVE verified](docs/assets/wardmem-v070-owner-write.png)

Сессия `--owner`: в stderr видно `WARNING: unauthenticated stdio is running with Owner privileges`, а `memory_write` возвращает `belief_state: ACTIVE` и `trust_level: verified`.

![WARDMEM_STDIO_ROLE=owner и orchestrator завершают запуск с ошибкой](docs/assets/wardmem-v070-env-role-error.png)

`WARDMEM_STDIO_ROLE=owner` и `WARDMEM_STDIO_ROLE=orchestrator` завершаются с кодом 1 и понятной ошибкой. Роли Owner и Orchestrator задаются только флагами CLI.

```bash
mkdir -p "$HOME/.wardmem/vault" "$HOME/.wardmem/data"
wardmem verify --vault "$HOME/.wardmem/vault" --data-dir "$HOME/.wardmem/data"
```

Успешный verify печатает `ok entries=… head_hash=blake3:…`.

![демо wardmem: запись, поиск, отказ секрета, предупреждение на владельческой вставке, карантин недоверенной заметки, проверка журнала](docs/assets/wardmem-demo.gif)

Запись — живое демо MCP stdio: запись, поиск, отказ секрета, владельческая вставка с предупреждением, карантин недоверенной заметки и проверка журнала. Вставка владельца, которая совпала с эвристикой инъекции, сохраняется как `verified` с предупреждением `SG-INJ-001`. Недоверенная запись с `origin_kind: web` уходит в карантин.

## Дополнительно

Необязательные возможности Cargo остаются в дереве исходников. Сборка core возвращает понятную ошибку, если вызвать команду, которая не была включена при компиляции.

| Feature | Что включает | Дополнительные crates |
|---|---|---|
| `core` (по умолчанию) | Локальное хранилище, MCP stdio + loopback HTTP, роли/ACL, карантин, аудит BLAKE3, FTS5 | нет сверх сервера core |
| `sync` | E2EE delta-sync пространств (`wardmem sync`, `wardmem fleet`) | `chacha20poly1305`, `ciborium`, `ed25519-dalek` |
| `privacy` | Tor SOCKS5, списки реле OHTTP, пуассоновский мультиплексор | внутри репозитория; отдельных crates нет |
| `advanced` | AMCP/1 и PQNoise / ML-KEM-768 (`--transport amcp`, `--pqnoise`, `invite`, `bridge`, `quarantine-reset`) | `ml-kem`, `snow`, `curve25519-dalek`, `sha2`, `x25519-dalek` плюс crypto crates sync |
| `psd-drift` | Необязательный снимок плотности | нет |

**BREAKING:** криптография и сеть вынесены в Cargo features. `cargo install wardmem` теперь ставит только `core`, без sync, AMCP, Tor/OHTTP и ML-KEM/Noise. Чтобы вернуть прежнее поведение, используйте `cargo install wardmem --features sync,privacy,advanced` или `--all-features`. Команды и флаги отсутствующих features завершаются ошибкой; скрытого отката нет.

| Команда или флаг | Feature |
|---|---|
| `wardmem sync`, `wardmem fleet` | `sync` |
| `--ohttp-relay`, `--tor-socks`, `--poisson-mean`, `--poisson-zero-ms` | `privacy` |
| `--transport amcp`, `invite`, `connect`, `bridge`, `delegate`, `quarantine-reset`, `--pqnoise` | `advanced` |

```bash
cargo install wardmem --locked --features sync
cargo install wardmem --locked --features sync,privacy,advanced
cargo build --locked --all-features
```

Серверу loopback HTTP с Bearer-токенами и ролями достаточно **только core**. `sync` нужен лишь если этот хост реплицирует пространства имён. Tor, OHTTP, мультиплексор, AMCP и PQNoise на этом пути не используются.

- Роли и миграция токенов: [`docs/ROLES.md`](docs/ROLES.md)
- Цепочка аудита: `wardmem verify --vault ./vault --data-dir ./data`
- Примеры sync, privacy и PQNoise остаются в разделах ниже.

### Другие заметки об установке

macOS: `wardmem-macos-arm64` или `wardmem-macos-x86_64` и `shasum -a 256 -c -`. Windows: `wardmem-windows-x86_64.exe`, сверка `(Get-FileHash …).Hash` с `SHA256SUMS`. `wardmem --version` печатает `wardmem 0.8.1`.

## Зачем wardmem

- Markdown — источник истины. SQLite FTS5 — индекс, который можно пересобрать.
- Уровни доверия: `verified`, `agent_draft` и `quarantined`. Поиск скрывает карантин, пока его явно не запросят.
- Источники `web`, `email` и `external_agent` сохраняются как `quarantined`, пока их не одобрит владелец или оркестратор.
- Проверки записи по умолчанию отклоняют секреты и PII (`WM-SEC-*`). Эвристики инъекций и Unicode добавляют предупреждения вроде `SG-INJ-001`.
- Каждая принятая запись, отказ, promote, revoke и retract дописывается в `audit.jsonl` с цепочкой хешей BLAKE3.
- ACL пространств имён использует хешированные токены. Loopback HTTP требует Bearer-токен.

## Сравнение

| | Хранение | Где работает | Фокус |
|---|---|---|---|
| **wardmem** | Markdown-файлы + пересобираемый индекс SQLite FTS5 | Локальный бинарник, MCP через stdio или loopback HTTP | Уровни доверия, карантин недоверенных источников, отказ секретов при записи, предупреждения инъекций/Unicode, журнал BLAKE3, ACL пространств имён |
| [basic-memory](https://github.com/basicmachines-co/basic-memory) | Markdown-файлы | Local-first, облако по желанию | Общая база знаний для людей и ассистентов |
| [MCP memory server](https://github.com/modelcontextprotocol/servers/tree/main/src/memory) | Локальный граф знаний (сущности, связи, наблюдения) | Локально, npm | Эталонная реализация памяти агента |
| [mem0](https://github.com/mem0ai/mem0) | Слой памяти: библиотека, свой сервер и облачная платформа | Библиотека / сервер / облако | Готовая память для приложений и агентов |
| [Letta](https://github.com/letta-ai/letta-code) | Среда агентов с памятью | Локальный CLI, App Server или размещённые приложения | Агенты, которые хранят и обновляют свою память |

wardmem хранит память агента обычными файлами на своей машине, записывает, кто что написал, и удерживает недоверенные записи, пока их не одобрит владелец или оркестратор.

## Статус

В **v0.8.0** установка по умолчанию собирает только **core**. Появились дельта-синхронизация дайджеста, ядро жёстких правил, бюджетный `memory_pack` и `split_note`. Курсоры `changes_since` — непрозрачные хеши записей аудита. См. [`docs/TOKEN_ECONOMY.md`](docs/TOKEN_ECONOMY.md).

В **v0.7.1** результаты MCP-инструментов ограничены по размеру и листаются страницами, чтобы хосты, которые отбрасывают слишком большие ответы, всё же доставляли правила. Агент должен передавать `next_cursor`, пока поле не исчезнет. Пустой или отсутствующий ответ не доказывает, что правил нет. См. [листание для агентов](docs/MCP-PAGING.md).

В **v0.7.0** появились [пять ролей](docs/ROLES.md). По умолчанию stdio использует роль Agent. Для старых токенов роль определяется по их правам. Перед обновлением проверьте автоматическую запись заметок.

В **v0.6.1** появились `active_rules_digest`, `changes_since`, скрытие заменённых заметок в обычном поиске, подсказки политики при отказе в доступе и поля `author` / `purpose` / `local_time`. Совместимость с v0.1 Markdown / `stdio` / loopback HTTP, v0.2 AMCP/1, v0.3 Memory Engine, v0.4 sync/ops, метриками v0.5 и исправлениями v0.6.0 сохранена. Исторические значения `dag_hash` из v0.3–v0.5 по-прежнему принимаются при verify и sync.

Заметки о выпусках: [`CHANGELOG.md`](CHANGELOG.md).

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
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked --no-default-features --features core
cargo test --locked --features sync
cargo test --locked --features privacy
cargo test --locked --features advanced
cargo test --locked --all-features
cargo test --locked --features psd-drift
```

## Архитектура (v0.1–v0.5)

| Слой | Назначение |
|---|---|
| v0.1 хранилище | Markdown как источник истины, индекс FTS5, журнал BLAKE3, проверки записи, ACL, MCP `stdio`/loopback HTTP |
| v0.2 AMCP/1 | Ячейки 4096 байт, VOPRF на Ristretto255, одноразовые токены, Noise_NK для spend, Noise_IK для mint |
| v0.3 движок | Би-темпоральный DAG (`dag_hash` / `parent_hashes`), MV-CRDT, гибридный RRF, `memory_pack`, ACT-R, `consolidate` |
| v0.4 sync/ops | E2EE delta-sync DAG, согласование PQNoise, транспорты OHTTP/Tor, пуассоновский мультиплексор, migrate/fleet/metrics |
| v0.5 metrics/ops | Разреженные распределения терминов, верность Бхаттачария \(F\) и L1 trace distance \(T\), каналы доверия, карантин аномалий, ACL post-filter, backup/аудит утечек |

Недоверенные реле видят только шифротекст. `/metrics` отдаёт счётчики и датчики, без тел заметок, токенов и ключей.

## CLI

```bash
wardmem serve --vault ./vault --data-dir ./data --transport stdio --owner --export-root ./export
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
wardmem verify --vault ./vault --data-dir ./data
wardmem reindex --vault ./vault --data-dir ./data
wardmem import-obsidian --src ./obsidian --vault ./vault --data-dir ./data --namespace notes
wardmem token add --data-dir ./data --client-id local --namespace notes --capability read --capability propose
wardmem token rotate --data-dir ./data --client-id local --namespace notes --capability read --capability propose
wardmem token revoke --data-dir ./data --client-id local
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
wardmem revoke --vault ./vault --data-dir ./data --id <id> --reason obsolete
wardmem retract --vault ./vault --data-dir ./data --id <id> --reason poisoned
wardmem consolidate --vault ./vault --data-dir ./data --namespace notes --check-drift
wardmem serve --vault ./vault --data-dir ./data --transport amcp --bind 127.0.0.1:8765
wardmem invite --data-dir ./data --namespace notes --cap read --ttl 10m
wardmem connect 'wardmem://pair?...' --for default --store "$HOME/.wardmem/amcp"
wardmem bridge --profile default --store "$HOME/.wardmem/amcp"
wardmem delegate --store "$HOME/.wardmem/amcp" --profile default --count 3 --cap read
wardmem migrate --vault ./vault --data-dir ./data --dry-run
wardmem migrate --vault ./vault --data-dir ./data --backup-dir ./backup
wardmem sync --vault ./vault --data-dir ./data --namespace notes --keygen
wardmem sync --vault ./vault --data-dir ./data --namespace notes --listen 127.0.0.1:8770
wardmem sync --vault ./vault --data-dir ./data --namespace notes --peer 127.0.0.1:8770
wardmem fleet --vault ./vault --data-dir ./data
wardmem fleet --vault ./vault --data-dir ./data --health --config ./fleet.json
wardmem --version
wardmem audit-leakage --vault ./vault --data-dir ./data --threshold 0.02
wardmem backup --vault ./vault --data-dir ./data --out ./wardmem.wmbak --verify
wardmem doctor --vault ./vault --data-dir ./data --json
wardmem verify --vault ./vault --data-dir ./data --json
```

`token add` читает токен из `--token-env`, stdin либо генерирует его и печатает один раз. Токены в открытом виде никогда не хранятся.

Для доверенной сессии Owner добавьте `--owner` в массив `args`. Сервер выдаст предупреждение в stderr. [Роли и переход с 0.6.x](docs/ROLES.md). Loopback HTTP требует Bearer-токен и отклоняет bind не на loopback. Публичные значения Host/Origin принимаются только если они указаны через `--allowed-host` / `--allowed-origin`.

`import-obsidian` обходит исходное хранилище с `follow_links(false)`, пропускает скрытые каталоги, отклоняет symlink, выходящие за пределы, запускает проверку записи и не изменяет исходные файлы. Уровень доверия по умолчанию — `agent_draft`. `--trust verified` доступен только владельцу. `--dry-run` сообщает количества и ID пропущенных правил без записи.

## Инструменты MCP

| Инструмент | Возможность | `readOnlyHint` |
|---|---|---|
| `memory_search` | `read` | true |
| `active_rules_digest` | `read` | true |
| `changes_since` | `read` | true |
| `memory_get` | `read` | true |
| `memory_pack` | `read` | true |
| `memory_propose` | `propose` | false |
| `memory_write` | `write_verified` | false |
| `memory_promote` | `promote` | false |
| `memory_revoke` | `promote` | false |
| `memory_retract` | `promote` | false |
| `memory_history` | `read` | true |
| `memory_verify` | `read` кроме `external_agent` | true |
| `memory_export_md` | владелец, только `stdio` | false |
| `memory_reindex` | владелец, только `stdio` | false |
| `split_note` | `write_verified` | false |

`memory_search`, `memory_get` и `memory_history` принимают `as_of` для чтения на момент времени.

`active_rules_digest` принимает обязательный `namespace` и возвращает активные правила. Минимальный уровень доверия по умолчанию — `agent_draft`. `rules_version` описывает весь подходящий срез, а не одну страницу. Результаты режутся по лимиту размера MCP: передавайте `next_cursor`, пока поле не исчезнет. Необязательный `if_version` возвращает `not_modified`, если срез не изменился. Необязательный `since_version` возвращает тела добавленных и изменённых правил плюс id заменённых, отозванных и удалённых. `mode: "core"` возвращает ядро жёстких правил. См. [`docs/TOKEN_ECONOMY.md`](docs/TOKEN_ECONOMY.md).

`changes_since` принимает необязательный `namespace` и непрозрачный `cursor` (предыдущий `next_cursor`, хеш записи аудита). Для следующей страницы передайте `next_cursor` с тем же фильтром. Курсор продвигается только до последнего видимого изменения. Отсутствующий, невидимый или поддельный курсор возвращает `full_resync_required`. Оба инструмента ограничивают `limit` диапазоном 1–200 и по умолчанию берут 50. Подробности: [`docs/MCP-PAGING.md`](docs/MCP-PAGING.md).

Поиск скрывает закрытые и заменённые записи. Для просмотра старых версий укажите `include_superseded: true`. Фильтр `author` ищет точное совпадение, `purpose` — буквальную подстроку. При записи можно передать `author`, `purpose` и `local_time` (до 64, 256 и 40 байт соответственно). Эти поля не влияют на права доступа.

## Loopback HTTP

```bash
wardmem token add --data-dir ./data --client-id local --namespace notes --capability read --capability write_verified --capability promote
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
```

Передавайте напечатанный токен как `Authorization: Bearer <YOUR_TOKEN>`.

### MCP-мост через SSH-туннель

Держите `wardmem serve --transport http` на loopback. Локальный MCP-клиент может говорить по stdio с `contrib/wardmem_bridge.py`, который открывает ограниченный SSH-проброс к `127.0.0.1:8765` на хосте памяти.

Храните секреты с режимом `0600`:

```text
~/.config/wardmem/tunnel.conf
~/.config/wardmem/default-agent.token
~/.config/wardmem/tunnel_ed25519
```

`~/.config/wardmem/tunnel.conf`:

```json
{
  "ssh_key": "~/.config/wardmem/tunnel_ed25519",
  "ssh_user": "wardmem-tunnel",
  "ssh_host": "memory-host.example.com",
  "remote_host": "127.0.0.1",
  "remote_port": 8765,
  "mcp_path": "/mcp"
}
```

```bash
python3 contrib/wardmem_bridge.py --profile default --config-dir ~/.config/wardmem
```

Каталог задаётся через `--config-dir` или `WARDMEM_CONFIG_DIR`, профиль — через `--profile` или `WARDMEM_PROFILE`. Мост не печатает токены, ключи и адреса хостов. После обрыва туннеля он перезапускает ssh, заново инициализирует MCP-сессию, один раз повторяет только безопасные для чтения вызовы и не повторяет вслепую изменяющие инструменты вроде `memory_write`.

## Более ранние транскрипты

GIF в шапке — демо stdio выше. Старые транскрипты одноразовых стендов лежат в `docs/assets/`:

- v0.5.0: [`docs/assets/wardmem-v050-live-demo.txt`](docs/assets/wardmem-v050-live-demo.txt)
- v0.4.0: [`docs/assets/wardmem-v040-live-demo.txt`](docs/assets/wardmem-v040-live-demo.txt)

## Сквозные примеры

Все значения ниже — синтетические заполнители (`127.0.0.1`, `example.com`, `<YOUR_TOKEN>`, вымышленные хеши). Не вставляйте настоящие ключи и боевые адреса.

### Запись, поиск `as_of`, pack, retract

Запустите локальный MCP-сервер с `--stdio-role orchestrator --stdio-namespace notes` и отправьте JSON-RPC по `stdio` (или Streamable HTTP `/mcp` с `Authorization: Bearer <YOUR_TOKEN>`):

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

## Модель безопасности

| Угроза | Что wardmem делает на самом деле |
|---|---|
| Кража Markdown или SQLite | Локальное хранилище; токены хранятся как хеши |
| Секрет или PII в записи | Режим `--guard-mode reject` по умолчанию отклоняет запись (`write rejected by guard: WM-SEC-…`) и пишет `reject_secret` в журнал аудита |
| Совпадение с эвристикой инъекции или Unicode | Добавляет предупреждения вроде `SG-INJ-001`. Владельческий `memory_write` всё ещё может сохранить заметку как `verified` с этими предупреждениями. Propose/write не-владельца с таким совпадением сохраняется как `quarantined` |
| Недоверенный источник (`web`, `email`, `external_agent`) | Сохраняется как `quarantined` / `QUARANTINED`, пока владелец не повысит заметку |
| Утечка между пространствами имён | ACL на хешированных токенах |
| Сетевой наблюдатель связывает MCP-вызовы | Ячейки AMCP/1 4096 байт, VOPRF, Noise_NK |
| Недоверенное реле sync | E2EE ChaCha20-Poly1305 с монотонным `seq` и AAD `(seq \|\| direction \|\| version)`; реле видит шифротекст |
| Поддельные или чужие узлы sync | Пересчёт `content_hash` / `dag_hash`, проверка родителей и циклов, confinement пути к namespace, без тихой перезаписи |
| Удалённый пир сам ставит `verified` | Синхронизированные заметки получают `quarantined` или `agent_draft` до локального promote; проверки записи сохраняются |
| Ложный отказ на границе эпохи | `epoch_lag = 1` |
| Сбор трафика «сейчас, расшифровка потом» | PQNoise `X25519 + ML-KEM-768` входит в ключи сессии sync и привязан к transcript handshake; ключи затираются при drop |
| Даунгрейд PQNoise | PQ-слушатель отвергает классических клиентов `SYNC1` |
| Корреляция IP клиента и реле | Список OHTTP-провайдеров и Tor `.onion` v3 через SOCKS5 |
| Анализ простоя и нагрузки | Пуассоновский мультиплексор, по умолчанию 1 ячейка/с |
| Сбор метрик | Только счётчики и датчики, без текста заметок |
| Зондирование namespace по тексту ошибки | Единый `unauthorized` для закрытых и отсутствующих id |
| Утечка pack между namespace | Post-filter assert и `wardmem_acl_violation_blocked_total` |
| Отравленный propose | Оценка аномалии по trace distance может отправить заметку не-владельца в карантин |

Держите `wardmem` на loopback. Публикуйте OHTTP или скрытый сервис Tor перед `127.0.0.1:8765`. Не делайте bind AMCP или sync на публичный интерфейс.

## Доверие, карантин и promote

```bash
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
```

Заметки в карантине не попадают в обычный поиск. `include_quarantined: true` требует возможность `promote`. Promote владельца — оператор, который выводит заметку из поглощающего состояния карантина.

Политика хранится в `data/wardmem.json`:

```json
{
  "quarantine_first_namespaces": ["protected"],
  "consolidation_fidelity_min": 0.90,
  "anomaly_threshold": 0.55,
  "leakage_threshold": 0.02
}
```

## Поздние заметки об архитектуре

- **v0.2 AMCP/1:** анонимный несвязываемый MCP. См. [`docs/AMCP-1.md`](docs/AMCP-1.md)
- **v0.3 Memory Engine:** би-темпоральный Merkle-DAG BLAKE3, гибридный поиск, `memory_pack`. См. [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md)
- **v0.4–v0.6:** E2EE sync, PQNoise, migrate/fleet/metrics, tombstone при reindex, деревья Merkle RFC 6962. См. [`CHANGELOG.md`](CHANGELOG.md)
- Удалённый HTTPS только за TLS reverse-proxy: [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md)

## Бенчмарки

Воспроизводимые smoke-цифры находятся в [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

```bash
cargo run --locked --example bench -- 1000
cargo run --locked --example bench -- 10000
```

## Ограничения

- Эвристики записи — это совпадения с шаблонами. Они не доказывают намерение, личность или то, что заметке можно следовать. Отсутствие предупреждения не является сертификатом безопасности.
- Владельческая stdio-сессия может сохранить заметку, которая совпала с эвристикой инъекции. Запись проходит с предупреждением вроде `SG-INJ-001`.
- Оценки аномалий, KL drift и расстояния SimHash — классические эвристики. Пустые или крошечные namespace остаются на консервативном недоверенном prior, пока нет хотя бы двух базовых образцов.
- Опубликованные smoke-цифры в [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) включают запись 10 000 заметок за 116015 мс на машине того прогона. Поиск в той же таблице оставался заметно ниже 1 мс. Это измерения одного запуска.
- `cargo install wardmem --locked` собирает набор `core` по умолчанию. Бинарники релиза собираются с `--all-features`.
- Команды установки рассчитаны на файлы релиза `v0.8.0`.

## Структура

```text
src/mcp.rs          rmcp server, stdio + loopback HTTP, /metrics
contrib/            самовосстанавливающийся MCP-мост через SSH-туннель и тесты
src/main.rs         full CLI
src/engine/         v0.3 Memory Engine + v0.5 информационные метрики / каналы доверия
src/amcp/           v0.2 AMCP/1 + v0.4 PQNoise / OHTTP / Tor / Poisson
src/sync/           v0.4 E2EE DAG delta-sync
src/ops/            migrate + fleet + backup + аудит утечек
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
server.json         метаданные MCP Registry
```

## Ссылки

- Исходники: [github.com/monxley/wardmem](https://github.com/monxley/wardmem)
- Имя в MCP Registry: `mcp-name: io.github.monxley/wardmem`
- Соседние локальные инструменты: [`wardgate`](https://github.com/monxley/wardgate), [`skill-gate`](https://github.com/monxley/skill-gate)

## Лицензия

Apache-2.0. См. [`LICENSE`](LICENSE).
