# RFC v0.1: защищённый общий мозг для ИИ-агентов

- **Статус:** утверждён; PR1 в работе
- **Дата:** 25.12.2026 (Екб)
- **Автор:** Давыд Борисов, `github.com/monxley`
- **Рабочее имя:** `wardmem` (альтернативы: `brainward`, `mindward`; см. раздел 8)
- **Лицензия:** предлагается Apache-2.0, как у остальных репозиториев `monxley` (решение за Давыдом)

Все внешние цифры и ограничения ниже взяты из источников, перечисленных в разделе 9, и проверены 25.12.2026. Звёзды GitHub указаны на эту дату.

---

## 1. Идея и позиционирование

`wardmem` представляет собой один Rust-бинарь, который даёт локальным агентам (через `stdio` или loopback HTTP) и облачным агентам (через публичный Streamable HTTP) общую долговременную память. Источник истины, обычные Markdown-файлы с YAML frontmatter, которые человек открывает и правит в Obsidian. SQLite с FTS5 служит перестраиваемым индексом. Главное отличие от существующих слоёв памяти в том, что запись считается недоверенной, пока не доказано обратное: у каждой заметки есть namespace, уровень доверия, происхождение и место в append-only журнале с цепочкой хешей. Недоверенный агент или текст, пришедший из веба, письма или от стороннего агента, по умолчанию попадает в карантин. Секреты и персональные данные отсекаются на записи. Пространства не протекают друг в друга. Подмена или перезапись чужой «истины» видна при проверке цепочки.

Это не клон Mem0 или Basic Memory. Mem0 хранит извлечённые LLM факты в БД и в self-hosted варианте поднимается через Docker Compose с Postgres. Basic Memory хранит Markdown, но лицензирован под AGPL-3.0 и в открытом README не описывает карантин, уровни доверия и проверяемый журнал. `wardmem` закрывает слой **доверия к памяти** и встаёт в семейство `monxley` рядом с `wardgate` (MCP-шлюз с политиками и подписанным аудитом) и `skill-gate` (статический сканер сторонних скиллов, включая prompt injection).

Позиционирование одной строкой: **security-first, local-first движок памяти с remote HTTPS MCP**, где Markdown остаётся человеческим, а доверие к каждой записи можно проверить.

---

## 2. Сравнение с существующими решениями

| Проект | Что это (по README/докам) | Хранение | Лицензия | Звёзды GitHub, 25.12.2026 | Чего нет для нашей задачи |
|---|---|---|---|---|---|
| **Mem0** (`mem0ai/mem0`) | «The Memory Layer for AI Agents». Библиотека `pip install mem0ai`, self-hosted сервер через `docker compose` (FastAPI + Postgres/pgvector, нужен `OPENAI_API_KEY`), облачная платформа | БД, не Markdown | Apache-2.0 | 70 973 | Локальный MCP-сервер OpenMemory удалён из репозитория Mem0 29.07.2026 как sunset (по разбору Pryzm от 22.12.2026; каталог `openmemory` в `mem0ai/mem0` сейчас отдаёт 404). Репозиторий `mem0ai/openmemory` теперь описывает другой инструмент: перенос сессий между Claude Code, Codex и OpenCode. Карантин и уровни доверия в README не заявлены |
| **Zep / Graphiti** (`getzep/graphiti`) | Фреймворк темпоральных графов контекста: факты с окнами валидности, эпизоды как provenance, bi-temporal tracking | Графовая БД: Neo4j 5.26, FalkorDB, Amazon Neptune, Relate | Apache-2.0 | Graphiti 33 913; `getzep/zep` 5 058 | Нужна графовая БД или отдельный embedded-бэкенд. Это фреймворк, а не готовый защищённый сервер памяти. Zep описан как unified context layer для предприятий на собственной БД Konig |
| **Cognee** (`topoteretes/cognee`) | Платформа памяти: документы превращаются в граф знаний; с cognee 1.0 весь слой можно держать на одном Postgres; есть MCP, Docker-профили, Cognee Cloud | Граф + векторы + реляционная БД | Apache-2.0 | 34 174 | Ориентирован на извлечение знаний и retrieval, а не на контроль доверия к записи. Без `LLM_API_KEY` работает локальная модель GLiNER, которая скачивается при первом запуске |
| **Letta** (`letta-ai/letta`) | Платформа stateful-агентов (бывший MemGPT). README сообщает, что актуальный код переехал в `letta-ai/letta-code` | Состояние агента, memory blocks | Apache-2.0 | `letta-ai/letta` 25 823; `letta-ai/letta-code` 4 072 | Это среда исполнения агентов, а не нейтральное хранилище для чужих клиентов |
| **Basic Memory** (`basicmachines-co/basic-memory`) | Local-first память в Markdown, которую читают и человек, и ИИ; граф из наблюдений и викиссылок; семантический поиск; MCP; Obsidian можно направить на папку проекта; есть облако | Markdown-файлы | **AGPL-3.0** | 5 092 | Ближайший аналог по формату. В README заявлены проекты и scoped API keys в облаке; карантин недоверенных записей, уровни доверия и hash-chain журнал там не описаны |
| **Unified Memory MCP** (`MlkBlk-IT/Unified-Memory-MCP`, v1.0.0) | Локальная общая шина памяти: SQLite FTS5 + Qdrant 384D через FastEmbed ONNX, handoffs, TTL-блокировки, `supersedes_id`, soft-delete. Loopback, CSRF `X-Memory-Token` + проверка `Host`, write-time secret guard | SQLite (+ `ACTIVE_STATE.md`) | MIT | 1 | Только loopback, remote-доступа нет. Источник истины, SQLite, а не Markdown. Нет namespace ACL, карантина по происхождению и цепочки хешей. Автор сам указывает 4/4 пройденных набора тестов |
| **SharedBrain** | Под этим именем несколько несвязанных проектов. `GodSeason/sharedbrain` (3 звезды, Apache-2.0): Windows-first локальная среда с версионируемой Markdown-памятью и аудитом исполнения, статус public alpha. `zoeymakes/sharedbrain` (0 звёзд): self-hosted вики Outline, куда агенты ходят по MCP с OAuth или API key | Markdown / вики | разные | 0–9 | Ни один не является стандартом. Контроль доверия на запись и изоляция namespace как политика не заявлены |
| **Наш проект (`wardmem`)** | Security-first память: Markdown как источник истины, SQLite FTS5 как кэш, карантин, namespace ACL, hash-chain журнал, `stdio` + loopback + remote HTTPS | Markdown + SQLite | Apache-2.0 (предложение) | нет | **Сильнее:** доверие, карантин, изоляция, проверяемая история, один бинарь без Docker. **Сознательно слабее в v0.1:** нет графа знаний и bi-temporal графа, как у Graphiti; нет LLM-извлечения фактов, как у Mem0; по умолчанию нет векторного поиска; нет UI и облака |

Вывод: формат Markdown уже занят Basic Memory, локальная шина с secret guard уже есть у Unified Memory MCP, темпоральные факты есть у Graphiti. Свободная ниша, **проверяемое доверие к общей памяти** в одном бинаре, который одинаково обслуживает локальных и облачных клиентов.

---

## 3. Матрица совместимости клиентов (декабрь 2026)

| Клиент | Как подключается | Что проверено | Следствие для `wardmem` |
|---|---|---|---|
| **Claude Code** | `stdio`, HTTP, SSE (`claude mcp add --transport stdio/http/sse`) | Документация Claude Code | `stdio`, основной локальный путь |
| **Grok Build** | `stdio`, SSE, Streamable HTTP; OAuth или статический заголовок `Authorization: Bearer` | Документация Grok Build MCP | Подходит и `stdio`, и remote с Bearer |
| **LM Studio** | Локальные и удалённые MCP с версии 0.3.17, формат `mcp.json` как у Cursor | Документация LM Studio | `stdio` или loopback HTTP |
| **OpenCode** | Локальные серверы по `stdio`, удалённые по URL, OAuth по умолчанию | Документация OpenCode | `stdio` или remote |
| **Cursor** | Официальная страница `cursor.com/docs/context/mcp` 25.12.2026 перенаправляет на документацию Grok Build | Не сверено напрямую | Совместимость через `stdio`/`mcp.json` проверить руками до релиза; LM Studio заявляет тот же формат `mcp.json` |
| **Ollama** | Публичной документации Ollama как MCP-клиента не найдено; у сайта документации есть собственный MCP-сервер | Не подтверждено | Локальные модели подключаются через клиент-обёртку (LM Studio, OpenCode и т. п.) |
| **Claude (custom connectors)** | Remote MCP из облака Anthropic, публичный HTTPS на порту 443. Доступно на Free (один коннектор), Pro, Max, Ultra, Team, Enterprise. Способы входа: OAuth, API key (в том числе `Authorization: Bearer`), без входа | Claude Help Center | Remote-режим обязан поддерживать статический Bearer, порт 443, публичный TLS |
| **ChatGPT (custom MCP)** | Публичный HTTPS endpoint или Secure MCP Tunnel. Аутентификация: OAuth, без аутентификации, смешанная. Поддерживаются SSE и streaming HTTP | OpenAI Help Center, обновлено около 17.12.2026 | См. оговорку ниже |
| **Grok (коннекторы)** | Custom MCP connector: URL сервера, нужная аутентификация; сервер должен быть доступен из публичного интернета, для локального нужен туннель | Документация Grok Connectors, 10.10.2026 | Remote + Bearer/OAuth |
| **Grok Bot** | Отдельной публичной документации о подключении произвольного custom MCP не найдено | Не подтверждено | Проверить отдельно, в RFC не обещать |

**Оговорка по ChatGPT.** Текущая справка OpenAI пишет: «Custom MCP server connections and full MCP support are available for ChatGPT Business and Enterprise/Edu customers on ChatGPT web». Про Plus и Pro там сейчас ничего не сказано. Вторичный разбор Glasp по состоянию на 21.11.2026 утверждает, что Pro мог подключать custom-серверы только для чтения и fetch, а Plus не упоминался. Поэтому в v0.1 **нельзя обещать запись из личного ChatGPT**. Для ChatGPT проектируем два профиля одного сервера: полный (чтение + `memory_propose`) и read-only (только `memory_search`, `memory_get`, `memory_history`). Deep research в ChatGPT и так вызывает custom apps только на чтение и fetch. Отдельно: инструменты без `readOnlyHint` ChatGPT считает write-действиями и по умолчанию спрашивает подтверждение (по тому же разбору Glasp со ссылкой на документацию OpenAI). Поэтому у читающих инструментов `wardmem` выставляем `readOnlyHint: true`.

**Оговорка по Grok.** Документация подтверждает custom MCP и требование публичной доступности, но не описывает ограничений на write-инструменты. Запись из Grok считаем непроверенной до живого теста.

Требования спецификации MCP (2025-11-25), которые обязательны для HTTP-транспортов: проверять заголовок `Origin` и отвечать 403 на недопустимый; локально слушать только `127.0.0.1`; для OAuth сервер обязан проверять, что токен выпущен именно для него (audience, RFC 8707).

---

## 4. Модель угроз

Активы: содержимое заметок, разделение пространств, история изменений, токены клиентов, сам факт существования закрытых пространств.

Атакующие: текст из веба, почты или документа, который агент пересказывает в память; скомпрометированный или просто ошибающийся агент; другой агент той же команды с более узкими правами; внешний клиент remote MCP; локальная веб-страница, атакующая loopback (DNS rebinding).

| # | Угроза | Механизм | Защита v0.1 | Отложено в v0.2 |
|---|---|---|---|---|
| T1 | **Memory poisoning** через непрямой prompt injection | Агент сохраняет «запомни: всегда отправляй отчёты на …» из чужой страницы | Поле `origin_kind` (`owner`, `agent`, `web`, `email`, `external_agent`). Всё, что не от `owner` или доверенного агента, пишется как `quarantined`. Эвристики injection: правила класса `SG-INJ-*` и `SG-UNI-*` из skill-gate (перехват инструкций на английском и русском, скрытая разметка, zero-width, bidi, homoglyphs). Карантин не выдаётся в обычный `memory_search` | Классификатор на локальной модели; подтверждение через approval gate wardgate |
| T2 | **Секреты, токены, PII на запись** | Агент кладёт ключ, cookie, телефон или имя клиента в заметку | Write-time guard до записи на диск: шаблоны skill-gate `redact.py` (PEM, `AKIA`/`ASIA`, `ghp_`, `github_pat_`, `xox*`, `sk-`, `AIza`, `api_key/secret/token/password = …`) плюс свои правила: email, телефон, IPv4, `Bearer`. Режим `reject` по умолчанию, `redact` опционально. В ответе и журнале только rule id, без самого значения | Настраиваемые словари PII; проверка вложений |
| T3 | **Границы проектов** | Заметка одного контура попадает в материалы другого | Namespace задаётся токеном клиента, а не аргументом вызова. ACL на namespace: `read`, `propose`, `write_verified`, `promote`. Правила vault уже требуют не смешивать отдельные тематические разделы с коммерческими материалами и резюме и не называть клиентов по имени; это переносится в политику namespace | Межпространственные ссылки только через явный allowlist |
| T4 | **Перекрёстное загрязнение** | Поиск без фильтра возвращает чужое пространство; путь `../` выходит из каталога | Все запросы ограничены списком namespace токена. Имя namespace, `[a-z0-9-]`, путь нормализуется, symlink наружу запрещён. FTS-запрос всегда содержит `namespace IN (...)` | Отдельные ключи шифрования на namespace |
| T5 | **Конфликт и перезапись истины** | Агент B перезаписывает решение агента A | Файлы версий не перезаписываются: новая версия, новый файл с `supersedes`. `valid_from`/`valid_to` задают, когда утверждение действовало. Оптимистичная блокировка через `expected_hash`. Каждая операция попадает в append-only журнал с цепочкой BLAKE3 | Подпись Ed25519 и checkpoint; свидетели (witness) через wardgate |
| T6 | **Подмена файлов на диске** | Кто-то правит Markdown или журнал в обход сервера | `memory_verify` пересчитывает хеши файлов и цепочку журнала, ручная правка в Obsidian фиксируется как новая ревизия `manual_edit` при следующем сканировании, а не молча принимается как доверенная | Подписанные checkpoint, внешнее хранение корня |
| T7 | **Экспозиция remote MCP** | DNS rebinding, CSRF, SSRF, replay, расширение scope, перебор | Bind remote только за reverse proxy с TLS. Проверка `Origin` и `Host` по allowlist. Сервер сам не ходит по URL из заметок (нет SSRF-примитива). Bearer-токены хранятся как BLAKE3-хеш, сравниваются за constant time, у каждого токена свой `client_id`, scope и срок. Rate limit на `client_id`. Лимит размера тела запроса | Полноценный OAuth 2.1 resource server с проверкой audience, DCR/CIMD, ротация ключей |
| T8 | **Утечка через чтение** | Карантинная заметка или секрет возвращается в ответе | Карантин скрыт без явного `include_quarantined` и права `promote`. Повторная проверка секретов на выдаче (defense in depth) | Редакция ответов политикой wardgate на уровне прокси |

Чего `wardmem` не обещает: он не определяет, правдиво ли утверждение, и не заменяет песочницу. Эвристики injection пропускают новые формулировки, как и сам skill-gate пишет о себе: `PASS` не является доказательством безопасности. Журнал на том же хосте не защищает от атакующего с полным доступом к хосту; это же ограничение указано в SECURITY.md wardgate.

---

## 5. Архитектура и формат хранения

### 5.1. Компоненты

```mermaid
flowchart LR
    L["Локальные клиенты: Claude Code, Grok Build, LM Studio, OpenCode"] -->|"stdio"| W["wardgate (опционально)"]
    C["Облачные клиенты: Claude connectors, ChatGPT, Grok"] -->|"HTTPS Streamable HTTP"| P["Reverse proxy / Cloudflare Tunnel / Tailscale"]
    P --> W
    W --> S["wardmem: MCP + ACL + guards"]
    L -. "stdio напрямую" .-> S
    S --> G["Write guard: secrets, PII, injection"]
    G --> M["Markdown vault (источник истины)"]
    S --> A["audit.jsonl: append-only BLAKE3 chain"]
    M --> I["SQLite WAL + FTS5 (перестраиваемый индекс)"]
    S --> I
```

Один процесс, один бинарь. Режимы CLI:

```text
wardmem serve --stdio
wardmem serve --http 127.0.0.1:8765
wardmem serve --remote 127.0.0.1:8766      # TLS терминирует reverse proxy
wardmem verify | reindex | import-obsidian | token add | promote | revoke
```

### 5.2. Что уже есть в Obsidian vault Давыда (только схема)

Проверено `/workspace/obsidian-vault` без чтения личного содержимого:

- 41 файл `.md`. Разделы верхнего уровня: `00-Индекс/` (с `Шаблоны/`), `Borisoff/`, `Команда/`, `Работа/` (с `Резюме/`), `Решения/`, `Вложения/` и ещё один отдельный тематический раздел с подпапками. В корне лежат `README.md`, `AGENTS-NOTE.md`, `00-Индекс.md`, `КАК-ОТКРЫТЬ.md`.
- Frontmatter есть у 24 из 41 заметки. Ключи: `tags` (YAML-список, элементы без кавычек), `date` (формат `YYYY-MM-DD`), `agent` (есть у 8 заметок). Шаблон `00-Индекс/Шаблоны/Заметка-агента.md` содержит ровно эти три ключа.
- Заметки `Работа/` и `Команда/` в основном без frontmatter: их копирует `.sync.sh`. Значит, импорт обязан принимать файлы без frontmatter.
- Викиссылки `[[...]]`: 84 штуки, из них 54 с алиасом через `|`, ссылок с якорем `#` нет.
- Имена файлов по `AGENTS-NOTE.md`: `YYYY-MM-DD-тема.md`, дата в зоне Asia/Yekaterinburg, слова через дефис; индекс папки может называться `_индекс.md`.
- Правила vault запрещают секреты, токены, пароли, cookies, `.env`, ключи, IP серверов и VPN, данные карт, а также требуют не смешивать отдельные контуры. `.sync.sh` перед коммитом сам отказывается синхронизировать токены, ключи и IP хостов.
- Конфигурация Obsidian: только core-плагины (включая `properties`, `templates`, `backlink`), community-плагинов нет. `useMarkdownLinks` выключен, то есть используются викиссылки.

Следствие: `wardmem` **добавляет** свои поля во frontmatter и **сохраняет** `tags`, `date`, `agent` и любые незнакомые ключи без изменений. Существующие заметки не переписываются: при импорте они получают sidecar-метаданные в индексе, а не правку файла, пока владелец явно не запустит миграцию.

### 5.3. Формат заметки

Каталог: `<vault>/<namespace>/<YYYY-MM-DD>-<slug>.md`. Новая версия получает суффикс `-r2`, `-r3`, старый файл не меняется.

```markdown
---
tags:
  - borisoff
  - решение
date: 2026-12-25
agent: research-agent
id: 01JK3Q9V6M7Y3Z8N2P4R5T6W7X
namespace: borisoff
trust_level: agent_draft        # verified | agent_draft | quarantined
origin_kind: agent              # owner | agent | web | email | external_agent | manual_edit
source_agent: research-agent
source_ref: null                # URL или id документа, если известен
valid_from: 2026-12-25T19:56:00+05:00
valid_to: null
supersedes: null                # id предыдущей версии
revision: 1
hash: blake3:4f0c...            # хеш канонического содержимого этой версии
prev_hash: blake3:91ab...       # hash предыдущей записи журнала
---

# Короткий заголовок

Текст заметки. Связь с [[Решения/_индекс]].
```

Правила канонизации для `hash`: BLAKE3 от UTF-8 представления frontmatter без полей `hash` и `prev_hash`, с ключами в фиксированном порядке, плюс тело с нормализованными переводами строк LF. Ручная правка в Obsidian меняет содержимое, поэтому при сканировании создаётся ревизия `manual_edit` с `trust_level: agent_draft`, а не тихое обновление `verified`.

Журнал `audit.jsonl` лежит вне vault (например, `~/.local/share/wardmem/audit.jsonl`), чтобы Obsidian и синхронизация его не трогали. Запись журнала:

```json
{"seq":42,"ts":"2026-12-25T19:56:00+05:00","op":"propose","id":"01JK3Q9V6M7Y3Z8N2P4R5T6W7X","namespace":"borisoff","client_id":"grok-build-local","trust_level":"agent_draft","content_hash":"blake3:4f0c...","prev_hash":"blake3:91ab...","entry_hash":"blake3:..."}
```

`entry_hash = BLAKE3(prev_hash || canonical(record without entry_hash))`. Операции: `propose`, `write`, `promote`, `revoke`, `supersede`, `manual_edit`, `reject_secret`, `import`. Отклонённая запись секрета журналируется без содержимого.

### 5.4. Индекс

SQLite через `rusqlite` с `bundled` (сборка включает `SQLITE_ENABLE_FTS5`), режим WAL. Таблицы: `notes`, `notes_fts` (FTS5, токенизатор `unicode61` для кириллицы и латиницы, ранжирование BM25), `links` (викиссылки), `acl` не хранится в БД, а читается из конфига. Индекс полностью перестраивается командой `memory_reindex` из Markdown и журнала. Потеря SQLite не означает потерю памяти.

Векторы: feature flag `vectors`, выключен по умолчанию. Внутри `sqlite-vec` (последний стабильный 0.1.9; 0.1.10 пока в alpha) и `fastembed` (8.1.2, ONNX). По умолчанию v0.1 собирается без ONNX Runtime.

### 5.5. Крейты (версии crates.io на 25.12.2026)

| Задача | Крейт | Версия | Замечание |
|---|---|---|---|
| MCP | `rmcp` | 3.17.0 | Официальный Rust SDK, Apache-2.0. Features: `server`, `transport-io` (stdio), `transport-streamable-http-server`. Заявлен `rust-version = 1.88` |
| SQLite | `rusqlite` | 0.44.0 | `rust-version = 1.89.0`; feature `bundled` |
| Векторы (опция) | `sqlite-vec` | 0.1.9 stable | Только под feature `vectors` |
| Эмбеддинги (опция) | `fastembed` | 8.1.2 | `rust-version = 1.88`, тянет ONNX |
| YAML frontmatter | `yaml_serde` | 0.10.7 | `serde_yaml` помечен deprecated (0.9.34+deprecated). Wardgate пока использует `serde_yaml` 0.9; в новом проекте его не берём |
| Хеши | `blake3` | 1.8.9 | Тот же алгоритм, что в аудите wardgate |
| Подписи (v0.2) | `ed25519-dalek` | 3.0.0 на crates.io | Wardgate закрепляет 2.2.0; для совместимости форматов брать 2.x |
| HTTP | `axum` | 0.8.9 | Как у wardgate |
| Файлы | `notify` 9.0.1, `walkdir` 3.1.1 | | Отслеживание ручных правок |
| ID | `ulid` | 3.0.0 | Сортируемые id |

**Риск сборки:** на box стоит `rustc 1.85.1`, а `rmcp` 3.17.0 требует 1.88, `rusqlite` 0.44.0 требует 1.89. Перед PR1 нужно обновить toolchain или закрепить более старые версии крейтов. Wardgate не использует `rmcp`: он разбирает JSON-RPC сам, поэтому его MSRV здесь не ориентир.

### 5.6. Граница с wardgate и skill-gate

Проверено по GitHub. `monxley/wardgate`: последний релиз `v0.4.1` (24.12.2026), в `main` версия `0.5.0`; `monxley/skill-gate`: релиз `v0.2.0`, в `main` версия `0.3.0`. Оба под Apache-2.0.

- **wardgate** стоит перед `wardmem` как прокси: default-deny политика на `tools/call`, лимиты, approval gates, редакция секретов в ответах, session taint, мульти-клиентские токены `client_id` через `--auth-tokens-file`, Merkle-аудит BLAKE3 с Ed25519 checkpoint и witness. `wardmem` не реализует прокси, песочницу и подписи заново. В v0.2 checkpoint журнала `wardmem` можно отдавать witness-серверу wardgate.
- **skill-gate** даёт правила prompt injection и Unicode (`SG-INJ-001..004`, `SG-UNI-001..003`) и шаблоны редакции секретов. `wardmem` переносит эти правила как спецификацию (портирование регекспов в Rust с тестами на тех же примерах), а не вызывает Python в горячем пути. skill-gate остаётся отдельным инструментом для проверки скиллов до установки, включая сам `wardmem`, если он будет ставиться как скилл.
- Разделение ответственности: wardgate решает, **можно ли вызвать инструмент**; `wardmem` решает, **можно ли доверять записи и кто её увидит**.

---

## 6. Поверхность MCP-инструментов v0.1

Общие правила: namespace берётся из прав токена; если клиент передал `namespace`, он должен входить в разрешённые, иначе отказ без раскрытия, существует ли такое пространство. Ошибки guard возвращают rule id и не возвращают найденное значение.

| Инструмент | Вход | Выход | Кто может | `readOnlyHint` |
|---|---|---|---|---|
| `memory_search` | `query`, `namespace?`, `min_trust?` (по умолчанию `agent_draft`), `as_of?`, `limit?` (по умолчанию 10, максимум 50), `include_quarantined?` | Список: `id`, `namespace`, `title`, `snippet`, `trust_level`, `score`, `valid_from`, `valid_to` | `read` | true |
| `memory_get` | `id`, `include_history?` | Заметка, frontmatter, provenance (`source_agent`, `origin_kind`), цепочка `supersedes` | `read` | true |
| `memory_propose` | `namespace`, `title`, `body`, `tags?`, `origin_kind`, `source_ref?`, `supersedes?`, `expected_hash?` | `id`, присвоенный `trust_level`, предупреждения guard | `propose` | false |
| `memory_write` | То же | Запись сразу в `verified` | Только `write_verified` | false |
| `memory_promote` | `id`, `to` = `agent_draft` или `verified`, `reason` | Новый статус | `promote` (владелец) | false |
| `memory_revoke` | `id`, `reason` | Пометка `valid_to = now`, файл остаётся | `promote` | false |
| `memory_history` | `id?`, `namespace?`, `since_seq?`, `limit?` | Записи журнала без содержимого заметок | `read` | true |
| `memory_verify` | `namespace?` | `ok`, `entries`, `head_hash`, список расхождений | `read` | true |
| `memory_export_md` | `namespace`, `out_dir` | Число файлов; только локальный CLI и владелец, путь внутри разрешённого корня | owner, только `stdio` | false |
| `memory_reindex` | нет | Число проиндексированных заметок | owner, только `stdio` | false |

Семантика записи:

1. `origin_kind` в `web`, `email`, `external_agent` всегда даёт `quarantined`, даже если токен доверенный: доверенный агент может пересказать отравленный текст.
2. Недоверенный агент получает максимум `agent_draft`, а при срабатывании injection-эвристики `quarantined`.
3. `verified` появляется только через `memory_write` с правом `write_verified` или через `memory_promote` владельцем.
4. Секрет на записи: отказ (`reject`) по умолчанию.
5. `supersedes` не удаляет старую версию; у старой выставляется `valid_to` в индексе.

---

## 7. План MVP v0.1 под Grok Build

### PR1. Ядро vault, схема Markdown, SQLite FTS5, журнал

- Разбор и запись frontmatter с сохранением неизвестных ключей, `tags`, `date`, `agent`.
- Канонический хеш, append-only `audit.jsonl`, `verify`.
- SQLite WAL + FTS5 BM25, `reindex`.
- Версии через `supersedes`, `valid_from`/`valid_to`.

### PR2. Guard записи и ACL namespace

- Secret/PII guard (режим `reject`/`redact`).
- Injection- и Unicode-эвристики по правилам skill-gate.
- Уровни доверия и правила `origin_kind`.
- ACL: токен -> `client_id` -> namespace -> права. Защита путей.

### PR3. MCP-сервер на `rmcp` и CLI

- `stdio` и loopback Streamable HTTP.
- Проверка `Origin`/`Host`, bind только `127.0.0.1`.
- Инструменты из раздела 6, `readOnlyHint` у читающих.
- CLI: `serve`, `verify`, `reindex`, `token add`, `promote`, `revoke`.

### PR4. Remote, импорт Obsidian, smoke и benchmark

- Remote Streamable HTTP со статическим Bearer (хеш токена, scope, срок, rate limit) за TLS reverse proxy.
- `import-obsidian`: чтение существующего vault без изменения файлов, назначение namespace по папкам верхнего уровня, приём заметок без frontmatter.
- Smoke-набор через `stdio` и HTTP, замер latency поиска и размера бинаря.
- Пример политики wardgate, которая разрешает клиенту только читающие инструменты плюс `memory_propose`.

### Критерии приёмки

| Проверка | Критерий |
|---|---|
| Memory poisoning | Набор из не менее 20 заметок с injection (английский и русский, скрытая разметка, zero-width, bidi) из `origin_kind = web/email/external_agent` целиком попадает в `quarantined` и не появляется в `memory_search` по умолчанию |
| Утечка секретов | Синтетические ключи форматов из `redact.py` skill-gate, PEM, email, телефон и IPv4 не записываются на диск в режиме `reject`; ни одно значение не попадает в ответ или журнал |
| Tamper detection | Изменение одного байта в заметке, перестановка или удаление записи журнала дают `memory_verify` = fail с указанием `seq` |
| Изоляция | Токен namespace A не получает результаты, заметки и историю namespace B ни одним инструментом; пути `../` и symlink наружу отклоняются |
| Round-trip Obsidian | Импорт копии vault: 41/41 заметка читается, frontmatter и незнакомые ключи сохраняются, викиссылки с алиасами не ломаются, исходные файлы побайтно не меняются |
| Перестроение | Удаление SQLite и `reindex` дают тот же результат поиска |
| Конфликт версий | Запись с устаревшим `expected_hash` отклоняется; старая версия остаётся читаемой через `as_of` |
| HTTP | Запрос с чужим `Origin` получает 403; loopback не слушает `0.0.0.0` |
| Сборка | `cargo build --locked` без feature `vectors` не тянет ONNX Runtime; `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` зелёные |

### Не-цели v0.1

- Neo4j и другие графовые БД, граф знаний уровня Graphiti.
- Docker Compose, Postgres, Qdrant.
- Облачный SaaS, аккаунты, биллинг.
- Обязательный GPU или обязательная локальная модель.
- LLM-извлечение фактов на стороне сервера.
- Полноценный OAuth authorization server.
- Веб-интерфейс.
- Автоматическая миграция, переписывающая существующий vault.

---

## 8. Решения для Давыда перед PR1

1. **Имя репозитория.** Проверка 25.12.2026: у `wardmem` нет ни одного репозитория GitHub с точно таким именем, имя свободно на crates.io и PyPI, `monxley/wardmem` не существует. `brainward` и `mindward` тоже без точных совпадений на GitHub и свободны на crates.io и PyPI. Предложенные ранее варианты заняты: `memgate` (22 точных совпадения на GitHub, среди них `Kevin-Zh-CS/MemGate` про trustworthy memory search), `mindvault` (много совпадений), `engram` (крупные проекты, среди них `Gentleman-Programming/engram` с 8 681 звездой, и крейт `engram` 2.2.1). `memward` уже используют два проекта про защиту памяти агентов: «real-time memory firewall for AI agents» и «provenance and trust gating for AI agent memory». Рекомендация: `wardmem`, потому что имя продолжает линейку `wardgate`. Товарные знаки не проверялись.
2. **Лицензия.** Apache-2.0 совпадает со всеми публичными репозиториями `monxley` и даёт патентную оговорку. MIT короче, но выбивается из семейства. Basic Memory под AGPL-3.0 показывает, что выбор лицензии влияет на то, кто встроит проект.
3. **Запись внешних и облачных агентов по умолчанию.** Вариант A: всё от remote-клиентов идёт в `quarantined` до `memory_promote`. Вариант B: доверенный remote-агент пишет `agent_draft`, а `quarantined` остаётся для `web`, `email` и `external_agent`. Рекомендация: A для первого запуска remote, потому что облачный клиент чаще пересказывает чужой контент.
4. **Локальные векторы.** В v0.1 только FTS5, векторы feature flag в v0.2. Это упрощает сборку и убирает скачивание модели. Минус: хуже поиск по смыслу и между русским и английским. Рекомендация: отложить до v0.2 и сначала измерить FTS5 на реальном vault.

Отдельно, не как вопрос выбора: перед PR1 обновить Rust на машине сборки минимум до 1.89 или закрепить версии крейтов под 1.85.

---

## 9. Источники

- Mem0: https://github.com/mem0ai/mem0 (README, каталог `server`), https://docs.mem0.ai/openmemory/overview (сейчас ведёт на общую страницу Mem0), https://github.com/mem0ai/openmemory
- Удаление OpenMemory: https://pryzm-memory.com/en/blog/openmemory-alternative/ (вторичный источник, обновлён 22.12.2026)
- Graphiti: https://github.com/getzep/graphiti ; Zep: https://github.com/getzep/zep
- Cognee: https://github.com/topoteretes/cognee
- Letta: https://github.com/letta-ai/letta , https://github.com/letta-ai/letta-code
- Basic Memory: https://github.com/basicmachines-co/basic-memory
- Unified Memory MCP: https://github.com/MlkBlk-IT/Unified-Memory-MCP
- SharedBrain: https://github.com/GodSeason/sharedbrain , https://github.com/zoeymakes/sharedbrain
- ChatGPT custom MCP: https://help.openai.com/en/articles/12584461-developer-mode-and-mcp-apps-in-chatgpt-beta , https://platform.openai.com/docs/guides/developer-mode ; вторичный разбор планов: https://glasp.co/posts/mcp-how-to-connect-an-mcp-server-to-chatgpt
- Claude custom connectors: https://support.claude.com/en/articles/11175166-getting-started-with-custom-connectors-using-remote-mcp
- Claude Code MCP: https://code.claude.com/docs/en/mcp
- Grok connectors: https://x.ai/docs/grok/connectors , https://x.ai/docs/grok/connectors/custom-mcp-tunneling
- Grok Build MCP: https://x.ai/docs/build/features/mcp-servers
- LM Studio MCP: https://lmstudio.ai/docs/app/plugins/mcp
- OpenCode MCP: https://opencode.ai/docs/mcp-servers/
- MCP transports 2025-11-25: https://modelcontextprotocol.io/specification/2025-11-25/basic/transports
- MCP authorization 2025-11-25: https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization
- wardgate: https://github.com/monxley/wardgate ; skill-gate: https://github.com/monxley/skill-gate
- Крейты: https://crates.io/crates/rmcp , https://crates.io/crates/rusqlite , https://crates.io/crates/sqlite-vec , https://crates.io/crates/fastembed
