# Архитектура и схема базы данных

[English](ARCHITECTURE_EN.md) | **Русский** | [Обзор](README_RU.md)

## Топология сервисов

| Контейнер | Назначение | Порты | Volume |
|---|---|---|---|
| `soc-postgres` | PostgreSQL 18 (`postgres:18-alpine`) — центральная БД и очереди задач | Внутренний `5432` | `postgres_data:/var/lib/postgresql/data` |
| `soc-proxy` | Nginx HTTPS-терминация и редирект HTTP→HTTPS | `${HTTPS_PORT:-8443}:443`, `${HTTP_PORT:-8080}:80` | `./certs:/etc/nginx/certs` |
| `soc-hub` | FastAPI backend, WebSocket и Web UI (`index.html` + `i18n.js`) | Внутренний `8000` | `hub_data:/app/data`, `shared_data:/app/shared` |
| `soc-siem-collector` | Опрос MaxPatrol 10, упаковка событий, анонимизация, воркер LLM | Только исходящие | `siem_data:/app/data`, `shared_data:/app/shared` |
| `soc-edr-collector` | Опрос алертов/IOA Kaspersky OSMP, упаковка событий, воркер LLM | Только исходящие | `edr_data:/app/data`, `shared_data:/app/shared` |

Все сервисы взаимодействуют в изолированной сети Docker `soc-net`.

## Конкурентность и отказоустойчивость

- **Пул соединений:** `hub/db.py` использует `psycopg_pool.ConnectionPool` (`min_size=2`, `max_size=15`, `dict_row`).
- **Асинхронная разгрузка:** блокирующие запросы к БД, ФС и OSMP HTTP в `async def` эндпоинтах и `ws_logs_stream()` выполняются через `asyncio.to_thread()`.
- **Чтение хвоста логов:** `read_tail_lines()` читает файл с конца бинарными чанками по 128 КБ (лимит 1 МБ).
- **Троттлинг сессий:** обновление `last_activity_at` выполняется не чаще раза в 60 секунд.
- **Пароли со спецсимволами:** `get_database_url()` собирает DSN из раздельных переменных `POSTGRES_*` и экранирует `user`, `password` и `dbname` через `urllib.parse.quote(..., safe="")`.

## Advisory Locks в PostgreSQL 18

Два фиксированных `bigint`-ключа синхронизируют параллельных воркеров:

1. **`ANON_MAPPING_ADVISORY_LOCK_KEY`** (`hub/anonymizer.py`): сериализует выдачу новых псевдонимов через `pg_advisory_xact_lock`, предотвращая коллизии с проверкой `ANY(%s)` и `ON CONFLICT DO NOTHING RETURNING`.
2. **`LLM_RATE_LIMIT_ADVISORY_LOCK_KEY`** (`hub/app.py` и коллекторы): обеспечивает общий лимит `lm_request_interval_sec` (`0..600` сек) одновременно для `soc-siem-collector` и `soc-edr-collector` через атомарный сдвиг `lm_next_allowed_ts`.

## Схема БД (20 таблиц, 21 базовый индекс)

В рантайме SQLite не используется — все данные хранятся в PostgreSQL 18. Булевы флаги имеют тип `SMALLINT` (`0`/`1`) для совместимости с API и UI.

### Ядро и аутентификация
- `verdicts` — вердикты SIEM/EDR, разборы LLM, переопределения аналитиков, флаги прочтения
- `settings` — параметры системы (LLM, хранение, rate-limit, изоляция, уведомления)
- `users` — учётные записи, хеши паролей, роли (`admin` / `analyst`), права, секреты TOTP
- `sessions` — активные сессии и `last_activity_at`
- `mfa_challenges` — временные токены шага 2FA
- `passkeys` — публичные ключи WebAuthn, счётчики, названия устройств
- `passkey_challenges` — временные challenge-токены регистрации/входа

### Коллекторы и очереди задач
- `siem_servers` — серверы MaxPatrol 10 и настройки savepoint
- `edr_servers` — серверы Kaspersky OSMP и параметры опроса
- `siem_tasks` — устойчивая очередь задач SIEM (`FOR UPDATE SKIP LOCKED`, частичные индексы)
- `edr_tasks` — устойчивая очередь задач EDR (`FOR UPDATE SKIP LOCKED`, частичные индексы)

### Движок вердиктов
- `rule_hints` — подсказки по правилам, передаваемые в промпт LLM
- `alert_exclusions` — правила исключения/автоклассификации до вызова LLM
- `verdict_matrix_rules` — детерминированная матрица финальных вердиктов

### Анонимизация и аудит
- `anon_mappings` — словарь замен оригинал ↔ псевдоним
- `anon_rules` — пользовательские regex/строковые правила
- `ad_assets` — синхронизированные объекты Active Directory
- `llm_audit_log` — ограниченный журнал аудита запросов/ответов LLM (`trim_audit_log()`)

### Активное реагирование
- `isolation_assets` — кэш хостов OSMP и статусов сетевой изоляции
- `isolation_audit_log` — журнал всех операций изоляции и снятия изоляции

## Резервное копирование и восстановление

```bash
# Создание бэкапа PostgreSQL 18
docker exec -t soc-postgres pg_dump -U soc_hub -d soc_hub > backup_$(date +%F).sql

# Восстановление в чистый контейнер PostgreSQL 18
docker exec -i soc-postgres psql -U soc_hub -d soc_hub < backup_YYYY-MM-DD.sql
```
