# Быстрый старт и развёртывание

[English](QUICKSTART_EN.md) | **Русский** | [Обзор](README_RU.md)

## Требования

- Хост Linux или Windows (WSL2) с **Docker Engine** и **Docker Compose v2**
- Рекомендуемый минимум: **2 vCPU, 4 ГБ RAM, 20 ГБ диска** (без учёта хоста LLM)
- Сетевая доступность:
  - **OpenAI-совместимого LLM API** (LM Studio, Ollama, vLLM или облачный API)
  - API **MaxPatrol 10 SIEM** (если используется `siem-collector`)
  - API **Kaspersky OSMP / EDR** (если используется `edr-collector`)

## 1. Клонирование и настройка `.env`

```bash
git clone https://github.com/kurbob/soc-ai-hub.git
cd soc-ai-hub
cp .env.example .env
```

Отредактируйте `.env` и задайте надёжные пароли и ключи:

```env
HTTPS_PORT=8443
HTTP_PORT=8080
TLS_SAN=IP:192.168.1.50,DNS:soc.company.local

ADMIN_USERNAME=admin
ADMIN_PASSWORD=ReplaceWithStrongPassword!
HUB_API_KEY=ReplaceWithRandomApiKey

POSTGRES_DB=soc_hub
POSTGRES_USER=soc_hub
POSTGRES_PASSWORD=ReplaceWithStrongPgPassword!

LM_STUDIO_URL=http://host.docker.internal:1234
LM_STUDIO_MODEL=
LM_MAX_CONTEXT_TOKENS=128000
LM_REQUEST_INTERVAL_SEC=0
```

> **Примечание:** спецсимволы (`@`, `:`, `/`, `%`, `#`, `&`) в `POSTGRES_PASSWORD` автоматически URL-кодируются в `get_database_url()`.

> Если оставить `ADMIN_PASSWORD` пустым, пароль сгенерируется автоматически при первом запуске и сохранится в логах `soc-hub` и файле `/app/data/initial_admin.txt`.

## 2. Сборка и запуск

```bash
docker compose up -d --build
docker compose ps
```

Проверка логов запуска хаба:

```bash
docker compose logs -f hub
```

Дождитесь статуса `healthy` у `soc-postgres` и старта `soc-hub` на порту `8000`.

## 3. Первичная настройка в веб-интерфейсе

1. Откройте `https://<ваш-хост>:8443` (примите самоподписанный сертификат или положите доверенный сертификат в `./certs/cert.pem` и `./certs/key.pem`).
2. При необходимости переключите язык (**RU / EN**) прямо на экране входа и авторизуйтесь под администратором.
3. Перейдите в **Настройки → Настройки LLM**:
   - Укажите URL/провайдер, нажмите **Проверить и загрузить модели** и выберите модель.
   - Укажите **Контекст модели (токенов)** в соответствии с окном вашей модели.
   - При наличии лимита запросов у провайдера задайте **Пауза перед отправкой запросов в LLM (0–600 сек)** — лимит общий для SIEM и EDR.
4. Перейдите в **Настройки → SIEM (MaxPatrol 10)** и/или **Настройки → EDR (Kaspersky OSMP)** и добавьте адреса серверов и API-токены.
5. В разделе **Настройки → Общие настройки → Управление модулями** запустите опрос SIEM / EDR.
6. В **Настройки → Анонимизация и AD** проверьте правила анонимизации (при работе с облачной LLM включите режим fail-closed).
7. В **Настройки → Пользователи и TOTP** создайте учётные записи аналитиков и включите **TOTP 2FA** или **Passkey / WebAuthn**.

## 4. Свой TLS-сертификат (рекомендуется для Passkeys)

Поместите сертификат и ключ в `./certs/`:

```text
./certs/cert.pem
./certs/key.pem
```

После чего перезапустите прокси:

```bash
docker compose restart proxy
```

## 5. Обновление и резервное копирование

```bash
# Бэкап базы данных перед обновлением
docker exec -t soc-postgres pg_dump -U soc_hub -d soc_hub > backup_$(date +%F).sql

# Получение обновлений и пересборка
git pull
docker compose up -d --build
```
