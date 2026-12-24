# PulseWatch — Система мониторинга доступности веб-сервисов

Дипломный программный комплекс на **Python 3.13 + FastAPI** для круглосуточного контроля доступности, задержки отклика и состояния SSL/TLS-сертификатов веб-сервисов.

Подробное техническое задание и спецификация архитектуры находятся в [docs/specification.md](docs/specification.md), а материалы для расчётно-пояснительной записки дипломного проекта (диаграммы, таблицы тестирования, покрытие кода и нагрузочный бенчмарк) — в [docs/diploma_explanatory_materials.md](docs/diploma_explanatory_materials.md).

---

## Основные возможности

- **HTTP/HTTPS и TCP-мониторинг:** проверка доступности по URL (методы `GET`, `HEAD`, `POST`), контроль диапазона HTTP-кодов (например, `200–299`), поиск ключевого слова в теле ответа, проверка открытости TCP-портов.
- **Инспекция SSL/TLS-сертификатов:** автоматический подсчёт дней до истечения сертификата и заблаговременное предупреждение (по умолчанию за 14 дней, не чаще 1 раза в сутки).
- **Контроль деградации производительности:** измерение времени отклика (`мс`) и перевод сервиса в статус `degraded` при превышении заданного порога задержки.
- **Защита от ложных срабатываний:** инцидент и оповещение формируются только после достижения порога последовательных сбоев (`failure_threshold`).
- **Управление инцидентами:** автоматическое открытие инцидента при падении (`down`), фиксация причины и автоматическое закрытие при восстановлении (`up`) с подсчётом длительности простоя.
- **Оповещения (Alerting):** поддержка каналов **Webhook** (HTTP POST JSON) и **Telegram Bot API**, тестовая отправка и сквозной аудит всех событий в журнале `alert_logs`.
- **SLA-аналитика и отчёты:** расчёт доступности по проверкам и по времени простоев, статистики задержки (`min`, `avg`, `p95`, `max`) за `24h` / `7d` / `30d`, интерактивный SVG-график, экспорт отчёта по сервису и сводного SLA-отчёта по всем сервисам в **CSV**.
- **Безопасность и управление доступом:** защита панели и административного API cookie-сессиями с подписью HMAC-SHA256 (`scrypt` для паролей), смена пароля администратора в настройках и открытая публичная статусная страница (`/status`) без авторизации.
- **Обновления в реальном времени:** передача событий от планировщика в панель управления через Server-Sent Events (`/api/events`).

---

## Быстрый старт (Windows / Linux)

### 1. Создание виртуального окружения и установка зависимостей

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

*(На Linux/macOS: `source .venv/bin/activate`)*

### 2. (Опционально) Заполнение демонстрационными данными

Чтобы сразу увидеть графики, историю проверок за 24 часа и пример закрытого инцидента:

```powershell
python -m app.seed
```

### 3. Запуск сервера

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

После запуска откройте:
- Панель управления: `http://127.0.0.1:8000/`
- Публичная статусная страница: `http://127.0.0.1:8000/status`
- Документация REST API (Swagger UI): `http://127.0.0.1:8000/docs`

**Учётная запись администратора по умолчанию:**
- Логин: `admin`
- Пароль: `admin123` *(переопределяется через `PULSEWATCH_ADMIN_PASSWORD`)*

---

## Конфигурация (переменные окружения)

Все параметры задаются через префикс `PULSEWATCH_` или файл `.env`:

| Переменная | Значение по умолчанию | Описание |
|---|---|---|
| `PULSEWATCH_DATABASE_URL` | `sqlite+aiosqlite:///./uptime_monitor.db` | Строка подключения SQLAlchemy (SQLite или PostgreSQL) |
| `PULSEWATCH_SECRET_KEY` | dev-ключ | Секретный ключ подписи сессионных cookie |
| `PULSEWATCH_ADMIN_USERNAME` | `admin` | Имя администратора при первом запуске |
| `PULSEWATCH_ADMIN_PASSWORD` | `admin123` | Пароль администратора при первом запуске |
| `PULSEWATCH_SCHEDULER_TICK_SECONDS` | `2.0` | Частота цикла планировщика проверок (сек) |
| `PULSEWATCH_MAX_CONCURRENT_CHECKS` | `20` | Лимит одновременных сетевых проверок |
| `PULSEWATCH_ENABLE_SCHEDULER` | `true` | Включение фонового планировщика |

---

## Структура проекта

```text
uptime_monitor/
├── app/
│   ├── config.py              # Конфигурация Pydantic Settings
│   ├── database.py            # Настройка SQLAlchemy AsyncEngine и SQLite WAL
│   ├── deps.py                # Зависимости FastAPI и проверка сессии
│   ├── main.py                # Точка входа FastAPI и lifespan планировщика
│   ├── models.py              # ORM-модели (User, Monitor, CheckResult, Incident, AlertChannel, AlertLog)
│   ├── schemas.py             # Pydantic-схемы и валидация URL/TCP
│   ├── security.py            # Хеширование scrypt и HMAC-сессии
│   ├── seed.py                # Инициализация администратора и демо-данных
│   ├── routers/
│   │   ├── api.py             # REST API, SSE (/api/events) и CSV-экспорт
│   │   └── web.py             # Серверный рендеринг HTML-страниц (Jinja2)
│   ├── services/
│   │   ├── analytics.py       # Расчёт SLA, p95-задержки, бакетов и CSV
│   │   ├── checker.py         # HTTP/HTTPS, TCP и X.509 SSL-проверки
│   │   ├── monitor_engine.py  # Конечный автомат инцидентов и планировщик
│   │   └── notifier.py        # Отправка Webhook / Telegram и аудит AlertLog
│   ├── static/                # Стили (styles.css) и клиентский JS (app.js)
│   └── templates/             # HTML-шаблоны интерфейса
├── docs/
│   ├── diploma_explanatory_materials.md  # Материалы для РПЗ по методичке ВГТУ
│   └── specification.md                  # Техническое задание и архитектура
├── scripts/
│   └── load_benchmark.py      # Нагрузочный бенчмарк проверок и API
├── tests/                     # Модульные и интеграционные тесты (pytest)
├── pyproject.toml
└── requirements.txt
```

---

## Запуск тестов, покрытия, линтера и бенчмарка

```powershell
.\.venv\Scripts\pytest.exe -v --cov=app --cov-report=term-missing
.\.venv\Scripts\ruff.exe check app tests scripts
.\.venv\Scripts\python.exe scripts/load_benchmark.py
```
