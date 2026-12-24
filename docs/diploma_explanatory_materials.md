# Материалы для расчётно-пояснительной записки дипломного проекта (по методическим указаниям УО «ВГТУ»)

**Специальность:** 1-40 05 01-01 «Информационные системы и технологии (в проектировании и производстве)»  
**Тема проекта:** Разработка системы мониторинга доступности веб-сервисов (**PulseWatch**)

> Данный документ содержит готовый структурированный технический материал по разделам 1–4 методических указаний УО «ВГТУ» (Витебск, 2022), реферату, заключению и списку источников. Все диаграммы, таблицы и численные результаты тестирования получены непосредственно из реализованного проекта.

---

## Реферат (шаблон по Приложению Д)

**Ключевые слова:**  
МОНИТОРИНГ ДОСТУПНОСТИ, ВЕБ-СЕРВИС, SLA, HTTP, TCP, TLS-СЕРТИФИКАТ, ИНЦИДЕНТ, ОПОВЕЩЕНИЕ, PYTHON, FASTAPI, ASYNCIO, SQLITE

**Текст реферата:**  
Цель проекта — разработать, используя современные асинхронные веб-технологии языка Python, программную систему мониторинга доступности, задержки отклика и состояния TLS-сертификатов веб-сервисов.

В процессе выполнения проекта проанализирована предметная область, построена концептуальная и даталогическая модели данных, сформированы функциональные и нефункциональные требования, выполнен сравнительный анализ существующих аналогов (Uptime Kuma, Zabbix, Prometheus + Blackbox Exporter, Better Stack, Detector404). Спроектирована многослойная архитектура клиент-серверного приложения на базе FastAPI, SQLAlchemy 2.0 (SQLite WAL), httpx и Jinja2. Реализованы 4 типа мониторинга (HTTP/HTTPS, TCP, DNS, Push/Heartbeat), окна планового обслуживания, инструмент мгновенной сетевой диагностики (DNS + HTTP + X.509 TLS), механизм подавления ложных срабатываний (`failure_threshold`), жизненный цикл инцидентов, каналы оповещения (Webhook, Telegram), расчёт SLA-метрик и публичная статусная страница. Проведено модульное, функциональное, нагрузочное тестирование и проверка безопасности (27 автоматических тестов, покрытие кода бэкенда — 88%).

Область возможного практического применения — подразделения ИТ-инфраструктуры, команды разработки и DevOps-инженеры, обеспечивающие контроль надёжности корпоративных порталов, API-шлюзов и микросервисов.

---

## Раздел 1. Анализ объекта

### 1.1. Описание предметной области

**Глоссарий терминов:**
- **Веб-сервис** — программная система, доступная по сетевым протоколам (HTTP/HTTPS или TCP) и предоставляющая функциональный интерфейс конечным пользователям или внешним приложениям.
- **Доступность (Uptime)** — доля времени или проверок в заданном окне наблюдения, в течение которых сервис штатно отвечает на запросы в пределах допустимых параметров.
- **SLA (Service Level Agreement)** — соглашение об уровне обслуживания, задающее целевые показатели доступности (например, 99,9%) и допустимое время реакции.
- **Задержка отклика (Latency)** — время от начала отправки сетевого запроса до получения ответа (в миллисекундах); `p95` — 95-й процентиль задержки, отсекающий 5% самых медленных ответов.
- **Деградация (Degraded)** — состояние сервиса, при котором он отвечает корректным кодом, но время отклика превышает установленный порог производительности (`latency_threshold_ms`).
- **Ложное срабатывание (False Positive)** — ошибочная фиксация отказа из-за единичной кратковременной сетевой потери, подавляемая порогом последовательных ошибок (`failure_threshold`).
- **Инцидент (Incident)** — зафиксированный интервал недоступности сервиса от момента перехода в состояние `down` до восстановления (`up`).
- **Webhook** — механизм HTTP-уведомления внешней системы путём отправки JSON-запроса при наступлении события.

**Бизнес-процессы, подлежащие автоматизации:**
1. Регистрация и настройка параметров контроля веб-сервисов (URL/порт, ожидаемый HTTP-код, ключевое слово ответа, интервал опроса, порог деградации, параметры SSL).
2. Непрерывный периодический опрос активных сервисов и инспекция срока действия X.509-сертификатов.
3. Регистрация отказов, фильтрация кратковременных сбоев, автоматическое открытие и закрытие инцидентов.
4. Оперативное оповещение ответственных сотрудников через внешние каналы (Webhook, Telegram) и ведение аудита уведомлений.
5. Формирование отчётов SLA, графиков отклика и информирование пользователей через публичную статусную страницу.

**Роли пользователей системы:**
- **Администратор (DevOps-инженер):** управляет списком мониторов, порогами срабатывания, каналами оповещения, инцидентами, паролем учётной записи и выгружает отчёты SLA.
- **Потребитель сервиса (Гость):** просматривает публичную статусную страницу (`/status`) и JSON-сводку (`/api/status`) без аутентификации.

### 1.2. Концептуальная модель предметной области

```mermaid
classDiagram
    class User {
        +int id
        +str username
        +str password_hash
        +str role
        +login()
        +changePassword()
    }
    class Monitor {
        +int id
        +str name
        +str monitor_type
        +str target
        +int interval_seconds
        +int failure_threshold
        +str current_status
        +CRUDMonitor()
        +toggleActive()
        +runCheckNow()
    }
    class CheckResult {
        +int id
        +datetime checked_at
        +str status
        +int status_code
        +float response_time_ms
        +int ssl_days_remaining
        +listChecks()
        +computeMetrics()
    }
    class Incident {
        +int id
        +str status
        +datetime started_at
        +datetime resolved_at
        +int duration_seconds
        +str cause
        +openOrResolve()
    }
    class AlertChannel {
        +int id
        +str name
        +str channel_type
        +str config_json
        +bool is_enabled
        +CRUDChannel()
        +sendTestAlert()
    }
    class AlertLog {
        +int id
        +str event_type
        +str delivery_status
        +str message
        +listLogs()
    }

    User "1" --> "0..*" Monitor : управляет
    User "1" --> "0..*" AlertChannel : настраивает
    Monitor "1" *-- "0..*" CheckResult : содержит
    Monitor "1" *-- "0..*" Incident : порождает
    Monitor "1" --> "0..*" AlertLog : фиксирует
    Incident "0..1" --> "0..*" AlertLog : инициирует
    AlertChannel "0..1" --> "0..*" AlertLog : доставляет
```

---

## Раздел 2. Разработка требований

### 2.1. Диаграмма прецедентов (Use-case) и спецификация ограничений

```mermaid
flowchart LR
    Guest["Гость"]
    Admin["Администратор"]

    UC_Status(["Просмотр статусной страницы /status"])
    UC_Login(["Аутентификация /login"])
    UC_Monitors(["Управление мониторами CRUD"])
    UC_Check(["Внеочередная проверка"])
    UC_SLA(["Анализ SLA и экспорт CSV"])
    UC_Inc(["Управление инцидентами"])
    UC_Alerts(["Настройка Webhook / Telegram"])
    UC_Diag(["Быстрая диагностика /tools"])
    UC_Maint(["Окно техработ и Push Heartbeat"])
    UC_Pwd(["Смена пароля"])

    Guest --> UC_Status
    Admin --> UC_Status
    Admin --> UC_Login
    Admin --> UC_Monitors
    Admin --> UC_Check
    Admin --> UC_SLA
    Admin --> UC_Inc
    Admin --> UC_Alerts
    Admin --> UC_Diag
    Admin --> UC_Maint
    Admin --> UC_Pwd
```

**Ключевые ограничения предметной области и валидации (реализованы в [schemas.py](file:///c:/my/uptime_monitor/app/schemas.py)):**
- Для `monitor_type = "http"` адрес `target` должен иметь схему `http://` или `https://` и непустой сетевой хост (`netloc`).
- Для `monitor_type = "tcp"` адрес `target` должен соответствовать формату `host:port` или `[ipv6]:port`, где порт лежит в диапазоне `1..65535`.
- Для `monitor_type = "dns"` адрес `target` должен быть доменным именем без схемы и слешей (например, `example.com`).
- Для `monitor_type = "push"` система автоматически генерирует уникальный `push_token` и точку приёма `/api/push/{token}`.
- Коды ответа задаются диапазоном `[expected_status_min, expected_status_max]` в пределах `100..599` с условием `min <= max`.
- Интервал опроса `interval_seconds` ограничен `10..3600` с, таймаут `timeout_seconds` — `1.0..60.0` с, порог сбоев `failure_threshold` — `1..10`.
- Порог предупреждения об истечении SSL `ssl_warn_days` — `1..90` дней; новый пароль при смене — не короче 6 символов.

### 2.2. Сравнительный анализ аналогов

| Критерий | **PulseWatch** (разрабатываемая ПС) | **Uptime Kuma** | **Zabbix** | **Prometheus + Blackbox Exporter** | **Better Stack (облако)** |
|---|---|---|---|---|---|
| Стек и развёртывание | Python 3.13 + FastAPI + SQLite (1 процесс) | Node.js + SQLite | C/PHP/Go + PostgreSQL/MySQL | Go + TSDB + Grafana | SaaS-облако |
| Порог внедрения | Минимальный (`uvicorn`, без Docker/Node) | Средний (Node.js/Docker) | Высокий (сервер, агенты, БД) | Высокий (конфиг YAML + Grafana) | Низкий (регистрация в SaaS) |
| Мониторинг HTTP, TCP, DNS, Push, SSL | Да (все 5 режимов) | Да | Да | Модули Blackbox | Да |
| Инструмент мгновенной диагностики | Да (`/tools`: DNS + HTTP + TLS) | Нет | Частично | Нет | Нет |
| Режим плановых техработ | Да (`maintenance_until`) | Да | Да | Silences в Alertmanager | Да |
| Подавление ложных сбоев (`failure_threshold`) | Встроенное для каждого монитора | Через retries | Через триггеры | Через `for:` в Alertmanager | Да |
| Расчёт SLA и экспорт CSV | Встроенный по проверкам и по времени простоев + CSV | Ограниченная статистика в UI | Отчёты SLA (требуют настройки) | Запросы PromQL вручную | Платный тариф для расширенных SLA |
| Недостатки аналогов | — | Нет встроенного SLA CSV-экспорта | Избыточен для малых и средних веб-проектов | Отсутствует CRUD-интерфейс для целей мониторинга | Платная подписка и передача данных во внешнее облако |

---

## Раздел 3. Проектирование

### 3.1. Даталогическая модель базы данных (ER-диаграмма)

```mermaid
erDiagram
    USERS {
        INTEGER id PK
        VARCHAR_64 username UK
        VARCHAR_256 password_hash
        VARCHAR_32 role
        DATETIME created_at
    }
    MONITORS {
        INTEGER id PK
        VARCHAR_120 name
        VARCHAR_16 monitor_type
        VARCHAR_512 target
        VARCHAR_10 http_method
        INTEGER expected_status_min
        INTEGER expected_status_max
        VARCHAR_256 keyword
        INTEGER interval_seconds
        FLOAT timeout_seconds
        INTEGER latency_threshold_ms
        INTEGER failure_threshold
        BOOLEAN check_ssl
        INTEGER ssl_warn_days
        BOOLEAN is_active
        VARCHAR_16 current_status
        INTEGER consecutive_failures
        DATETIME last_checked_at
    }
    CHECK_RESULTS {
        INTEGER id PK
        INTEGER monitor_id FK
        DATETIME checked_at
        VARCHAR_16 status
        INTEGER status_code
        FLOAT response_time_ms
        INTEGER ssl_days_remaining
        DATETIME ssl_expires_at
        VARCHAR_512 error_message
    }
    INCIDENTS {
        INTEGER id PK
        INTEGER monitor_id FK
        VARCHAR_16 status
        DATETIME started_at
        DATETIME resolved_at
        INTEGER duration_seconds
        VARCHAR_512 cause
    }
    ALERT_CHANNELS {
        INTEGER id PK
        VARCHAR_120 name
        VARCHAR_32 channel_type
        TEXT config_json
        BOOLEAN is_enabled
        BOOLEAN notify_on_down
        BOOLEAN notify_on_recovery
        BOOLEAN notify_on_ssl_warn
    }
    ALERT_LOGS {
        INTEGER id PK
        INTEGER monitor_id FK
        INTEGER incident_id FK
        INTEGER channel_id FK
        VARCHAR_32 event_type
        VARCHAR_16 delivery_status
        TEXT message
        VARCHAR_512 error_detail
        DATETIME created_at
    }

    MONITORS ||--o{ CHECK_RESULTS : "has (ON DELETE CASCADE)"
    MONITORS ||--o{ INCIDENTS : "triggers (ON DELETE CASCADE)"
    MONITORS ||--o{ ALERT_LOGS : "logs (ON DELETE CASCADE)"
    INCIDENTS ||--o{ ALERT_LOGS : "references (SET NULL)"
    ALERT_CHANNELS ||--o{ ALERT_LOGS : "delivers (SET NULL)"
```

### 3.2. Архитектура развёртывания и подсистема безопасности

```mermaid
flowchart LR
    Browser["Клиент (Веб-браузер / REST-клиент)"]
    subgraph AppHost["Сервер приложения (Python 3.13 + Uvicorn ASGI)"]
        Web["FastAPI Routers (REST API + SSR Jinja2 + SSE)"]
        Engine["MonitorScheduler + Checker + Notifier + Analytics"]
        DB[("SQLite WAL (uptime_monitor.db)")]
    end
    Targets["Целевые веб-сервисы (HTTP/HTTPS, TCP)"]
    AlertTargets["Внешние шлюзы (Webhook, Telegram Bot API)"]

    Browser -- "HTTP / SSE" --> Web
    Web --> Engine
    Web -- "AsyncSession" --> DB
    Engine -- "AsyncSession" --> DB
    Engine -- "HTTP/TLS/TCP пробы" --> Targets
    Engine -- "HTTP POST JSON" --> AlertTargets
```

**Механизм аутентификации и авторизации:**
- Пароли пользователей хранятся в таблице `users` в виде хеша `scrypt$<hex_salt>$<hex_dk>` (16-байтная случайная соль, параметры `n=16384, r=8, p=1`, сравнение через `hmac.compare_digest`).
- После проверки учётных данных формируется JSON-пейлоад `{uid, sub, role, exp}` (TTL 7 суток), кодируется в Base64URL и подписывается `HMAC-SHA256` с секретным ключом.
- Токен передаётся в cookie `pw_session` с флагами `HttpOnly` и `SameSite=Lax`. Зависимость `require_admin` в [deps.py](file:///c:/my/uptime_monitor/app/deps.py) защищает все операции изменения конфигурации, а публичные маршруты `/status`, `/api/status` и `/api/health` доступны без авторизации.

```mermaid
sequenceDiagram
    participant U as Пользователь
    participant B as Браузер
    participant A as FastAPI (/api/auth/login)
    participant S as security.py (scrypt + HMAC)
    participant D as SQLite (users)

    U->>B: Вводит логин и пароль
    B->>A: POST /api/auth/login
    A->>D: SELECT User WHERE username=?
    D-->>A: Запись User (password_hash)
    A->>S: verify_password(password, stored_hash)
    S-->>A: True / False
    alt Успешная проверка
        A->>S: create_session_token(uid, sub, role, secret_key)
        S-->>A: signed_token
        A-->>B: 200 OK + Set-Cookie pw_session (HttpOnly)
    else Неверные данные
        A-->>B: 401 Unauthorized
    end
```

### 3.3. Архитектура компонентов программной системы

Трёхслойная организация серверного приложения:
1. **Слой представления (`app/routers/`):**
   - `api.py` — REST API (`/api/monitors`, `/api/incidents`, `/api/alerts/*`, `/api/reports/summary.csv`, SSE `/api/events`).
   - `web.py` — серверный рендеринг шаблонов Jinja2 (`/`, `/login`, `/monitors/{id}`, `/incidents`, `/settings`, `/status`).
2. **Слой бизнес-логики (`app/services/`):**
   - `checker.py` — сетевые пробы HTTP/HTTPS/TCP и X.509 SSL-инспекция.
   - `monitor_engine.py` — конечный автомат инцидентов, сериализация коротких записей SQLite WAL, `MonitorScheduler`, `EventBroadcaster`.
   - `notifier.py` — отправка уведомлений и журналирование `AlertLog`.
   - `analytics.py` — расчёт SLA, перцентиля `p95`, агрегация 30 бакетов и генерация CSV.
3. **Слой данных (`app/models.py`, `app/database.py`):** ORM-модели SQLAlchemy 2.0 и настройка асинхронного пула `aiosqlite`.

### 3.4. Карта переходов пользовательского интерфейса

```mermaid
flowchart TD
    Status["Публичная статусная страница (/status)"]
    Login["Авторизация (/login)"]
    Dash["Главный дашборд (/)"]
    Detail["Карточка монитора (/monitors/{id})"]
    Inc["Инциденты и оповещения (/incidents)"]
    Tools["Диагностика сети (/tools)"]
    Settings["Каналы уведомлений и пароль (/settings)"]
    Docs["Swagger UI (/docs)"]

    Login -- "Успешный вход" --> Dash
    Dash -- "Клик по сервису" --> Detail
    Dash -- "Меню: Инциденты" --> Inc
    Dash -- "Меню: Диагностика" --> Tools
    Dash -- "Меню: Уведомления" --> Settings
    Dash -- "Меню: Статус" --> Status
    Dash -- "Меню: API Docs" --> Docs
    Detail -- "Назад к обзору" --> Dash
    Status -- "Кнопка: Вход" --> Login
```

---

## Раздел 4. Реализация и тестирование

### 4.1. Выбор инструментальных средств
- **Язык и среда выполнения:** Python 3.13.14.
- **Веб-фреймворк и ASGI-сервер:** FastAPI + Uvicorn (поддержка `async/await`, OpenAPI, SSE).
- **Сетевые библиотеки и криптография:** `httpx` (асинхронные HTTP-пробы и отправка Webhook/Telegram), `cryptography` + `ssl` (разбор X.509-сертификатов).
- **Хранение данных:** SQLAlchemy 2.0 (`[asyncio]`) + `aiosqlite` (SQLite WAL с `busy_timeout=30000`).
- **Инструменты качества кода и тестирования:** `ruff` (статический анализ), `pytest`, `pytest-asyncio`, `pytest-cov`.

### 4.2. Алгоритм конечного автомата проверки и подавления ложных срабатываний

Реализовано в функции `record_check_result` ([monitor_engine.py](file:///c:/my/uptime_monitor/app/services/monitor_engine.py)):

```mermaid
flowchart TD
    Start(["Результат пробы: outcome.status"])
    CheckDown{"outcome.status == 'down'?"}
    IncFail["consecutive_failures += 1"]
    CheckThresh{"consecutive_failures >= failure_threshold?"}
    KeepPrev["Оставить прежний статус (фильтрация сбоя)"]
    SetDown["current_status = 'down'"]
    HasOpen{"Есть открытый Incident?"}
    OpenInc["Создать Incident(open) + dispatch_alert('down')"]
    ResetFail["consecutive_failures = 0; current_status = outcome.status"]
    WasOpen{"Был открыт Incident?"}
    CloseInc["Закрыть Incident + dispatch_alert('recovery')"]
    CheckSSL{"ssl_days_remaining <= ssl_warn_days и прошло >= 24ч?"}
    SendSSL["Обновить last_ssl_warn_at + dispatch_alert('ssl_warning')"]
    Commit(["Commit в SQLite + EventBroadcaster.publish()"])

    Start --> CheckDown
    CheckDown -- Да --> IncFail --> CheckThresh
    CheckThresh -- Нет --> KeepPrev --> CheckSSL
    CheckThresh -- Да --> SetDown --> HasOpen
    HasOpen -- Нет --> OpenInc --> CheckSSL
    HasOpen -- Да --> CheckSSL
    CheckDown -- Нет --> ResetFail --> WasOpen
    WasOpen -- Да --> CloseInc --> CheckSSL
    WasOpen -- Нет --> CheckSSL
    CheckSSL -- Да --> SendSSL --> Commit
    CheckSSL -- Нет --> Commit
```

### 4.3. Результаты модульного и интеграционного тестирования

Тестирование выполнено с использованием фреймворка `pytest` (`pytest-asyncio`, `pytest-cov`) на изолированных локальных HTTP- и TCP-серверах (без зависимости от внешней сети).

**Пример выявленной и устранённой проблемы в процессе тестирования (для п. 4.3 записки):**  
При первичном запуске нагрузочного теста на 20 параллельных проверках возникло исключение `sqlite3.OperationalError: database is locked` (`SQLITE_BUSY_SNAPSHOT`) и падение пропускной способности до 2,1 проверок/с. Причиной оказалось выполнение `PRAGMA journal_mode=WAL` при открытии каждого нового соединения пула и конкуренция одновременных транзакций чтения-записи. Вынесение `PRAGMA journal_mode=WAL` в однократную инициализацию `init_db`, установка `PRAGMA busy_timeout=30000` и сериализация коротких коммитов через асинхронную блокировку `_get_write_lock` полностью устранили ошибки (`errors=0`) и ускорили выполнение 50 параллельных проверок в 15 раз (с `24,36 с` до `1,62 с`).

**Степень покрытия кода тестами (`pytest -v --cov=app`, 27 тестов пройдено):**

| Модуль | Инструкций (Stmts) | Пропущено (Miss) | Покрытие |
|---|---|---|---|
| `app/config.py`, `app/main.py` | 51 | 0 | **100%** |
| `app/services/analytics.py` | 104 | 0 | **100%** |
| `app/models.py` | 107 | 2 | **98%** |
| `app/schemas.py` | 188 | 12 | **94%** |
| `app/database.py`, `app/deps.py` | 66 | 5 | **92%** |
| `app/routers/web.py` | 81 | 9 | **89%** |
| `app/routers/api.py` | 366 | 47 | **87%** |
| `app/services/monitor_engine.py` | 210 | 28 | **87%** |
| `app/seed.py` | 64 | 10 | **84%** |
| `app/security.py` | 48 | 8 | **83%** |
| `app/services/notifier.py` | 80 | 14 | **82%** |
| `app/services/checker.py` | 243 | 59 | **76%** |
| **ИТОГО по приложению (`app/`)** | **1608** | **194** | **88%** |

### 4.4. Чек-лист функционального тестирования (Таблица 2.1)

| Тестируемый модуль | ИД кейса | Тестируемое требование | Результат |
|---|---|---|---|
| Аутентификация и доступ | TC-1 | Перенаправление неавторизованного пользователя на `/login` и отказ `401` на защищённом API | Выполнено успешно |
| Аутентификация и доступ | TC-2 | Вход через `/api/auth/login` и `/login`, смена пароля через `/api/auth/change-password` | Выполнено успешно |
| Мониторы (CRUD) | TC-3 | Валидация некорректного URL (`422`) и создание HTTP/TCP/DNS/Push-монитора (`201`) | Выполнено успешно |
| Мониторы (CRUD) | TC-4 | Редактирование (`PATCH`), пауза (`toggle`), режим техработ (`maintenance`) и удаление (`DELETE`) | Выполнено успешно |
| Механизм проверок | TC-5 | HTTP 200 + слово + пользовательские заголовки, HTTP 503, превышение порога (`degraded`) | Выполнено успешно |
| Механизм проверок | TC-6 | Проверка TCP-порта, DNS-резолвинга (с ожидаемым IP) и Heartbeat `/api/push/{token}` | Выполнено успешно |
| Инциденты и алерты | TC-7 | Подавление единичного сбоя, подавление в режиме техработ, открытие и закрытие инцидента | Выполнено успешно |
| Инциденты и алерты | TC-8 | Доставка Webhook JSON при `down`, `recovery` и тестовом вызове, аудит в `alert_logs` | Выполнено успешно |
| Аналитика и диагностика | TC-9 | Расчёт SLA/p95, экспорт CSV и мгновенная диагностика `/api/diagnose` (`/tools`) | Выполнено успешно |
| Публичная страница | TC-10 | Отображение `/status` (в т.ч. техработ и истории инцидентов), экранирование XSS-строк | Выполнено успешно |

### 4.5. Тестирование безопасности и нагрузочное тестирование

1. **Тестирование безопасности:**
   - Автотест `test_public_and_protected_access_control` подтверждает блокировку всех административных маршрутов без валидной HMAC-подписанной cookie (`HTTP 401` для API, `303 -> /login` для веб-страниц).
   - Автотест `test_change_password_summary_csv_and_xss_escaping` подтверждает экранирование инъекции `<script>alert('xss')</script>` в Jinja2-шаблонах (`/status`, `/monitors/{id}`) и безопасное экранирование в клиентском JS (`PulseWatch.escapeHtml`), а также валидацию текущего пароля перед сменой.
   - В ответах `/api/alerts/channels` секретные токены и длинные URL Webhook маскируются функцией `mask_channel_config`.
2. **Нагрузочное тестирование (скрипт [load_benchmark.py](file:///c:/my/uptime_monitor/scripts/load_benchmark.py)):**
   - **Конкурентное выполнение сетевых проверок** (50 параллельных проверок через `run_single_check` с ограничением семафора `max_concurrent=20` против локального HTTP-сервера): общее время `1,624 с`, пропускная способность **`30,8 проверок/с`**, средняя задержка `1090,57 мс`, `p95 = 1574,26 мс`, `max = 1599,84 мс`, ошибок **`0`**.
   - **Нагрузочное тестирование REST API** (200 запросов `GET /api/status` при конкурентности 25 с расчётом метрик по 25 мониторам): общее время `2,245 с`, пропускная способность **`89,1 запросов/с`**, средняя задержка `1140,28 мс`, `p95 = 1992,79 мс`, `max = 2108,04 мс`, ошибок **`0`**.

---

## Заключение (рекомендации по содержанию)
1. Разработанная система **PulseWatch** полностью реализует поставленные функциональные и нефункциональные требования мониторинга веб-сервисов.
2. Недостаток текущей одноузловой архитектуры — выполнение проверок из одной географической точки и хранение данных в локальном файле SQLite, что при масштабировании на сотни геораспределённых сервисов потребует перехода на PostgreSQL/TimescaleDB (поддерживается через смену `PULSEWATCH_DATABASE_URL`) и выделения распределённых воркеров-агентов.
3. Перспективы развития: поддержка распределённых агентов опроса в нескольких регионах, уведомления по протоколу SMTP/Slack, настраиваемая глубина хранения архивных проверок и поддержка ICMP-пинга.

---

## Список рекомендуемых источников (оформление по ГОСТ 7.1–2003 / 7.82–2001)

1. Документация веб-фреймворка FastAPI [Электронный ресурс]. – Режим доступа: https://fastapi.tiangolo.com/. – Дата доступа: 24.12.2026.
2. Документация библиотеки SQLAlchemy 2.0 [Электронный ресурс]. – Режим доступа: https://docs.sqlalchemy.org/. – Дата доступа: 24.12.2026.
3. Документация асинхронного HTTP-клиента HTTPX [Электронный ресурс]. – Режим доступа: https://www.python-httpx.org/. – Дата доступа: 24.12.2026.
4. Стандартная библиотека Python 3.13: модуль `asyncio` [Электронный ресурс]. – Режим доступа: https://docs.python.org/3/library/asyncio.html. – Дата доступа: 24.12.2026.
5. Бейер, Б. Site Reliability Engineering. Надежность и безотказность как в Google / Б. Бейер [и др.] ; пер. с англ. – Санкт-Петербург : Питер, 2019. – 592 с.
6. Фаулер, М. Шаблоны корпоративных приложений / М. Фаулер ; пер. с англ. – Москва : Вильямс, 2016. – 544 с.
