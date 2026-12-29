(function () {
  "use strict";

  const STORAGE_KEY = "soc_ui_lang";
  const ATTRS = ["placeholder", "title", "aria-label"];

  const DICT = {
    "Вход в систему": "Sign in",
    "Введите учетные данные оператора или администратора": "Enter operator or administrator credentials",
    "Логин": "Username",
    "Пароль": "Password",
    "Войти": "Sign in",
    "или": "or",
    "Войти по отпечатку / Passkey": "Sign in with Fingerprint / Passkey",
    "Двухфакторная аутентификация (TOTP)": "Two-factor authentication (TOTP)",
    "Одноразовый код (6 цифр)": "One-time code (6 digits)",
    "Назад": "Back",
    "Подтвердить вход": "Verify & sign in",
    "Ошибка входа": "Sign-in failed",
    "Ошибка соединения с сервером": "Server connection error",
    "Хаб запускается — данные появятся автоматически через несколько секунд…": "Hub is starting up — data will appear automatically in a few seconds…",
    "Вердикты": "Verdicts",
    "Настройки": "Settings",
    "Логи": "Logs",
    "Выйти": "Sign out",
    "Выход": "Sign out",
    "Обновить": "Refresh",
    "Сохранить": "Save",
    "Отмена": "Cancel",
    "Закрыть": "Close",
    "Удалить": "Delete",
    "Изменить": "Edit",
    "Добавить": "Add",
    "Активен": "Active",
    "Запущен": "Running",
    "Остановлен": "Stopped",
    "Старт": "Start",
    "Стоп": "Stop",
    "Нет связи с контейнером": "Container offline",
    "Нет связи": "Offline",
    "Ошибка": "Error",
    "Да": "Yes",
    "Нет": "No",
    "Все": "All",
    "ПК": "Desk",
    "Моб.": "Mob.",
    "Фильтры": "Filters",
    "Поиск": "Search",
    "Очистить": "Clear",
    "Профиль": "Profile",
    "Сменить пароль": "Change password",
    "Текущий пароль": "Current password",
    "Новый пароль": "New password",
    "Администратор": "Administrator",
    "Аналитик": "Analyst",
    "Всего": "Total",
    "Всего за всё время": "All-time total",
    "В базе": "In DB",
    "Непрочитанные": "Unread",
    "Непросмотренные": "Unread",
    "Просмотренные": "Read",
    "Прочитать все": "Mark all read",
    "Удалить просмотренные": "Delete read",
    "Удалить все": "Delete all",
    "Вернуть в непросмотренные": "Mark as unread",
    "Пометить просмотренным": "Mark as read",
    "Перезапросить": "Retry analysis",
    "🔄 Перезапросить": "🔄 Retry",
    "Сбросить к ИИ": "Reset to AI",
    "АНАЛИЗ LLM...": "ANALYZING...",
    "В ОЧЕРЕДИ": "QUEUED",
    "Нет вердиктов": "No verdicts",
    "Выберите вердикт слева для просмотра разбора": "Select a verdict from the list to view details",
    "Короткий комментарий / причина решения (опционально)...": "Short comment / rationale (optional)...",
    "Доказательства": "Evidence",
    "Недостающие данные": "Missing data",
    "Событий проанализировано": "Events analyzed",
    "Оценка ИИ": "AI assessment",
    "Решение аналитика": "Analyst decision",
    "Затронутые хосты": "Affected hosts",
    "Изолировать": "Isolate",
    "Изолировать все хосты": "Isolate all hosts",
    "Снять изоляцию": "Release isolation",
    "Снять": "Release",
    "Изолирован": "Isolated",
    "Не изолирован": "Not isolated",
    "Искать в EDR": "Search in EDR",
    "🔍 Искать в EDR": "🔍 Search in EDR",
    "Копировать": "Copy",
    "Открыть в SIEM": "Open in SIEM",
    "Открыть в EDR": "Open in EDR",
    "Поиск по названию, ключу, хосту...": "Search by title, key, host...",
    "Вердикт": "Verdict",
    "Источник": "Source",
    "Статус": "Status",
    "Критичность": "Severity",
    "Создан": "Created",
    "Проанализирован": "Analyzed",
    "⏳ В очереди...": "⏳ Queued...",
    "⏳ Запуск...": "⏳ Starting...",
    "⏳ Остановка...": "⏳ Stopping...",
    "⏳ Сброс...": "⏳ Resetting...",
    "Общие настройки": "General",
    "Настройки LLM": "LLM Settings",
    "Логика вердиктов": "Verdict Logic",
    "Анонимизация и AD": "Anonymizer & AD",
    "Уведомления": "Notifications",
    "Пользователи и TOTP": "Users & TOTP",
    "SIEM (MaxPatrol 10)": "SIEM (MaxPatrol 10)",
    "EDR (Kaspersky OSMP)": "EDR (Kaspersky OSMP)",
    "Выбор интерфейса (оформление)": "UI Theme (Appearance)",
    "Переключение выполняется на фронтенде и сохраняется в браузере (localStorage)": "Applied on the frontend and persisted in browser localStorage",
    "SOC Pro (новый)": "SOC Pro (default)",
    "Классический": "Classic",
    "Техно (Glass)": "Techno (Glass)",
    "Тёмный графит, KPI-строка со спарклайнами для 24/7 мониторинга": "Dark graphite with KPI sparklines for 24/7 monitoring",
    "Ваш исходный стиль slate-950 / slate-900 без KPI-панели": "Original slate-950 / slate-900 look without KPI bar",
    "Dark glassmorphism, тонкая сетка и сдержанный циановый неон": "Dark glassmorphism with subtle grid and cyan accent",
    "Светлая тёплая палитра, антиквенные заголовки, много воздуха": "Warm light editorial palette with serif headings",
    "Управление модулями": "Module Control",
    "Запуск и остановка опроса SIEM и EDR без перезапуска Docker-контейнеров": "Start and stop SIEM/EDR polling without restarting containers",
    "Очистить очередь LLM": "Clear LLM queue",
    "Очистить сейчас": "Clean up now",
    "Сбросить метку": "Reset savepoint",
    "Тайм-аут сессии при бездействии (минут)": "Idle session timeout (minutes)",
    "Период хранения вердиктов (дней)": "Verdict retention (days)",
    "Период хранения логов (дней)": "Log retention (days)",
    "Безопасность и Passkeys (WebAuthn)": "Security & Passkeys (WebAuthn)",
    "Включить вход по отпечатку / Passkey": "Enable Fingerprint / Passkey login",
    "Пропускать TOTP при входе по отпечатку": "Skip TOTP after Passkey login",
    "Требовать проверку пользователя (UV / биометрия или PIN)": "Require user verification (UV / biometrics or PIN)",
    "RP ID (домен для WebAuthn, необязательно)": "RP ID (WebAuthn domain, optional)",
    "Сохранить общие настройки": "Save general settings",
    "Общие настройки сохранены": "General settings saved",
    "Не удалось изменить состояние модуля": "Failed to update module state",
    "Ошибка сети при изменении состояния модуля": "Network error while updating module state",
    "Количество потоков LLM (1 – 16)": "LLM worker threads (1 – 16)",
    "1 поток — для 1 локальной GPU; 2–8 потоков — для vLLM, Ollama (NUM_PARALLEL) или OpenAI API.": "1 thread for a single local GPU; 2–8 for vLLM, Ollama (NUM_PARALLEL), or OpenAI API.",
    "Контекст модели (токенов)": "Model context window (tokens)",
    "Окно контекста LLM (например, 128000 для 128K-модели). Коллектор сам упаковывает события в этот бюджет; системный промпт и ответ модели резервируются автоматически. Не влезшие события отмечаются в вердикте.": "LLM context window (e.g., 128000 for a 128K model). Collectors pack events within this budget; system prompt and response are reserved automatically.",
    "Пауза перед отправкой запросов в LLM (секунд, 0 – 600)": "Delay between LLM requests (seconds, 0 – 600)",
    "Общий rate-limit между SIEM и EDR (через PostgreSQL): не отправлять запросы в LLM чаще одного раза в указанное число секунд. Помогает при лимите провайдера (например, 60с). 0 — без ограничения.": "Shared SIEM + EDR rate limit (via PostgreSQL): sends at most one LLM request per configured interval. Useful for provider rate limits (e.g., 60s). 0 = unlimited.",
    "Отправлять системный промпт": "Send system prompt",
    "Системный промпт": "System prompt",
    "Рекомендуемый шаблон (RU)": "Recommended template (RU)",
    "Подставлен рекомендуемый шаблон (RU)": "Recommended prompt applied (RU)",
    "Проверить и загрузить модели": "Test & load models",
    "Проверка подключения к серверу LLM...": "Testing LLM server connection...",
    "Настройки LLM сохранены": "LLM settings saved",
    "Ошибка сохранения настроек LLM": "Failed to save LLM settings",
    "Провайдер": "Provider",
    "Модель": "Model",
    "Сохранить настройки LLM": "Save LLM settings",
    "Подсказки правил": "Rule Hints",
    "Исключения (до LLM)": "Exclusions (pre-LLM)",
    "Матрица решений": "Decision Matrix",
    "Тест матрицы": "Test Matrix",
    "Синхронизация с Active Directory (DC)": "Active Directory (DC) Sync",
    "Инспектор LLM (50)": "LLM Inspector (50)",
    "Ручная проверка": "Sandbox",
    "Проверить подключение к DC": "Test DC connection",
    "Синхронизировать с DC сейчас": "Sync from DC now",
    "Пользовательские правила": "Custom rules",
    "Словарь замен": "Mapping dictionary",
    "Каналы уведомлений": "Notification channels",
    "Отправить тестовое": "Send test",
    "Включить Telegram": "Enable Telegram",
    "Включить ntfy": "Enable ntfy",
    "Автоскролл: ВКЛ": "Autoscroll: ON",
    "Автоскролл: ВЫКЛ": "Autoscroll: OFF",
    "Подключение к потоку...": "Connecting to stream...",
    "Переподключение...": "Reconnecting...",
    "Добавить сервер SIEM": "+ Add SIEM Server",
    "+ Добавить сервер SIEM": "+ Add SIEM Server",
    "+ Добавить сервер EDR": "+ Add EDR Server",
    "Сетевая изоляция хостов": "Host Network Isolation",
    "Сетевая изоляция включена": "Network isolation enabled",
    "Тайм-аут изоляции по умолчанию": "Default isolation timeout",
    "Хранить журнал изоляции (дней)": "Isolation log retention (days)",
    "Кто может изолировать": "Isolation permissions",
    "Журнал действий изоляции": "Isolation audit log",
    "Синхронизировать активы из OSMP": "Sync assets from OSMP",
    "Ручная изоляция": "Manual isolation",
    "Подтверждено": "Confirmed",
    "Отправлено": "Sent",
    "Сбросить ключи": "Revoke keys",
    "+ Привязать отпечаток / устройство": "+ Register fingerprint / device",
  };

  // Шаблоны с динамическими подстановками (числа, имена, сервисы)
  const PATTERNS = [
    [/^Стриминг: (.+?)\.log \(ожидание снимка\.\.\.\)$/, "Streaming: $1.log (waiting for snapshot...)"],
    [/^Стриминг: (.+?)\.log$/, "Streaming: $1.log"],
    [/^⏳ Загрузка (.+?)\.log\.\.\.$/, "⏳ Loading $1.log..."],
    [/^Активных серверов: (\d+) из (\d+)/, "Active servers: $1 of $2"],
    [/^В очереди LLM: (\d+)/, "LLM queue: $1"],
    [/^Остановлен \(в очереди: (\d+)\)/, "Stopped (queued: $1)"],
    [/^Серверов: (\d+)/, "Servers: $1"],
    [/^Серверов EDR: (\d+)/, "EDR servers: $1"],
    [/^Интерфейс переключён: (.+)$/, "Theme switched: $1"],
    [/^Модуль (\S+) запущен \(метка сброшена на глубину первого опроса\)$/, "Module $1 started (savepoint reset to initial lookback)"],
    [/^Модуль (\S+) запущен$/, "Module $1 started"],
    [/^Модуль (\S+) остановлен$/, "Module $1 stopped"],
    [/^Вердикт изменен на (\S+)$/, "Verdict updated to $1"],
    [/^Статус сброшен к оценке ИИ$/, "Reset to AI assessment"],
    [/^Удалено вердиктов: (\d+)$/, "Deleted verdicts: $1"],
    [/^Удалено записей: (\d+)$/, "Deleted records: $1"],
    [/^— Выберите модель \((\d+)\) —$/, "— Select model ($1) —"],
    [/^Соединение установлено\. Доступно моделей: (\d+)$/, "Connected. Available models: $1"],
    [/^Введите 6-значный код из приложения-аутентификатора для (.+)$/, "Enter the 6-digit code from your authenticator app for $1"],
    [/^Редактирование исключения #(\d+)$/, "Edit exclusion #$1"],
    [/^Язык интерфейса \/ Language$/, "Language / Язык интерфейса"],
    [/^Мгновенное переключение RU \/ EN без перезагрузки страницы \(localStorage\)$/, "Instant RU / EN switching without page reload (localStorage)"],
    [/^Отмечено прочитанными: (\d+)$/, "Marked as read: $1"],
    [/^Не найден в EDR$/, "Not found in EDR"],
    [/^Изоляции нет$/, "Not isolated"],
    [/^Применяется…$/, "Applying…"],
    [/^Снимается…$/, "Releasing…"],
    [/^Ошибка применения$/, "Apply failed"],
    [/^Ожидание добавления серверов (SIEM|EDR) в настройках$/, "Waiting for $1 servers to be configured"],
  ];

  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "CODE", "PRE", "TEXTAREA"]);
  const origText = new WeakMap();
  const origAttrs = new WeakMap();
  let currentLang = "ru";
  let observer = null;

  function translateString(raw) {
    if (!raw || !/[А-Яа-яЁё]/.test(raw)) return raw;
    const mLead = raw.match(/^(\s*)/);
    const mTrail = raw.match(/(\s*)$/);
    const lead = mLead ? mLead[1] : "";
    const trail = mTrail ? mTrail[1] : "";
    const core = raw.trim();
    if (!core) return raw;
    if (Object.prototype.hasOwnProperty.call(DICT, core)) {
      return lead + DICT[core] + trail;
    }
    for (let i = 0; i < PATTERNS.length; i++) {
      const [rx, rep] = PATTERNS[i];
      if (rx.test(core)) {
        return lead + core.replace(rx, rep) + trail;
      }
    }
    return raw;
  }

  function isSkippedNode(el) {
    if (!el || el.nodeType !== 1) return false;
    if (SKIP_TAGS.has(el.tagName)) return true;
    if (el.id === "log-output" || el.classList?.contains("prose-ai") || el.classList?.contains("no-i18n")) {
      return true;
    }
    return false;
  }

  function applyToTextNode(node, lang) {
    const parent = node.parentElement;
    if (!parent) return;
    let cur = parent;
    while (cur) {
      if (isSkippedNode(cur)) return;
      cur = cur.parentElement;
    }
    const val = node.nodeValue || "";
    if (!origText.has(node)) {
      if (!/[А-Яа-яЁё]/.test(val)) return;
      origText.set(node, val);
    }
    const src = origText.get(node);
    const target = lang === "en" ? translateString(src) : src;
    if (node.nodeValue !== target) node.nodeValue = target;
  }

  function applyToElementAttrs(el, lang) {
    if (!el || el.nodeType !== 1 || el.id === "log-output") return;
    let saved = origAttrs.get(el);
    for (const attr of ATTRS) {
      const cur = el.getAttribute(attr);
      if (cur == null) continue;
      if (!saved) {
        saved = {};
        origAttrs.set(el, saved);
      }
      if (!(attr in saved)) {
        if (!/[А-Яа-яЁё]/.test(cur)) continue;
        saved[attr] = cur;
      }
      const next = lang === "en" ? translateString(saved[attr]) : saved[attr];
      if (cur !== next) el.setAttribute(attr, next);
    }
  }
  function applyTree(root, lang) {
    if (!root) return;
    if (root.nodeType === 3) {
      applyToTextNode(root, lang);
      return;
    }
    if (root.nodeType !== 1 || isSkippedNode(root)) return;
    applyToElementAttrs(root, lang);
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    let n = walker.nextNode();
    while (n) {
      if (n.nodeType === 3) applyToTextNode(n, lang);
      else if (n.nodeType === 1) applyToElementAttrs(n, lang);
      n = walker.nextNode();
    }
  }

  function updateLangControls(lang) {
    const isEn = lang === "en";
    const cardRu = document.getElementById("lang-card-ru");
    const cardEn = document.getElementById("lang-card-en");
    const badgeRu = document.getElementById("lang-badge-ru");
    const badgeEn = document.getElementById("lang-badge-en");
    const base = "text-left rounded-xl p-3 bg-slate-950 border-2 transition flex items-center justify-between gap-2 focus:outline-none ";
    if (cardRu) cardRu.className = base + (isEn ? "border-slate-800" : "border-blue-500");
    if (cardEn) cardEn.className = base + (isEn ? "border-blue-500" : "border-slate-800");
    if (badgeRu) badgeRu.classList.toggle("hidden", isEn);
    if (badgeEn) badgeEn.classList.toggle("hidden", !isEn);
    document.querySelectorAll("[data-lang-btn]").forEach((btn) => {
      const active = btn.getAttribute("data-lang-btn") === lang;
      btn.className = active
        ? "px-2 py-0.5 text-[11px] rounded border border-blue-500 bg-blue-600 text-white font-semibold transition"
        : "px-2 py-0.5 text-[11px] rounded border border-slate-700 bg-slate-800 text-slate-300 hover:text-white transition";
    });
  }

  function startObserver() {
    if (observer || !document.body) return;
    observer = new MutationObserver((mutations) => {
      if (currentLang !== "en") return;
      for (const m of mutations) {
        if (m.type === "characterData") {
          applyToTextNode(m.target, "en");
        } else if (m.type === "childList") {
          m.addedNodes.forEach((n) => applyTree(n, "en"));
        } else if (m.type === "attributes" && m.target) {
          applyToElementAttrs(m.target, "en");
        }
      }
    });
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: ATTRS,
    });
  }

  function setUiLang(lang, persist = true) {
    currentLang = lang === "en" ? "en" : "ru";
    document.documentElement.lang = currentLang;
    if (persist) {
      try { localStorage.setItem(STORAGE_KEY, currentLang); } catch (e) {}
    }
    if (document.body) {
      applyTree(document.body, currentLang);
    }
    updateLangControls(currentLang);
  }

  function wrapToast() {
    if (typeof window.showToast === "function" && !window.showToast.__i18n) {
      const orig = window.showToast;
      const wrapped = function (msg, isErr) {
        return orig(currentLang === "en" ? translateString(String(msg || "")) : msg, isErr);
      };
      wrapped.__i18n = true;
      window.showToast = wrapped;
    }
  }

  function initUiLang() {
    let saved = null;
    try { saved = localStorage.getItem(STORAGE_KEY); } catch (e) {}
    const initial = saved === "en" || saved === "ru"
      ? saved
      : (navigator.language && navigator.language.toLowerCase().startsWith("ru") ? "ru" : "en");
    wrapToast();
    startObserver();
    setUiLang(initial, false);
  }

  window.SOC_I18N = { DICT, PATTERNS, t: translateString, getLang: () => currentLang };
  window.setUiLang = setUiLang;
  window.initUiLang = initUiLang;

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initUiLang);
  } else {
    initUiLang();
  }
})();
