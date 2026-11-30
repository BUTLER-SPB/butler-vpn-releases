# Диагностика Butler (Windows)

Помогает понять, почему отдельные сайты открываются мимо туннеля при включённом Butler.
Только читает настройки системы, ничего не меняет, прав администратора не требует.
Ссылки подписок, ключи и пароли в отчёт не попадают.

Запуск — в PowerShell (Win+X → «Терминал»):

```powershell
irm https://raw.githubusercontent.com/BUTLER-SPB/butler-vpn-releases/main/tools/butler-diag.ps1 | iex
```

Откроется окно со списком сервисов — отметьте мышкой, что проверять: Claude / Anthropic, ChatGPT / OpenAI,
YouTube (отмечены по умолчанию), Google / Gemini, Instagram / Facebook, X, Telegram, Discord, WhatsApp,
российские сайты для контроля; внизу можно вписать свои сайты. Если окно не открылось — будет меню в консоли
(номера через запятую). Скрипт покажет таблицу по сайтам (DNS / маршрут / HTTPS) и итог с причинами и
советами, сохранит отчёт на Рабочий стол (`butler-diag-ДАТА.txt`) и скопирует его в буфер обмена —
пришлите его в поддержку.

Сразу с нужными сайтами:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/BUTLER-SPB/butler-vpn-releases/main/tools/butler-diag.ps1))) -Sites youtube.com,chatgpt.com
```

Что проверяет: запущено ли приложение и ядро, режим (TUN / системный прокси), адаптер туннеля и
маршруты по умолчанию (IPv4 и IPv6), системный прокси / PAC / WinHTTP / переменные окружения,
сторонние VPN и прокси (процессы, адаптеры, службы), DNS / DoH / NRPT / hosts, политики прокси
в браузерах (Chrome, Edge, Яндекс, Firefox), внешний IP для зарубежного и российского сайта,
и по каждому сайту — DNS-ответ, через какой интерфейс идёт маршрут и ответ HTTPS.
