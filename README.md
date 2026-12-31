# Antigravity Patcher — отключение региональных ограничений

Патчер для Google Antigravity: нейтрализует **локальные** проверки доступности
(eligibility), из-за которых клиенты показывают "not available in your location".
Написан на базе [QNIX-Dev/eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher) (MIT),
с проверенной поддержкой **Antigravity IDE 2.6.0, 2.9.0 и 2.10.0** и гейтами
`agy` обеих архитектур (см. «Проверенные версии» ниже).

> Патч меняет только локальную логику клиентов. Он **не** создаёт серверных прав,
> не обходит серверную авторизацию и не открывает платные функции: доступность
> моделей по-прежнему определяют ответы серверов Google. Ошибки вида
> HTTP 400 "User location is not supported for the API use" — серверные,
> локальным патчем не лечатся.

## Что патчится

| Цель | Файл | Что меняется |
|---|---|---|
| `ide` | `resources/app/out/main.js` в папке IDE | Auth-гейт: `resetIsTierGCPTos(),this.<svc>.isGoogleInternal` → `resetIsTierGCPTos(),true` |
| `agy` | `~/.gemini/bin/agy[.exe]` | Бинарные гейты Go-бэкенда (`hasValidAuth` / экран eligibility). **Обязательная пара к `ide`** — см. ниже |
| `cli` | `agy[.exe]` из PATH | Экран eligibility в Antigravity CLI (x64 и arm64) |
| `manager` | `resources/bin/language_server[.exe]` в Antigravity 2.0 | Гейт `hasValidAuth` (x64 и arm64) |

Языковой сервер IDE не лежит внутри папки IDE: расширение
`google-antigravity` скачивает `agy` при первом запуске в
`~/.gemini/bin/agy` (Windows: `%USERPROFILE%\.gemini\bin\agy.exe`).
Поэтому полный патч IDE — это `patch ide` **плюс** `patch agy` (или просто
`patch` — все цели сразу); если `agy` ещё не скачан, патчер скажет запустить
IDE один раз и повторить. На macOS патч IDE дополнительно требует явный флаг
`--macos-disable-library-validation` (бандл под Library Validation без
entitlement-исключения, префлайт подписи иначе останавливает патч):
`python3 antigravity_patcher.py patch ide agy --macos-disable-library-validation`.

### Проверенные версии

Вживую подтверждены IDE 2.6.0, 2.9.0 и 2.10.0 (macOS arm64 и Windows x64,
на Windows — с `agy` 1.6.2). Сигнатуры гейтов `agy` проверены локально на
официальных билдах сквозным циклом `status` → `patch` → `patched` →
`restore` с возвратом исходного SHA-256 байт-в-байт: macOS arm64 —
1.5.24 (старая раскладка), 1.5.30, 1.6.0, 1.6.1, 1.6.2, 1.6.3, 1.6.4, 1.6.5,
1.6.6 и 1.6.7; Windows x64 — 1.5.29, 1.5.30, 1.5.31, 1.5.32, 1.6.0, 1.6.1,
1.6.2, 1.6.3, 1.6.4, 1.6.5, 1.6.6 и 1.6.7. Раскладки гейтов менялись в agy 1.5.30 (arm64
оба гейта, x64 hub), 1.5.32 (x64 CLI) и 1.6.6 (x64 hub: `66 90` перед
`je`); старые раскладки по-прежнему патчатся прежними сигнатурами.
Живой запуск с agy новее 1.6.2 не проверялся, цель `manager`
с новыми раскладками на реальном `language_server` — тоже; детали и хэши —
в `VERIFICATION.md`.

## Быстрый старт

Требуется Python 3.8+, сторонние пакеты не нужны. Перед патчем закройте Antigravity.

```bash
python3 antigravity_patcher.py status          # что найдено и в каком состоянии
python3 antigravity_patcher.py patch           # пропатчить всё найденное
python3 antigravity_patcher.py patch ide agy   # только IDE (main.js + языковой сервер)
python3 antigravity_patcher.py restore         # откатить всё из бэкапов
```

Windows — то же самое с `python` вместо `python3`. Для нестандартных путей:

```bash
python3 antigravity_patcher.py --path-ide "/opt/Antigravity IDE/resources/app/out/main.js" patch ide
python3 antigravity_patcher.py --path-agy ~/.gemini/bin/agy patch agy
```

Дополнительно: `--json` (статус в JSON), `--dry-run` (для IDE: показать, что изменится, ничего не записывая).

Автообновление `agy` сносит патч. Чтобы обновляться вручную (`agy update`)
и сразу переприменять патч, отключите его переменной
`AGY_CLI_DISABLE_AUTO_UPDATE=true` (macOS/Linux: `export` в профиле shell,
Windows: `setx AGY_CLI_DISABLE_AUTO_UPDATE true`; если `agy` запускает IDE,
переменная должна быть видна ей, а не только терминалу).

## Безопасность патча

- Сигнатуры ищутся регулярными выражениями по машинному коду / минифицированному JS,
  а не по фиксированным смещениям; бинарные сигнатуры — **только внутри исполняемых
  секций** PE/ELF/Mach-O, с определением архитектуры (x64/arm64).
- Патч применяется только при **ровно одном** однозначном совпадении. Ноль, два и более,
  а также смешанное состояние "половина пропатчено" — отказ без записи.
- Перед записью создаётся бэкап `<файл>.agybak`, который проверяется как чистый оригинал;
  цель перечитывается перед записью; результат проверяется после записи;
  при любой ошибке — автоматический откат из бэкапа.
- `restore` принимает бэкап, только если он сам распознаётся как чистый оригинал,
  и проверяет результат восстановления.
- Для IDE после патча сбрасывается JS-кэш (`CachedData`, `Code Cache/js`),
  чтобы IDE не подхватила старую скомпилированную копию `main.js`.

### macOS: автоматическая подпись

На macOS подпись обрабатывается автоматически, как в апстриме:

- перед первым патчем внутри `.app` исходное состояние подписи бандла
  (главный executable, `Contents/_CodeSignature`, `Contents/CodeResources`)
  сохраняется в соседний каталог `<App>.app.agysignbak` с манифестом дайджестов;
- перед записью проверяется Electron Library Validation: если она включена и
  entitlement-исключения нет, патч останавливается. Флаг
  `--macos-disable-library-validation` добавляет исключение
  `com.apple.security.cs.disable-library-validation` **только** главному
  executable выбранного приложения;
- после патча изменённые бинарники переподписываются ad-hoc изнутри наружу,
  затем сам бандл (с сохранением identifier/entitlements/flags/runtime),
  результат проверяется `codesign --verify`, карантин (`com.apple.quarantine`)
  рекурсивно снимается. Ошибка подписи откатывает пропатченные файлы из бэкапов;
- при `restore`, когда восстановлена последняя пропатченная цель в бандле,
  оригинальная подпись бандла возвращается из `.agysignbak` и проверяется;
  если в бандле остались пропатченные цели — бандл переподписывается вокруг них;
- одиночные бинарники (`~/.gemini/bin/agy`, CLI) переподписываются ad-hoc на месте;
  отдельный бэкап подписи им не нужен — `restore` возвращает исходные байты,
  а с ними и исходную подпись;
- запись в подписанные Mach-O на macOS идёт не на месте, а атомарной заменой
  через соседний временный файл.

Логика подписи дополнительно покрыта юнит-тестами с моком codesign
(`tests_macos.py`: снапшот/восстановление подписи, порядок подписи
"бинарник → бандл", откат при ошибке подписи, префлайт Library Validation,
полный цикл patch→sign→restore на фейковом `.app`), а весь путь целиком —
патч внутри `.app`, автоматическая подпись и запуск — проверен вживую на
настоящем Mac (Apple Silicon M1, IDE 2.6.0) 7 ноября 2026.
Сама схема и код адаптированы из апстрима QNIX, где она проверена на реальном железе.

## Файлы

- `antigravity_patcher.py` — сам патчер (один файл, стандартная библиотека Python).
- `VERIFICATION.md` — протоколы проверки по версиям IDE и `agy`.
- `tests_macos.py` — тесты логики macOS-подписи (codesign замокирован).
- `tests_multi_gate.py` — тесты двух гейтов `agy` на фикстурах Mach-O arm64 и PE x64.
- `tests_cli.py` — регрессионные тесты разбора командной строки ("status" без цели и др.).
- `LICENSE` — MIT, с атрибуцией QNIX-Dev.

## Лицензия и кредиты

Гейт-сигнатуры, сканирование исполняемых диапазонов и модель бэкап/откат —
из [QNIX-Dev/eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher) (MIT).
Факт о скачивании языкового сервера IDE в `~/.gemini/bin` впервые задокументирован
в релизе v2.28.2 проекта confeden/Antigravity и подтверждён здесь по официальному пакету IDE.
