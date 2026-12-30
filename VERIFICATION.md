# Протокол проверки поддержки Antigravity IDE 2.6.0

Дата: 2026-11-06 (МСК). Проверяющий: Муся Третья, в этой сессии.

## Источник билда

- Официальная страница antigravity.google/download показывает IDE v2.6.0.
- Официальный updater-эндпоинт `antigravity-ide-auto-updater-974169037036.us-central1.run.app/releases`
  первой записью отдаёт `{"version":"2.6.0","execution_id":"5526304964083712"}`.
- Официальный linux-x64 URL: `https://edgedl.me.gvt1.com/edgedl/release2/j0qc3/antigravity/stable/2.6.0-5526304964083712/linux-x64/Antigravity%20IDE.tar.gz`.
  Прямая загрузка с этой машины была недоступна (egress-прокси режет edgedl, браузерная
  загрузка не подтвердилась), поэтому тот же официальный билд 2.6.0-5526304964083712
  получен в виде .deb из репозитория X3M Antigravity Packagers
  (`apt.x3m.industries`, пакет `antigravity-ide 2.6.0-5526304964083712`):
  размер 141 328 300 байт, SHA-256 пакета
  `d7534a15e8672e08fae87c2ba0fd4d5711d91f3be320a1bbbc189b3940b48cbf` —
  совпал с опубликованным в Packages-индексе репозитория.
  Пакет лишь переупаковывает официальный tar.gz Google (структура и даты файлов —
  2026-10-26, commit IDE 9e3a5da5d6731effd57d47d88bbe5df14ac6ccdd).

## Структура пакета 2.6.0 (linux-x64, 18 636 записей)

- `resources/app/out/main.js` — есть, 12 946 363 байта.
- `resources/app/product.json`: `ideVersion = 2.6.0`, `version = 1.107.0` (ядро VS Code),
  `isGoogleInternal = False`, `languageServerCL = 1007378935`.
- Ни одного файла `language_server*` в пакете нет — подтверждение, что IDE 2.6.0
  не поставляет языковой сервер внутри установки.
- Единственный agy-артефакт — встроенное расширение `resources/app/extensions/agy`
  (`google-antigravity`, dist/extension.js): оно и скачивает сервер в `~/.gemini/bin`
  при первом запуске (путь вне пакета; на Windows — `%USERPROFILE%\.gemini\bin\agy.exe`,
  как задокументировано в релизе confeden/Antigravity v2.28.2).

## Гейт в main.js

- SHA-256 оригинального main.js:
  `d84ad79f5634d3ba544a939533e75ec197240a21047e3a01b9160cfd980e04ff`
- Сигнатура апстрима `(resetIsTierGCPTos\(\),)this\.[A-Za-z_$0-9]+\.isGoogleInternal`:
  **ровно 1 совпадение**, смещение 0xbf13cb. Контекст:
  `async confirmUserForService(t){if(this._authActor.send({type:t.isGcpTos?"GCP_SIGN_IN":"SIGN_IN"}),this._cloudCodeMainService.resetIsTierGCPTos(),this._productService.isGoogleInternal){try{await this._cloudCodeMainService.loadCodeAssist(t);...`
- Маркер пропатченного состояния `resetIsTierGCPTos(),true` в оригинале отсутствует.
- Всего вхождений `isGoogleInternal`: 64; 63 из них — чтение флага продукта
  (`this._productService.isGoogleInternal`, `Io().product` и т.п.) для UI, обновлений
  и метаданных клиента. Патчится только auth-гейт в `confirmUserForService`.
- `out/main.js` отсутствует в словаре `checksums` внутри product.json
  (там 11 записей, включая `jetskiAgent/main.js` и `workbench.desktop.main.js`),
  т.е. замена не конфликтует с проверкой целостности ядра.

## Сквозные тесты патчера (на копии реального main.js 2.6.0)

1. `status ide` → `unpatched`, версия определена как IDE 2.6.0, `verified: true` (JSON).
2. `--dry-run patch ide` → сообщение о точке патча, файл не изменён (SHA-256 прежний).
3. `patch ide` → `main.js.agybak` создан; результат равен оригиналу с ровно одной
   заменой `resetIsTierGCPTos(),this._productService.isGoogleInternal` →
   `resetIsTierGCPTos(),true` (размер −33 байта); `status` → `patched`.
4. Повторный `patch ide` → `already patched`, файл не тронут.
5. `restore ide` → SHA-256 снова `d84ad79f…04ff` (байт-в-байт), `status` → `unpatched`.
6. Негативный тест: файл с двумя гейтами → отказ «signature is not unique»,
   код выхода 1, файл не изменён.

## Тесты бинарной цели agy (фикстуры)

Минимальные PE x64 с байтами гейтов в исполняемой секции `.text`:

- гейт CLI (eligibility screen, agy 1.4.0 x64): status `unpatched` → patch
  (`eligibility screen off (x64) @ 0x209`) → status `patched` → restore → `unpatched`;
- гейт hub (hasValidAuth=true, x64): аналогично, патч по смещению 0x200;
- те же байты гейта только в неисполняемой секции `.data` → status `unknown`,
  patch отклонён (код 1) — поиск идёт только по исполняемым диапазонам;
- случайный файл → `unknown`; отсутствующий `~/.gemini/bin/agy` → подсказка
  «запустите IDE один раз» вместо ошибки.

## macOS: автоматическая подпись (добавлено 2026-11-07)

По замечанию пользователя в патчер добавлена автоматическая подпись для macOS
(в первой версии был только warning с ручной инструкцией). Реализовано по модели
апстрима: снапшот оригинальной подписи бандла в `<App>.app.agysignbak`,
префлайт Electron Library Validation (стоп без флага
`--macos-disable-library-validation`), ad-hoc переподпись бинарников изнутри
наружу и затем бандла с `--preserve-metadata=identifier,entitlements,flags,runtime`,
верификация `codesign --verify --deep --strict`, снятие карантина, откат файлов
при ошибке подписи, восстановление оригинальной подписи бандла при restore
последней пропатченной цели.

Проверка — `tests_macos.py`, 7 тестов, все проходят (на Linux, codesign замокирован):
снапшот/восстановление состояния подписи байт-в-байт; создание `.agysignbak`;
порядок подписи «бинарник → бандл»; откат байтов бинарника при ошибке codesign;
Library Validation блокирует без флага и даёт entitlement-исключение с флагом;
полный цикл patch→sign→restore на фейковом `.app` (файл пропатчен, бандл подписан,
бэкап подписи создан; после restore файл и состояние — исходные).
Регрессия Linux-путей после изменения: реальный main.js 2.6.0 (patch/restore,
SHA-256 исходный) и PE-фикстуры agy (оба гейта) — без изменений.

## Проверено вживую на Mac (Apple Silicon M1, 2026-11-07)

- Реальный бинарник `~/.gemini/bin/agy`, скачанный IDE 2.6.0: оба семейства
  гейтов (CLI и hub) находятся и патчатся; IDE после авторизации в браузере
  работает. Именно живой тест вскрыл, что первая версия патчила только
  CLI-гейт (см. исправление в README).
- macOS-сборка IDE 2.6.0 (arm64): патч `main.js` внутри `.app`, автоматическая
  ad-hoc подпись настоящим `codesign`, запуск и вход в аккаунт работают.

## Проверено вживую на Windows (Windows 11 x64, 2026-11-09)

- IDE 2.6.0 (x64): патч `main.js` и `agy` (`%USERPROFILE%\.gemini\bin\agy.exe`),
  запуск и работа — всё работает.

## Что не проверялось вживую

- Цели `cli` (standalone) и `manager` на реальном железе: их гейты прогнаны
  на фикстурах и байт-в-байт совпадают с апстримом, живого прогона не было.

## IDE 2.10.0 / agy 1.5.30+ arm64 (добавлено 2026-12-18)

Репорт с Mac (Apple Silicon, Darwin arm64 25.2.0): IDE 2.10.0
(commit e712547946e22d9e25f4b8d2c262da5f6862ac8b, Language Server CL
1036620296), `patch` падает дважды — префлайт Library Validation без
флага `--macos-disable-library-validation` (IDE при этом `unpatched`,
т.е. гейт `main.js` в 2.10.0 по-прежнему находится ровно один раз) и
`~/.gemini/bin/agy` в состоянии `unknown` («no gate signature matched»).

Проверка на официальных mac-arm64 билдах `agy` из релизов
google-antigravity/antigravity-cli (архив `agy_cli_mac_arm64.tar.gz`,
бинарник внутри называется `antigravity`):

| agy | SHA-256 бинарника | старые сигнатуры | новые сигнатуры |
|---|---|---|---|
| 1.5.24 | `2a55687111c4328a8bcc21357c89f830f4af594a7e69925024f2b0fe7538c0f9` | оба гейта находятся | не совпадают |
| 1.5.30 | `7cd27f5a70f4ac8987f71f63bd46cea9be4eb02eb7782495dce665c7b37adc11` | ни один гейт не находится | оба гейта, ровно по одному совпадению |
| 1.6.0 | `9889c696113f356c7e76061a569c38a992d375c55b611a27b4081a3f8ca74a4f` | ни один гейт не находится | оба гейта, ровно по одному совпадению |

Новые раскладки найдены по Go pclntab (`__lrodata_gopcln`) и дизассемблеру:

- CLI, `handleAuthResult.func1`: `cbnz x1` / `cbz x0` (контекст прежний),
  `ldrb w2,[x0,#8]`; `tbnz w2,#0,eligible`; `bl IneligibilityFromResult`;
  далее `str x0,[sp,#imm]`; `str x1,[sp,#0x58]`; `mov x0,#0x10` вместо
  старых `stp`-сейвов. Патч прежний: `mov w2,#1`. Смещения: 1.5.30 —
  `0x3259e58`, 1.6.0 — `0x34fa0c4`.
- Hub, `PersonalAuthValidator.Validate`: `ldrb w4,[x3,#8]`;
  `tbz w4,#0,skip`; `ldp x4,x5,[sp,#imm]`; `stp x4,x5,[x3,#0x60]`.
  Патч: `mov w4,#1`; `strb w4,[x3,#8]` (форсит `hasValidAuth=true` и
  проваливается в прикрепление токена, как старая раскладка). Смещения:
  1.5.30 — `0x2992ddc`, 1.6.0 — `0x2b978c8`.

Сквозной тест на копиях всех трёх бинарников: `status` → `unpatched`,
`patch agy` → оба гейта, `status` → `patched`, `restore agy` → SHA-256
исходный байт-в-байт. Дизассемблер пропатченных мест 1.6.0 подтверждает
семантику (`mov w2,#1` перед `tbnz`; `mov w4,#1` / `strb w4,[x3,#8]`
перед `ldp`/`stp` токена). Фикстуры новых раскладок добавлены в
`tests_multi_gate.py`; все три тест-файла проходят.

Живой прогон на Mac (Apple Silicon, IDE 2.10.0) подтверждён
пользователем 2026-12-19: патч `ide` + `agy` с флагом
`--macos-disable-library-validation` применяется, IDE работает.

Дополнение 2026-12-22: те же arm64-сигнатуры проверены на официальных
mac-arm64 билдах `agy` 1.6.1 (SHA-256
`dac8e7543ff4327494157505beac2f0ceb9f4f36c8a2040a7508da451c3c202f`,
гейты @ `0x359a9a4` / `0x2c294b4`) и 1.6.2 (SHA-256
`9c31842f91de3cdf2ea6569debb2d22784ba75cefe0d7fc010c1153be94e2acd`,
гейты @ `0x35fbed4` / `0x2c6c754`): ровно одно совпадение каждого гейта,
сквозной `status` → `patch` → `patched` → `restore` на копиях вернул
исходный SHA-256 байт-в-байт. Живой запуск на Mac с agy 1.6.1/1.6.2 не
проверялся.

Дополнение 2026-12-23: те же arm64-сигнатуры проверены на официальном
mac-arm64 билде `agy` 1.6.3 (размер 313703408 байт, SHA-256
`04122726aecd3b9da4511a490d336ef3357a3771a228763305dc5b279cf9d28e`,
гейты @ `0x360ec64` / `0x2c7cbb4`): сквозной `status` → `patch` →
`patched` → `restore` на копии вернул исходный SHA-256 байт-в-байт.
Раскладки не изменились, новые сигнатуры не нужны. Живой запуск на Mac
с agy 1.6.3 не проверялся.

Дополнение 2026-12-24: те же arm64-сигнатуры проверены на официальном
mac-arm64 билде `agy` 1.6.4 (размер 315470000 байт, SHA-256
`13582618a5470511c1fdecfb77f725757076785defb807e6803a06413e43f926`,
гейты @ `0x3676f04` / `0x2cd82c4`): сквозной `status` → `patch` →
`patched` → `restore` на копии вернул исходный SHA-256 байт-в-байт.
Раскладки не изменились. Живой запуск на Mac с agy 1.6.4 не проверялся.

Дополнение 2026-12-29: те же arm64-сигнатуры проверены на официальном
mac-arm64 билде `agy` 1.6.5 (размер 314652944 байта, SHA-256
`23261008e761db731c5537785fbd0352fa2b90bef97f63668d7b37a6f9d63b3b`,
гейты @ `0x3688a24` / `0x2cf3cc4`): сквозной `status` → `patch` →
`patched` → `restore` на копии вернул исходный SHA-256 байт-в-байт.
Раскладки не изменились. Живой запуск на Mac с agy 1.6.5 не проверялся.

Не проверено: цель `manager` с новой arm64-раскладкой на реальном
`language_server` — сигнатура включена в `MANAGER_GATE` по тому же коду
валидатора, что и hub.

## IDE 2.10.0 / agy x64 1.5.30+ и 1.5.32+ (добавлено 2026-12-22)

Репорт с Windows (Windows_NT x64 10.0.19044): IDE 2.10.0
(commit e712547946e22d9e25f4b8d2c262da5f6862ac8b, Language Server CL
1036620296), `patch` — `[ok] IDE already patched`, затем
`[!!] no gate signature matched` для `agy`; CLI и Manager не установлены.
Версия `agy` на той машине — 1.6.2, размер 332987400 байт, SHA-256
`3f01a04dff7563f0d88090016de55a3efcbc30fce91b129b0e74565474eb1054`
(sha512 из `agy.version.json` —
`21c225dd4ffa6f7981768bc51deb5cb16dfb9a99487077776e4c52a67a0b5274ddc849c3e2fa99400a620a5122fed90e446c48ec9ec84004c42c6722668424f2`).

Проверка на официальных Windows x64 билдах `agy` из релизов
google-antigravity/antigravity-cli (архив `agy_cli_windows_x64.zip`,
бинарник внутри — `antigravity.exe`). Скачанный 1.6.2 совпал с репортом
по размеру, SHA-256 и SHA-512 — изучался тот же билд, что у пользователя:

| agy | SHA-256 бинарника | CLI-гейт (старые сигн.) | hub-гейт (старые сигн.) |
|---|---|---|---|
| 1.5.29 | `1e6bc614f11310a6c6e9c6d643d3309f071d7d9f099e7e24c9007f0fea59e88c` | находится | находится |
| 1.5.30 | `5e7a6620d8b46f020381b7e0b39b40eb962714e6c41f603dbb3311085c8efd66` | находится | **не находится** |
| 1.5.31 | `398ebccb80f95b5f181b8217efaa871d32ef98b4675b1d1188327102325e9c8b` | находится | **не находится** |
| 1.5.32 | `bf14c83056131bbb96e0c33ce2596483664cfe94cd3702744f1644f41280902a` | **не находится** | **не находится** |
| 1.6.0 | `74f83a9df9cfde4fa04a9c76fe60ab421bfc9f47d067bd0ca8d0b873f098a054` | **не находится** | **не находится** |
| 1.6.1 | `d198efc2f2b164e5f8662646967354df2ff73f7d36180ff4d5d9833a2190060b` | **не находится** | **не находится** |
| 1.6.2 | `3f01a04dff7563f0d88090016de55a3efcbc30fce91b129b0e74565474eb1054` | **не находится** | **не находится** |

То есть x64-раскладки уезжали в два этапа, а не одновременно с arm64:
hub — в 1.5.30, CLI — в 1.5.32 (переходы установлены точно, соседние
версии проверены, включая 1.5.32 между 1.5.31 и 1.6.0). На 1.5.30/1.5.31
старый патчер молча патчил только CLI-гейт; на 1.5.32+ не находится уже
ни один — отсюда репорт на 1.6.2.

Новые раскладки найдены по Go pclntab (в PE `textStart = 0`, entry —
относительно VA секции `.text`) и дизассемблеру:

- Hub, `PersonalAuthValidator.Validate` (1.5.30+): гейт прежний —
  `cmp byte ptr [rax+8],0`; `je skip`, — но токен прикрепляется из
  `[rsp+disp32]`: `mov rdx,[rsp+0x90]` (1.5.30), `[rsp+0x88]`
  (1.5.31/1.5.32/1.6.0), `[rsp+0x98]` (1.6.1/1.6.2); далее
  `mov [rax+0x60],rdx`. Добавлена `MANAGER_GATE_X64_1530`: патч прежний
  (`mov byte ptr [rax+8],1`; `nop`; `nop`), младший байт disp32 —
  wildcard. Смещения гейта: 1.5.30 — `0x3240500`, 1.5.31 — `0x32f7c81`,
  1.5.32 — `0x334dea1`, 1.6.0 — `0x34bb381`, 1.6.1 — `0x35708a2`,
  1.6.2 — `0x35c0462`.
- CLI, `handleAuthResult.func1` (1.5.32+): гейт прежний —
  `test rcx,rcx`; `je eligible`; `cmp byte ptr [rcx+8],0`;
  `jne eligible`; `mov rax,rcx`; `call IneligibilityFromResult`
  (цель вызова сверена с pclntab), — но результат копируется в
  `[rsp+0xa0]` вместо `[rsp+0xa8]` (вторая копия по-прежнему
  `[rsp+0x60]`). Добавлена `CLI_GATE_X64_1532`, патч прежний
  (`test rcx,rcx`; `nop` вместо `cmp`). Смещения гейта: 1.5.32 —
  `0x3de7e14`, 1.6.0 — `0x3f7de14`, 1.6.1 — `0x4043c14`, 1.6.2 —
  `0x40b65d4`.

Сквозной тест на копиях всех семи бинарников: `status` → `unpatched`,
`patch agy` → оба гейта, `status` → `patched`, `restore agy` → SHA-256
исходный байт-в-байт. Дизассемблер пропатченных мест 1.6.2 подтверждает
семантику (`test rcx,rcx` с ZF=0 перед `jne eligible`, вызов
`IneligibilityFromResult` недостижим по этой ветке;
`mov byte ptr [rax+8],1` с провалом в прикрепление токена
`+0x60`/`+0x68`). Фикстуры новых раскладок (байты из официального
Windows x64 1.6.2) добавлены в `tests_multi_gate.py`; все три
тест-файла проходят.

Живой прогон на Windows (IDE 2.10.0, `agy` 1.6.2) подтверждён
пользователем 2026-12-22: `agy` патчится, IDE работает.

Дополнение 2026-12-23: те же x64-сигнатуры проверены на официальном
Windows x64 билде `agy` 1.6.3 (размер 333421112 байт, SHA-256
`9f3b942adc734bc916ee36238b067e23db4aa74da8e444358c0ce131b5e85a48`,
CLI-гейт @ `0x40cbe74`, hub-гейт @ `0x35d2082`): сквозной `status` →
`patch` → `patched` → `restore` на копии вернул исходный SHA-256
байт-в-байт. Раскладки не изменились, новые сигнатуры не нужны. Живой
запуск на Windows с agy 1.6.3 не проверялся.

Дополнение 2026-12-24: те же x64-сигнатуры проверены на официальном
Windows x64 билде `agy` 1.6.4 (размер 335365632 байта, SHA-256
`a96005a611213c9136a0d54c3b842076c2ee93ee7fd40455e24bd84da1203018`,
CLI-гейт @ `0x414af34`, hub-гейт @ `0x36438c2`): сквозной `status` →
`patch` → `patched` → `restore` на копии вернул исходный SHA-256
байт-в-байт. Раскладки не изменились. Живой запуск на Windows с agy
1.6.4 не проверялся.

Дополнение 2026-12-29: те же x64-сигнатуры проверены на официальном
Windows x64 билде `agy` 1.6.5 (размер 334714944 байта, SHA-256
`65be95b087d25a79a05454a0ecf20c55f17268f162f95f908ce926acc3379954`,
CLI-гейт @ `0x4165174`, hub-гейт @ `0x3668ee2`): сквозной `status` →
`patch` → `patched` → `restore` на копии вернул исходный SHA-256
байт-в-байт. Раскладки не изменились. Живой запуск на Windows с agy
1.6.5 не проверялся.

Не проверено: цель `manager` с disp32-раскладкой на реальном
`language_server` — сигнатура включена в `MANAGER_GATE` по тому же коду
валидатора, что и hub.
