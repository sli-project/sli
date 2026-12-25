# Changelog

Бета SLI выходит в [подписанном репозитории APT](docs/install/SERVER_INSTALL.ru.md).
The SLI beta is published in the [signed APT repository](docs/install/SERVER_INSTALL.en.md).

## Что нового

После выпуска 18 декабря 2026 года.

1. **Обновление кнопкой.** SLI сама видит новую версию в репозитории. С версии 18.12 обновитесь командой `sudo apt update && sudo apt upgrade`, дальше можно кнопкой.
2. **Правила оповещений.** Можно выбрать, о каких проблемах, кому, когда и как часто сообщать, и повторять, пока никто не ответил.
3. **Каналы.** Добавлены Syslog и webhook. Каждый канал проверяется из своей формы, ошибка входа на почтовый сервер видна сразу.
4. **Свои тексты сообщений** с предпросмотром. В Telegram проблему можно взять в работу или отложить кнопкой.
5. **Очередь проблем** показывает всё нерешённое за любой период. Критическая проблема больше не пропадает через сутки.
6. **Журнал действий.** Кто и что менял в самой SLI.
7. **Проверка центра сертификации.** Опасные шаблоны и настройки AD CS (ESC1–ESC8).
8. **Новые проверки домена.** Старый пароль krbtgt, NTLMv1, Zerologon, служба печати на контроллерах, поддельные билеты Kerberos, Shadow Credentials, AdminSDHolder, история SID, чтение паролей LAPS.
9. **Состояние AD** на одной странице, с парами репликации и повторяющимися SPN. В групповых политиках видна политика паролей.
10. **Файловые серверы.** Сообщение о массовом изменении называет сервер, папку и учётную запись. SLI находит общие папки, куда может писать кто угодно, и читает права папок на любой глубине. Снова работает «Вне графика».
11. **Рабочие станции.** Аудит выбранных папок, нежелательные программы, USB-устройства, разрешённое время входа, состояние брандмауэра, новые локальные администраторы.
12. **Аудит Windows.** Каждую группу можно включить и выключить отдельно. Если аудитом управляет групповая политика, SLI его не трогает.
13. **Меньше ложных тревог** о службах Windows, Defender, чтении ключа DPAPI и связи с агентом.
14. **Быстрее** журнал событий за 7 и 30 дней, поиск по адресу и карточки.
15. **Установка и копии.** Исправлены сбои первой установки и ночной резервной копии.

## What is new

Since the release of 18 December 2026.

1. **Update button.** SLI sees a new version in the repository. From the 18 December version, upgrade with `sudo apt update && sudo apt upgrade`; after that you can use the button.
2. **Notification rules.** Choose which problems are sent, to whom, when and how often, and repeat until someone responds.
3. **Channels.** Syslog and webhook were added. Each channel can be tested from its own form, and a failed mail server sign-in is shown at once.
4. **Your own message texts** with a preview. In Telegram a button takes or postpones a problem.
5. **The problems queue** shows everything unresolved for any period. A critical problem no longer disappears after a day.
6. **Action journal.** Who changed what in SLI itself.
7. **Certificate authority checks.** Dangerous AD CS templates and settings (ESC1–ESC8).
8. **New domain checks.** Old krbtgt password, NTLMv1, Zerologon, print spooler on controllers, forged Kerberos tickets, Shadow Credentials, AdminSDHolder, SID history, reading of LAPS passwords.
9. **AD state** on one page, with replication pairs and duplicate SPNs. Group Policy shows the password policy.
10. **File servers.** A mass change message names the server, folder and account. SLI finds shared folders where anyone can write and reads folder rights at any depth. The Out of hours report works again.
11. **Workstations.** Auditing of chosen folders, unwanted software, USB devices, allowed sign-in hours, firewall state and new local administrators.
12. **Windows auditing.** Each group can be turned on and off separately. If Group Policy controls auditing, SLI leaves it alone.
13. **Fewer false alarms** about Windows services, Defender, DPAPI key reads and agent contact.
14. **Faster** event journal for 7 and 30 days, address search and cards.
15. **Installation and backups.** Failures of the first installation and the nightly backup were fixed.

## Известные ограничения

- Сервер работает только на Debian 13 amd64.
- Установщик агента не подписан издателем. Обновляясь, агент проверяет контрольную сумму, а не подпись издателя.
- Большинство проверок ещё не испытано на настоящей атаке. Состояние каждой указано в списке угроз. Silver Ticket не выявляется.
- Восстановить базу из копии можно только командой на сервере. Кнопки на экране нет.
- На рабочей станции аудит папки не распространяется на вложенные папки, которые уже были в ней при включении. Папки, созданные позже, записываются.
- На рабочей станции с очень частыми событиями часть журнала Security может потеряться.
- О части проблем оповещение не приходит, они видны только в очереди.
- На файловых серверах записываются изменение, удаление и смена прав. Успешное чтение файлов не записывается.
- Аудит папок рассчитан на небольшие папки. На один файловый сервер помещается обычно от 8 до 20 тысяч файлов и папок, при очень длинных путях меньше. Дальше SLI аудит не ставит и сообщает об этом на экране. Включение большой папки идёт больше часа, отменить его нельзя.
- Если папку переименовали после включения аудита, после выключения на ней остаётся аудит SLI.
- Если человек изменил права в самой записи аудита SLI, выключение не завершится, пока он не удалит эту запись в Windows или не нажмёт «Принять текущее состояние и повторить» на странице «Состояние системы». После нажатия запись останется в Windows. Пока выключение не завершено, остальные папки сервера записываются, но включить аудит на новых нельзя.
- Если при выключении аудита не удалось открыть файл, созданный в папке после включения, SLI всё равно пишет «выключено», а на этом файле может остаться аудит SLI.
- Если аудит папки включали и выключали в версии от 18 декабря, часть вложенных файлов и папок могла остаться закрытой от наследования аудита. SLI это не исправляет.
- При включении или выключении аудита папки события других папок того же сервера, принятые в эту минуту, могут не попасть в отчёты. Если изменить настройки аудита рабочей станции, то же может случиться с её событиями.
- Если кто-то разом изменит настройки аудита у сотен файлов, проблемы о других событиях могут появиться с опозданием до нескольких часов. События при этом не теряются.
- Пока не закончилось выключение аудита одной папки, выключить другую на том же сервере нельзя.
- Правила Sigma по умолчанию выключены.

## Known limitations

- The server runs only on Debian 13 amd64.
- The agent installer has no publisher signature. When updating, the agent checks the checksum, not a publisher signature.
- Most checks have not been tested against a real attack yet. The threat list shows the state of each one. Silver Ticket is not detected.
- The database can be restored from a backup only with a command on the server. There is no button for it.
- On a workstation, auditing of a folder does not cover subfolders that already existed when it was turned on. Folders created later are recorded.
- A workstation with very frequent events may lose part of its Security log.
- Some problems do not send a notification and appear only in the queue.
- File servers record changes, deletions and changes of rights. Successful file reads are not recorded.
- Folder auditing is meant for small folders. One file server usually has room for 8,000 to 20,000 files and folders, fewer if the paths are very long. Beyond that, SLI does not turn auditing on and says so on the screen. Turning on a large folder takes more than an hour and cannot be cancelled.
- If a folder is renamed after auditing was turned on, SLI auditing stays on it after auditing is turned off.
- If someone changes the rights in the SLI audit entry itself, turning auditing off does not finish until they delete that entry in Windows or press "Accept current state and retry" on the "System status" page. After pressing it, the entry stays in Windows. Until turning off has finished, the other folders on the server are still recorded, but auditing cannot be turned on for new ones.
- If a file created in the folder after auditing was turned on cannot be opened while auditing is being turned off, SLI still shows auditing as turned off, and SLI auditing may stay on that file.
- If folder auditing was turned on and off in the 18 December version, some of the files and folders inside may still be blocked from inheriting auditing. SLI does not fix this.
- When folder auditing is turned on or off, events from other folders on the same server received in that minute may be missing from the reports. If you change the audit settings of a workstation, the same can happen to its events.
- If someone changes the audit settings of hundreds of files at once, problems about other events may appear up to several hours late. The events themselves are not lost.
- Until auditing of one folder has finished turning off, it cannot be turned off for another folder on the same server.
- Sigma rules are off by default.

## До беты

### Added

- Рабочие станции: нативный обзор зарегистрированных агентов и полноширинная
  страница событий из действующего журнала, с фильтрами, точным источником,
  сохранением контекста возврата и страницами по 25/50/100/200 строк. Сведения
  о сборе отделены от событий; критичность берётся из доступных опубликованных
  проблем. Прежние неактуализируемые проекции не выдаются за текущее состояние.
- Workstations: native registered-agent overview and a full-width workspace
  over the current canonical journal, with source-scoped navigation, preserved
  filters and 25/50/100/200-row pages. Collection metadata stays separate from
  observations, and severity comes from accessible published findings.

- Файловые серверы: таблица назначенных ресурсов, сохранённые наблюдения 4670,
  полноэкранный просмотр SMB/NTFS ACL и сравнение совместимых снимков. Фильтры,
  период и контекст возврата сохраняются; доступны страницы по 25/50/100/200 строк.
  Число наблюдений в агрегате отделено от числа строк и файлов; неполные или
  отсутствующие ACL не интерпретируются как удалённые права.
- File servers: resource overview, retained 4670 observations, full-page SMB/NTFS
  permissions and compatible snapshot comparison, with preserved filters and
  25/50/100/200-row pages. Missing evidence stays distinct from an empty ACL;
  opening reports does not change audit policy or start filesystem scans.

- Вкладка Sigma: выбор доступного scope без ручного SHA, точный допуск версии
  и отдельные TEST/runtime-счётчики. Ограниченный reader названия/назначения
  привязан к точной ревизии и scope; автоматический допуск не добавлен.
- Лицензия Apache-2.0 (`LICENSE`), `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`, `CODEOWNERS` и публичный `README.md`.
- Страница настроек платформы в веб-интерфейсе.
- Генераторы демонстрационных данных (`scripts/demo/`): синтетические события,
  демонстрационный пакет Active Directory и нагрузочный профиль.
- Каркас отчётов, руководства по добавлению отчётов и источников, реестр
  маршрутов API и модели представления отчётов v4.
- Дизайн-система фронтенда и описание архитектурных решений в `docs/adr/`.
- Страница «Компьютеры» системного раздела, агрегат тепловой карты, индексы
  и предрасчёт связей для ускорения панели и поиска событий.
- Рабочий процесс GitHub Actions `pr-gate` (`source`, `tests`, `frontend`).

### Changed

- RU/EN: подписи источников настроек, известные ошибки доменов/контроллеров и встроенные источники первичной настройки переводятся при отображении; сохранены исходные значения неизвестных источников.
- RU/EN: VPN Accounting и состояние/фазы сбора используют коды сообщений; добавлены проверки английских системных подписей на существующих экранах.
- RU/EN: settings source labels, known setup validation errors, builtin setup sources, VPN Accounting and collection presentation follow the selected locale without rewriting source evidence.

- Карточка исходного события показывает явный возврат к исходному отчёту.
  Дополнительные связанные факты и оценки загружаются по кнопке.
- Exact-event cards expose a visible return to the source report. Related facts
  and assessments load on request.

- Первичная настройка проверяет сбор по агентам и точным назначениям источников,
  а не по старой блокировке серверного сборщика; ошибки и история остаются различимыми.
- First-run setup checks agent collection and exact source assignments instead of
  legacy server admission blocks, preserving errors and historical evidence.

- Допуск версий политик показывает название правила и дату регистрации версии;
  технические идентификаторы сохранены в подробностях.
- Policy version admission shows the rule title and version registration date;
  technical identifiers remain available in details.

- Backend разложен по доменам `server/sli/<domain>/`, тесты расположены
  по тем же доменам; крупные модули (хранилище, отчёты, поиск событий,
  сбор данных) разделены на части.
- Единственный движок хранения — Storage V2 на PostgreSQL; жизненный цикл
  хранилища выполняется отдельным воркером.
- Обновлены пути и ссылки в документации для публичного снимка.
- Локальные пути и параметры окружения вынесены из кода в конфигурацию.

### Removed

- Переходный слой Storage V1 (ветки V1 в маршрутах, импортёре и outbox):
  остался только Storage V2.
- Страницы миграции базы данных из веб-интерфейса.

### Security

- Updater больше не исполняет код из входящего source ZIP до проверки издателя:
  пакеты собираются по явному перечню файлов и проверяются по Ed25519-подписи,
  внешнему trust store, размерам, хешам и путям до любого исполнения; старое
  применение source ZIP и восстановление произвольного backup заблокированы.

### Fixed

- Brute продолжает обработку сохранённого эпизода, когда история и новое окно
  укладываются в лимиты доказательств по отдельности, но не вместе. Spray
  продвигается через меньшую порцию перед уже сохранённой границей замороженного
  эпизода. Миграция 417 сохраняет контрольные точки, доказательства и лимиты.
- Brute resumes a saved episode when its history and candidate window each fit
  the proof limits separately. Spray advances a smaller batch before an already
  persisted frozen-episode frontier. Migration 417 preserves checkpoints,
  evidence, and limits.

- Установщик Debian показывает точные коды отказов при проверке служб,
  диска резервного копирования и сохранённых файлов восстановления.
- Шаг контроллеров первичной настройки показывает состояние зарегистрированных агентов из того же снимка health, что источники и сбор; legacy-настройки целей отделены от состояния агента. Unknown и архивность домена не подменяются.
- The setup controller step uses registered-agent observations shared with source/collection health; legacy target settings remain separate. Unknown state and domain archive metadata are preserved.

- На завершённом шаге доменов первичной настройки форма добавления свёрнута;
  раскрытие сохраняет поля и существующие права управления.
- The completed domain setup step collapses the add form without changing its
  fields or management permissions.

- Повторные запросы отчёта при обновлении страницы.
- Ряд замечаний по результатам приёмки на тестовом стенде.
- Нестабильный по времени тест запуска PowerShell в CI.
- Повторная настройка сохраняет стартовый таймаут служб резервного копирования,
  если файлы юнитов совпадают с проверенной копией принятого выпуска.

