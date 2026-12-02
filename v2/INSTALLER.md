# Нативная установка — кандидат

Цель: один подписанный установочный комплект для чистого Debian 13 amd64 LXC без Docker и ручной правки файлов. Перенос V3 не нужен.

Текущий install-native-preview.sh использует защищённый локальный checkout, предварительно установленные Node 24, Yarn 1.22.22, PostgreSQL 17, Nginx и системные утилиты. Проверяет отсутствие установки и БД, порты и loopback, создаёт выделенную UTF8 БД и непривилегированного пользователя, запускает bootstrap-app.py и штатный менеджер плагинов, создаёт ограниченный systemd unit и первоначальный TLS. Пароль администратора в root-only файле. При ошибке не удаляет данные. Полный сценарий ещё не испытан в Debian LXC; не использовать для реальных ПДн.

Проверено в CI прежнего проекта: точный локальный lockfile, штатная инициализация, 61 плагин, авторизация, restart, systemd и HTTPS. Сам системный установщик требует отдельной приёмки. Далее автоустановка OS-пакетов, закрепление runtime/генератора, подписанный комплект, безопасная замена сертификата и обновления. Не использовать V3-специфичные CLI или healthcheck. Предыдущий исходник и CI сохранены в TeenKode/NocoBaseOtkrytie.

## 0.0.2: экспериментальный комплект
CI собирает отдельный архив из закреплённого Node.js (официальный runtime setup-node), штатного npm/npx, Yarn 1.22.22, lockfile и необходимых сценариев. Проверяется распаковка, структура runtime, отсутствие внешних symlink, SHA256SUMS и запуск Node/npm/Yarn. Архив пока НЕ подписан: только исследовательский артефакт CI, не команда для рабочего сервера. install-native-preview.sh теперь принимает защищённое локальное извлечение такого комплекта, проверяет его внутренние суммы, сам устанавливает недостающие системные пакеты через настроенный APT, не меняет чужие кластеры и не выключает ранее установленный nginx, разворачивает изолированный runtime и использует versioned release. Сетевые npm-зависимости приложения всё ещё устанавливаются при bootstrap; перенос в готовый подписанный runtime и полная приёмка чистого Debian 13 LXC впереди. Не публиковать до проверки подписи и приёмки.

## 0.0.3: подписанный локальный комплект
Внешний install-signed-preview.py должен быть получен из доверенного источника независимо от архива. Проверяет независимый SHA-256 отпечаток публичного ключа Ed25519, подпись SHA256SUMS, точную версию и архив, затем безопасно извлекает в закрытый каталог и проверяет внутренний инвентарь файлов. С --install запускает уже проверенный installer (root, Python 3 и OpenSSL предварительно доступны); без флага только проверяет. CI подписывает копию реального архива одноразовым ключом для теста, не публикует его и не использует секреты выпуска. Не считать это production-подписью или готовой командой установки. Постоянный ключ выпуска, доверенная входная точка, полноценная LXC-приёмка и обновления впереди.

Настройка постоянного ключа и отдельного job main: [docs/signing.md](../docs/signing.md). CI №5 подтвердил native smoke и сборку, но отказал при проверке прав символических ссылок в подписанном архиве; исправление ещё ожидает проверки.

## 0.0.4: приёмка установки
CI №7 на main подтвердил подпись постоянным ключом. Установщик проверяет готовность штатного API departments:list (гость отклонён), затем реальный начальный вход и чтение через HTTPS с проверкой сертификата. Только временные 502/503/504/сбой соединения повторяются; неверный ACL/TLS/неожиданный ответ останавливают установку. Пароль и токен не выводятся. Отдельный accept-installed-lxc.sh --disposable-lxc предназначен только для нового одноразового Debian 13 unprivileged LXC после подписанной установки из того же checkout; проверяет права, версии, локальные порты, TLS, рестарт, clean-host refusal. Не выполняет полный повторный installer и не проверяет перезагрузку контейнера. Не запускается на GitHub runner (не строим вложенный контейнер в CI). Для приёмки нужен реальный LXC; не использовать рабочую систему и реальные ПДн. Подписанный артефакт не является опубликованным релизом. Компоненты новой версии ожидают CI.

## 0.0.5: единый локальный запуск из ZIP
Сборщик build-install-launcher.sh объединяет проверенный install-signed-preview.py и read-only preflight в один shell-файл. Его необходимо получить из доверенного checkout или сверить SHA-256 с независимым доверенным журналом CI **до запуска**; launcher сам является исполняемым кодом, подпись ZIP не удостоверяет launcher. Не использовать скачанный непроверенный shell. В CI launcher хранится отдельно от подписанного ZIP. На проверочной машине доступен режим `bash install-preview.sh --verify-only otkrytie-signed-preview.zip 0.0.5 TRUSTED_FINGERPRINT` без установки. На чистом Debian 13 LXC после отдельной приёмки — тот же вызов с `--install` от root. Отпечаток берётся из независимо сохранённого fingerprint.txt, а не из архива. Установка автоматически подготавливает Python/OpenSSL/CA из настроенного APT, затем проверяет Ed25519, версию и целостность до запуска кода архива. ZIP допускает только четыре известных файла, без путей наружу, дубликатов и symlink. Не включает автоматическое скачивание с GitHub (артефакт требует доступа и истекает), не публикует релиз. Фактический LXC-прогон ещё необходим. До проверки использовать только синтетические данные.

## 0.0.6: версионная доставка
После успешного CI и подписи main готовится артефакт otkrytie-versioned-delivery: otkrytie-VERSION-install.sh, otkrytie-VERSION-signed.zip, DELIVERY.SHA256SUMS. Launcher сверять независимо по доверенному журналу CI до выполнения; сопутствующие контрольные суммы не удостоверяют сами себя. На подготовленной машине проверять ZIP с --verify-only и ранее сохранённым отпечатком Ed25519. После будущей публикации тега vVERSION доверенный launcher сможет вместо пути ZIP принять --release, скачать фиксированный asset из TeenKode/NocoBase/releases/download/vVERSION и проверить подпись до запуска кода. Никаких latest, токенов GitHub, внешних перенаправлений вне разрешённых HTTPS-хостов. Пока теги с установочными assets не публикуются, сетевой режим нельзя использовать для реального скачивания. CI проверяет формат адресов и фактическую локальную доставку, но не живой release URL. Подписанный артефакт остаётся кандидатом, не production-релизом. Реальный Debian 13 LXC и лицензии ещё требуют приёмки.

## 0.0.7: короткий запуск опубликованного кандидата
v2/install.sh скачивает только закреплённый v0.0.5, проверяет SHA-256 launcher и ZIP по константам из опубликованного релиза и передаёт независимый отпечаток Ed25519. Без параметров устанавливает; --verify-only только скачивает и проверяет. Запуск самого bootstrap требует независимой проверки его SHA-256 до выполнения. Не использовать curl | bash. Проверка опубликованных файлов проводится в отдельном CI job без установки ОС. Новый bootstrap не изменяет assets релиза v0.0.5 и не устанавливает 0.0.7. Полная LXC-приёмка ещё не завершена.

## Фактическая приёмка v0.0.5 — 2026-12-02
Владелец успешно установил опубликованный подписанный pre-release на чистом непривилегированном Debian 13 LXC и получил `ALL CHECKS PASSED` при отдельной самопроверке. [Протокол](../docs/acceptance/v0.0.5-debian13-lxc.md) уточняет объём PASS. Предыдущие отметки в исторических разделах об отсутствии LXC-прогона относятся к более ранним этапам. Перезагрузка контейнера целиком, полный повторный installer, браузер, предметные данные, обновления, backup/restore и production-приёмка ещё впереди.

## 0.0.8: замена TLS-сертификата

В проверенном комплекте 0.0.8 команда устанавливается в `/opt/otkrytie/bootstrap/gateway_tls.py`. Для однократной замены на уже установленном V2 можно запустить `v2/gateway_tls.py` вместе с `v2/gateway.py` из доверенной копии этой версии в защищённом каталоге root.

```bash
sudo python3 /opt/otkrytie/bootstrap/gateway_tls.py \
  --certificate /root/school-fullchain.crt --key /root/school.key \
  --host school.example.test --ca /root/school-ca.crt
```

- `--certificate` принимает PEM с серверным сертификатом первым и промежуточными следом. `--key` принимает незашифрованный PEM.
- `--host` требуется при смене адреса шлюза. До переключения подготовьте DNS-запись, если меняете адрес на доменное имя. Указанное имя или IP должно присутствовать в SAN.
- `--ca` задаёт доверенный корневой сертификат частного ЦС. Для самоподписанного серверного сертификата передайте этот же CRT. Для сертификата от системно доверенного ЦС параметр можно опустить. Браузеры должны доверять тому же ЦС.
- Команда работает с конфигурацией шлюза, созданной установщиком. Nginx перечитывает конфигурацию без остановки приложения. Успех означает, что шлюз выдал новый сертификат и вернул HTTP 200 на `GET /`. При сбое команда восстанавливает предыдущую конфигурацию и проверяет прежний сертификат. Ключи хранятся в закрытых каталогах root в `/etc/otkrytie`.

## 0.0.8: установка одной командой

На чистом Debian 13 amd64 LXC используйте подписанный ZIP и доверенный launcher из одного комплекта. Сначала сверьте SHA-256 launcher по доверенному журналу CI. При наличии этих двух файлов установка запускается одной командой из каталога с файлами:

```bash
sudo bash ./otkrytie-0.0.8-install.sh --install ./otkrytie-0.0.8-signed.zip 0.0.8 27a90f6c5774d4a601499b493dd4a72d1e22d76dc82617fc53cfa5979ca38516
```

Установщик проверяет подпись, предлагает задать логин и пароль администратора и автоматически подготавливает систему. Для логина по умолчанию (`nocobase`) или генерации пароля нажмите Enter. Свой пароль вводится скрыто и требует подтверждения. В запуске без терминала используются логин по умолчанию и автоматически сгенерированный пароль.

После проверки HTTPS, входа администратора и гостевого ACL установщик выводит адрес, версию, логин, путь к сертификату и команду проверки служб. Данные для первого входа можно прочитать от root командой `sudo cat /etc/otkrytie/initial-login.txt`. Пароль не выводится в журнал установки. Опубликованный bootstrap `v2/install.sh` закреплён за v0.0.5. Для 0.0.8 требуется комплект этой версии.

## 0.0.9: установка из GitHub Releases

На странице конкретного выпуска опубликована одна команда запуска от root. Она устанавливает curl и хранилище доверенных ЦС при необходимости, скачивает launcher конкретной версии и сверяет закреплённый SHA-256. Launcher проверяет версию и подпись архива по независимому отпечатку Ed25519, затем запускает установку. Интерактивный ввод логина и пароля работает в обычной консоли LXC.

Исторически CI 0.0.9–0.1.0 включал Incus и установку в чистом Debian 13 LXC. По решению владельца дальнейший CI не создаёт контейнеры. Релиз выбирается файлом `v2/RELEASE` и публикуется из `main` только после нативных тестов PostgreSQL, Nginx, systemd, проверки комплекта и подписи. Приёмка на Proxmox отмечается отдельно.

## 0.1.0: сертификат и обновление

Страница `/_otkrytie/tls` принимает PEM CRT и KEY и при необходимости корневой сертификат частного ЦС. Операция доступна штатной роли root. При смене имени заранее добавьте запись DNS и включите новое имя в SAN.

Для обновления получите launcher точной версии, проверьте его SHA-256 из описания выпуска и запустите от root с `--update --release VERSION TRUSTED_KEY_SHA256 --backup-dir /mnt/otkrytie-backups`. Подготовьте отдельный root-owned каталог резервирования на независимом диске или ресурсе. Установщик проверяет подпись архивом относительно публичного ключа установленного выпуска. Обновление поддерживает версии с тем же NocoBase, Node.js, lockfile и профилем плагинов. Для изменения этих версий предусмотрите отдельную миграцию.

До переключения создаётся резервная копия PostgreSQL и файлов. История записывается в `/var/lib/otkrytie-updates/history.jsonl`. При ошибке запуска восстанавливается прежний код. При ошибке миграции дополнительно восстанавливаются БД и файлы, а состояние неудачной миграции сохраняется для разбора. Если начальный пароль изменён, запустите локальный `update-v2.py` с `--initial-login` и временным root-only файлом в формате `initial-login.txt`.


Кандидат 0.1.1: панель `https://<адрес>/_otkrytie/updates` использует штатную роль root, только диагностика и справочная проверка Preview. Установка из браузера отключена. Обновление через подписанный launcher точной версии; изменённые вручную административные units/конфиг шлюза не перезаписываются. Публикация 0.1.1 пока не разрешена; требуется отдельная приёмка.


Для кандидата 0.1.2 после прерывания операции не удалять `/etc/otkrytie/update-operation.json` и не повторять обновление. Только для `committed` или `rolled_back` предусмотрено явное завершение: `python3 /opt/otkrytie/current/../bootstrap/update-v2.py --recover-terminal OPERATION_ID --backup-dir /путь/к/каталогу/конкретной/операции`. Сверить ID и каталог с защищённой историей обновлений. Команда не восстанавливает БД и не меняет активную версию; при иных фазах требуется отдельное восстановление. Если старый bootstrap не содержит команды, не запускать непроверенный код из сети. Кандидат ещё не опубликован.


CLI updater 0.1.2: интерактивный подписанный launcher запрашивает актуальный логин и пароль перед остановкой системы; при отсутствии TTY используется защищённый initial-login.txt. Устаревшие данные приводят к отказу до обслуживания. Прямой updater из проверенного комплекта поддерживает `--prompt-login` или `--initial-login /защищённый/файл` (не пароль в argv). Токен используется только внутри процесса и локального stdin; истечение сессии не обходит native ACL. Web apply пока недоступен.


Кандидат 0.1.2 (не опубликован): подготовлена установка read-only log socket вместе с панелью диагностики. Маршрут `/_otkrytie/updates/log` без действующего разрешения не отдаёт записи; GET возвращает 405. При обновлении старого выпуска добавляются только отсутствующие curated units; rollback восстанавливает прежнюю конфигурацию. Выдача ключа при admission ещё не реализована, запуск обновления из браузера отключён. Не устанавливать непроверенный кандидат на рабочий сервер.


Подготовительный CLI-инкремент (не опубликован): `--log-access` у `install-signed-preview.py --update` и `update-v2.py` выдаёт временный ключ только на уже установленном reader, через управляющий терминал после актуальной native root авторизации. Ключ действует до часа и отзывается при выходе updater; при аварийном завершении без cleanup — до истечения срока или reboot. Не перенаправляйте управляющий терминал в журнал. Без флага обновление работает без ключа; web apply не включён. Первый переход с версии без log route выполняется без флага.


Диагностика незавершённого обновления (кандидат): `python3 /opt/otkrytie/current/../bootstrap/update-v2.py --inspect-recovery OPERATION_ID --backup-dir /root/backup/before-...` (укажите фактический ID и каталог операции; используйте проверенный updater из подписанного комплекта, если установлен старый bootstrap). Только чтение evidence под locks; файл backup в состоянии present_unverified не является доказательством его пригодности для restore. Не использовать вывод как разрешение на автоматический replay или удаление marker.


Кандидат backup integrity: `backup-manifest.json` фиксирует идентификатор операции, версии, хэши конфигураций и SHA-256/размер двух файлов резервной копии. Отсутствующий либо повреждённый manifest блокирует восстановление данных новым updater; старые копии без него требуют ручной проверки. `backup_integrity=verified` означает только совпадение байтов с manifest, а не проверенное восстановление БД. Не создавать manifest задним числом для неподтверждённой копии.


Для подтверждённой операции до начала миграции предусмотрен `--recover-before-migration OPERATION_ID --backup-dir <actual operation directory>`. Сначала выполните `--inspect-recovery`; новый recovery проверяет старые VERSION/current, gateway и сохранённый inventory unit hashes, открывает только прежний выпуск после readiness. Не восстанавливает БД/вложения и не удаляет candidate; оставшийся каталог кандидата требует ручного разбора перед повтором той же версии. При migrating/verified/rolling_back/rollback_failed либо отсутствующем inventory автоматическое восстановление запрещено. Пока кандидат не опубликован, проверка CI нового head обязательна.


Проверка архива вложений (кандидат): допустимо единственное дерево `storage` из обычных файлов и каталогов (до 1 млн записей). Ссылки, специальные узлы, небезопасные пути, повторяющиеся имена и special mode bits блокируют создание резервной копии/восстановление. Не удалять такие данные автоматически; требуется проверка оператором. CI-only rehearsal не является командой для рабочего сервера.


Кандидат restore-state фиксирует промежуточные этапы замены БД и storage. При сбое не удалять staging/failed БД или вложения и не повторять restore: `--inspect-recovery` покажет фазу, но не подтверждает фактический исход неоднозначного commit. Текущая реализация требует staging sibling на том же filesystem, отдельный mount DATA отклоняется до создания БД. Автоматический replay запрещён.


`--inspect-recovery` дополнительно классифицирует фактические DB/storage по сохранённым до switch OID и device/inode. `unknown`/`invalid`/`unavailable` требуют ручного разбора; совпадение identity не подтверждает содержимое и не разрешает повторять restore. При отсутствии identity (старый updater или прерывание до фиксации) автоматических действий нет.


В кандидате 0.1.2 `--inspect-recovery` дополнительно возвращает `restore_reconciliation` с `assessment` и `next_step`. Это только диагностический план при совпадении защищённых evidence, старого active release и закрытого прежнего gateway. `acknowledge_*` означает, что соответствующая операция уже наблюдается в ресурсах, но durable intent ещё не подтверждён журналом; не повторять её вручную. `manual_review_required` означает недостаточные либо противоречивые evidence. Команду выполнения этого плана кандидат пока не предоставляет. Не запускать приложение, не менять БД/файлы или marker по одному полю next_step; actual service quiescence, guard и admin units ещё должны быть проверены.


## 0.1.2 candidate: one-step interrupted restore reconciliation (not published)

Only after `--inspect-recovery` reports `restore_reconciliation.assessment=explicit_reconciliation_candidate`, use the exact operation ID and its protected backup directory with the signed updater:

```bash
sudo python3 /opt/otkrytie/current/../bootstrap/update-v2.py --reconcile-restore OPERATION_ID --backup-dir /root/otkrytie-backups/ACTUAL_OPERATION_DIRECTORY
```

Each invocation performs **at most one** evidence-checked step. It requires a verified backup manifest and restore identity, the previous release as `current`, the previous gateway configuration actively returning HTTP 503, the application stopped; previous administrative unit hashes/enabled state verified and enabled admin socket/service pairs stopped behind the blocked gateway; the exact installed start guard, and the original administrative-unit inventory. Database switching also refuses any remaining connections. It never starts the application, opens the gateway, changes `VERSION`/`current`, or releases the update marker. After a physical DB/storage rename it leaves the journal pending; invoke the command again only after checking its JSON result so the next invocation acknowledges the observed identity instead of repeating the rename. `next_step=complete_rollback` means the restore is complete, not that the application has started. Use the separate rollback-completion command described below only after the candidate passes acceptance. Any changed/ambiguous evidence refuses the operation. This candidate is not published; do not use on production until CI and Proxmox acceptance.


## 0.1.2 candidate: complete reconciled rollback (not published)

After `--reconcile-restore` returns `next_step=complete_rollback`, the trusted updater from the verified candidate bundle supports `--complete-rollback OPERATION_ID --backup-dir ACTUAL_OPERATION_DIRECTORY`. It repeats the evidence checks under both locks, requires the previous release, verified backup, complete restore, stopped application and active blocked gateway; refuses an outstanding startup permit. It does not repeat database/storage restoration. After guarded previous-version startup and readiness/admin/HTTPS checks it writes the terminal rolled_back marker and reopens the gateway. If startup fails, the marker and blocked gateway remain; a still-active service or outstanding permit requires operator review. A terminal reopening failure uses `--recover-terminal`, never a repeated restore. Do not use an old installed updater or unverified network code. Actual Proxmox acceptance and publication pending.


Кандидат 0.1.2: в CI добавлена подготовительная репетиция прерванного restore с фактическими PostgreSQL rename и перемещениями тестовых каталогов. Проверяются восемь точек прерывания до/после фиксации durable phase, точные данные восстановленной и сохранённой failed БД, файлы и неизменность отдельной синтетической БД NocoBase. Это исключения в тесте, а не физическое выключение сервера. Применение команды на рабочем Proxmox не подтверждено.


Совместимость start guard (кандидат): разрешено повторное использование точного либо полностью закреплённого SHA-256 прежнего комплекта, только если различается gateway.py, а код допуска, протокол marker, durable_replace и launcher неизменны. Установленная защита не переписывается. Неизвестный комплект или новый протокол требует отдельной миграции. Для проверки используйте updater из доверенного подписанного кандидата, а не устаревший bootstrap. CI №105 подтвердил восемь тестовых сценариев прерывания восстановления; новая проверка совместимости и приёмка на Proxmox ещё не завершены.
