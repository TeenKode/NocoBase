# CORE — подготовка безопасного production CHECK hook

Подготовительная ветка, не активировать и не публиковать. Существующий генератор добавляет CHECK порядка дат только при наличии обеих дат. Не объявлять обязательность дат или отсутствие пересечения доказанными. Добавлен verify-only (ACCESS SHARE, временная эталонная таблица, отказ при отсутствующем/неизвестном CHECK), без постоянного DDL. Offline admission фиксирует database otkrytie, Unix socket/port 5432, postgres session и PG17 UTF8, owner otkrytie без elevated privileges/roles, отсутствие client sessions; перед мутацией SET LOCAL ROLE otkrytie. Проверяются остановленная native service, отсутствие 13000, inventory модели, exact completion sentinel и независимый verify-only проход. Не выводить stderr/записи. Caller обязан держать существующий install/update lock, закрыть gateway и иметь rollback. Helper не CLI, не включён в подписанный комплект; SQL и systemd проверены пока только unit callbacks, не production.

Совместимость — блокер активации. Старый updater копирует только свой BOOTSTRAP_FILES, поэтому новые модули не появятся в target bootstrap автоматически. Нельзя полагаться на их наличие или разрешать старому updater тихо пропустить CHECK. Рассмотреть signed compatibility bridge (новый updater без активации CHECK) либо запуск целевого updater после независимой проверки подписанного комплекта, не обновлять production из main/latest. Перед открытием gateway в fresh install перенести school-model на loopback с root login, остановить сервис, apply/verify и запустить/проверить повторно. В update сохранять existing maintenance 503, backup/rollback, проверять второй startup permit и совместимость старого выпуска. Для guard — отдельный native test на disposable роли/БД и приёмка, не менять existing production сейчас. При конфликтующих/старых данных отказ, никакого silent repair.

Локально Python 3.13.5: 5/5 тестов генератора (включая существующие), 6/6 тестов admission. Хеши совпадают с GitHub. До переноса в PR требуется native CI, отдельный production-shaped fixture без реальных данных, версия/CHANGELOG и согласованный signed upgrade contract.

Подготовлена native fixture проверка verify-only: на пустом каталоге точный P0001/ck_school_period и отсутствие изменения, на установленном каталоге сохранение OID и строк. Добавлен unit gate admission в workflow будущего PR. Локально 16/16 тестов (5 SQL, 6 admission, 5 fixture); точные blob SHA сверены. Фактический native verify-only ещё не проверен. Production admission остаётся неактивным.

Предшествующий CI №198 (47730004922, PR #65, head 0616a68) подтвердил native offline restore lifecycle-клона с CHECK и SQLSTATE 23514; PR слит в 42ce93d. Этот результат не является проверкой нового admission helper.


[CI PR #66](https://github.com/TeenKode/NocoBase/actions/runs/47731265457) SUCCESS на head `ebfb06b`, PR слит в `7056aaa`: native verify-only и проверка signed candidate тестовым ключом подтверждены. Не доказывает SQL admission или production hook.

Кандидат 0.1.26: отдельный hosted-only native fixture проверяет фактический scoped SQL в PostgreSQL 17 под фиксированной ролью и БД (создаёт только при отсутствии обоих имён), без приложения, с 21 минимальной синтетической таблицей. Проверяет точные отказы неверной БД/владельца/привилегий/членства/активного клиента, verify-only до установки, успешный sentinel и сохранность строк/OID после повторов. Не проверяет системные службы, блокировку gateway или updater; код не включён в релизный комплект. Ожидается CI.


[CI №202](https://github.com/TeenKode/NocoBase/actions/runs/47785663817) SUCCESS, PR #67 слит в `ccfb8e9`: точный SQL admission на PostgreSQL 17 проверен, включая 21 CHECK, отказы и сохранение OID/строк. Не доказывает оркестрацию.

Кандидат 0.1.27 — подготовительный bridge `signed-target-v1`, без CHECK hook. Опубликованный [updater v0.1.0](https://github.com/TeenKode/NocoBase/blob/v0.1.0/v2/update-v2.py) сравнивает точные байты profile до мутаций; исходный profile blob d82a03d совпадает с main 0.1.26. Добавляется только метаданный ключ, штатный pm plan неизменен. Новый updater принимает единственную пару закреплённых SHA-256 legacy→bridge или идентичный профиль, сохраняет проверки Node/platform/lockfile. Для bridge apply до marker/backup/systemd сверяет собственный curated набор Python-файлов с уже проверенным signed target. Read-only broker может проверить совместимость без допуска apply. Доверенный launcher v0.1.0 уже запускает target updater из проверенного архива; применять только такой путь. Это не защита от намеренного запуска произвольного кода root. Для будущей обязательной CHECK-миграции нужен новый барьер (не использовать v1 профиль повторно), полный сценарий rollback/second permit и отдельная приёмка. Не активировать или публиковать сейчас. CI требуется.


## 0.1.28 — wiring candidate (not published)

The signed target now carries `domain_period_inventory.py`, `school_period_migration.py` and `period_migration_admission.py` in its curated bootstrap. The fresh installer creates the school collections over loopback, stops the service, runs fixed-database PostgreSQL 17 apply plus independent verify-only, restarts and checks readiness before starting the TLS gateway.

The update path runs the same admission after the target `school-model.py` while the gateway remains in maintenance 503. It stops the candidate service, executes the signed helper, then obtains and consumes a second one-shot start permit before readiness. Any failure remains inside the existing rollback handler; the sealed backup predates schema migration. The admission version gate begins at 0.1.28; earlier targets retain their prior behavior.

CI must exercise the exact helper against a cloned synthetic NocoBase schema and a real loaded-but-inactive systemd unit, checking 21 constraint OIDs, row snapshots and repeat apply/verify. Existing PostgreSQL fixture proves invalid legacy data refuses atomically. This does not constitute Proxmox/production acceptance. No release is published automatically.


[CI №206](https://github.com/TeenKode/NocoBase/actions/runs/47937854362) SUCCESS, PR #69 слит в `d92edcb`. Новый hosted-only lifecycle fixture клонировал фактическую синтетическую NocoBase схему, запустил тот же production admission helper с реальным загруженным/inactive systemd unit, подтвердил 21 CHECK, неизменность строк/OID и повтор apply/verify. Установочный bundle подписан тестовым Ed25519 ключом и проверен; публикация пропущена. Дополнительно 0.1.29 расширяет полный updater fixture: второй permit и rollback при отказе admission. До Proxmox-приёмки не считать production подтверждённым.

После синхронизации PR #70 с main 0.1.31 дополнительно проверяется порядок school-model → stop → admission, сохранение maintenance и фазы migrating, rollback при false (отсутствие completion evidence) и восстановление VERSION. Номер текущего выпуска сохранён; требуется CI точного нового head.
