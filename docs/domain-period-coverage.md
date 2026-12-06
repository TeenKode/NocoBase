# CI-only period coverage

19 dated native registries are covered by static CHECK expressions on the disposable database clone. The inventory check verifies exact correspondence with the literal NocoBase collection model before the clone is created, including field types and missing/new collections. Missing dates remain allowed until a data-owner policy is approved; zero-length or reversed intervals with both dates present are rejected. No production migration or rights change.

5 local unit tests of the new helper passed (Python 3.13.5, synthetic model fixtures). The changed experiment and its real PostgreSQL statements have not yet been executed in this turn. Native CI on a disposable clone, exact SQLSTATE, source fingerprint preservation and lifecycle compatibility are required. The separate overlapping external ID constraint remains limited to the existing person external ID experiment.

Кандидат 0.1.19 подключает эксперимент к native CI после остановки fixture. Проверяется pg_constraint (19 validated CHECK), равные и обратные даты на всех заполненных таблицах, источник остаётся неизменным. Пустые таблицы проверяются по каталогу, не DML. Новые тесты ожидают CI.
