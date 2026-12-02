# Открытие · NocoBase

Школьная информационная система на основе NocoBase 2 Community. Отдельный проект, не форк платформы.

Версия проекта: **0.1.0** (исследовательский прототип). Платформа: **2.2.53**, Node 24.22.3, Yarn 1.22.22, PostgreSQL 17 UTF-8. Развёртывание: Debian 13 amd64 LXC на Proxmox, без Docker; systemd, Nginx HTTPS.

## Структура
- [v2/](v2/README.md) — нативный bootstrap, закреплённые зависимости, профиль штатных плагинов, тесты, кандидат установщика.
- [docs/architecture.md](docs/architecture.md) — архитектурные решения.
- [docs/product-vision.md](docs/product-vision.md) — предметная концепция.
- [docs/reporting-requirements.md](docs/reporting-requirements.md) — требования к отчётности; нормативные источники требуют сверки.
- [Школьные реестры](docs/school-prototype.md) — состав прототипа.
- [docs/roadmap.md](docs/roadmap.md) — активный план.
- [AGENTS.md](AGENTS.md) — регламент разработки.

Исторический проект [TeenKode/NocoBaseOtkrytie](https://github.com/TeenKode/NocoBaseOtkrytie) сохранён. Источник проверенного контура: [c454c92](https://github.com/TeenKode/NocoBaseOtkrytie/commit/c454c92c77129baec86694d6f58123f3345a8155), CI [№11](https://github.com/TeenKode/NocoBaseOtkrytie/actions/runs/46780852804). Первый CI нового репозитория прошёл успешно; PR №1 слит. PR №3 (0.0.3) слит; CI №7 подтвердил подпись постоянным ключом. PR №4 слит после CI №8. PR №5 слит после CI №10; PR №6 слит после CI №12; PR №7 слит после CI №14. Миграция данных V3 не нужна. Не использовать старый установщик.

**Приёмка нативной установки v0.0.5 на реальном непривилегированном Debian 13 LXC: PASS (2026-12-02).** [Протокол и границы проверок](docs/acceptance/v0.0.5-debian13-lxc.md). Это тестовый pre-release; production и реальные ПДн не разрешены до отдельной приёмки безопасности и функциональности. Лицензионная проверка распространяемых компонентов ещё требуется; лицензия upstream не изменяется.

## Установка 0.1.0

На чистом Debian 13 amd64 LXC от root (с установленным curl):

```bash
curl -fsSLo /root/otkrytie-install.sh https://raw.githubusercontent.com/TeenKode/NocoBase/main/install.sh && bash /root/otkrytie-install.sh
```

Скрипт закреплён за конкретным подписанным выпуском 0.1.0, проверяет SHA-256 launcher и ZIP и независимый отпечаток Ed25519. При запуске в консоли предлагает логин и пароль. Не предназначен для обновления существующей установки. Короткая команда доверяет bootstrap из ветки main; для независимой проверки самого исполняемого bootstrap или при отсутствии curl используйте проверяемую команду из [описания выпуска v0.1.0](https://github.com/TeenKode/NocoBase/releases/tag/v0.1.0) (она проверяет SHA-256 launcher до запуска). Режим `bash /root/otkrytie-install.sh --verify-only` проверяет комплект без установки. Не использовать с реальными ПДн.

Тестовый [pre-release v0.0.5](https://github.com/TeenKode/NocoBase/releases/tag/v0.0.5) опубликован для испытаний на чистом LXC. [v2/install.sh](v2/install.sh) — закреплённый bootstrap именно этого pre-release; проверять его независимую контрольную сумму до запуска. Не применять к рабочим данным. В кандидате 0.0.8 установщик предлагает задать логин и пароль администратора. [Запуск подписанного комплекта одной командой](v2/INSTALLER.md#008-установка-одной-командой).
