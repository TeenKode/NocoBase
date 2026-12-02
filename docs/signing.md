# Подпись установочного комплекта V2

Использовать отдельный ключ Ed25519 для нового TeenKode/NocoBase. Не публиковать приватный ключ, не передавать в чат и не коммитить. Создать один раз на доверенной машине (не перезаписывать существующий ключ):

```bash
umask 077
mkdir -p /root/nocobase-signing
cd /root/nocobase-signing
test ! -e private.pem && test ! -e public.pem && test ! -e fingerprint.txt || exit 1
openssl genpkey -algorithm Ed25519 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
openssl pkey -pubin -in public.pem -outform DER | sha256sum | cut -d' ' -f1 > fingerprint.txt
chmod 600 private.pem
chmod 644 public.pem fingerprint.txt
```

Настройка GitHub: Settings → Secrets and variables → Actions. Repository secret `PREVIEW_ED25519_PRIVATE_KEY` — полный PEM private.pem, включая заголовок и конец. Repository variable `PREVIEW_ED25519_SHA256` — единственная строка fingerprint.txt (64 hex). Публичный PEM и отпечаток хранить независимо от скачиваемого архива. Резервная копия приватного ключа — отдельно, с ограниченным доступом.

Workflow Native V2 validation: job sign-preview только для main push/workflow_dispatch, после успешного native-v2 и при настроенной переменной отпечатка. Секрет используется только в отдельном шаге подписи. Проверка подписанного архива после удаления временного приватного ключа. PR не подписываются постоянным ключом. При несовпадении отпечатка или отсутствии секрета подпись не выполняется. Результат — CI artifact otkrytie-signed-preview, НЕ опубликованный релиз. До автоматической публикации нужна приёмка полного Debian LXC, независимая доверенная точка входа и проверка условий лицензии. При компрометации ключа остановить публикацию, заменить ключ и доверенный отпечаток по отдельной процедуре, не принимать ключ из непроверенного обновления.

Проверка подписанного кандидата через доверенный launcher:
```bash
python3 v2/install-signed-preview.py --directory /path/to/signed-preview --public-key /root/nocobase-signing/public.pem --fingerprint "$(cat /root/nocobase-signing/fingerprint.txt)" --version 0.0.3
```
Без --install проверка ничего не устанавливает. Не запускать на рабочем LXC до приёмки.

## Действующий порядок публикации

Начиная с изменения CI после 0.1.0, автоматическая публикация тестовых pre-release требует успешных native-v2, verify-published-preview и sign-preview. По решению владельца установка в LXC/Incus не является этапом GitHub Actions. Проверка фактического развёртывания на Proxmox и допуск к реальным ПДн остаются отдельными критериями.
