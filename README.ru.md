# SLI — Security Log Intelligence для Active Directory

[English version](README.md)

SLI собирает события безопасности Windows и снимки Active Directory в очередь проблем для администратора домена. Система показывает подбор паролей, изменения в привилегированных группах и пробелы в аудите вместе с исходными свидетельствами.

![Очередь проблем SLI на синтетических данных](docs/images/problem-queue.png)

## Установка беты на Debian

На чистой Debian 13 amd64 с установленным `curl` выполните команды из пустого каталога. [Предрелиз beta-1](https://github.com/sli-project/sli/releases/tag/beta-1)

```sh
curl --fail-early --fail --location --remote-name-all 'https://github.com/sli-project/sli/releases/download/beta-1/{SHA256SUMS,sli-debian-beta-kit.tar.gz}' &&
sha256sum --check --strict SHA256SUMS && tar -xzf sli-debian-beta-kit.tar.gz &&
bash sli-debian-beta-kit/install-beta-kit
```

Откройте HTTPS-адрес из установщика и зарегистрируйте агент Windows. [Установка и первый вход](docs/ru/install.md) · [Подключение агента](docs/ru/agents.md)

## Что собирает агент

На контроллере домена агент Windows читает назначенные журналы, собирает снимки каталога и групповых политик и передаёт пакеты серверу SLI по mTLS. Администратор может отдельно разрешить модулю управление настройками аудита Windows. [Настройка и права агента](docs/ru/agents.md)

В каталоге указано, какие свидетельства нужны правилу и что администратор может проверить дальше. [Каталог обнаружений](docs/ru/detections.md)

[Руководства](docs/ru/README.md) · [Обновление и откат](docs/ru/upgrade.md) · [Администрирование](docs/ru/admin.md) · [Устранение неполадок](docs/ru/troubleshooting.md) · [Политика безопасности](SECURITY.md)

[Лицензия Apache-2.0](LICENSE) · [Уведомления о сторонних компонентах](NOTICE)
