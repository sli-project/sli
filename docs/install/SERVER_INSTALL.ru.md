# Установка сервера SLI

[English version](SERVER_INSTALL.en.md)

## Установка из подписанного APT-репозитория

На Debian 13 amd64 скачайте [sli-archive-keyring.gpg](https://github.com/sli-project/sli/releases/download/apt/sli-archive-keyring.gpg). В каталоге загрузки проверьте контрольную сумму SHA-256 файла и отпечаток ключа подписи.

```sh
echo '5545C3E5A8C98F32E7111117BFBC01F62B0647049592D63113AEE732A8772782  sli-archive-keyring.gpg' | sha256sum --check --strict
gpg --show-keys --fingerprint sli-archive-keyring.gpg
```

Продолжайте только при успешной проверке контрольной суммы и совпадении отпечатка с `6DD39ED72726D68B5078C223EDD1447F0481C4B4` (без учёта пробелов). Установите файл ключей, добавьте репозиторий и установите SLI.

```sh
sudo install -m 0644 sli-archive-keyring.gpg /usr/share/keyrings/sli-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/sli-archive-keyring.gpg] https://github.com/sli-project/sli/releases/download/apt ./" | sudo tee /etc/apt/sources.list.d/sli.list
sudo apt update && sudo apt install sli
```

После успешной установки запустите настройку в интерактивном терминале.

```sh
sudo sli-setup
```

Откройте HTTPS-адрес, который покажет установщик, и следуйте [инструкции по первому входу](../ru/install.md#первый-вход).

## Обновление

Для последующих обновлений из подписанного репозитория выполните `sudo apt update && sudo apt upgrade`.

## Сервер без доступа в интернет

Используйте комплект только на сервере без доступа в интернет. На компьютере с доступом в интернет скачайте `sli-debian-beta-kit.tar.gz` и `SHA256SUMS` из [одного выпуска](https://github.com/sli-project/sli/releases/tag/beta-1). Перенесите оба файла в пустой каталог на сервере. Убедитесь, что зависимости Debian доступны из локальных источников APT, и выполните команды в этом каталоге.

```sh
sha256sum --check --strict SHA256SUMS && tar -xzf sli-debian-beta-kit.tar.gz &&
bash sli-debian-beta-kit/install-beta-kit
```
