# Установка сервера SLI

[English version](SERVER_INSTALL.en.md)

## Установка из подписанного APT-репозитория

На Debian 13 amd64 выполните этот блок в терминале. Он скачает ключ подписи SLI, проверит его, добавит подписанный репозиторий и установит пакеты. Если контрольная сумма не совпадёт, блок остановится и ничего не установит.

```sh
wget -O sli-archive-keyring.gpg https://github.com/sli-project/sli/releases/download/apt/sli-archive-keyring.gpg &&
echo '5545C3E5A8C98F32E7111117BFBC01F62B0647049592D63113AEE732A8772782  sli-archive-keyring.gpg' | sha256sum --check --strict &&
sudo install -m 0644 sli-archive-keyring.gpg /usr/share/keyrings/sli-archive-keyring.gpg &&
echo "deb [signed-by=/usr/share/keyrings/sli-archive-keyring.gpg] https://github.com/sli-project/sli/releases/download/apt ./" | sudo tee /etc/apt/sources.list.d/sli.list &&
sudo apt update && sudo apt install sli
```

Затем запустите настройку, выберите **Автоматически** и **Установить**. К кнопке переходит клавиша Tab. Настройка занимает около 3 минут.

```sh
sudo sli-setup
```

Если на сервере есть VPN, Docker или несколько сетевых адресов, выберите **Вручную** и укажите адрес, который открывается с ваших компьютеров. Автоматическая настройка может взять адрес VPN, и агенты не смогут связаться с сервером. Базу она кладёт на диск, где больше свободного места, даже если он медленный. Чтобы база была на SSD, выберите его в режиме **Вручную**.

Если нет `wget`, установите его командой `sudo apt install wget`. Отпечаток ключа подписи: `6DD39ED72726D68B5078C223EDD1447F0481C4B4`. Чтобы сверить его самостоятельно, установите `gpg` командой `sudo apt install gpg` и выполните `gpg --show-keys --fingerprint sli-archive-keyring.gpg`.

Откройте HTTPS-адрес, который покажет установщик, и следуйте [инструкции по первому входу](../ru/install.md#первый-вход).

## Обновление

Для последующих обновлений из подписанного репозитория выполните `sudo apt update && sudo apt upgrade`.

## Сервер без доступа в интернет

Используйте комплект только на сервере без доступа в интернет. На компьютере с доступом в интернет скачайте `sli-debian-beta-kit.tar.gz` и `SHA256SUMS` из [одного выпуска](https://github.com/sli-project/sli/releases/tag/beta-d43419986c53). Перенесите оба файла в пустой каталог на сервере. Убедитесь, что зависимости Debian доступны из локальных источников APT, и выполните команды в этом каталоге.

```sh
sha256sum --check --strict SHA256SUMS && tar -xzf sli-debian-beta-kit.tar.gz &&
bash sli-debian-beta-kit/install-beta-kit
```
