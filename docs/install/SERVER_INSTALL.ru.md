# Установка сервера SLI

[English version](SERVER_INSTALL.en.md)

Для чистого сервера Debian 13 amd64 используйте [установку из архива и первый вход](../ru/install.md). Для установленной беты см. [обновление и восстановление](../ru/upgrade.md).

Начальную страницу установки также можно найти в [публичном репозитории SLI](https://github.com/sli-project/sli/blob/main/README.ru.md#установка).

## Установка из подписанного APT-репозитория

Для Debian 13 amd64 скачайте [sli-archive-keyring.gpg](https://github.com/sli-project/sli/releases/download/apt/sli-archive-keyring.gpg). Перед установкой проверьте отпечаток ключа командой `gpg --show-keys --fingerprint sli-archive-keyring.gpg`. Продолжайте только при совпадении с `6DD39ED72726D68B5078C223EDD1447F0481C4B4`.

Выполните команды из каталога загрузки.

```sh
sudo install -m 0644 sli-archive-keyring.gpg /usr/share/keyrings/sli-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/sli-archive-keyring.gpg] https://github.com/sli-project/sli/releases/download/apt ./" | sudo tee /etc/apt/sources.list.d/sli.list
sudo apt update && sudo apt install sli
```

Для последующих обновлений выполните `sudo apt update && sudo apt upgrade`.
