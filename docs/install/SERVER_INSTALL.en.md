# Install the SLI server

[Русская версия](SERVER_INSTALL.ru.md)

On Debian 13 amd64, use the [archive installation guide](../en/install.md) for a fresh installation and first sign-in. For an existing beta installation, see [upgrade and recovery](../en/upgrade.md).

The [public SLI repository](https://github.com/sli-project/sli#installation) also provides the installation entry point.

## Install from the signed APT repository

For Debian 13 amd64, download [sli-archive-keyring.gpg](https://github.com/sli-project/sli/releases/download/apt/sli-archive-keyring.gpg). Check its fingerprint with `gpg --show-keys --fingerprint sli-archive-keyring.gpg` before installing it. Continue only if it matches `6DD39ED72726D68B5078C223EDD1447F0481C4B4`.

Run these commands from the download directory.

```sh
sudo install -m 0644 sli-archive-keyring.gpg /usr/share/keyrings/sli-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/sli-archive-keyring.gpg] https://github.com/sli-project/sli/releases/download/apt ./" | sudo tee /etc/apt/sources.list.d/sli.list
sudo apt update && sudo apt install sli
```

For subsequent updates, run `sudo apt update && sudo apt upgrade`.
