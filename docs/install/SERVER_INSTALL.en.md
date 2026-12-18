# Install the SLI server

[Русская версия](SERVER_INSTALL.ru.md)

## Install from the signed APT repository

On Debian 13 amd64, download [sli-archive-keyring.gpg](https://github.com/sli-project/sli/releases/download/apt/sli-archive-keyring.gpg). In the download directory, check the file's SHA-256 checksum and the signing key fingerprint.

```sh
echo '5545C3E5A8C98F32E7111117BFBC01F62B0647049592D63113AEE732A8772782  sli-archive-keyring.gpg' | sha256sum --check --strict
gpg --show-keys --fingerprint sli-archive-keyring.gpg
```

Continue only if the checksum passes and the fingerprint matches `6DD39ED72726D68B5078C223EDD1447F0481C4B4` (ignore spaces). Install the keyring, add the repository and install SLI.

```sh
sudo install -m 0644 sli-archive-keyring.gpg /usr/share/keyrings/sli-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/sli-archive-keyring.gpg] https://github.com/sli-project/sli/releases/download/apt ./" | sudo tee /etc/apt/sources.list.d/sli.list
sudo apt update && sudo apt install sli
```

After a successful installation, start setup in an interactive terminal.

```sh
sudo sli-setup
```

Open the HTTPS URL printed by setup and follow the [first sign-in instructions](../en/install.md#first-sign-in).

## Upgrade

For subsequent releases from the signed repository, run `sudo apt update && sudo apt upgrade`.

## Offline server

Use the kit only if the server has no internet access. On a connected computer, download `sli-debian-beta-kit.tar.gz` and `SHA256SUMS` from the [same release](https://github.com/sli-project/sli/releases/tag/beta-1). Transfer both to an empty directory on the server. Make sure Debian dependencies are available from local APT sources, then run the following commands in that directory.

```sh
sha256sum --check --strict SHA256SUMS && tar -xzf sli-debian-beta-kit.tar.gz &&
bash sli-debian-beta-kit/install-beta-kit
```
