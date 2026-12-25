# Install the SLI server

[Русская версия](SERVER_INSTALL.ru.md)

## Install from the signed APT repository

On Debian 13 amd64, run this block in a terminal. It downloads the SLI signing key, checks it, adds the signed repository and installs the packages. If the checksum does not match, the block stops and nothing is installed.

```sh
wget -O sli-archive-keyring.gpg https://github.com/sli-project/sli/releases/download/apt/sli-archive-keyring.gpg &&
echo '5545C3E5A8C98F32E7111117BFBC01F62B0647049592D63113AEE732A8772782  sli-archive-keyring.gpg' | sha256sum --check --strict &&
sudo install -m 0644 sli-archive-keyring.gpg /usr/share/keyrings/sli-archive-keyring.gpg &&
echo "deb [signed-by=/usr/share/keyrings/sli-archive-keyring.gpg] https://github.com/sli-project/sli/releases/download/apt ./" | sudo tee /etc/apt/sources.list.d/sli.list &&
sudo apt update && sudo apt install sli
```

Then start the setup, choose **Automatic** and **Install**. The Tab key moves to the button. Setup takes about 3 minutes.

```sh
sudo sli-setup
```

If the server has a VPN, Docker or several network addresses, choose **Manual** and enter the address your computers use. Automatic setup may pick the VPN address, and the agents will not reach the server. Automatic setup also puts the database on the disk with the most free space, even if it is slow. To use an SSD, choose it in **Manual**.

If `wget` is missing, install it with `sudo apt install wget`. The signing key fingerprint is `6DD39ED72726D68B5078C223EDD1447F0481C4B4`. To compare it yourself, install `gpg` with `sudo apt install gpg` and run `gpg --show-keys --fingerprint sli-archive-keyring.gpg`.

Open the HTTPS URL printed by setup and follow the [first sign-in instructions](../en/install.md#first-sign-in).

## Upgrade

For subsequent releases from the signed repository, run `sudo apt update && sudo apt upgrade`.

## Offline server

Use the kit only if the server has no internet access. On a connected computer, download `sli-debian-beta-kit.tar.gz` and `SHA256SUMS` from the [same release](https://github.com/sli-project/sli/releases/tag/beta-d43419986c53). Transfer both to an empty directory on the server. Make sure Debian dependencies are available from local APT sources, then run the following commands in that directory.

```sh
sha256sum --check --strict SHA256SUMS && tar -xzf sli-debian-beta-kit.tar.gz &&
bash sli-debian-beta-kit/install-beta-kit
```
