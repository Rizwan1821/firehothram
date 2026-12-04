# Deployment runbook

## Desktop

Use the Python virtual-environment commands in the root README. For an existing installation keep the same working directory or absolute FH_DB. Create a restricted project/data directory. On Windows use an NTFS folder accessible only to the operating account and administrators. Avoid synchronized shared folders for SQLite. Use the operating system's time synchronization before TOTP enrollment.

## Docker Compose

Install Docker Engine or Docker Desktop with Compose v2. Initialize the local secret with the root README instructions. The console runs as UID 10001. The owner-only directory below protects a bind-backed secret that this UID can read inside the container. On Docker Desktop apply the corresponding NTFS ACL to the parent directory. Only the console mounts the secret and state. Do not place other credentials in that directory.

```sh
install -d -m 0700 deploy-secrets
install -m 0444 .env deploy-secrets/console.env
docker compose config --quiet
docker compose up -d --build --wait
docker compose ps
```

On PowerShell use `New-Item -ItemType Directory deploy-secrets` and `Copy-Item .env deploy-secrets/console.env` after restricting the directory. Both published ports bind to host loopback. Visit port 8000 for the console. Place decoys on the separate origin at port 8081. Health indicates that the sign-in page responds. Test a real decoy and review its event to establish end-to-end collection. Stop with `docker compose down`. The named state volume persists. A volume-removal command erases that state.

Run PHOENIX inside the console so it uses the correct database path and signing secret. Set `FH_BACKUP_RECIPIENT` in the mounted console environment file to the public recipient from the README's offline key-generation step. Check that the backup command reports an encrypted bundle before exporting it.

```sh
docker compose exec console python manage.py backup /var/lib/firehothram/shift-01
docker compose exec console python manage.py verify-backup /var/lib/firehothram/shift-01
docker compose cp console:/var/lib/firehothram/shift-01 ./shift-01
```

## Linux VPS with systemd

Use a dedicated account, a domain you control for public decoys, host firewall rules and a functioning HTTPS reverse proxy. The console uses an SSH tunnel by default. Install Python with the venv module and Git. Copy or clone the release into /opt/firehothram without credentials. Create the virtual environment and install packages as the deployment owner. Keep application files readable by the service user and writable only by the deployment owner.

```sh
cd /opt/firehothram
sudo useradd --system --home-dir /var/lib/firehothram --shell /usr/sbin/nologin firehothram
sudo python3 -m venv .venv
sudo .venv/bin/python -m pip install -r requirements.txt
sudo install -d -m 0750 -o root -g firehothram /etc/firehothram
sudo sh -c 'cd /etc/firehothram && /opt/firehothram/.venv/bin/python /opt/firehothram/setup_local.py'
sudo mv /etc/firehothram/.env /etc/firehothram/console.env
sudo chown root:firehothram /etc/firehothram/console.env
sudo chmod 0640 /etc/firehothram/console.env
sudo install -m 0644 deploy/firehothram*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now firehothram.service firehothram-decoy.service
systemctl status firehothram.service firehothram-decoy.service
```

Skip user creation when that dedicated account already exists. For an upgrade, install the existing private secret file directly instead of generating one. For owner commands on this service, explicitly use its configuration and DB. For example:

```sh
sudo -u firehothram env FH_ENV_FILE=/etc/firehothram/console.env FH_DB=/var/lib/firehothram/console.sqlite3 /opt/firehothram/.venv/bin/python /opt/firehothram/manage.py enroll-mfa admin
```

From the operator workstation run `ssh -N -L 8000:127.0.0.1:8000 user@your-vps`. Open http://127.0.0.1:8000 locally. Keep TCP 8000 and 8081 closed to the internet. Use the same tunnel approach for an authorized remote sensor. The application ignores forwarded source headers, so login throttling behind a shared tunnel/proxy may apply to multiple users together.

For public decoys point your DNS record to the VPS, install Caddy and configure its service environment with FH_DECOY_DOMAIN set to the exact hostname. Install the supplied Caddyfile as a dedicated site configuration. On an existing proxy, merge the site block into the existing configuration. Validate with `caddy validate --config /etc/caddy/Caddyfile` in an environment containing the hostname, then reload Caddy. Allow ports 80/443 for certificate issuance and HTTPS, restrict SSH to authorized administrators, and retain an active SSH session while changing firewall rules.

Visit a created trap at https://YOUR-DECOY-DOMAIN/trap/ID. Confirm the neutral 404, then verify the corresponding case through the private console. Visit /api/overview on the decoy origin and confirm 404 there too. The restricted listener drops query strings, cookies and client-supplied forwarding headers. Restrict network paths to the internal collector and monitor both services. A 404 alone does not prove collection.

## Recovery and rollback

Copy the encrypted bundle off the host. On the recovery host install the same release, load the original signing secret and provide the offline identity file to `manage.py restore`. Allow disk space for a private copy of the ciphertext and the recovered database on that host. The command verifies the private copy, decrypts it, checks SQLite integrity and foreign keys, and publishes to an unused filename. Rotate backup recipients by issuing a new public recipient for future bundles. Retain each old identity until its backups expire.

Before switching, stop writers, retain the old database and its sidecars together, and change FH_DB to the staged path. Confirm case/event counts, sign-in and a snapshot verification. Reissue required machine tokens and review accounts restored from an older point in time. For code rollback, use the pre-upgrade data copy with its matching version. Keep recovery-point and recovery-time objectives appropriate to your own measured storage and traffic.
