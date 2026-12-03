# FraudWaveAI Backend + Guardian Deployment Guide (No Docker, 2GB RAM Server)

> **Alternative path.** The primary path is Docker Compose: `safetransfer/README_DEPLOY.md`. This systemd guide is kept for low-RAM servers; it has not been re-verified end to end for this release. For it, set `DATABASE_URL` to `127.0.0.1`, `FW_GUARDIAN_MODEL_DIR=/opt/FraudWaveAI/models/visobert-v2`, add `www-data` as the only group of the socket directory (see the service file), and load real data with `scripts/deploy_bootstrap.py` (not `seed_db.py` alone).

This guide is for an AI agent or operator deploying **SafeTransfer (TV3) + Guardian (TV1)** directly on a **2GB RAM Linux VPS** (Ubuntu/Debian) using `uv` + `systemd` + existing host **PostgreSQL** + **Nginx/Certbot** under `<app-name>.anh2english.com`.

## Resource Notes (2GB RAM, No Docker)
- **Expected RAM**: ~950 MB – 1.25 GB for Python (`torch` CPU-only + ViSoBERT `visobert-claimframe-v2` + FastAPI), plus existing Postgres & Nginx.
- **2GB Swap is strongly recommended** so `pip`/`uv` install and initial model loading never hit OOM.
- **Single worker only** (`--workers 1`): `InMemoryScreeningCache` and `RateLimiter` live in process memory.

---

## Step 1: Ensure 2GB Swap & System Packages

```bash
# 1. Create 2GB swap if none exists
if [ "$(swapon --show | wc -l)" -eq 0 ]; then
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
fi
free -h

# 2. Install system dependencies (for opencv-python-headless / pillow / uv)
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
  python3.11 python3.11-venv libglib2.0-0 libgl1 curl git
# If python3.11 is not in apt, install uv (uv can download Python 3.11 automatically)
curl -LsSf https://astral.sh/uv/install.sh | sh
```

---

## Step 2: Clone Repo & Install Python Dependencies (CPU-only PyTorch)

Assume the repo is placed at `/opt/FraudWaveAI`:

```bash
cd /opt/FraudWaveAI

# Create one shared venv with Python 3.11
uv venv --python 3.11 /opt/FraudWaveAI/.venv

# Install CPU-only PyTorch FIRST (avoids downloading multi-GB CUDA wheels)
uv pip install --python /opt/FraudWaveAI/.venv/bin/python \
  --index-url https://download.pytorch.org/whl/cpu "torch>=2.5"

# Install both packages in editable mode so safetransfer resolves /web and data/mock/name_inquiry.json
uv pip install --python /opt/FraudWaveAI/.venv/bin/python -e /opt/FraudWaveAI/safetransfer
uv pip install --python /opt/FraudWaveAI/.venv/bin/python -e "/opt/FraudWaveAI/guardian[model]"
```

---

## Step 3: Create Postgres Database & `deploy/.env`

1. Create a dedicated user and database on the existing host Postgres:
   ```bash
   sudo -u postgres psql -c "CREATE USER fraudweave WITH PASSWORD '<strong_password>';"
   sudo -u postgres psql -c "CREATE DATABASE fraudweave OWNER fraudweave;"
   ```
2. Copy and configure `deploy/.env`:
   ```bash
   cp /opt/FraudWaveAI/deploy/.env.example /opt/FraudWaveAI/deploy/.env
   ```
   Fill in `deploy/.env` (generate secrets with `python3 -c "import secrets; print(secrets.token_hex(32))"`):
   - `FW_HMAC_KEY`: random >= 32 chars
   - `DATABASE_URL=postgresql://fraudweave:<strong_password>@127.0.0.1:5432/fraudweave`
   - `API_KEYS=web:<random_hex>,bot:<bot_api_key>`
   - `FW_WEB_TRUSTED_ORIGINS=https://<app-name>.anh2english.com`
   - Mode: `APP_MODE=demo`, `FW_GUARDIAN_MODE=demo` (or `live`), and **`FW_WEB_MODE=live`** (required by T-42 when `FW_WEB_TRUSTED_ORIGINS` is a public HTTPS domain; `FW_WEB_MODE=demo` is refused on non-loopback origins). Optionally set both `FW_WEB_TEST_SESSION_SECRET` and `FW_WEB_TEST_ACCESS_CODES` if you want synthetic test sessions on `/web`.

---

## Step 4: Run Migrations, Seed (if demo) & Pre-download Model

```bash
cd /opt/FraudWaveAI/safetransfer
set -a; source /opt/FraudWaveAI/deploy/.env; set +a

# Run Alembic migrations
/opt/FraudWaveAI/.venv/bin/alembic upgrade head

# (Only if APP_MODE=demo and starting from an empty DB) Load synthetic demo data
/opt/FraudWaveAI/.venv/bin/python scripts/seed_db.py

# Pre-download ViSoBERT Claim Frame V2 (~388 MB)
mkdir -p /opt/FraudWaveAI/models/visobert-v2 /opt/FraudWaveAI/.cache/huggingface
cd /opt/FraudWaveAI/guardian
/opt/FraudWaveAI/.venv/bin/python scripts/download_model.py
```

### Option 4b: Replace Database Using `FraudWave_Full_Database.dump`
If replacing the database with a provided PostgreSQL custom-format dump (`FraudWave_Full_Database.dump`, `pg_dump -Fc`):
1. **CRITICAL**: `FW_HMAC_KEY` in `deploy/.env` **MUST** match the exact `FW_HMAC_KEY` that was used to generate the dump (otherwise `recipient_key` lookups will mismatch!).
2. Stop the API, recreate the database, restore the dump, and ensure migrations are at head:
   ```bash
   sudo systemctl stop fraudweave-api || true
   sudo -u postgres psql -c "DROP DATABASE IF EXISTS fraudweave;"
   sudo -u postgres psql -c "CREATE DATABASE fraudweave OWNER fraudweave;"
   sudo -u postgres pg_restore -d fraudweave --no-owner --role=fraudweave /path/to/FraudWave_Full_Database.dump
   cd /opt/FraudWaveAI/safetransfer
   set -a; source /opt/FraudWaveAI/deploy/.env; set +a
   /opt/FraudWaveAI/.venv/bin/alembic upgrade head
   sudo systemctl start fraudweave-api
   ```

---

## Step 5: Run as a `systemd` Service (Unix Socket)

Using a Unix socket (`/run/fraudweave/api.sock`) avoids all TCP port conflicts and keeps Nginx config static. Both the service and Nginx run as `www-data`, so socket permissions work out of the box.

1. Adjust ownership for `www-data`:
   ```bash
   sudo chown -R www-data:www-data /opt/FraudWaveAI/models /opt/FraudWaveAI/.cache
   ```
2. Install and start the service:
   ```bash
   sudo cp /opt/FraudWaveAI/deploy/fraudweave-api.service.example /etc/systemd/system/fraudweave-api.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now fraudweave-api
   sudo systemctl status fraudweave-api
   ```
3. Verify locally via the Unix socket:
   ```bash
   sudo curl --unix-socket /run/fraudweave/api.sock -s http://localhost/v1/health
   ```

---

## Step 6: Expose HTTPS via Nginx + Certbot

1. Point DNS `A` record of `<app-name>.anh2english.com` to the server IP.
2. Copy `deploy/nginx.conf.example` to `/etc/nginx/sites-available/fraudwave`, replace `<app-name>.anh2english.com` with your subdomain, enable it, and issue TLS:
   ```bash
   sudo ln -sf /etc/nginx/sites-available/fraudwave /etc/nginx/sites-enabled/fraudwave
   sudo nginx -t && sudo systemctl reload nginx
   sudo certbot --nginx -d <app-name>.anh2english.com
   ```
3. Verify public endpoints:
   - `curl -s https://<app-name>.anh2english.com/v1/health`
   - `curl -I https://<app-name>.anh2english.com/web` (should return `200 OK`)

---

## Step 7: Info to Send to TV2 (Discord Bot)
- `API_BASE_URL=https://<app-name>.anh2english.com`
- `SAFE_TRANSFER_WEB_URL=https://<app-name>.anh2english.com/web`
- `API_KEY=<the bot key from API_KEYS>` (send privately)
- Mode: `demo` (or `live` — must match `APP_MODE`)

---

## Step 8: (Optional) Deploy TV2 Discord Bot on the Same Server

If `discord/.env` is already present in `/opt/FraudWaveAI/discord/.env`, you can run the Discord bot on the same 2GB RAM server (~40 MB RAM):

```bash
# Install the discord package into the shared venv
uv pip install --python /opt/FraudWaveAI/.venv/bin/python -e /opt/FraudWaveAI/discord

# Install and start the systemd service
sudo cp /opt/FraudWaveAI/deploy/fraudweave-discord.service.example /etc/systemd/system/fraudweave-discord.service
sudo systemctl daemon-reload
sudo systemctl enable --now fraudweave-discord
sudo systemctl status fraudweave-discord
```

If updating an already-running backend with the fixed `guardian/src/fraudweave_guardian/api.py`, just restart the API service:
```bash
sudo systemctl restart fraudweave-api
```
