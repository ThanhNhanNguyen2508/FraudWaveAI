# FraudWaveAI Backend + Guardian + Discord Bot Deployment Guide (No Docker, 2GB RAM)

This guide is for an AI agent or operator deploying **SafeTransfer (TV3) + Guardian (TV1) + Discord Bot (TV2)** directly on a **2GB RAM Linux VPS** (Ubuntu/Debian) using `uv` + `systemd` + existing host **PostgreSQL** + **Nginx/Certbot** under `fraudwave.anh2english.com`.

---

## FAST PATH: Updating an Existing Server (with `FraudWave_Full_Database.dump` + `.env.production.ready`)

If `/opt/FraudWaveAI` is already set up on the server and you just unpacked the latest zip over it:

1. **Preserve the existing DB password & merge `.env`**:
   - If `/opt/FraudWaveAI/deploy/.env.production.ready` exists in the unpacked folder:
     - Read the existing Postgres password from the old `/opt/FraudWaveAI/deploy/.env` (`DATABASE_URL`), or set it to your Postgres user password.
     - Copy `deploy/.env.production.ready` to `deploy/.env` (chmod `600`) and replace `<KEEP_EXISTING_DB_PASSWORD>` in `DATABASE_URL` with that Postgres password.
     - **CRITICAL**: Do NOT change `FW_HMAC_KEY` in `.env.production.ready` — it is pinned to `FraudWave_Full_Database.dump`.
2. **Update Python packages (editable)**:
   ```bash
   /opt/FraudWaveAI/.venv/bin/pip install --no-deps -e /opt/FraudWaveAI/safetransfer
   uv pip install --python /opt/FraudWaveAI/.venv/bin/python -e /opt/FraudWaveAI/safetransfer -e "/opt/FraudWaveAI/guardian[model]" -e /opt/FraudWaveAI/discord
   ```
3. **Stop API & replace database with `FraudWave_Full_Database.dump`**:
   *(Verify SHA-256 of `FraudWave_Full_Database.dump` if needed: `af1cbcb247d0c25a411261756cc35b6bd63e2c9dc6c73bfa0fae6b15311ac35e`)*
   ```bash
   sudo systemctl stop fraudweave-api || true
   sudo -u postgres psql -c "DROP DATABASE IF EXISTS fraudweave;"
   sudo -u postgres psql -c "CREATE DATABASE fraudweave OWNER fraudweave;"
   sudo -u postgres pg_restore -d fraudweave --no-owner --role=fraudweave /opt/FraudWaveAI/deploy/FraudWave_Full_Database.dump
   cd /opt/FraudWaveAI/safetransfer
   set -a; source /opt/FraudWaveAI/deploy/.env; set +a
   /opt/FraudWaveAI/.venv/bin/alembic upgrade head
   ```
4. **Update `systemd` & `nginx` configs (proxy-header & socket hardening from T-44)**:
   - Update `/etc/systemd/system/fraudweave-api.service` from `/opt/FraudWaveAI/deploy/fraudweave-api.service.example` (uses `RuntimeDirectoryMode=0750`, `UMask=0007`, `--proxy-headers --forwarded-allow-ips "*"`).
   - Update `/etc/nginx/sites-available/fraudwave`: keep the existing SSL/Certbot server block for `fraudwave.anh2english.com`, and ensure inside `location /` it has:
     ```nginx
     proxy_pass http://unix:/run/fraudweave/api.sock;
     proxy_http_version 1.1;
     proxy_set_header Host $host;
     proxy_set_header X-Real-IP $remote_addr;
     proxy_set_header X-Forwarded-For $remote_addr;
     proxy_set_header X-Forwarded-Proto $scheme;
     proxy_read_timeout 60s;
     ```
     and `client_max_body_size 10M;` plus `add_header Strict-Transport-Security "max-age=31536000" always;` in the 443 server block.
   - If `/opt/FraudWaveAI/discord/.env` is present, update `/etc/systemd/system/fraudweave-discord.service` from `/opt/FraudWaveAI/deploy/fraudweave-discord.service.example`.
5. **Reload & start services**:
   ```bash
   sudo chown -R www-data:www-data /opt/FraudWaveAI/models /opt/FraudWaveAI/.cache
   sudo nginx -t && sudo systemctl reload nginx
   sudo systemctl daemon-reload
   sudo systemctl enable --now fraudweave-api
   sudo systemctl restart fraudweave-api
   # If discord/.env is present:
   sudo systemctl enable --now fraudweave-discord
   sudo systemctl restart fraudweave-discord
   ```
6. **Verify**:
   ```bash
   sudo curl --unix-socket /run/fraudweave/api.sock -s http://localhost/v1/health
   curl -s https://fraudwave.anh2english.com/v1/health
   curl -I https://fraudwave.anh2english.com/web
   curl -s -o /dev/null -w "%{http_code}\n" https://fraudwave.anh2english.com/docs   # should be 404 (FW_API_DOCS=off)
   ```

---

## FRESH INSTALL (First-time setup on a clean 2GB RAM Linux VPS)

### Resource Notes (2GB RAM, No Docker)
- **Expected RAM**: ~950 MB – 1.25 GB for Python (`torch` CPU-only + ViSoBERT `visobert-claimframe-v2` + FastAPI), plus ~40 MB for the Discord bot, plus existing Postgres & Nginx.
- **2GB Swap is strongly recommended** so `pip`/`uv` install and initial model loading never hit OOM.
- **Single worker only** (`--workers 1`): `InMemoryScreeningCache`, `RateLimiter`, and Casso lookup quota live in process memory.

### Step 1: Ensure 2GB Swap & System Packages

```bash
if [ "$(swapon --show | wc -l)" -eq 0 ]; then
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
fi
free -h

sudo apt-get update && sudo apt-get install -y --no-install-recommends \
  python3.11 python3.11-venv libglib2.0-0 libgl1 curl git
curl -LsSf https://astral.sh/uv/install.sh | sh
```

### Step 2: Install Python Dependencies (CPU-only PyTorch)

Assume the repo is placed at `/opt/FraudWaveAI`:

```bash
cd /opt/FraudWaveAI
uv venv --python 3.11 /opt/FraudWaveAI/.venv

# Install CPU-only PyTorch FIRST (avoids downloading multi-GB CUDA wheels)
uv pip install --python /opt/FraudWaveAI/.venv/bin/python \
  --index-url https://download.pytorch.org/whl/cpu "torch>=2.5"

# Install safetransfer, guardian[model], and discord in editable mode
uv pip install --python /opt/FraudWaveAI/.venv/bin/python \
  -e /opt/FraudWaveAI/safetransfer \
  -e "/opt/FraudWaveAI/guardian[model]" \
  -e /opt/FraudWaveAI/discord
```

### Step 3: Create Postgres Database & `deploy/.env`

1. Create a dedicated user and database on the existing host Postgres:
   ```bash
   sudo -u postgres psql -c "CREATE USER fraudweave WITH PASSWORD '<strong_password>';"
   sudo -u postgres psql -c "CREATE DATABASE fraudweave OWNER fraudweave;"
   ```
2. If `deploy/.env.production.ready` is present, copy it to `deploy/.env` (`chmod 600`) and replace `<KEEP_EXISTING_DB_PASSWORD>` with `<strong_password>`. Otherwise copy `deploy/.env.example` to `deploy/.env` and configure:
   - `FW_HMAC_KEY`: must match `FraudWave_Full_Database.dump` if restoring the dump (or random >= 32 chars if starting fresh)
   - `DATABASE_URL=postgresql://fraudweave:<strong_password>@127.0.0.1:5432/fraudweave`
   - `API_KEYS`: include `bot:<bot_api_key>`, `FW_EVIDENCE_GRANTS=bot:mod_confirmed`, `FW_GROUP_TRUST_WRITERS=bot`
   - `FW_WEB_TRUSTED_ORIGINS=https://fraudwave.anh2english.com`
   - `FW_WEB_MODE=live` (required on non-loopback origins), `FW_API_DOCS=off`, `FW_GUARDIAN_MODEL_DIR=/opt/FraudWaveAI/models/visobert-v2`
   - `FW_LOOKUP_PROVIDER=off` (unless Casso credentials + `FW_LOOKUP_TOTAL_BUDGET` are set)

### Step 4: Restore Database (or Run Migrations) & Pre-download Model

- **If `deploy/FraudWave_Full_Database.dump` is present**:
  ```bash
  sudo -u postgres pg_restore -d fraudweave --no-owner --role=fraudweave /opt/FraudWaveAI/deploy/FraudWave_Full_Database.dump
  ```
- **Run Alembic migrations** (always run to ensure schema `0003`):
  ```bash
  cd /opt/FraudWaveAI/safetransfer
  set -a; source /opt/FraudWaveAI/deploy/.env; set +a
  /opt/FraudWaveAI/.venv/bin/alembic upgrade head
  ```
- **Pre-download ViSoBERT Claim Frame V2 (~388 MB)**:
  ```bash
  mkdir -p /opt/FraudWaveAI/models/visobert-v2 /opt/FraudWaveAI/.cache/huggingface
  cd /opt/FraudWaveAI/guardian
  /opt/FraudWaveAI/.venv/bin/python scripts/download_model.py
  ```

### Step 5: Run `systemd` Services & Nginx + Certbot

```bash
sudo chown -R www-data:www-data /opt/FraudWaveAI/models /opt/FraudWaveAI/.cache
sudo cp /opt/FraudWaveAI/deploy/fraudweave-api.service.example /etc/systemd/system/fraudweave-api.service
sudo cp /opt/FraudWaveAI/deploy/fraudweave-discord.service.example /etc/systemd/system/fraudweave-discord.service
sudo systemctl daemon-reload
sudo systemctl enable --now fraudweave-api fraudweave-discord
```

Copy `deploy/nginx.conf.example` to `/etc/nginx/sites-available/fraudwave`, replace `<app-name>.anh2english.com` with `fraudwave.anh2english.com`, enable it, and run Certbot:
```bash
sudo ln -sf /etc/nginx/sites-available/fraudwave /etc/nginx/sites-enabled/fraudwave
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d fraudwave.anh2english.com
```
