[ -f "$(dirname "${BASH_SOURCE[0]}")/keys.env" ] && . "$(dirname "${BASH_SOURCE[0]}")/keys.env"
export N8N_BLOCK_ENV_ACCESS_IN_NODE=false N8N_USER_FOLDER=/mnt/data-partition/n8n/data N8N_DIAGNOSTICS_ENABLED=false N8N_VERSION_NOTIFICATIONS_ENABLED=false N8N_PERSONALIZATION_ENABLED=false N8N_SECURE_COOKIE=false N8N_RUNNERS_ENABLED=false N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS=false N8N_EXPRESSION_ENGINE=legacy GENERIC_TIMEZONE=Asia/Bangkok TZ=Asia/Bangkok N8N_PORT=5678 N8N_HOST=0.0.0.0 N8N_LISTEN_ADDRESS=0.0.0.0 WEBHOOK_URL=http://127.0.0.1:5678/
# n8n posts its own Teams card with the same URL HydraPoT's teams channel uses: read it from production's .env
export TEAMS_WEBHOOK_URL=$(grep '^TEAMS_WEBHOOK_URL=' /mnt/data-partition/honeypot/.env | cut -d= -f2- | tr -d "\"'")
