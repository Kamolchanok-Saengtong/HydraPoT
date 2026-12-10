[ -f "$(dirname "${BASH_SOURCE[0]}")/keys.env" ] && . "$(dirname "${BASH_SOURCE[0]}")/keys.env"
export N8N_BLOCK_ENV_ACCESS_IN_NODE=false N8N_USER_FOLDER=/mnt/data-partition/n8n/data N8N_DIAGNOSTICS_ENABLED=false N8N_VERSION_NOTIFICATIONS_ENABLED=false N8N_PERSONALIZATION_ENABLED=false N8N_SECURE_COOKIE=false N8N_RUNNERS_ENABLED=false N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS=false N8N_EXPRESSION_ENGINE=legacy GENERIC_TIMEZONE=Asia/Bangkok TZ=Asia/Bangkok N8N_PORT=5678 N8N_HOST=0.0.0.0 N8N_LISTEN_ADDRESS=0.0.0.0 WEBHOOK_URL=http://127.0.0.1:5678/
# n8n posts its own Teams card with the URL HydraPoT's teams channel uses, read from alerts.yml
export TEAMS_WEBHOOK_URL=$(python3 -c "import yaml;print((yaml.safe_load(open('/mnt/data-partition/honeypot/threat_intel/alerts.yml'))['channels']['teams'].get('url') or ''))")
export PATH=/mnt/data-partition/n8n/app/node_modules/.bin:$PATH   # so plain `n8n start` works
