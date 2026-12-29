#!/bin/bash
# nightly shop db dump -> s3, keeps 14 days locally
set -euo pipefail
source /var/www/shop/.env
STAMP=$(date +%F)
OUT=/var/backups/shop-$STAMP.sql.gz
mysqldump --defaults-file=/home/deploy/.my.cnf --single-transaction --routines shop | gzip > "$OUT"
aws s3 cp "$OUT" "s3://$BACKUP_S3_BUCKET/db/" --only-show-errors
find /var/backups -name 'shop-*.sql.gz' -mtime +14 -delete
