#!/bin/sh
# Generate once on the target host. Never replace an existing key set.
set -euC
cd "$(dirname "$0")"
umask 077
host=${1:?Pass the DNS hostname as the first argument}
case "$host" in
    *[!a-zA-Z0-9.-]*|.*|*.|*..*) echo "Invalid hostname" >&2; exit 1 ;;
esac
if [ -e .env ]; then
    echo "Existing .env preserved" >&2
    exit 1
fi
# The PostgreSQL container reads this public script as an unprivileged user.
chmod 0644 init-db.sh
command -v openssl >/dev/null
{
    printf 'SITE_HOST=%s\n' "$host"
    for key in PG_ROOT_SECRET DB_SECRET CACHE_SECRET AUTH_JWT_SECRET AUTH_MFA_KEY; do
        value=$(openssl rand -hex 32)
        printf '%s=%s\n' "$key" "$value"
    done
} > .env
