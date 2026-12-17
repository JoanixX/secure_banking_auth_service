#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username postgres --dbname portfolio <<'SQL'
\getenv password DB_SECRET
CREATE ROLE portfolio LOGIN PASSWORD :'password';
GRANT CONNECT ON DATABASE portfolio TO portfolio;
GRANT USAGE, CREATE ON SCHEMA public TO portfolio;
SQL
