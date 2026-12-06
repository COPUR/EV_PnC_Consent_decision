#!/bin/sh
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ENV_FILE="${ENV_FILE:-$REPO_DIR/.env}"
CRED_FILE="${AUTH_USER_FILE:-$HOME/grok-handover/deploy/con-deliverable/operator.credentials}"

mkdir -p "$(dirname -- "$CRED_FILE")"

if [ ! -f "$CRED_FILE" ]; then
  OP_PASS="$(openssl rand -hex 18)"
  cat > "$CRED_FILE" <<EOF
{"username":"operator","password":"$OP_PASS","tenantId":"tr-evpnc-emsp-01"}
EOF
  chmod 600 "$CRED_FILE"
else
  OP_PASS="$(node -e 'const fs=require("fs");console.log(JSON.parse(fs.readFileSync(process.argv[1],"utf8")).password);' "$CRED_FILE")"
fi

OP_HASH="$(node -e 'const c=require("crypto"),s=c.randomBytes(16).toString("hex"),h=c.pbkdf2Sync(process.argv[1],Buffer.from(s,"hex"),120000,32,"sha256").toString("hex");console.log(`pbkdf2:120000:${s}:${h}`);' "$OP_PASS")"
if [ -f "$ENV_FILE" ] && grep -q '^POSTGRES_PASSWORD=.\+' "$ENV_FILE"; then
  PG_PASS="$(grep '^POSTGRES_PASSWORD=' "$ENV_FILE" | head -n 1 | cut -d= -f2-)"
else
  PG_PASS="$(openssl rand -hex 18)"
fi

HOST_PORT_VAL="${HOST_PORT:-18100}"
cp "$REPO_DIR/.env.example" "$ENV_FILE"
node -e '
const fs = require("fs");
const [envPath, hostPort, opHash, pgPass] = process.argv.slice(1);
let content = fs.readFileSync(envPath, "utf8");
content = content.replace(/^HOST_PORT=.*$/m, `HOST_PORT=${hostPort}`);
content = content.replace(/^PUBLIC_BASE_URL=.*$/m, `PUBLIC_BASE_URL=http://localhost:${hostPort}`);
content = content.replace(/^OPERATOR_PASSWORD_HASH=.*$/m, `OPERATOR_PASSWORD_HASH=${opHash}`);
content = content.replace(/^POSTGRES_PASSWORD=.*$/m, `POSTGRES_PASSWORD=${pgPass}`);
content = content.replace(/^DATABASE_PASSWORD=.*$/m, `DATABASE_PASSWORD=${pgPass}`);
fs.writeFileSync(envPath, content, { mode: 0o600 });
' "$ENV_FILE" "$HOST_PORT_VAL" "$OP_HASH" "$PG_PASS"
chmod 600 "$ENV_FILE"
echo "Generated $ENV_FILE and $CRED_FILE (mode 600)"
