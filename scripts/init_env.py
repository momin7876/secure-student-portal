"""Creates .env with random passwords. Run once from the project folder:
    python scripts/init_env.py"""
import base64
import secrets
from pathlib import Path

path = Path(__file__).resolve().parent.parent / ".env"
if path.exists():
    raise SystemExit(".env already exists. Delete it first if you want new passwords "
                     "(then also run: docker compose down -v)")


def demo_password():
    return "Lab-" + secrets.token_hex(5) + "-9X"


names = ["POSTGRES_PASSWORD", "PORTAL_DB_PASSWORD", "AUDIT_DB_PASSWORD", "VAULT_DB_PASSWORD",
         "REDIS_PASSWORD", "OIDC_CLIENT_SECRET", "KEYCLOAK_ADMIN_PASSWORD", "GRAFANA_PASSWORD"]
lines = ["# Generated secrets. Never commit this file."]
lines += [f"{n}={secrets.token_hex(20)}" for n in names]
lines += [f"DATA_KEYS=1:{base64.b64encode(secrets.token_bytes(32)).decode()}", "", "# Demo logins"]
users = ["student1", "student2", "faculty1", "admin1"]
lines += [f"{u.upper()}_PASSWORD={demo_password()}" for u in users]
path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
print(f"Created {path}\nThe demo logins (student1, student2, faculty1, admin1) are at the bottom of it.")
