"""All settings come from environment variables. Nothing secret is in the code."""
import base64
import os


def need(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required setting: {name}")
    return value


class Config:
    def __init__(self):
        self.base_url = os.environ.get("PORTAL_BASE_URL", "https://localhost:8443")
        self.ca_file = need("CA_FILE")

        # Login server (Keycloak). Internal = how this container reaches it.
        # Issuer = the address the browser sees, which is written inside every token.
        self.oidc_internal = need("OIDC_INTERNAL_URL")
        self.oidc_issuer = need("OIDC_ISSUER")
        self.oidc_client_id = os.environ.get("OIDC_CLIENT_ID", "portal")
        self.oidc_client_secret = need("OIDC_CLIENT_SECRET")
        self.api_audience = os.environ.get("API_AUDIENCE", "portal-api")

        self.redis_host = need("REDIS_HOST")
        self.redis_port = int(os.environ.get("REDIS_PORT", "6379"))
        self.redis_password = need("REDIS_PASSWORD")
        self.session_ttl = int(os.environ.get("SESSION_TTL_SECONDS", "1800"))

        self.db_host = need("DB_HOST")
        self.db_port = int(os.environ.get("DB_PORT", "5432"))
        self.db_name = os.environ.get("DB_NAME", "portal")
        # Used only when Vault is not configured (Docker Compose).
        self.db_user = os.environ.get("DB_USER", "")
        self.db_password = os.environ.get("DB_PASSWORD", "")

        self.vault_addr = os.environ.get("VAULT_ADDR", "")
        self.vault_token = os.environ.get("VAULT_TOKEN", "")
        self.vault_k8s_role = os.environ.get("VAULT_K8S_ROLE", "portal")
        self.vault_db_role = os.environ.get("VAULT_DB_ROLE", "portal-app")

        self.kafka_bootstrap = os.environ.get("KAFKA_BOOTSTRAP", "")
        self.kafka_cert = os.environ.get("KAFKA_CERT_FILE", "")
        self.kafka_key = os.environ.get("KAFKA_KEY_FILE", "")
        self.kafka_topic = os.environ.get("KAFKA_TOPIC", "security-events")

        # "1:<base64 32 bytes>,2:<base64 32 bytes>". The highest number encrypts,
        # the older ones can still decrypt. That is what makes key rotation possible.
        self.data_keys = {}
        for item in need("DATA_KEYS").split(","):
            version, key = item.split(":", 1)
            raw = base64.b64decode(key)
            if len(raw) != 32:
                raise RuntimeError("DATA_KEYS entries must be 32 bytes (AES-256)")
            self.data_keys[int(version)] = raw
