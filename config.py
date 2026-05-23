import os
from dotenv import load_dotenv

# Load configuration from .env file
load_dotenv()

class Config:
    SSH_PORT = int(os.getenv("SSH_PORT", 2222))
    HTTP_PORT = int(os.getenv("HTTP_PORT", 8080))
    DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", 5000))
    DASHBOARD_HOST = os.getenv("DASHBOARD_HOST", "127.0.0.1")
    DB_PATH = os.getenv("DB_PATH", "database/ghosttrap.db")
    ENRICHMENT_ENABLED = os.getenv("ENRICHMENT_ENABLED", "true").lower() in ("true", "1", "yes")
    RATE_LIMIT_LIMIT = int(os.getenv("RATE_LIMIT_LIMIT", 60))
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

    # Auto-initialize DB directory
    db_dir = os.path.dirname(DB_PATH)
    if db_dir and not os.path.exists(db_dir):
        try:
            os.makedirs(db_dir, exist_ok=True)
        except Exception:
            pass
