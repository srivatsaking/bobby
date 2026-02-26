import os

# ==========================================
# BASE DIRECTORY
# ==========================================

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# ==========================================
# CORE CONFIGURATION
# ==========================================

class Config:
    # Security
    SECRET_KEY = os.environ.get("SECRET_KEY") or "change_this_super_secret_key"

    # Session Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False   # Set True in production (HTTPS)

    # Database
    DATABASE_PATH = os.path.join(BASE_DIR, "database", "database.db")

    # Upload / File Monitoring
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB

    # Logging
    LOG_FOLDER = os.path.join(BASE_DIR, "logs")

    # Security Settings
    PASSWORD_MIN_LENGTH = 6
    ENABLE_RATE_LIMIT = True
    ENABLE_EMAIL_ALERTS = False

    # Scan Settings
    PORT_SCAN_RANGE = (1, 1024)
    SCAN_TIMEOUT = 0.5

    # Alert Severity Levels
    ALERT_LEVELS = ["Low", "Medium", "High", "Critical"]

    # Nmap Settings
    NMAP_PATH = "/usr/bin/nmap"  # Change for Windows if needed

    # Debug
    DEBUG = False


# ==========================================
# DEVELOPMENT CONFIGURATION
# ==========================================

class DevelopmentConfig(Config):
    DEBUG = True
    SESSION_COOKIE_SECURE = False


# ==========================================
# PRODUCTION CONFIGURATION
# ==========================================

class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = True
    SECRET_KEY = os.environ.get("SECRET_KEY")


# ==========================================
# CONFIGURATION SELECTOR
# ==========================================

config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig
}
