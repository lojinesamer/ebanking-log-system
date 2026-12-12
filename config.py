import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-change-me")
    SQLALCHEMY_DATABASE_URI = "sqlite:///" + os.path.join(BASE_DIR, "instance", "logs.db")
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=15)   # NFR-7
    API_KEY = os.environ.get("EBANKING_API_KEY", "ebank-demo-key")  # EIR-2
    RETENTION_DAYS = 365                                 # FR-8
    REPORT_DIR = os.path.join(BASE_DIR, "instance", "reports")
    ARCHIVE_DIR = os.path.join(BASE_DIR, "instance", "archives")
    PER_PAGE = 15
