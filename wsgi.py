"""Production WSGI entry point for MarkSmart."""
import logging
from logging.handlers import RotatingFileHandler

from app import app
import config

# Containers should write to stdout/stderr by default. File logging is opt-in
# and should only target a mounted persistent directory.
if not app.debug:
    level = getattr(logging, config.LOG_LEVEL, logging.INFO)
    app.logger.setLevel(level)
    if config.LOG_FILE:
        handler = RotatingFileHandler(
            config.LOG_FILE,
            maxBytes=config.LOG_MAX_BYTES,
            backupCount=config.LOG_BACKUP_COUNT,
        )
        handler.setLevel(level)
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s: %(message)s [%(pathname)s:%(lineno)d]"
        ))
        app.logger.addHandler(handler)
    app.logger.info("MarkSmart production WSGI application initialized")

application = app
