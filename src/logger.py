import logging
from pathlib import Path

from config import LOG_DIRECTORY, LOG_FILE

# Create logs directory if it doesn't exist
Path(LOG_DIRECTORY).mkdir(parents=True, exist_ok=True)

logger = logging.getLogger("RansomwareDetector")
logger.setLevel(logging.INFO)

if not logger.handlers:

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s"
    )

    file_handler = logging.FileHandler(LOG_FILE)
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)