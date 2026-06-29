from pathlib import Path

# Base project directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Directory to monitor
MONITORED_FOLDER = BASE_DIR / "monitored_folder"

# Log directory
LOG_DIRECTORY = BASE_DIR / "logs"

# Log file
LOG_FILE = LOG_DIRECTORY / "alerts.log"

# Detection thresholds
FILE_CHANGE_THRESHOLD = 50
TIME_WINDOW = 10

# Entropy
ENTROPY_THRESHOLD = 7.5

# Disk I/O
DISK_WRITE_THRESHOLD = 50 * 1024 * 1024

# Risk scoring
RISK_SCORE_THRESHOLD = 60

# Points
MASS_MODIFICATION_SCORE = 40
EXTENSION_CHANGE_SCORE = 20
EXTENSION_CHANGE_THRESHOLD = 7

# Mass modification detection

FILE_CHANGE_WARNING_THRESHOLD = 50
FILE_CHANGE_HIGH_THRESHOLD = 100
FILE_CHANGE_CRITICAL_THRESHOLD = 200

MASS_MODIFICATION_WARNING_SCORE = 35
MASS_MODIFICATION_HIGH_SCORE = 45
MASS_MODIFICATION_CRITICAL_SCORE = 55

RISK_EVENT_LIFETIME = 30      # seconds

DETECTION_INTERVAL = 1      # seconds


SUSPICIOUS_EXTENSIONS = {
    ".locked",
    ".encrypted",
    ".crypt",
    ".lockbit",
    ".akira",
    ".encryptedfile",
    ".enc",
    ".crypto"
}

SUSPICIOUS_EXTENSION_SCORE = 30
SUSPICIOUS_EXTENSION_THRESHOLD = 3

HIGH_ENTROPY_THRESHOLD = 7.8

HIGH_ENTROPY_SCORE = 30

MIN_ENTROPY_FILE_SIZE = 1024

HIGH_ENTROPY_FILE_THRESHOLD = 10

IO_WARNING_THRESHOLD = 10

IO_CRITICAL_THRESHOLD = 25

IO_WARNING_SCORE = 10
IO_CRITICAL_SCORE = 20

DOCUMENT_EXTENSIONS = {
    ".txt",
    ".doc",
    ".docx",
    ".pdf",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".csv"
}

IMAGE_EXTENSIONS = {
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".bmp"
}

DATABASE_EXTENSIONS = {
    ".db",
    ".sqlite",
    ".sql"
}

ARCHIVE_EXTENSIONS = {
    ".zip",
    ".rar",
    ".7z"
}

TARGETED_FILE_THRESHOLD = 20

TARGETED_FILE_SCORE = 20

DIRECTORY_TRAVERSAL_THRESHOLD = 5

DIRECTORY_TRAVERSAL_SCORE = 15

TEST_DIRECTORIES = {
    "Documents": [
        ("report", ".docx", 8),
        ("notes", ".txt", 6),
        ("presentation", ".pptx", 4),
        ("invoice", ".pdf", 2),
    ],

    "Pictures": [
        ("image", ".jpg", 8),
        ("photo", ".png", 4),
    ],

    "Databases": [
        ("customers", ".db", 3),
        ("company", ".sqlite", 2),
    ],

    "Archives": [
        ("backup", ".zip", 2),
        ("old_backup", ".rar", 2),
    ],

    "Desktop": [
        ("todo", ".txt", 5),
        ("spreadsheet", ".xlsx", 4),
    ]
}

PROCESS_MONITOR_INTERVAL = 1

SUSPICIOUS_PROCESSES = {
    "vssadmin.exe",
    "wbadmin.exe",
    "wmic.exe",
    "bcdedit.exe",
    "cipher.exe",
    "powershell.exe",
}

SUSPICIOUS_PROCESS_SCORE = 20

SHADOW_COPY_DELETION_SCORE = 30


SHADOW_COPY_COMMANDS = [
    ("vssadmin.exe", "delete"),
    ("vssadmin.exe", "shadows"),

    ("wmic.exe", "shadowcopy"),
    ("wmic.exe", "delete"),

    ("wbadmin.exe", "delete"),

    ("powershell.exe", "delete"),
    ("powershell.exe", "shadow"),
]