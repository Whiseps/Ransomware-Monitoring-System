import os
import threading
import time
from pathlib import Path

from config import (
    FILE_CHANGE_WARNING_THRESHOLD,
    FILE_CHANGE_HIGH_THRESHOLD,
    FILE_CHANGE_CRITICAL_THRESHOLD,
    MASS_MODIFICATION_WARNING_SCORE,
    MASS_MODIFICATION_HIGH_SCORE,
    MASS_MODIFICATION_CRITICAL_SCORE,
    RISK_SCORE_THRESHOLD,
    EXTENSION_CHANGE_SCORE,
    EXTENSION_CHANGE_THRESHOLD,
    SUSPICIOUS_EXTENSIONS,
    SUSPICIOUS_EXTENSION_SCORE,
    SUSPICIOUS_EXTENSION_THRESHOLD,
    DETECTION_INTERVAL,
    HIGH_ENTROPY_THRESHOLD,
    HIGH_ENTROPY_SCORE,
    HIGH_ENTROPY_FILE_THRESHOLD,
    IO_WARNING_THRESHOLD,
    IO_CRITICAL_THRESHOLD,
    IO_WARNING_SCORE,
    IO_CRITICAL_SCORE,
    TIME_WINDOW,
    DOCUMENT_EXTENSIONS,
    IMAGE_EXTENSIONS,
    DATABASE_EXTENSIONS,
    ARCHIVE_EXTENSIONS,
    TARGETED_FILE_THRESHOLD,
    TARGETED_FILE_SCORE,
    DIRECTORY_TRAVERSAL_THRESHOLD,
    DIRECTORY_TRAVERSAL_SCORE,
    SUSPICIOUS_PROCESSES,
    SUSPICIOUS_PROCESS_SCORE,
    SHADOW_COPY_DELETION_SCORE,
    SHADOW_COPY_COMMANDS,
)

from logger import logger
from entropy import EntropyAnalyzer


class DetectionEngine:
    """
    Periodically analyzes the current system state
    and calculates the ransomware risk.
    """

    def __init__(
        self,
        event_collector,
        process_event_collector
    ):

        self.event_collector = event_collector
        self.process_event_collector = process_event_collector

        self.running = False
        self.thread = None

    # --------------------------------------------------
    # Lifecycle
    # --------------------------------------------------

    def start(self):

        if self.running:
            return

        self.running = True

        self.thread = threading.Thread(
            target=self.run,
            daemon=True
        )

        self.thread.start()

        logger.info("Detection engine started.")

    def stop(self):

        self.running = False

        if self.thread:
            self.thread.join()

        logger.info("Detection engine stopped.")

    def run(self):

        while self.running:

            self.evaluate()

            time.sleep(DETECTION_INTERVAL)

    # --------------------------------------------------
    # Detection Modules
    # --------------------------------------------------

    def detect_mass_modification(self, modified_files):
        """
        Detects unusually large numbers of modified files.

        The larger the number of modified files within the
        monitoring window, the higher the assigned risk.
        """

        modified_count = len(modified_files)

        if modified_count >= FILE_CHANGE_CRITICAL_THRESHOLD:

            return (
                MASS_MODIFICATION_CRITICAL_SCORE,
                [f"Critical mass modification ({modified_count} files)"]
            )

        elif modified_count >= FILE_CHANGE_HIGH_THRESHOLD:

            return (
                MASS_MODIFICATION_HIGH_SCORE,
                [f"High mass modification ({modified_count} files)"]
            )

        elif modified_count >= FILE_CHANGE_WARNING_THRESHOLD:

            return (
                MASS_MODIFICATION_WARNING_SCORE,
                [f"Mass modification ({modified_count} files)"]
            )

        return (0, [])

    def detect_extension_changes(self, renamed_files):

        extension_changes = 0
        suspicious_changes = 0

        for event in renamed_files.values():

            old_ext = os.path.splitext(
                event["source_path"]
            )[1].lower()

            new_ext = os.path.splitext(
                event["destination_path"]
            )[1].lower()

            if old_ext != new_ext:

                extension_changes += 1

                if new_ext in SUSPICIOUS_EXTENSIONS:
                    suspicious_changes += 1

        score = 0
        reasons = []

        if extension_changes > EXTENSION_CHANGE_THRESHOLD:

            score += EXTENSION_CHANGE_SCORE

            reasons.append(
                f"{extension_changes} extension change(s)"
            )

        if suspicious_changes > SUSPICIOUS_EXTENSION_THRESHOLD:

            score += SUSPICIOUS_EXTENSION_SCORE

            reasons.append(
                f"{suspicious_changes} suspicious extension(s)"
            )

        return score, reasons
    
    def detect_high_entropy(self, modified_files):
        
        analyzed = set()
        high_entropy_files = 0

        
        for path in modified_files.keys():
            
            # don't analyze same file twice
            if path in analyzed:
                continue

            analyzed.add(path)

            if EntropyAnalyzer.is_high_entropy(
                path,
                HIGH_ENTROPY_THRESHOLD
            ):
                high_entropy_files += 1

            

        if high_entropy_files >= HIGH_ENTROPY_FILE_THRESHOLD:

            return (
                HIGH_ENTROPY_SCORE,
                [f"{high_entropy_files} high entropy file(s)"]
            )

        return (0, [])
    

    def detect_abnormal_io(self, modification_events):
        """
        Detects unusually high write activity based on the number
        of modification events observed within the time window.
        """

        writes_per_second = len(modification_events) / TIME_WINDOW

        if writes_per_second >= IO_CRITICAL_THRESHOLD:

            return (
                IO_CRITICAL_SCORE,
                [f"Critical write rate ({writes_per_second:.1f} writes/sec)"]
            )

        elif writes_per_second >= IO_WARNING_THRESHOLD:

            return (
                IO_WARNING_SCORE,
                [f"High write rate ({writes_per_second:.1f} writes/sec)"]
            )

        return (0, [])
    

    def detect_targeted_file_types(self, modified_files):
        """
        Detects whether the modified files are
        valuable user files that ransomware commonly targets.
        """

        categories = {
            "Documents": 0,
            "Images": 0,
            "Databases": 0,
            "Archives": 0,
        }

        for path in modified_files:

            extension = os.path.splitext(path)[1].lower()

            if extension in DOCUMENT_EXTENSIONS:
                categories["Documents"] += 1

            elif extension in IMAGE_EXTENSIONS:
                categories["Images"] += 1

            elif extension in DATABASE_EXTENSIONS:
                categories["Databases"] += 1

            elif extension in ARCHIVE_EXTENSIONS:
                categories["Archives"] += 1

        total_targeted = sum(categories.values())

        if total_targeted < TARGETED_FILE_THRESHOLD:
            return (0, [])

        reasons = [
            f"Targeted user files ({total_targeted})"
        ]

        for category, count in categories.items():

            if count > 0:
                reasons.append(f"{category}: {count}")

        return (
            TARGETED_FILE_SCORE,
            reasons
        )


    def detect_directory_traversal(self, modified_files):
        """
        Detects modifications spread across many directories.
        """

        directories = set()

        for path in modified_files:

            directory = str(Path(path).parent)

            directories.add(directory)

        count = len(directories)

        if count >= DIRECTORY_TRAVERSAL_THRESHOLD:

            return (
                DIRECTORY_TRAVERSAL_SCORE,
                [f"Activity across {count} directories"]
            )

        return (0, [])
    
    def detect_suspicious_processes(
        self,
        recent_processes
    ):
        """
        Detects execution of suspicious processes.
        """

        detected = set()

        for event in recent_processes:

            process = event["process_name"].lower()

            if process in SUSPICIOUS_PROCESSES:
                detected.add(process)

        if not detected:
            return (0, [])

        return (
            SUSPICIOUS_PROCESS_SCORE,
            [
                "Suspicious process(es): "
                + ", ".join(sorted(detected))
            ]
        )
    

    def detect_shadow_copy_deletion(
        self,
        recent_processes
    ):
        """
        Detects commands attempting to remove
        Windows Shadow Copies.
        """

        detected = []

        for event in recent_processes:

            process = event["process_name"].lower()

            command = event["command_line"].lower()

            for executable, keyword in SHADOW_COPY_COMMANDS:

                if (
                    process == executable
                    and keyword in command
                ):
                    detected.append(
                        f"{process}: {command}"
                    )
                    break

        if not detected:
            return (0, [])

        return (
            SHADOW_COPY_DELETION_SCORE,
            [
                "Shadow copy deletion attempt detected"
            ]
        )
    

    def detect_correlations(self, triggered):
        """
        Adds extra risk when multiple ransomware
        indicators appear together.
        """

        score = 0
        reasons = []

        # ------------------------------
        # Mass modification + entropy
        # ------------------------------

        if (
            "mass_modification" in triggered
            and "high_entropy" in triggered
        ):
            score += 20
            reasons.append(
                "Mass modification with encrypted content"
            )

        # ------------------------------
        # Mass modification + extension changes
        # ------------------------------

        if (
            "mass_modification" in triggered
            and "extension_changes" in triggered
        ):
            score += 15
            reasons.append(
                "Mass file renaming after modification"
            )

        # ------------------------------
        # High entropy + extension changes
        # ------------------------------

        if (
            "high_entropy" in triggered
            and "extension_changes" in triggered
        ):
            score += 20
            reasons.append(
                "Encrypted files with suspicious extensions"
            )

        # ------------------------------
        # Mass modification + targeted files
        # ------------------------------

        if (
            "mass_modification" in triggered
            and "targeted_files" in triggered
        ):
            score += 10
            reasons.append(
                "Large-scale modification of valuable user files"
            )

        # ------------------------------
        # Mass modification + traversal
        # ------------------------------

        if (
            "mass_modification" in triggered
            and "directory_traversal" in triggered
        ):
            score += 10
            reasons.append(
                "Rapid modification across many directories"
            )

        # ------------------------------
        # Suspicious process + shadow copy deletion
        # ------------------------------

        if (
            "suspicious_process" in triggered
            and "shadow_copy_deletion" in triggered
        ):
            score += 20
            reasons.append(
                "Known ransomware behavior detected"
            )

        return score, reasons
    # --------------------------------------------------
    # Main Evaluation
    # --------------------------------------------------

    def evaluate(self):

        self.event_collector.cleanup()
        self.process_event_collector.cleanup()

        modified_files = self.event_collector.get_modified_files()
        renamed_files = self.event_collector.get_renamed_files()
        modification_events = self.event_collector.get_modification_events()

        recent_processes = (
            self.process_event_collector
            .get_recent_processes()
        )


        risk = 0
        reasons = []
        triggered = set()

        score, new_reasons = self.detect_mass_modification(
            modified_files
        )

        risk += score
        reasons.extend(new_reasons)
        if score > 0:
            triggered.add("mass_modification")


        score, new_reasons = self.detect_extension_changes(
            renamed_files
        )

        risk += score
        reasons.extend(new_reasons)
        if score > 0:
            triggered.add("extension_changes")


        score, new_reasons = self.detect_high_entropy(
            modified_files
        )

        risk += score
        reasons.extend(new_reasons)
        if score > 0:
            triggered.add("high_entropy")


        score, new_reasons = self.detect_abnormal_io(
            modification_events
        )

        risk += score
        reasons.extend(new_reasons)
        if score > 0:
            triggered.add("abnormal_io")

        score, new_reasons = self.detect_targeted_file_types(
            modified_files
        )

        risk += score
        reasons.extend(new_reasons)
        if score > 0:
            triggered.add("targeted_files")

        score, new_reasons = self.detect_directory_traversal(
            modified_files
        )

        risk += score
        reasons.extend(new_reasons)
        if score > 0:
            triggered.add("directory_traversal")

        score, new_reasons = self.detect_suspicious_processes(
            recent_processes
        )

        risk += score
        reasons.extend(new_reasons)
        if score > 0:
            triggered.add("suspicious_process")

        score, new_reasons = self.detect_shadow_copy_deletion(
            recent_processes
        )

        risk += score
        reasons.extend(new_reasons)
        if score > 0:
            triggered.add("shadow_copy_deletion")


        score, new_reasons = self.detect_correlations(
            triggered
        )

        risk += score
        reasons.extend(new_reasons)

        stats = self.event_collector.get_statistics()

        logger.info(
            f"[State] "
            f"C:{stats['created']} "
            f"M:{stats['modified']} "
            f"D:{stats['deleted']} "
            f"R:{stats['renamed']} "
            f"| Risk: {risk}"
        )

        if risk >= RISK_SCORE_THRESHOLD:

            logger.warning("=" * 60)
            logger.warning("POSSIBLE RANSOMWARE DETECTED")

            for reason in reasons:
                logger.warning(reason)

            logger.warning(f"Risk Score: {risk}")
            logger.warning("=" * 60)