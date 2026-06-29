import time

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from logger import logger


class FileMonitorHandler(FileSystemEventHandler):
    """
    Handles file system events and forwards them to the EventCollector.

    This class does NOT perform any ransomware detection.
    Its only responsibility is converting watchdog events into
    structured event dictionaries.
    """

    def __init__(self, event_collector):
        super().__init__()
        self.event_collector = event_collector

    def process(self, event_type, source_path, destination_path=None):
        """
        Convert a watchdog event into a structured dictionary
        and send it to the EventCollector.
        """

        event = {
            "event_type": event_type,
            "source_path": source_path,
            "destination_path": destination_path,
            "timestamp": time.time()
        }

        # Log every observed event
        if destination_path:
            logger.info(
                f"{event_type}: {source_path} -> {destination_path}"
            )
        else:
            logger.info(
                f"{event_type}: {source_path}"
            )

        # Send event to EventCollector
        self.event_collector.process_event(event)

    def on_created(self, event):
        if event.is_directory:
            return

        self.process(
            "CREATED",
            event.src_path
        )

    def on_modified(self, event):
        if event.is_directory:
            return

        self.process(
            "MODIFIED",
            event.src_path
        )

    def on_deleted(self, event):
        if event.is_directory:
            return

        self.process(
            "DELETED",
            event.src_path
        )

    def on_moved(self, event):
        if event.is_directory:
            return

        self.process(
            "RENAMED",
            event.src_path,
            event.dest_path
        )


class FileMonitor:
    """
    Starts and manages the watchdog observer.

    The FileMonitor only watches the file system and forwards
    events to the EventCollector.
    """

    def __init__(self, path, event_collector):
        self.path = path
        self.event_collector = event_collector
        self.observer = Observer()

    def start(self):

        event_handler = FileMonitorHandler(
            self.event_collector
        )

        self.observer.schedule(
            event_handler,
            self.path,
            recursive=True
        )

        self.observer.start()

        logger.info(f"Started monitoring: {self.path}")

        try:
            while True:
                time.sleep(1)

        except KeyboardInterrupt:
            self.stop()

    def stop(self):

        self.observer.stop()
        self.observer.join()

        logger.info("File monitor stopped.")