import copy
import threading
import time

from config import TIME_WINDOW


class EventCollector:
    """
    Collects recent file system events.

    Responsibilities:
        - Store recent events
        - Remove expired events
        - Provide thread-safe read-only access

    This class has NO knowledge of ransomware detection.
    """

    def __init__(self):

        self._created_files = {}
        self._modified_files = {}
        self._deleted_files = {}
        self._renamed_files = {}
        self._modification_events = []

        # Protects all internal data
        self._lock = threading.Lock()

    def process_event(self, event):
        """
        Store a new event
        """

        event_copy = copy.deepcopy(event)
        event_type = event_copy["event_type"]

        with self._lock:

            if event_type == "CREATED":
                self._created_files[event_copy["source_path"]] = event_copy

            elif event_type == "MODIFIED":
                self._modified_files[event_copy["source_path"]] = event_copy

                self._modification_events.append(event_copy)

            elif event_type == "DELETED":
                self._deleted_files[event_copy["source_path"]] = event_copy

            elif event_type == "RENAMED":
                self._renamed_files[event_copy["source_path"]] = event_copy


    def _cleanup_locked(self):
        """
        Remove events older than TIME_WINDOW.

        IMPORTANT:
        This method assumes the caller already holds the lock.
        """

        now = time.time()

        collections = (
            self._created_files,
            self._modified_files,
            self._deleted_files,
            self._renamed_files,
        )

        for collection in collections:

            expired = [
                key
                for key, event in collection.items()
                if now - event["timestamp"] > TIME_WINDOW
            ]

            for key in expired:
                del collection[key]

        self._modification_events = [

            event

            for event in self._modification_events

            if now - event["timestamp"] <= TIME_WINDOW
        ]

    def cleanup(self):
        """
        Public cleanup method.

        Usually not needed because process_event()
        already performs cleanup, but useful if we ever
        want to trigger cleanup manually.
        """

        with self._lock:
            self._cleanup_locked()

    # --------------------------------------------------
    # Read-only access methods
    # --------------------------------------------------

    def get_created_files(self):

        with self._lock:
            return copy.deepcopy(self._created_files)

    def get_modified_files(self):

        with self._lock:
            return copy.deepcopy(self._modified_files)

    def get_deleted_files(self):

        with self._lock:
            return copy.deepcopy(self._deleted_files)

    def get_renamed_files(self):

        with self._lock:
            return copy.deepcopy(self._renamed_files)

    def get_statistics(self):

        with self._lock:

            return {
                "created": len(self._created_files),
                "modified": len(self._modified_files),
                "deleted": len(self._deleted_files),
                "renamed": len(self._renamed_files),
            }
        
    def get_modification_events(self):

        with self._lock:
            return copy.deepcopy(self._modification_events)