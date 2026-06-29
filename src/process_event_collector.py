import copy
import threading
import time

from config import TIME_WINDOW


class ProcessEventCollector:
    """
    Stores recent process events.

    Responsibilities:
        - Store recently started processes
        - Remove expired events
        - Provide thread-safe read access
    """

    def __init__(self):

        self._process_events = []

        self._lock = threading.Lock()

    # --------------------------------------------------
    # Store new process event
    # --------------------------------------------------

    def process_event(self, event):

        event_copy = copy.deepcopy(event)

        with self._lock:

            self._process_events.append(event_copy)

    # --------------------------------------------------
    # Cleanup
    # --------------------------------------------------

    def cleanup(self):

        now = time.time()

        with self._lock:

            self._process_events = [

                event

                for event in self._process_events

                if now - event["timestamp"] <= TIME_WINDOW
            ]

    # --------------------------------------------------
    # Read-only access
    # --------------------------------------------------

    def get_recent_processes(self):

        with self._lock:

            return copy.deepcopy(self._process_events)