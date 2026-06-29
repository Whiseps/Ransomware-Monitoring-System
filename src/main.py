from config import MONITORED_FOLDER

from event_collector import EventCollector
from detector import DetectionEngine
from file_monitor import FileMonitor
from process_event_collector import ProcessEventCollector
from process_monitor import ProcessMonitor

def main():

    file_collector = EventCollector()

    process_collector = ProcessEventCollector()


    detector = DetectionEngine(
        file_collector,
        process_collector
    )

    file_monitor = FileMonitor(
        str(MONITORED_FOLDER),
        file_collector
    )

    process_monitor = ProcessMonitor(
        process_collector
    )


    detector.start()
    process_monitor.start()

    try:
        file_monitor.start()

    finally:
        process_monitor.stop()
        detector.stop()


if __name__ == "__main__":
    main()