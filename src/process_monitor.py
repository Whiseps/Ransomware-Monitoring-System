import threading
import time

import psutil

from config import PROCESS_MONITOR_INTERVAL
from logger import logger


class ProcessMonitor:

    """
    Monitors newly started processes.

    It does NOT perform detection.
    It only forwards process events to the collector.
    """

    def __init__(self, collector):

        self.collector = collector

        self.running = False

        self.thread = None

        # Keeps track of processes we've already seen
        self.seen_pids = set()

    # --------------------------------------------------

    def start(self):

        if self.running:
            return

        # Build baseline of currently running processes
        self.seen_pids = {
            process.pid
            for process in psutil.process_iter(["pid"])
        }

        logger.info(
            f"Baseline created ({len(self.seen_pids)} running processes)."
        )

        self.running = True

        self.thread = threading.Thread(
            target=self.run,
            daemon=True
        )

        self.thread.start()

        logger.info("Process monitor started.")

    # --------------------------------------------------

    def stop(self):

        self.running = False

        if self.thread:
            self.thread.join()

        logger.info("Process monitor stopped.")

    # --------------------------------------------------

    def run(self):

        while self.running:

            self.scan_processes()

            time.sleep(PROCESS_MONITOR_INTERVAL)

    # --------------------------------------------------

    def scan_processes(self):
        """
        Detect newly started processes and send them
        to the ProcessEventCollector.
        """

        current_pids = set()

        for process in psutil.process_iter(
            ["pid", "ppid", "name", "cmdline", "exe"]
        ):

            try:

                pid = process.info["pid"]
                parent_pid = process.info["ppid"]


                current_pids.add(pid)

                # Already seen before
                if pid in self.seen_pids:
                    continue

                process_name = process.info["name"] or "Unknown"

                cmdline = process.info["cmdline"] or []
                exe_path = process.info["exe"] or "Unknown"

                event = {
                    "pid": pid,
                    "parent_pid": parent_pid,
                    "process_name": process_name,
                    "exe_path": exe_path,
                    "command_line": " ".join(cmdline),
                    "timestamp": time.time()
                }

                logger.info(
                    f"New process: {process_name} "
                    f"(PID {pid}) "
                    f"[{exe_path}]"
                )

                self.collector.process_event(event)

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess
            ):
                continue

        # Update known processes
        self.seen_pids = current_pids