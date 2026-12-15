import os
import time
from typing import Callable

from test.support import MS_WINDOWS
from .utils import print_warning

if MS_WINDOWS:
    from .win_utils import WindowsLoadTracker


class Logger:
    def __init__(self) -> None:
        self.start_time = time.perf_counter()
        self.win_load_tracker: WindowsLoadTracker | None = None
        self.get_mem_usage: Callable[[], int | None] | None = None

    def log(self, line: str = '') -> None:
        empty = not line

        # Add the memory usage: "mem: 1 GiB "
        if self.get_mem_usage is not None:
            mem = self.get_mem_usage()
            if mem:
                qty = mem / (1024*1024)
                unit = 'MiB'
                if qty >= 1024:
                    qty = qty / 1024
                    unit = 'GiB'
                line = f"mem: {qty:6.1f} {unit} {line}"

        # Add the system load prefix: "load avg: 1.80 "
        load_avg = self.get_load_avg()
        if load_avg is not None:
            line = f"load avg: {load_avg:.2f} {line}"

        # Add the timestamp prefix:  "0:01:05 "
        log_time = time.perf_counter() - self.start_time

        mins, secs = divmod(int(log_time), 60)
        hours, mins = divmod(mins, 60)
        formatted_log_time = "%d:%02d:%02d" % (hours, mins, secs)

        line = f"{formatted_log_time} {line}"
        if empty:
            line = line[:-1]

        print(line, flush=True)

    def get_load_avg(self) -> float | None:
        if hasattr(os, 'getloadavg'):
            try:
                return os.getloadavg()[0]
            except OSError:
                pass
        if self.win_load_tracker is not None:
            return self.win_load_tracker.getloadavg()
        return None

    def start_load_tracker(self) -> None:
        if not MS_WINDOWS:
            return

        try:
            self.win_load_tracker = WindowsLoadTracker()
        except PermissionError as error:
            # Standard accounts may not have access to the performance
            # counters.
            print_warning(f'Failed to create WindowsLoadTracker: {error}')

    def stop_load_tracker(self) -> None:
        if self.win_load_tracker is None:
            return
        self.win_load_tracker.close()
        self.win_load_tracker = None
