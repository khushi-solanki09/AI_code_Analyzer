"""Worker process for background analysis jobs:  REDIS_URL=redis://... python worker.py

Run as many as you like; each takes jobs off the same Redis list. Stops cleanly on SIGINT/SIGTERM."""

import logging
import os
import signal
import sys

import jobs

running = True


def _stop(_signum, _frame):
    global running
    running = False


def main():
    url = os.environ.get("REDIS_URL")
    if not url:
        sys.exit("REDIS_URL is not set. Jobs only need a worker when Redis is used.")
    logging.basicConfig(level=logging.INFO, format='{"time":"%(asctime)s","level":"%(levelname)s","msg":"%(message)s"}')
    queue = jobs.make_jobs(url)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    logging.info("worker started")
    while running:
        queue.work_once(timeout=2)
    logging.info("worker stopped")


if __name__ == "__main__":
    main()
