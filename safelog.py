"""Logging helper that cannot leak submitted code.

A normal traceback ends with the exception *message*, and messages from parsers and libraries
sometimes quote the text they were given. So errors are logged as: the exception type plus the
places in OUR code where it passed (file, line, function), and never the message or source text."""

import os
import traceback


def where(exc, limit=6):
    """e.g. 'RuntimeError at app.py:212 analyze > pipeline.py:20 run_analysis' (no message, no code)."""
    frames = traceback.extract_tb(exc.__traceback__)[-limit:]
    trail = " > ".join("%s:%d %s" % (os.path.basename(f.filename), f.lineno, f.name) for f in frames)
    return "%s at %s" % (type(exc).__name__, trail or "unknown")
