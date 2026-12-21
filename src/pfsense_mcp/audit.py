"""Audit trail for mutating pfSense operations (JSON lines to stderr and an optional file).

stdout is reserved for the MCP stdio transport, so nothing here ever writes to it.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import UTC, datetime
from typing import Any

AUDIT_LOGGER_NAME = "pfsense_mcp.audit"


def configure_audit_logger(audit_log_path: str = "") -> logging.Logger:
    """Configure the audit logger with a stderr handler and, if given, a file handler."""
    logger = logging.getLogger(AUDIT_LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(stderr_handler)

    if audit_log_path:
        path = os.path.expanduser(audit_log_path)
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        file_handler = logging.FileHandler(path, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(file_handler)
    return logger


def audit_event(action: str, status: str, payload: dict[str, Any], **extra: Any) -> None:
    """Record one mutating operation attempt (dry run, executed, rejected or failed)."""
    record = {
        "ts": datetime.now(UTC).isoformat(),
        "event": "pfsense_mutation",
        "action": action,
        "status": status,
        "payload": payload,
        **extra,
    }
    logging.getLogger(AUDIT_LOGGER_NAME).info(json.dumps(record, default=str, sort_keys=True))
