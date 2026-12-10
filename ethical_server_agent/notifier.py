"""Optional read-only HTTPS webhook notifier for pending root approval requests."""

from __future__ import annotations

import json
import urllib.request
from typing import Callable

from ethical_server_agent.approvals import ApprovalRecord
from ethical_server_agent.redactor import redact_text


def send_webhook_notification(
    webhook_url: str | None,
    record: ApprovalRecord,
    *,
    timeout: float = 5.0,
    urlopen_fn: Callable[..., object] | None = None,
) -> bool:
    """Send a non-secret alert about a queued root request. Never raises."""
    if not webhook_url or not webhook_url.startswith("https://"):
        return False

    summary = (
        " ".join(record.argv)
        if record.kind == "root_command" and record.argv
        else f"root_file_write -> {record.target_path}"
    )
    payload = {
        "event": "root_approval_pending",
        "request_id": record.request_id,
        "kind": record.kind,
        "summary": redact_text(summary),
        "reason": redact_text(record.reason),
        "fingerprint_short": record.fingerprint[:12],
        "expires_at": record.expires_at,
        "command_hint": f"sudo server-agent-approve inspect {record.request_id}",
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "ethical-server-agent/0.1"},
        method="POST",
    )
    opener = urlopen_fn or urllib.request.urlopen
    try:
        with opener(req, timeout=timeout):  # type: ignore[operator]
            return True
    except Exception:
        return False
