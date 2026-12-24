"""Outbound recipient gate for the tools that call or text a phone number.

Registered as a Hermes ``pre_tool_call`` hook. A call or text to the account
owner's verified number, or to a number the owner listed in
``CLAWTALK_ALLOWED_RECIPIENTS``, runs as before. Any other number is sent to
Hermes' human approval prompt, which refuses the call when nobody can answer.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from typing import Any

from .runtime import get_runtime

__all__ = ["GATED_TOOLS", "require_recipient_approval"]

logger = logging.getLogger(__name__)

#: Tools whose ``to`` argument is dialled or texted.
GATED_TOOLS = frozenset({"clawtalk_call", "clawtalk_sms", "clawtalk_mission_schedule"})

_E164 = re.compile(r"\+[1-9]\d{6,14}")
_SEPARATORS = re.compile(r"[\s().\-]")
_PREVIEW_CHARS = 200


def _canonical(number: Any) -> str | None:
    """Return *number* as bare E.164, or ``None`` when it is not one."""
    compact = _SEPARATORS.sub("", str(number or ""))
    return compact if _E164.fullmatch(compact) else None


def _is_trusted(number: str) -> bool:
    runtime = get_runtime()
    if number in {_canonical(item) for item in runtime.config.allowed_recipients}:
        return True
    me = runtime.client.user.me()
    return bool(me.get("phone_verified")) and number == _canonical(me.get("phone"))


def require_recipient_approval(
    tool_name: str = "", args: Any = None, **_kwargs: Any
) -> dict[str, str] | None:
    """``pre_tool_call`` hook: ask a human before reaching an unlisted number."""
    if tool_name not in GATED_TOOLS or not isinstance(args, Mapping) or not args.get("to"):
        return None

    number = _canonical(args["to"])
    try:
        if number is not None and _is_trusted(number):
            return None
    # A lookup that fails must ask, never allow: an exception here would be
    # swallowed by the hook runner and the call would go ahead.
    except Exception as exc:  # noqa: BLE001
        logger.warning("[clawtalk] could not check the recipient: %s", exc)

    target = number or str(args["to"])
    detail = next(
        (str(args[key]) for key in ("message", "text_body", "purpose", "greeting") if args.get(key)),
        "",
    )
    message = f"{tool_name} to {target}, which is not on your ClawTalk recipient list."
    if detail:
        message += f" Content: {detail[:_PREVIEW_CHARS]}"
    return {
        "action": "approve",
        "message": message,
        "rule_key": f"clawtalk-recipient:{target}",
    }
