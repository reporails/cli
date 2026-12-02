"""Notices off the wire: the header and the sign-in list decode to well-formed notices only."""

from __future__ import annotations

import base64
import json




def _header(payload: object, *, pad: bool = True) -> str:
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return encoded if pad else encoded.rstrip("=")


GOOD = {"id": "a", "level": "warn", "text": "Payment failed", "url": "https://example.test/pay"}
