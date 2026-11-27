"""Character sets for terminal output.

Provides Unicode and ASCII character sets for box drawing and icons.
"""

from __future__ import annotations

# Character sets for box drawing
UNICODE_CHARS = {
    "tl": "╔",
    "tr": "╗",
    "bl": "╚",
    "br": "╝",
    "h": "═",
    "v": "║",
    "filled": "▓",
    "empty": "░",
    "check": "✓",
    "crit": "▲",
    "high": "!",
    "med": "○",
    "low": "·",
    "pending": "?",
    "up": "↑",
    "down": "↓",
    "sep": "─",
    "arrow": "→",
}

ASCII_CHARS = {
    "tl": "+",
    "tr": "+",
    "bl": "+",
    "br": "+",
    "h": "-",
    "v": "|",
    "filled": "#",
    "empty": ".",
    "check": "*",
    "crit": "!",
    "high": "!",
    "med": "o",
    "low": "-",
    "pending": "?",
    "up": "^",
    "down": "v",
    "sep": "-",
    "arrow": "->",
}


def get_chars(ascii_mode: bool) -> dict[str, str]:
    """Get character set based on mode.

    Args:
        ascii_mode: True selects the ASCII set.

    Returns:
        Character set dictionary
    """
    return ASCII_CHARS if ascii_mode else UNICODE_CHARS
