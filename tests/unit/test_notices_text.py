"""Notice text is the server's, so it prints literally: never as markup."""

from __future__ import annotations

import io
import re

import pytest
from rich.console import Console

from reporails_cli.core.platform.dto.diagnostics import Notice
from reporails_cli.formatters.text.notices import _notice_lines, print_notices

pytestmark = pytest.mark.module("src/reporails_cli/formatters/text/notices.py")


def _printed(notices: list[Notice]) -> str:
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=200, emoji=False, highlight=False)
    print_notices(console, notices, ascii_mode=False)
    return buf.getvalue()


def _colour(notices: list[Notice], width: int = 100, *, ascii_mode: bool = False) -> list[str]:
    console = Console(force_terminal=True, color_system="standard", width=width, file=io.StringIO(), highlight=False)
    with console.capture() as cap:
        print_notices(console, notices, ascii_mode=ascii_mode)
    return cap.get().splitlines()


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_BG = re.compile(r"\x1b\[(?:\d+;)*103(?:;\d+)*m")  # bright_yellow background in the standard palette


@pytest.mark.subsys_diagnostic
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_a_long_warning_is_a_block_of_equal_width_lines_on_yellow() -> None:
    lines = _colour([Notice("a", "warn", "Your payment failed and the plan ends soon. " * 5)])
    assert len(lines) > 1
    assert all(_BG.search(line) for line in lines)
    assert len({len(_ANSI.sub("", line)) for line in lines}) == 1
    assert all(_ANSI.sub("", line).startswith("   ") for line in lines)


@pytest.mark.subsys_diagnostic
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_https_url_renders_as_a_link_and_brackets_cannot_close_the_tag() -> None:
    lines = _notice_lines(Notice("a", "info", "msg", "https://example.test/a[1]"), "→")
    assert lines[1].startswith("→ [link=https://example.test/a%5B1%5D]")
    assert "https://example.test/a[1]" not in lines[1].split("]", 1)[0]


PROMO = Notice("p", "info", "Fixture promo.", "https://reporails.com/x", kind="promo")


def _unlinked(out: str) -> str:
    return re.sub(r"\x1b\]8;[^\x1b]*\x1b\\", "", out)


def _render(notices: list[Notice], *, ascii_mode: bool = False, **console_args: object) -> str:
    buf = io.StringIO()
    args = {"force_terminal": True, "width": 80, "emoji": False, "highlight": False}
    console = Console(file=buf, **{**args, **console_args})  # type: ignore[arg-type]
    print_notices(console, notices, ascii_mode=ascii_mode)
    return buf.getvalue()


@pytest.mark.subsys_diagnostic
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.parametrize(
    "console_args", [{"no_color": True}, {"force_terminal": False}], ids=["no_color", "not_a_terminal"]
)
def test_promo_without_colour_prints_like_an_info_notice(console_args: dict) -> None:
    out = _unlinked(_render([PROMO], ascii_mode=False, **console_args))
    assert out == "  Fixture promo.\n  → https://reporails.com/x\n"
