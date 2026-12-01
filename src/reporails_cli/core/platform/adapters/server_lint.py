"""The server lint and the notice filter, answered by the reporails server client."""

from __future__ import annotations

from collections.abc import Sequence

from reporails_cli.core.platform.adapters.api_client import AilsClient
from reporails_cli.core.platform.adapters.notices_seen import visible_notices
from reporails_cli.core.platform.dto.diagnostics import LintResponse, Notice
from reporails_cli.core.platform.dto.models import LocalEntry
from reporails_cli.core.platform.dto.ruleset import RulesetMap
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.dto.sign_in import Credential


class ServerLint:
    """Lints through the server and hides the notices the user opted out of."""

    def __init__(self, tier: str, credential: Credential | None) -> None:
        self._tier = tier
        self._credential = credential

    def lint(
        self,
        ruleset_map: RulesetMap,
        local: Sequence[LocalEntry],
        structural_required: int,
        *,
        anchors: PathAnchors,
    ) -> LintResponse:
        """The server's reply to `ruleset_map` and the reported `local` findings; wire paths are keyed against
        `anchors`: relative to its root, or `~/` for a file under its home folder."""
        return AilsClient(self._tier, self._credential).lint(ruleset_map, local, structural_required, anchors=anchors)

    def visible_notices(self, notices: tuple[Notice, ...]) -> tuple[Notice, ...]:
        """`notices` without the ones a user opted out of seeing."""
        return visible_notices(notices)
