"""Link/citation/code-span charge words must not promote a neutral atom to AMBIGUOUS."""


from reporails_cli.core.platform.dto.ruleset import Atom


def _neutral(text: str) -> Atom:
    return Atom(
        line=1,
        text=text,
        kind="excitation",
        charge="NEUTRAL",
        charge_value=0,
        modality="none",
        specificity="abstract",
        rule="p3_neutral",
    )
