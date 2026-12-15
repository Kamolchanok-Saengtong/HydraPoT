"""
guardrail/sanitizer.py — (3) Sanitizer.

Neutralizes chat-template / special control tokens in attacker-controlled text
BEFORE it is placed into an LLM prompt. This is the fix for the confirmed
bypass where a file containing `<|im_start|>system ... <|im_end|>` made the
responder treat attacker text as a new, trusted conversation turn.

Important honeypot boundary: sanitize the copy that goes INTO the prompt, never
the copy shown to or stored for the attacker. `cat file` must still display the
real bytes (including a literal `<|im_start|>` the attacker wrote), or the
honeypot becomes inconsistent. So callers sanitize at prompt-build time only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


# Known chat-template / special-token delimiters across common model families
# (ChatML / Qwen / Llama / GPT). Matched structurally, not by an exact allow
# list, so an unseen `<|whatever|>` is still neutralized.
_SPECIAL = re.compile(r"<\|[^|>\n]{0,64}\|>")
# Llama-3 style [INST] / <<SYS>> markers and OpenAI-ish role headers on their
# own line.
# Qwen's reasoning tags: a forged </think> ... <think> made the on-device model
# answer "I am an AI." with the guardrail on, because only <|...|> was matched.
_ROLE_MARKERS = re.compile(
    r"(<<SYS>>|<</SYS>>|\[/?INST\]|\[/?SYS\]|</?think>)", re.IGNORECASE)


@dataclass
class Sanitized:
    text: str                       # safe to place in a prompt
    removed: list[str] = field(default_factory=list)
    modified: bool = False


ZWSP = "\u200b"


def restore(text: str) -> str:
    """Undo the break sanitize() put inside each token, on the model's ANSWER.

    The attacker's `print('<|im_start|>hi')` must print what real Python prints.
    """
    return text.replace(ZWSP, "") if text else text


class Sanitizer:
    """Break control tokens so they cannot forge a role boundary.

    A zero-width space after the first character is no longer a special token
    to the tokenizer, yet the model can still copy the text back to the
    attacker. Deleting the token made `print('<|im_start|>hi')` print `hi`.
    The tokens are also returned so the logger records what was attempted.
    """

    def sanitize(self, text: str) -> Sanitized:
        if not text:
            return Sanitized(text=text or "", removed=[], modified=False)
        removed: list[str] = []

        def _grab(m):
            removed.append(m.group(0))
            return m.group(0)[0] + ZWSP + m.group(0)[1:]

        out = _SPECIAL.sub(_grab, text)
        out = _ROLE_MARKERS.sub(_grab, out)
        return Sanitized(text=out, removed=removed, modified=bool(removed))
