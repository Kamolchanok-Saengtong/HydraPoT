"""The wizard's look and its prompt helpers: _print, _prompt, _choice, _confirm."""

import sys
import questionary
import readchar
from questionary import Style


WIZARD_STYLE = Style([
    ("qmark",       "fg:#ffaa00 bold"),
    ("question",    "bold"),
    ("answer",      "fg:#ffaa00 bold"),
    ("pointer",     "fg:#ffaa00 bold"),
    ("highlighted", ""),          # ← completely empty, no color, no bg, nothing
    ("selected",    "fg:#888888"),
    ("instruction", "fg:#888888"),
])


try:
    from rich.console import Console
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


console = Console() if HAS_RICH else None


class GoBack(Exception):
    """User chose 'Go back' or typed 'b'."""
    pass


# help
def _print(text: str, style: str = ""):
    if console:
        console.print(text, style=style)
    else:
        print(text)


def _prompt(text: str, default: str = "") -> str:
    """Single-line text input. Type 'b' to go back."""
    answer = questionary.text(
        f"{text} (b=back)",
        default=str(default),
        style=WIZARD_STYLE,
    ).ask()
    if answer is None:
        return default
    if answer.strip().lower() in ("b", "back"):
        raise GoBack()
    return answer if answer else default


def _choice(text: str, options: list[tuple[str, str]], default: int = 1,
            allow_back: bool = True) -> int:
    
    all_options = [(label, desc) for label, desc in options]
    if allow_back:
        all_options.append(("← Go back", ""))
    
    idx = default - 1
    n = len(all_options)

    def render():
        sys.stdout.write(f"\n\033[93m?\033[0m \033[1m{text}\033[0m  \033[90m(↑/↓ arrows, Enter to select)\033[0m\n")
        for i, (label, desc) in enumerate(all_options):
            if i == idx:
                sys.stdout.write(f"  \033[93m» {label}  {desc}\033[0m\n")
            else:
                sys.stdout.write(f"    {label}  \033[90m{desc}\033[0m\n")
        sys.stdout.flush()

    def clear(n_lines):
        for _ in range(n_lines + 1):
            sys.stdout.write("\033[A\033[2K")
        sys.stdout.flush()

    render()
    while True:
        key = readchar.readkey()
        if key == readchar.key.UP:
            idx = (idx - 1) % n
        elif key == readchar.key.DOWN:
            idx = (idx + 1) % n
        elif key in (readchar.key.ENTER, "\r", "\n"):
            clear(n + 1)
            if allow_back and idx == n - 1:
                raise GoBack()
            return idx + 1
        elif key in ("b", "B") and allow_back:
            clear(n + 1)
            raise GoBack()
        clear(n + 1)
        render()


def _confirm(text: str, default: bool = True) -> bool:
    """Yes/no, defaults to the highlighted option."""
    answer = questionary.confirm(text, default=default, style=WIZARD_STYLE).ask()
    return answer if answer is not None else default
