"""Print the config-driven server launch plan (one line per process)."""
from __future__ import annotations

from .config import launch_plan


def main() -> None:
    for item in launch_plan():
        print("|".join(str(item.get(key, "")) for key in
                       ("name", "connector", "transport", "port", "command")))


if __name__ == "__main__":
    main()
