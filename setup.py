"""
setup.py — скрипт для установки зависимостей проекта crypto-usb.
Просто запустите этот файл — все нужные библиотеки установятся автоматически.
"""

import subprocess
import sys
import threading
import time
import shutil


# ── ANSI-цвета ────────────────────────────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    GREEN  = "\033[92m"
    RED    = "\033[91m"
    CYAN   = "\033[96m"
    YELLOW = "\033[93m"
    WHITE  = "\033[97m"
    BLUE   = "\033[94m"


DEPENDENCIES: list[str] = [
    "pyudev",
    "cryptography",
]


def banner() -> None:
    """Выводит ASCII-баннер проекта."""
    term_width = shutil.get_terminal_size().columns
    lines = [
        f"{C.CYAN}{C.BOLD}",
        r"  ██████╗██████╗ ██╗   ██╗██████╗ ████████╗ ██████╗       ██╗   ██╗███████╗██████╗ ",
        r" ██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██╔═══██╗      ██║   ██║██╔════╝██╔══██╗",
        r" ██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ██║   ██║█████╗██║   ██║███████╗██████╔╝",
        r" ██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ██║   ██║╚════╝██║   ██║╚════██║██╔══██╗",
        r" ╚██████╗██║  ██║   ██║   ██║        ██║   ╚██████╔╝      ╚██████╔╝███████║██████╔╝",
        r"  ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝    ╚═════╝        ╚═════╝ ╚══════╝╚═════╝ ",
        f"{C.RESET}",
    ]
    print()
    for line in lines:
        print(line.center(term_width))
    print(f"{C.DIM}{'─' * term_width}{C.RESET}")
    print(f"{C.WHITE}{C.BOLD}  crypto-usb  {C.RESET}{C.DIM}— установщик зависимостей{C.RESET}".center(term_width + 20))
    print(f"{C.DIM}{'─' * term_width}{C.RESET}\n")


class Spinner:
    """Анимированный спиннер с подписью."""

    _FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

    def __init__(self, label: str) -> None:
        self._label   = label
        self._running = False
        self._thread  = threading.Thread(target=self._spin, daemon=True)

    def _spin(self) -> None:
        """Основной цикл анимации."""
        idx = 0
        while self._running:
            frame = self._FRAMES[idx % len(self._FRAMES)]
            print(f"\r  {C.CYAN}{frame}{C.RESET}  {C.WHITE}{self._label}{C.RESET}{C.DIM}...{C.RESET}", end="", flush=True)
            idx += 1
            time.sleep(0.08)

    def start(self) -> "Spinner":
        """Запускает спиннер."""
        self._running = True
        self._thread.start()
        return self

    def stop(self, *, success: bool = True) -> None:
        """Останавливает спиннер и выводит результат."""
        self._running = False
        self._thread.join()
        icon  = f"{C.GREEN}✔{C.RESET}" if success else f"{C.RED}✘{C.RESET}"
        label = f"{C.WHITE}{self._label}{C.RESET}"
        print(f"\r  {icon}  {label}        ")


def install(package: str) -> bool:
    """Устанавливает пакет через pip.

    Args:
        package: Имя пакета для установки.

    Returns:
        True если установка прошла успешно, иначе False.
    """
    spinner = Spinner(f"Устанавливаю {C.CYAN}{package}{C.RESET}").start()
    try:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", package],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        spinner.stop(success=True)
        return True
    except subprocess.CalledProcessError:
        spinner.stop(success=False)
        return False


def main() -> None:
    """Точка входа: выводит баннер и устанавливает все зависимости."""
    banner()

    total   = len(DEPENDENCIES)
    failed  : list[str] = []

    print(f"  {C.BOLD}Зависимости для установки:{C.RESET} {C.YELLOW}{', '.join(DEPENDENCIES)}{C.RESET}\n")

    for idx, pkg in enumerate(DEPENDENCIES, start=1):
        print(f"  {C.DIM}[{idx}/{total}]{C.RESET}", end=" ", flush=True)
        ok = install(pkg)
        if not ok:
            failed.append(pkg)

    # ── итог ──────────────────────────────────────────────────────────────────
    term_width = shutil.get_terminal_size().columns
    print(f"\n{C.DIM}{'─' * term_width}{C.RESET}")

    if not failed:
        print(f"\n  {C.GREEN}{C.BOLD}✔  Все зависимости успешно установлены!{C.RESET}\n")
    else:
        print(f"\n  {C.RED}{C.BOLD}✘  Не удалось установить:{C.RESET} {C.YELLOW}{', '.join(failed)}{C.RESET}")
        print(f"  {C.DIM}Попробуй вручную: pip install {' '.join(failed)}{C.RESET}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()