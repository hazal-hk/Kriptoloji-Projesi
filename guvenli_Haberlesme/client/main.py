import sys
import logging
from client.ui.cli import run_cli
from client.ui.web import run_web

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [İSTEMCİ] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)


def main() -> None:
    if "--cli" in sys.argv:
        run_cli()
        return
    if "--web" in sys.argv:
        run_web()
        return

    print("=== GÜVENLİ HABERLEŞME İSTEMCİSİ BAŞLATICI ===")
    print("  1 - Web Arayüzü (Tarayicida aciliyor)")
    print("  2 - Terminal Arayüzü")
    choice = input("Arayüz seçiminiz [1]: ").strip() or "1"

    if choice == "2":
        run_cli()
    else:
        run_web()


if __name__ == "__main__":
    main()