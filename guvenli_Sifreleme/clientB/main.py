import logging
from clientB.ui.desktop_gui import launch_gui

# Uygulama genelinde konsol log formatini yapilandir
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [CLIENT-B] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)

if __name__ == "__main__":
    # Client B masaustu arayuzunu baslat
    launch_gui()