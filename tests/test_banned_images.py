from pathlib import Path

import imagehash
from PIL import Image

from cogs._detection import Detector

BANNED_DIR = Path("banned_images")
SUPPORTED = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}


class GuildConfigStub:
    def get(self, key, default=None):
        return default


def _images() -> list[Path]:
    return sorted(p for p in BANNED_DIR.iterdir() if p.suffix.lower() in SUPPORTED)


def test_every_banned_image_is_readable() -> None:
    images = _images()
    assert images

    for path in images:
        with Image.open(path) as image:
            assert imagehash.phash(image) is not None


async def test_every_banned_image_matches_itself() -> None:
    detector = Detector.__new__(Detector)
    detector._banned_hashes_cache = {}
    gc = GuildConfigStub()

    for path in _images():
        match = await detector.check_banned_image(path.read_bytes(), gc)

        assert match is not None, path.name
        assert match["distance"] <= 20, path.name
