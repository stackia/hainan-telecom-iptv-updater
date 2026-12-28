import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.download_logos import MIRROR, ROOT, logo_names, restore_missing


class Logos(unittest.TestCase):
    def test_public_assets(self):
        source = (ROOT / "海南电信 IPTV.m3u8").read_text(encoding="utf-8")
        names = logo_names(source)
        self.assertEqual(names, {p.name for p in (ROOT / "logo").glob("*.png")})
        for name in names:
            with self.subTest(name=name):
                data = (ROOT / "logo" / name).read_bytes()
                self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
                width, height, depth, color_type = struct.unpack(">IIBB", data[16:26])
                self.assertEqual((width, height, depth), (400, 200, 8))
                # PNG optimizers can store monochrome RGBA logos as gray + alpha.
                self.assertIn(color_type, (4, 6))

    def test_exact_names(self):
        line = f'#EXTINF:-1 tvg-logo="{MIRROR}A%20%2B.png",A +'
        self.assertEqual(logo_names(line + "\n" + line), {"A +.png"})
        for invalid in (line.replace("%2B", "+"), line.replace("A +", "../A")):
            with self.assertRaises(ValueError):
                logo_names(invalid)

    def test_restore_preserves_edits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "logo").mkdir()
            names = {"A.png", "台 +.png"}
            for name in names:
                (root / "logo" / name).write_bytes(b"reviewed")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "logo"], cwd=root, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "--no-gpg-sign",
                    "-qm",
                    "test",
                ],
                cwd=root,
                check=True,
            )
            (root / "logo/A.png").write_bytes(b"edited")
            (root / "logo/台 +.png").unlink()
            restore_missing(root, names)
            self.assertEqual((root / "logo/A.png").read_bytes(), b"edited")
            self.assertEqual((root / "logo/台 +.png").read_bytes(), b"reviewed")
