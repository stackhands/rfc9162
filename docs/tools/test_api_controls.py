"""Exercise the manual templates on a nested Rust API page."""

import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from api_controls import publish

SERVICES = ("antics", "meerkat", "ookcite", "snapper")
STATIC = Path(__file__).resolve().parents[1] / "source" / "_static"


class ApiControls(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.api = root / "api"
        self.page = self.api / "example" / "module" / "index.html"
        self.page.parent.mkdir(parents=True)
        self.original = "<html><head></head><body><main>API</main></body></html>"
        self.page.write_text(self.original, encoding="utf-8")
        self.badges = root / "_static" / "badges"
        self.badges.mkdir(parents=True)

    def copy_badges(self):
        for name in SERVICES:
            shutil.copyfile(
                STATIC / "badges" / f"{name}-badge.svg",
                self.badges / f"{name}-badge.svg",
            )

    def test_nested_assets_and_redirects(self):
        self.copy_badges()
        index = self.api / "index.html"
        redirect = '<meta http-equiv="refresh" content="0;url=example/module/">'
        index.write_text(redirect, encoding="utf-8")
        publish(self.api)
        self.assertEqual(index.read_text(encoding="utf-8"), redirect)
        html = self.page.read_text(encoding="utf-8")
        for name in SERVICES:
            self.assertEqual(html.count(f'src="../../../_static/badges/{name}-badge.svg"'), 1)
        for text in ("antics.js", "sembr.js", 'class="sembr-toggle"', 'data-errors="true"'):
            self.assertEqual(html.count(text), 1)
        self.assertIn("/reports/rfc9162#adoption", html)
        url = "https://stackhands.github.io/rfc9162/api/example/module/index.html"
        self.assertIn(f'<link rel="canonical" href="{url}">', html)
        self.assertIn(f'<meta property="og:url" content="{url}">', html)
        self.assertEqual(html.count('name="description"'), 1)
        self.assertIn("/reports/rfc9162#citation", html)
        self.assertLess(html.index("manual-services"), html.index("</main>"))
        with self.assertRaisesRegex(ValueError, "duplicate reader controls"):
            publish(self.api)
        self.assertEqual(self.page.read_text(encoding="utf-8"), html)

    def test_native_description_and_title(self):
        self.copy_badges()
        tags = '<title>A &amp; B</title><meta name="description" content="Read &amp; write">'
        self.page.write_text(self.original.replace("</head>", tags + "</head>"), encoding="utf-8")
        publish(self.api)
        html = self.page.read_text(encoding="utf-8")
        self.assertEqual(html.count('name="description"'), 1)
        self.assertIn('property="og:description" content="Read &amp; write"', html)
        self.assertIn('property="og:title" content="A &amp; B"', html)

    def test_missing_badge_fails_without_writing_the_page(self):
        with self.assertRaisesRegex(ValueError, "missing Sphinx asset"):
            publish(self.api)
        self.assertEqual(self.page.read_text(encoding="utf-8"), self.original)


if __name__ == "__main__":
    unittest.main()
