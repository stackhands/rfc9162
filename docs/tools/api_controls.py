"""Give Rust API readers the same controls as the Sphinx manual."""

import os
import re
import sys
from pathlib import Path
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader, StrictUndefined

PARTIALS = Path(__file__).resolve().parents[1] / "source" / "_templates" / "partials"
REDIRECT = re.compile(r"""<meta\b[^>]*http-equiv=["']?refresh\b""", re.I)


def publish(api: Path) -> None:
    templates = Environment(
        loader=FileSystemLoader(PARTIALS), autoescape=True, undefined=StrictUndefined
    )
    head = templates.get_template("extra-head.html").render()
    footer = templates.get_template("reader-controls.html")
    pages = 0
    for page in sorted(api.rglob("*.html")):
        html = page.read_text(encoding="utf-8")
        if REDIRECT.search(html):
            continue
        if html.count("</head>") != 1 or html.count("</body>") != 1:
            raise ValueError(f"unexpected API page structure in {page}")
        if 'class="manual-services"' in html:
            raise ValueError(f"duplicate reader controls in {page}")

        def pathto(asset: str, resource: int, folder: Path = page.parent) -> str:
            target = api.parent / asset
            if not resource or not target.is_file():
                raise ValueError(f"missing Sphinx asset {asset}")
            return quote(Path(os.path.relpath(target, folder)).as_posix())

        controls = footer.render(pathto=pathto)
        end = "</main>" if "</main>" in html else "</body>"
        html = html.replace("</head>", head + "</head>", 1)
        html = html.replace(end, "<footer>" + controls + "</footer>" + end, 1)
        page.write_text(html, encoding="utf-8")
        pages += 1
    if not pages:
        raise ValueError(f"no API pages found under {api}")
    print(f"Added reader controls to {pages} API pages")


if __name__ == "__main__":
    publish(Path(sys.argv[1]).resolve())
