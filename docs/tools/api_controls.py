"""Give Rust API readers the same controls as the Sphinx manual."""

import os
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader, StrictUndefined

PARTIALS = Path(__file__).resolve().parents[1] / "source" / "_templates" / "partials"
REDIRECT = re.compile(r"""<meta\b[^>]*http-equiv=["']?refresh\b""", re.I)


class ApiHead(HTMLParser):
    """Keep the title and description supplied by the API generator."""

    def __init__(self):
        super().__init__()
        self.in_title = False
        self.title = ""
        self.description = ""

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.in_title = True
        if tag == "meta":
            fields = dict(attrs)
            if fields.get("name") == "description":
                self.description = fields.get("content", "")

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title += data


def publish(api: Path) -> None:
    templates = Environment(
        loader=FileSystemLoader(PARTIALS), autoescape=True, undefined=StrictUndefined
    )
    header = templates.get_template("extra-head.html")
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

        html = html.replace('<html>', '<html lang="en">', 1)
        page_head = ApiHead()
        page_head.feed(html.partition("</head>")[0])
        page_head.close()
        head = header.render(
            api_path=quote(page.relative_to(api.parent).as_posix()),
            api_title=page_head.title.strip(),
            api_description=page_head.description,
        )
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
