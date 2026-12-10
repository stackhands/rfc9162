"""Meta descriptions and theme-aware figures for the stackhands documentation.

Two jobs, both on the doctree:

* A page without a ``.. meta:: :description:`` gets one from its first
  paragraph of running text, so every page carries a description for search
  results and link previews. The Shibuya theme writes it into the
  ``description`` and ``og:description`` tags.
* A drawing that has a ``<name>-dark.svg`` beside ``<name>.svg`` is emitted as
  two images, classed ``fig-light`` and ``fig-dark``; stackhands.css shows the
  one that matches the theme. A drawing with no dark rendering is classed
  ``sh-figure``, and stackhands.css gives it a light backing in the dark theme.
"""

import os
import re

from docutils import nodes

FALLBACK_LIMIT = 240
MINIMUM = 40

# Text in these is not running prose: it is a note, a table, a card or a caption.
SKIPPED = (
    nodes.Admonition,
    nodes.table,
    nodes.footnote,
    nodes.citation,
    nodes.figure,
    nodes.caption,
    nodes.legend,
    nodes.topic,
    nodes.literal_block,
    nodes.sidebar,
)


def _skipped(node):
    parent = node.parent
    while parent is not None:
        if isinstance(parent, SKIPPED):
            return True
        if any(name.startswith("sd-") for name in parent.get("classes", [])):
            return True
        parent = parent.parent
    return False


def _clip(text):
    """The first sentence when it is a sentence's length, else a cut at a word."""
    text = " ".join(text.split())
    if ". " in text:
        first = text.split(". ", 1)[0].strip() + "."
        if MINIMUM <= len(first) <= FALLBACK_LIMIT:
            return first
    if len(text) <= FALLBACK_LIMIT:
        return text
    cut = text[:FALLBACK_LIMIT]
    if cut.count("(") > cut.count(")"):
        paren = cut.rfind("(")
        if paren > MINIMUM:
            cut = cut[:paren]
    return cut.rsplit(" ", 1)[0].rstrip(".,;:(") + "."


def describe(doctree):
    """The description of a page: its first paragraph of prose, or None."""
    if doctree is None:
        return None
    for paragraph in doctree.findall(nodes.paragraph):
        if _skipped(paragraph):
            continue
        text = " ".join(paragraph.astext().split()).replace("`", "")
        # A paragraph that ends in a colon introduces a list or a block.
        if "." in text and len(text) >= MINIMUM and not text.endswith(":"):
            return _clip(text)
    return None


def _add_description(app, pagename, templatename, context, doctree):
    meta = context.get("meta") or {}
    context["meta"] = meta
    if meta.get("description"):
        return
    found = describe(doctree)
    if found:
        meta["description"] = found


def _dark_twin(app, docname, uri):
    """The source-relative path of uri's dark rendering, when one exists."""
    if not uri.endswith(".svg") or uri.endswith("-dark.svg") or "://" in uri:
        return None
    twin = re.sub(r"\.svg$", "-dark.svg", uri)
    _, absolute = app.env.relfn2path(twin, docname)
    return twin if os.path.isfile(absolute) else None


def _pair_figures(app, doctree):
    docname = app.env.docname
    for image in list(doctree.findall(nodes.image)):
        uri = image.get("uri", "")
        classes = image.get("classes", [])
        if not uri.endswith(".svg") or "fig-dark" in classes:
            continue
        twin = _dark_twin(app, docname, uri)
        if twin is None:
            image["classes"] = [*classes, "sh-figure"]
            continue
        dark = image.deepcopy()
        dark["uri"] = twin
        dark["classes"] = [*classes, "fig-dark"]
        image["classes"] = [*classes, "fig-light"]
        parent = image.parent
        parent.insert(parent.index(image) + 1, dark)


def setup(app):
    app.connect("html-page-context", _add_description)
    # Before the image collector (priority 500) reads the uris.
    app.connect("doctree-read", _pair_figures, priority=100)
    return {"parallel_read_safe": True, "parallel_write_safe": True}
