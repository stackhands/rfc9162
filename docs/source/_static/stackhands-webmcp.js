/* W3C WebMCP read-only tool registration for stackhands documentation sites. */
(function () {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return;
  }

  function resolveContext() {
    if (typeof navigator !== "undefined" && navigator && navigator.modelContext) {
      return navigator.modelContext;
    }
    if (document.modelContext) {
      return document.modelContext;
    }
    if (window.toolManager) {
      return window.toolManager;
    }
    return null;
  }

  function cleanText(raw) {
    return String(raw || "").replace(/\s+/g, " ").trim();
  }

  function metaContent(name) {
    var el = document.querySelector('meta[name="' + name + '"]');
    return el ? cleanText(el.getAttribute("content")) : "";
  }

  function linkHref(rel) {
    var el = document.querySelector('link[rel="' + rel + '"]');
    return el ? el.href || el.getAttribute("href") || "" : "";
  }

  function documentationOverview() {
    var base = location.origin + location.pathname.replace(/[^/]*$/, "");
    var h1 = document.querySelector("main h1, article h1, h1");
    return {
      title: cleanText(document.title),
      heading: h1 ? cleanText(h1.textContent) : "",
      description: metaContent("description"),
      url: location.href,
      canonical: linkHref("canonical") || location.href,
      llms_txt: linkHref("alternate") || new URL("llms.txt", base).href,
      agent_skills:
        linkHref("service-doc") ||
        new URL(".well-known/agent-skills/index.json", base).href,
    };
  }

  function documentationPages(limit) {
    var maxItems =
      typeof limit === "number" && limit > 0 ? Math.min(limit, 200) : 50;
    var seen = Object.create(null);
    var pages = [];
    var anchors = document.querySelectorAll(
      "nav a[href], aside a[href], .toctree-wrapper a[href], .globaltoc a[href]"
    );
    for (var i = 0; i < anchors.length && pages.length < maxItems; i++) {
      var a = anchors[i];
      var href = a.getAttribute("href") || "";
      if (!href || href.charAt(0) === "#" || /^(?:mailto:|javascript:)/i.test(href)) {
        continue;
      }
      var resolved;
      try {
        resolved = new URL(href, location.href);
      } catch (_err) {
        continue;
      }
      if (resolved.origin !== location.origin) {
        continue;
      }
      var key = resolved.origin + resolved.pathname;
      if (seen[key]) {
        continue;
      }
      seen[key] = true;
      var label = cleanText(a.textContent);
      if (!label) {
        continue;
      }
      pages.push({ title: label, url: resolved.href });
    }
    return { total: pages.length, pages: pages };
  }

  function currentPageSections() {
    var headings = document.querySelectorAll(
      "main h1, main h2, main h3, article h1, article h2, article h3"
    );
    var sections = [];
    for (var i = 0; i < headings.length; i++) {
      var h = headings[i];
      var id = h.id || (h.parentElement && h.parentElement.id) || "";
      var clone = h.cloneNode(true);
      var anchors = clone.querySelectorAll("a.headerlink, .heading-anchor");
      for (var j = 0; j < anchors.length; j++) {
        if (anchors[j].parentNode) {
          anchors[j].parentNode.removeChild(anchors[j]);
        }
      }
      var text = cleanText(clone.textContent);
      if (!text) {
        continue;
      }
      sections.push({
        level: Number(h.tagName.slice(1)) || 2,
        title: text,
        id: id,
        url: id ? location.href.split("#")[0] + "#" + id : location.href,
      });
    }
    return { url: location.href, sections: sections };
  }

  var TOOLS = [
    {
      name: "get_documentation_overview",
      description:
        "Return metadata, canonical URL, llms.txt URL, and Agent Skills manifest URL for this stackhands documentation site.",
      annotations: { readOnlyHint: true },
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: function () {
        return documentationOverview();
      },
    },
    {
      name: "list_documentation_pages",
      description:
        "List same-origin documentation navigation pages discovered on the current stackhands documentation page.",
      annotations: { readOnlyHint: true },
      inputSchema: {
        type: "object",
        properties: {
          limit: {
            type: "integer",
            minimum: 1,
            maximum: 200,
            description: "Maximum number of pages to return (default 50).",
          },
        },
        additionalProperties: false,
      },
      execute: function (args) {
        var limit = args && typeof args.limit === "number" ? args.limit : 50;
        return documentationPages(limit);
      },
    },
    {
      name: "get_current_page_sections",
      description:
        "Return the heading outline and fragment anchors of the currently loaded documentation page.",
      annotations: { readOnlyHint: true },
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: function () {
        return currentPageSections();
      },
    },
  ];

  function registerTools() {
    var ctx = resolveContext();
    if (!ctx) {
      return;
    }
    var controller =
      typeof AbortController === "function" ? new AbortController() : null;
    var opts = controller ? { signal: controller.signal } : undefined;
    var unregister = [];

    if (typeof ctx.registerTool === "function") {
      for (var i = 0; i < TOOLS.length; i++) {
        try {
          var handle = opts ? ctx.registerTool(TOOLS[i], opts) : ctx.registerTool(TOOLS[i]);
          if (typeof handle === "function") {
            unregister.push(handle);
          } else if (handle && typeof handle.unregister === "function") {
            unregister.push(handle.unregister.bind(handle));
          }
        } catch (_err) {
          /* ignore host-specific registration limits */
        }
      }
    } else if (typeof ctx.provideContext === "function") {
      try {
        ctx.provideContext({ tools: TOOLS });
      } catch (_err) {
        /* ignore */
      }
    }

    var teardown = function () {
      if (controller) {
        try {
          controller.abort();
        } catch (_err) {
          /* ignore */
        }
      }
      for (var k = 0; k < unregister.length; k++) {
        try {
          unregister[k]();
        } catch (_err) {
          /* ignore */
        }
      }
      if (typeof ctx.unregisterTool === "function") {
        for (var m = 0; m < TOOLS.length; m++) {
          try {
            ctx.unregisterTool(TOOLS[m].name);
          } catch (_err) {
            /* ignore */
          }
        }
      }
    };

    window.addEventListener("pagehide", teardown, { once: true });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", registerTools, { once: true });
  } else {
    registerTools();
  }
})();
