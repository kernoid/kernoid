// SPDX-License-Identifier: AGPL-3.0-or-later
// The map of kernoid's crates and KPRs (docs/map.md, docs/map/poster.html). Its data is docs/_data/crate_map.json,
// written by scripts/crate-map.py; Jekyll puts it into the page as #crate-map-data. No libraries: an SVG laid out here.
(function () {
  "use strict";

  const data = JSON.parse(document.getElementById("crate-map-data").textContent);
  const root = document.getElementById("crate-map");
  const poster = root.dataset.poster === "true";
  const repo = "https://github.com/kernoid/kernoid/blob/main/";
  const svgNS = "http://www.w3.org/2000/svg";

  // Geometry
  const BOX_W = 196;
  const GAP_X = 22;
  const GAP_Y = 12;
  const PAD = 18;
  const HEAD_H = 54;
  const LAYER_LABEL_W = 92;
  const LAYER_GAP = 26;
  const LINE = 14;
  const CHAR = 6.15; // width of a character at 11px in IBM Plex Sans, roughly
  const CHIP_H = 17;
  const TAG_CHAR = 5.4; // at 9.5px in IBM Plex Mono
  const TAG_H = 14;

  const byName = new Map(data.crates.map((c) => [c.name, c]));
  const dependents = new Map(data.crates.map((c) => [c.name, []]));
  for (const c of data.crates) {
    for (const d of c.depends.concat(c.optional)) {
      if (dependents.has(d)) dependents.get(d).push(c.name);
    }
  }
  const kprByNumber = new Map(data.kprs.map((k) => [k.number, k]));
  // Outside crates: who uses each.
  const outsideUsers = new Map();
  for (const c of data.crates) {
    for (const x of c.external) {
      if (!outsideUsers.has(x.name)) outsideUsers.set(x.name, []);
      outsideUsers.get(x.name).push(c.name);
    }
  }

  // Text with `code` and **strong** spans, as the KPRs and the comments in Cargo.toml write them.
  function prose(tag, text, attrs) {
    const node = html(tag, attrs);
    text.split("`").forEach((part, i) => {
      if (i % 2) {
        node.appendChild(html("code", { text: part }));
        return;
      }
      part.split("**").forEach((piece, j) => node.appendChild(j % 2 ? html("strong", { text: piece }) : document.createTextNode(piece)));
    });
    return node;
  }

  function el(name, attrs, parent) {
    const node = document.createElementNS(svgNS, name);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
    if (parent) parent.appendChild(node);
    return node;
  }

  function html(tag, attrs, children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "text") node.textContent = v;
      else node.setAttribute(k, v);
    }
    for (const child of children || []) node.appendChild(child);
    return node;
  }

  function wrap(text, width, maxLines) {
    const perLine = Math.floor(width / CHAR);
    const words = text.split(/\s+/);
    const lines = [];
    let line = "";
    for (const word of words) {
      if ((line + " " + word).trim().length > perLine) {
        lines.push(line.trim());
        line = word;
      } else {
        line += " " + word;
      }
    }
    if (line.trim()) lines.push(line.trim());
    if (lines.length > maxLines) {
      const cut = lines.slice(0, maxLines);
      cut[maxLines - 1] = cut[maxLines - 1].replace(/\s*\S*$/, "") + " …";
      return cut;
    }
    return lines;
  }

  function chipRows(features, width, char = CHAR, padding = 12) {
    const rows = [];
    let row = [];
    let used = 0;
    for (const f of features) {
      const w = f.name.length * char + padding;
      if (used + w > width && row.length) {
        rows.push(row);
        row = [];
        used = 0;
      }
      row.push({ name: f.name, w, optional: !!f.optional });
      used += w + 4;
    }
    if (row.length) rows.push(row);
    return rows;
  }

  // Layout: a column per area, a row per layer; each cell stacks its crates.
  const descLines = poster ? 4 : 3;
  const layout = new Map();
  const cells = new Map();
  for (const c of data.crates) {
    const key = c.layer + "/" + c.area;
    if (!cells.has(key)) cells.set(key, []);
    cells.get(key).push(c);
  }
  const order = (c) => [c.depends.length + c.optional.length, c.name];
  for (const list of cells.values()) {
    list.sort((a, b) => {
      const x = order(a);
      const y = order(b);
      return y[0] - x[0] || (x[1] < y[1] ? -1 : 1);
    });
  }

  function tagRows(c) {
    return chipRows(c.external, BOX_W - 16, TAG_CHAR, 8);
  }

  function boxHeight(c) {
    const lines = wrap(c.description, BOX_W - 16, descLines).length;
    const chips = chipRows(c.features, BOX_W - 16).length;
    const tags = tagRows(c).length;
    return 26 + lines * LINE + (chips ? 6 + chips * (CHIP_H + 4) : 0) + (tags ? 6 + tags * (TAG_H + 3) : 0) + 8;
  }

  let y = HEAD_H + PAD;
  const layerTops = [];
  for (const layer of data.layers) {
    let height = 0;
    data.areas.forEach((area) => {
      const list = cells.get(layer.id + "/" + area.id) || [];
      let h = 0;
      for (const c of list) h += boxHeight(c) + GAP_Y;
      height = Math.max(height, h);
    });
    layerTops.push({ layer, top: y, height: Math.max(height - GAP_Y, 40) });
    data.areas.forEach((area, i) => {
      const list = cells.get(layer.id + "/" + area.id) || [];
      let cy = y;
      for (const c of list) {
        const h = boxHeight(c);
        layout.set(c.name, { x: PAD + LAYER_LABEL_W + i * (BOX_W + GAP_X), y: cy, w: BOX_W, h });
        cy += h + GAP_Y;
      }
    });
    y += Math.max(height - GAP_Y, 40) + LAYER_GAP * 2;
  }
  const width = PAD * 2 + LAYER_LABEL_W + data.areas.length * (BOX_W + GAP_X) - GAP_X;
  const height = y - LAYER_GAP + PAD;

  // The page around the SVG
  const toolbar = html("div", { class: "cm-toolbar" });
  const search = html("input", { type: "search", placeholder: "Find a crate, feature, outside crate or KPR …", "aria-label": "Find" });
  const allEdges = html("input", { type: "checkbox", id: "cm-all" });
  const allLabel = html("label", { for: "cm-all" }, [allEdges, document.createTextNode(" all dependencies")]);
  const layerToggles = data.layers.map((layer) => {
    const box = html("input", { type: "checkbox", checked: "", "data-layer": layer.id });
    return html("label", {}, [box, document.createTextNode(" " + layer.title)]);
  });
  toolbar.append(search, allLabel, ...layerToggles);
  if (!poster) {
    const link = html("a", { href: root.dataset.posterHref, class: "cm-poster-link", text: "Poster view ↗" });
    toolbar.append(link);
  }

  const frame = html("div", { class: "cm-frame" });
  const svg = el("svg", {
    viewBox: `0 0 ${width} ${height}`,
    width: poster ? "100%" : String(width),
    role: "img",
    "aria-label": "Map of kernoid's crates by layer and area",
  });
  frame.appendChild(svg);

  const panel = html("aside", { class: "cm-panel", "aria-live": "polite" });
  const layoutRow = html("div", { class: "cm-body" }, [frame, panel]);
  root.append(toolbar, layoutRow);

  // Areas: headers and bands
  data.areas.forEach((area, i) => {
    const x = PAD + LAYER_LABEL_W + i * (BOX_W + GAP_X);
    el("rect", { x: x - 8, y: PAD - 6, width: BOX_W + 16, height: height - PAD, rx: 10, class: "cm-band" }, svg);
    const title = el("text", { x: x + BOX_W / 2, y: PAD + 14, class: "cm-area-title", "text-anchor": "middle" }, svg);
    title.textContent = area.title;
    const about = el("text", { x: x + BOX_W / 2, y: PAD + 30, class: "cm-area-about", "text-anchor": "middle" }, svg);
    about.textContent = area.about;
  });
  // Layers: labels and lines
  for (const { layer, top, height: h } of layerTops) {
    el("line", { x1: PAD, x2: width - PAD, y1: top - LAYER_GAP + 4, y2: top - LAYER_GAP + 4, class: "cm-layer-line" }, svg);
    const label = el("text", { x: PAD, y: top + 14, class: "cm-layer-title cm-layer-" + layer.id }, svg);
    label.textContent = layer.title;
    const about = el("text", { x: PAD, y: top + 30, class: "cm-layer-about" }, svg);
    about.textContent = layer.about;
    el("rect", { x: PAD, y: top + 40, width: 4, height: Math.max(h - 40, 0), class: "cm-layer-bar cm-layer-" + layer.id }, svg);
  }

  const edgeLayer = el("g", { class: "cm-edges" }, svg);
  const boxes = new Map();

  for (const c of data.crates) {
    const p = layout.get(c.name);
    const g = el("g", {
      class: `cm-crate cm-layer-${c.layer}`,
      tabindex: "0",
      role: "button",
      "aria-label": `${c.name}: ${c.description}`,
      "data-name": c.name,
    }, svg);
    el("rect", { x: p.x, y: p.y, width: p.w, height: p.h, rx: 7, class: "cm-box" }, g);
    const name = el("text", { x: p.x + 8, y: p.y + 17, class: "cm-name" }, g);
    name.textContent = c.name;
    const lic = el("text", { x: p.x + p.w - 8, y: p.y + 17, class: "cm-licence", "text-anchor": "end" }, g);
    lic.textContent = c.licence.startsWith("AGPL") ? "AGPL" : c.licence;
    const lines = wrap(c.description, BOX_W - 16, descLines);
    lines.forEach((line, i) => {
      const t = el("text", { x: p.x + 8, y: p.y + 33 + i * LINE, class: "cm-desc" }, g);
      t.textContent = line;
    });
    let cy = p.y + 26 + lines.length * LINE + 6;
    for (const row of chipRows(c.features, BOX_W - 16)) {
      let cx = p.x + 8;
      for (const chip of row) {
        const isDefault = c.default.includes(chip.name);
        const cg = el("g", { class: "cm-chip" + (isDefault ? " cm-chip-default" : ""), "data-feature": chip.name }, g);
        el("rect", { x: cx, y: cy, width: chip.w, height: CHIP_H, rx: 8 }, cg);
        const t = el("text", { x: cx + chip.w / 2, y: cy + 12, "text-anchor": "middle" }, cg);
        t.textContent = chip.name;
        cx += chip.w + 4;
      }
      cy += CHIP_H + 4;
    }
    const tags = tagRows(c);
    if (tags.length) cy += 4;
    for (const row of tags) {
      let cx = p.x + 8;
      for (const tag of row) {
        const tg = el("g", {
          class: "cm-tag" + (tag.optional ? " cm-tag-optional" : ""),
          "data-outside": tag.name,
          tabindex: "0",
          role: "button",
          "aria-label": `${tag.name}, an outside crate${tag.optional ? " (with a feature)" : ""}`,
        }, g);
        el("rect", { x: cx, y: cy, width: tag.w, height: TAG_H, rx: 2 }, tg);
        const t = el("text", { x: cx + tag.w / 2, y: cy + 10, "text-anchor": "middle" }, tg);
        t.textContent = tag.name;
        tg.addEventListener("click", (e) => {
          e.stopPropagation();
          selectOutside(tag.name);
        });
        tg.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            e.stopPropagation();
            selectOutside(tag.name);
          }
        });
        cx += tag.w + 3;
      }
      cy += TAG_H + 3;
    }
    boxes.set(c.name, g);
    g.addEventListener("click", () => select(c.name));
    g.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        select(c.name);
      }
    });
    g.addEventListener("mouseenter", () => {
      if (!selected) highlight(c.name, false);
    });
    g.addEventListener("mouseleave", () => {
      if (!selected) clear();
    });
  }

  function anchor(name, side) {
    const p = layout.get(name);
    if (side === "top") return { x: p.x + p.w / 2, y: p.y };
    if (side === "bottom") return { x: p.x + p.w / 2, y: p.y + p.h };
    return { x: p.x + p.w / 2, y: p.y + p.h / 2 };
  }

  function edge(from, to, cls) {
    const a = layout.get(from);
    const b = layout.get(to);
    let s;
    let t;
    if (b.y > a.y + a.h) {
      s = anchor(from, "bottom");
      t = anchor(to, "top");
    } else if (a.y > b.y + b.h) {
      s = anchor(from, "top");
      t = anchor(to, "bottom");
    } else {
      const right = b.x > a.x;
      s = { x: right ? a.x + a.w : a.x, y: a.y + a.h / 2 };
      t = { x: right ? b.x : b.x + b.w, y: b.y + b.h / 2 };
      const mx = (s.x + t.x) / 2;
      return el("path", { d: `M${s.x},${s.y} C${mx},${s.y} ${mx},${t.y} ${t.x},${t.y}`, class: cls }, edgeLayer);
    }
    const my = (s.y + t.y) / 2;
    return el("path", { d: `M${s.x},${s.y} C${s.x},${my} ${t.x},${my} ${t.x},${t.y}`, class: cls }, edgeLayer);
  }

  function drawAll() {
    edgeLayer.replaceChildren();
    if (!allEdges.checked) return;
    for (const c of data.crates) {
      if (!visible(c)) continue;
      for (const d of c.depends) if (byName.has(d) && visible(byName.get(d))) edge(c.name, d, "cm-edge cm-edge-faint");
      for (const d of c.optional) if (byName.has(d) && visible(byName.get(d))) edge(c.name, d, "cm-edge cm-edge-faint cm-edge-optional");
    }
  }

  let selected = null;

  function highlight(name, sticky) {
    drawAll();
    const c = byName.get(name);
    const near = new Set([name, ...c.depends, ...c.optional, ...dependents.get(name)]);
    for (const [n, g] of boxes) {
      g.classList.toggle("cm-dim", !near.has(n));
      g.classList.toggle("cm-selected", n === name);
      g.classList.toggle("cm-dep", c.depends.includes(n) || c.optional.includes(n));
      g.classList.toggle("cm-user", dependents.get(name).includes(n));
    }
    for (const d of c.depends) edge(name, d, "cm-edge cm-edge-dep");
    for (const d of c.optional) edge(name, d, "cm-edge cm-edge-dep cm-edge-optional");
    for (const u of dependents.get(name)) {
      const optional = byName.get(u).optional.includes(name);
      edge(u, name, "cm-edge cm-edge-user" + (optional ? " cm-edge-optional" : ""));
    }
    if (sticky) showCrate(c);
  }

  function highlightSet(names) {
    drawAll();
    const set = new Set(names);
    for (const [n, g] of boxes) {
      g.classList.toggle("cm-dim", !set.has(n));
      g.classList.toggle("cm-selected", set.has(n));
      g.classList.remove("cm-dep", "cm-user");
    }
  }

  function clear() {
    for (const g of boxes.values()) g.classList.remove("cm-dim", "cm-selected", "cm-dep", "cm-user");
    for (const g of svg.querySelectorAll(".cm-tag-on")) g.classList.remove("cm-tag-on");
    applyFilter();
    drawAll();
  }

  function selectOutside(name) {
    const key = "outside:" + name;
    if (selected === key) {
      selected = null;
      clear();
      showIntro();
      return;
    }
    selected = key;
    const users = outsideUsers.get(name);
    highlightSet(users);
    for (const g of svg.querySelectorAll(".cm-tag")) g.classList.toggle("cm-tag-on", g.dataset.outside === name);
    panel.replaceChildren(
      html("h3", { text: name }),
      html("p", { class: "cm-meta" }, [
        document.createTextNode("an outside crate · "),
        html("a", { href: "https://crates.io/crates/" + name, text: "crates.io" }),
      ]),
      html("h4", { text: `Used by ${users.length} of kernoid's crates` }),
      list(users.map((u) => {
        const li = crateLink(u);
        if (byName.get(u).external.find((x) => x.name === name).optional) li.textContent += " (with a feature)";
        return li;
      })),
    );
  }

  function refresh() {
    if (!selected) drawAll();
    else if (selected.startsWith("outside:")) highlightSet(outsideUsers.get(selected.slice(8)));
    else highlight(selected, false);
  }

  function select(name) {
    if (selected === name) {
      selected = null;
      clear();
      showIntro();
      return;
    }
    selected = name;
    highlight(name, true);
  }

  function crateLink(name) {
    const a = html("button", { type: "button", class: "cm-link", text: name });
    a.addEventListener("click", () => {
      selected = null;
      select(name);
      boxes.get(name).focus({ preventScroll: true });
    });
    return a;
  }

  function kprLink(number) {
    const k = kprByNumber.get(number);
    return html("a", { href: repo + k.file, text: `KPR ${k.number} – ${k.title}` });
  }


  function list(items) {
    return html("ul", {}, items.map((i) => html("li", {}, [i])));
  }

  function showCrate(c) {
    panel.replaceChildren();
    panel.append(
      html("h3", { text: c.name }),
      html("p", { class: "cm-meta" }, [
        document.createTextNode(c.licence + " · "),
        html("a", { href: repo + c.path, text: c.path }),
      ]),
      html("p", { text: c.description }),
    );
    if (c.features.length) {
      panel.append(html("h4", { text: "Features" }));
      panel.append(
        html("dl", { class: "cm-features" }, c.features.flatMap((f) => [
          html("dt", { text: f.name + (c.default.includes(f.name) ? " (default)" : "") }),
          prose("dd", f.note || (f.enables.length ? "turns on " + f.enables.join(", ") : "")),
        ])),
      );
    }
    if (c.kprs.length) {
      panel.append(html("h4", { text: "Specified in" }), list(c.kprs.map(kprLink)));
    }
    const deps = c.depends.concat(c.optional.map((d) => d));
    if (deps.length) {
      panel.append(html("h4", { text: "Depends on" }), list(deps.map((d) => {
        const li = crateLink(d);
        if (c.optional.includes(d)) li.textContent += " (with a feature)";
        return li;
      })));
    }
    const users = dependents.get(c.name);
    if (users.length) panel.append(html("h4", { text: "Used by" }), list(users.map(crateLink)));
    if (c.external.length) {
      panel.append(html("h4", { text: "Outside crates" }), list(c.external.map((x) => {
        const b = html("button", { type: "button", class: "cm-link", text: x.name });
        b.addEventListener("click", () => selectOutside(x.name));
        if (x.optional) b.textContent += " (with a feature)";
        return b;
      })));
    }
  }

  function showIntro() {
    panel.replaceChildren(
      html("h3", { text: "kernoid's crates" }),
      html("p", {
        text: `${data.crates.length} crates in ${data.layers.length} layers and ${data.areas.length} areas, specified in ${data.kprs.length} KPRs, ` +
          `on ${outsideUsers.size} outside crates. ` +
          "Point at a crate to see what it depends on and what uses it; click it for its features and KPRs, " +
          "or click an outside crate to see who uses it.",
      }),
      html("div", { class: "cm-legend" }, [
        html("span", { class: "cm-key cm-key-dep", text: "depends on" }),
        html("span", { class: "cm-key cm-key-user", text: "used by" }),
        html("span", { class: "cm-key cm-key-optional", text: "only with a feature" }),
        html("span", { class: "cm-key cm-key-chip", text: "feature" }),
        html("span", { class: "cm-key cm-key-chip-default", text: "default feature" }),
        html("span", { class: "cm-key cm-key-tag", text: "outside crate" }),
        html("span", { class: "cm-key cm-key-tag-optional", text: "outside, with a feature" }),
      ]),
    );
  }

  // Filters: layers and the search field
  function visible(c) {
    const box = toolbar.querySelector(`input[data-layer="${c.layer}"]`);
    return box ? box.checked : true;
  }

  function matches(c, q) {
    if (!q) return true;
    const kprText = c.kprs.map((n) => `kpr ${n} ${kprByNumber.get(n).title}`).join(" ");
    const hay = [c.name, c.description, c.path, kprText, ...c.features.map((f) => f.name + " " + f.note), ...c.external.map((x) => x.name)]
      .join(" ")
      .toLowerCase();
    return q.split(/\s+/).every((word) => hay.includes(word));
  }

  function applyFilter() {
    const q = search.value.trim().toLowerCase();
    for (const c of data.crates) {
      const g = boxes.get(c.name);
      g.classList.toggle("cm-hidden", !visible(c));
      if (!selected) g.classList.toggle("cm-dim", !matches(c, q));
    }
    for (const card of kprCards) card.classList.toggle("cm-dim", !!q && !card.textContent.toLowerCase().includes(q));
  }

  search.addEventListener("input", () => {
    selected = null;
    clear();
  });
  allEdges.addEventListener("change", () => (refresh()));
  toolbar.querySelectorAll("input[data-layer]").forEach((box) => box.addEventListener("change", () => {
    applyFilter();
    refresh();
  }));
  svg.addEventListener("click", (e) => {
    if (e.target === svg || e.target.classList.contains("cm-band")) {
      selected = null;
      clear();
      showIntro();
    }
  });

  // The KPRs below the map
  const kprSection = html("section", { class: "cm-kprs" }, [html("h2", { text: "KPRs", id: "kprs" })]);
  const kprCards = [];
  const grid = html("div", { class: "cm-kpr-grid" });
  for (const k of data.kprs) {
    const status = k.status.toLowerCase().replace(/\s+/g, "-");
    const card = html("article", { class: "cm-kpr", "data-kpr": k.number }, [
      html("header", {}, [
        html("a", { href: repo + k.file, class: "cm-kpr-number", text: "KPR " + k.number }),
        html("span", { class: "cm-status cm-status-" + status, text: k.status }),
      ]),
      html("h3", { text: k.title }),
      prose("p", k.abstract),
      html("div", { class: "cm-kpr-crates" }, k.crates.length ? k.crates.map(crateLink) : [html("em", { text: "not built yet" })]),
    ]);
    card.addEventListener("mouseenter", () => {
      if (!selected && k.crates.length) highlightSet(k.crates);
    });
    card.addEventListener("mouseleave", () => {
      if (!selected) clear();
    });
    kprCards.push(card);
    grid.appendChild(card);
  }
  kprSection.appendChild(grid);
  root.appendChild(kprSection);

  showIntro();
  applyFilter();
  drawAll();
  if (poster) {
    allEdges.checked = true;
    drawAll();
  }
})();
