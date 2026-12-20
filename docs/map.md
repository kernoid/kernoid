---
title: Crates and KPRs
nav_order: 8.8
permalink: /map/
---

# Crates and KPRs

kernoid is built from crates in three layers: the **programs**, the **server** (AGPL-3.0-or-later) and the **kit**
(MIT), which every app may use. Each crate sits in one area – identity, mail, spaces and so on – and many have
**features** that turn parts of them on. What each part is and does is specified in a **KPR**. The map below is
generated from the workspaces' `Cargo.toml` files and the KPRs (`scripts/crate-map.py`); CI checks that it is current.

Point at a crate to see what it depends on and what uses it; click it for its features and KPRs. The
[poster view]({{ '/map/poster/' | relative_url }}) shows the whole map on one sheet, for printing.

<link rel="stylesheet" href="{{ '/assets/css/crate-map.css' | relative_url }}">
<div id="crate-map" data-poster="false" data-poster-href="{{ '/map/poster/' | relative_url }}"></div>
<script type="application/json" id="crate-map-data">{{ site.data.crate_map | jsonify }}</script>
<script src="{{ '/assets/js/crate-map.js' | relative_url }}" defer></script>
