/* MEKreflect Studio - T7-6 Bounded SVG Chart & Pipeline Graph Builders
 * Strictly uses document.createElementNS("http://www.w3.org/2000/svg", tag)
 * against the exact allowlist from ARCHITECTURE_ASTRA_HIGH.md Sec 8.8.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

const ALLOWED_SVG_TAGS = new Set([
  "svg",
  "g",
  "path",
  "line",
  "polyline",
  "polygon",
  "rect",
  "circle",
  "text",
  "title",
  "desc",
]);

const ALLOWED_SVG_ATTRS = new Set([
  "viewBox",
  "width",
  "height",
  "class",
  "role",
  "aria-label",
  "aria-labelledby",
  "aria-describedby",
  "id",
  "x",
  "y",
  "x1",
  "y1",
  "x2",
  "y2",
  "cx",
  "cy",
  "r",
  "rx",
  "ry",
  "d",
  "points",
  "text-anchor",
  "dominant-baseline",
  "preserveAspectRatio",
]);

const EXEC_NODE_CLASS_MAP = new Map([
  ["COMMITTED", "svg-node-committed"],
  ["FAILED", "svg-node-failed"],
  ["UNKNOWN_EFFECT", "svg-node-caution"],
  ["STARTED", "svg-node-exec"],
  ["RESERVED", "svg-node-exec"],
  ["NOT_STARTED", "svg-node-pending"],
]);

function svgEl(tag, attrs = {}, textContent = null) {
  if (!ALLOWED_SVG_TAGS.has(tag)) {
    throw new Error("Disallowed SVG element: " + String(tag));
  }
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (!ALLOWED_SVG_ATTRS.has(k)) {
      continue;
    }
    if (v === null || v === undefined) {
      continue;
    }
    node.setAttribute(k, String(v));
  }
  if (textContent !== null && textContent !== undefined) {
    node.textContent = String(textContent);
  }
  return node;
}

function clampCoord(val, minVal, maxVal) {
  if (typeof val !== "number" || !Number.isFinite(val)) {
    return minVal;
  }
  if (val < minVal) {
    return minVal;
  }
  if (val > maxVal) {
    return maxVal;
  }
  return Number(val.toFixed(2));
}

function parseFiniteDecimal(value) {
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Number(value.trim());
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

/**
 * Build a live dissociation curve SVG from real backend sweep points.
 * Never fabricates points when points array is empty.
 */
export function buildDissociationSvg(molecule, points) {
  const width = 680;
  const height = 290;
  const padL = 72;
  const padR = 24;
  const padT = 32;
  const padB = 46;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const parsed = [];
  if (Array.isArray(points)) {
    for (const pt of points) {
      if (!pt || typeof pt !== "object") {
        continue;
      }
      const xVal = parseFiniteDecimal(pt.coordinate);
      let yVal = null;
      let yUnit = "Ha";
      if (Array.isArray(pt.quantities)) {
        for (const q of pt.quantities) {
          if (!q || typeof q.name !== "string") {
            continue;
          }
          const qn = q.name.toLowerCase();
          if (qn.includes("energy") || qn === "e_fci" || qn === "e_total" || qn === "ground_energy" || yVal === null) {
            const candidate = parseFiniteDecimal(q.value);
            if (candidate !== null) {
              yVal = candidate;
              if (typeof q.unit === "string" && q.unit.length > 0) {
                yUnit = q.unit;
              }
              if (qn.includes("energy") || qn === "e_fci" || qn === "e_total") {
                break;
              }
            }
          }
        }
      }
      if (xVal !== null && yVal !== null) {
        parsed.push({ x: xVal, y: yVal, unit: yUnit });
      }
    }
  }

  const labelMol = molecule === "lih" ? "LiH" : "H2";
  const svg = svgEl("svg", {
    viewBox: "0 0 " + width + " " + height,
    class: "svg-chart",
    role: "img",
    "aria-label": labelMol + " dissociation curve from live backend calculations",
  });
  svg.appendChild(svgEl("title", {}, labelMol + " Potential Energy Surface"));
  svg.appendChild(
    svgEl(
      "desc",
      {},
      "Interactive scatter and polyline of " + parsed.length + " measured bond-length energy points."
    )
  );

  if (parsed.length === 0) {
    svg.appendChild(
      svgEl("text", { x: width / 2, y: height / 2, "text-anchor": "middle", class: "svg-axis-text" },
        "No live measurements plotted yet.")
    );
    return svg;
  }

  parsed.sort((a, b) => a.x - b.x);
  let minX = parsed[0].x;
  let maxX = parsed[parsed.length - 1].x;
  let minY = parsed[0].y;
  let maxY = parsed[0].y;
  let minPoint = parsed[0];

  for (const p of parsed) {
    if (p.y < minY) {
      minY = p.y;
      minPoint = p;
    }
    if (p.y > maxY) {
      maxY = p.y;
    }
  }

  if (maxX === minX) {
    minX -= 0.5;
    maxX += 0.5;
  }
  const ySpan = maxY - minY;
  const yPad = ySpan === 0 ? 0.1 : ySpan * 0.12;
  minY -= yPad;
  maxY += yPad;

  const mapX = (x) => clampCoord(padL + ((x - minX) / (maxX - minX)) * plotW, padL, width - padR);
  const mapY = (y) => clampCoord(padT + (1 - (y - minY) / (maxY - minY)) * plotH, padT, height - padB);

  const gridG = svgEl("g");
  for (let i = 0; i <= 4; i += 1) {
    const gy = clampCoord(padT + (plotH * i) / 4, padT, height - padB);
    const valY = maxY - ((maxY - minY) * i) / 4;
    gridG.appendChild(svgEl("line", { x1: padL, y1: gy, x2: width - padR, y2: gy, class: "svg-grid-line" }));
    gridG.appendChild(
      svgEl("text", { x: padL - 8, y: gy + 4, "text-anchor": "end", class: "svg-axis-text" }, valY.toFixed(4))
    );
  }
  for (let i = 0; i <= 4; i += 1) {
    const gx = clampCoord(padL + (plotW * i) / 4, padL, width - padR);
    const valX = minX + ((maxX - minX) * i) / 4;
    gridG.appendChild(svgEl("line", { x1: gx, y1: padT, x2: gx, y2: height - padB, class: "svg-grid-line" }));
    gridG.appendChild(
      svgEl("text", { x: gx, y: height - padB + 16, "text-anchor": "middle", class: "svg-axis-text" }, valX.toFixed(2))
    );
  }
  svg.appendChild(gridG);

  svg.appendChild(svgEl("line", { x1: padL, y1: padT, x2: padL, y2: height - padB, class: "svg-axis-line" }));
  svg.appendChild(svgEl("line", { x1: padL, y1: height - padB, x2: width - padR, y2: height - padB, class: "svg-axis-line" }));

  svg.appendChild(
    svgEl("text", { x: padL + plotW / 2, y: height - 8, "text-anchor": "middle", class: "svg-axis-text" },
      "Bond Length R (Angstrom)")
  );
  svg.appendChild(
    svgEl("text", { x: padL, y: 18, "text-anchor": "start", class: "svg-title-text" },
      labelMol + " Energy (" + parsed[0].unit + ") - Minimum observed: " + minPoint.y.toFixed(6) + " at R=" + minPoint.x.toFixed(3))
  );

  const coordPairs = parsed.map((p) => mapX(p.x) + "," + mapY(p.y));
  if (coordPairs.length >= 2) {
    svg.appendChild(svgEl("polyline", { points: coordPairs.join(" "), class: "svg-curve-primary" }));
  }

  const ptsG = svgEl("g");
  for (const p of parsed) {
    const isMin = p === minPoint;
    const cx = mapX(p.x);
    const cy = mapY(p.y);
    const circle = svgEl("circle", {
      cx,
      cy,
      r: isMin ? 5 : 3.5,
      class: isMin ? "svg-point-min" : "svg-point-primary",
    });
    circle.appendChild(
      svgEl("title", {}, "R=" + p.x.toFixed(4) + ", E=" + p.y.toFixed(6) + " " + p.unit)
    );
    ptsG.appendChild(circle);
  }
  svg.appendChild(ptsG);

  return svg;
}

/**
 * Build a typed proof-carrying pipeline graph using distinct shapes for execution (rect)
 * and evidence status (diamond polygon) per Sec 8.3.
 */
export function buildPipelineGraphSvg(hops, liveHopStates) {
  const hopList = Array.isArray(hops) ? hops : [];
  const count = Math.max(hopList.length, 1);
  const nodeW = 152;
  const gap = 36;
  const padX = 24;
  const width = Math.max(520, padX * 2 + count * nodeW + (count - 1) * gap);
  const height = 164;

  const svg = svgEl("svg", {
    viewBox: "0 0 " + width + " " + height,
    class: "svg-chart",
    role: "img",
    "aria-label": "Typed proof-carrying pipeline hop graph",
  });
  svg.appendChild(svgEl("title", {}, "Pipeline Execution and Evidence Graph"));
  svg.appendChild(
    svgEl(
      "desc",
      {},
      "Rectangles indicate execution state for each typed hop; diamonds below indicate committed evidence status."
    )
  );

  const stateMap = liveHopStates instanceof Map ? liveHopStates : new Map();

  for (let i = 0; i < hopList.length; i += 1) {
    const hop = hopList[i];
    const x = clampCoord(padX + i * (nodeW + gap), 0, width - nodeW);
    const y = 20;
    const h = 68;
    const live = stateMap.get(i + 1) || stateMap.get(hop.operation) || null;
    const execState = live && typeof live.execution_status === "string"
      ? live.execution_status
      : "NOT_STARTED";
    const nodeCls = EXEC_NODE_CLASS_MAP.get(execState) || "svg-node-pending";

    if (i > 0) {
      const prevX = clampCoord(padX + (i - 1) * (nodeW + gap) + nodeW, 0, width);
      svg.appendChild(svgEl("line", { x1: prevX, y1: y + h / 2, x2: x, y2: y + h / 2, class: "svg-edge" }));
    }

    const g = svgEl("g");
    g.appendChild(svgEl("rect", { x, y, width: nodeW, height: h, rx: 8, ry: 8, class: nodeCls }));
    g.appendChild(
      svgEl("text", { x: x + 10, y: y + 20, class: "svg-node-label" }, (i + 1) + ". " + String(hop.operation || "hop").slice(0, 18))
    );
    g.appendChild(
      svgEl("text", { x: x + 10, y: y + 38, class: "svg-node-sub" },
        String(hop.input_type || "in").slice(0, 10) + " -> " + String(hop.output_type || "out").slice(0, 10))
    );
    g.appendChild(
      svgEl("text", { x: x + 10, y: y + 56, class: "svg-node-sub" }, "Exec: " + execState)
    );

    const cx = clampCoord(x + nodeW / 2, 16, width - 16);
    const cy = 122;
    const r = 16;
    const evVerified =
      live &&
      live.evidence &&
      (live.evidence.e0?.status === "VERIFIED" ||
        live.evidence.e1?.status === "VERIFIED" ||
        live.evidence.e2?.status === "VERIFIED");
    const evCls = !live
      ? "svg-node-pending"
      : execState === "FAILED"
        ? "svg-node-failed"
        : evVerified
          ? "svg-node-committed"
          : "svg-node-caution";

    g.appendChild(svgEl("line", { x1: cx, y1: y + h, x2: cx, y2: cy - r, class: "svg-edge" }));
    const diamondPts =
      cx + "," + (cy - r) + " " + (cx + r) + "," + cy + " " + cx + "," + (cy + r) + " " + (cx - r) + "," + cy;
    g.appendChild(svgEl("polygon", { points: diamondPts, class: evCls }));
    g.appendChild(
      svgEl("text", { x: cx, y: cy + 30, "text-anchor": "middle", class: "svg-node-sub" },
        live ? (evVerified ? "Evidence bound" : "Limited evidence") : "Pending evidence")
    );
    svg.appendChild(g);
  }

  return svg;
}

/**
 * Build an exact-rational monotonicity bar chart for submitted RiskModel sequences.
 */
export function buildRiskSequenceSvg(values, violationIndices) {
  const list = Array.isArray(values) ? values : [];
  const violSet = new Set(Array.isArray(violationIndices) ? violationIndices : []);
  const width = 560;
  const height = 210;
  const padL = 56;
  const padR = 20;
  const padT = 26;
  const padB = 38;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const svg = svgEl("svg", {
    viewBox: "0 0 " + width + " " + height,
    class: "svg-chart",
    role: "img",
    "aria-label": "Exact rational risk values across submitted model sequence",
  });
  svg.appendChild(svgEl("title", {}, "Risk Monotonicity Sequence"));
  svg.appendChild(svgEl("desc", {}, "Bounded decimal projection of exact rational probabilities in [0, 1]."));

  svg.appendChild(svgEl("line", { x1: padL, y1: padT, x2: padL, y2: height - padB, class: "svg-axis-line" }));
  svg.appendChild(svgEl("line", { x1: padL, y1: height - padB, x2: width - padR, y2: height - padB, class: "svg-axis-line" }));
  svg.appendChild(svgEl("text", { x: padL - 8, y: padT + 4, "text-anchor": "end", class: "svg-axis-text" }, "1.0"));
  svg.appendChild(svgEl("text", { x: padL - 8, y: height - padB + 4, "text-anchor": "end", class: "svg-axis-text" }, "0.0"));

  if (list.length === 0) {
    return svg;
  }

  const slotW = plotW / list.length;
  const barW = Math.max(8, Math.min(44, slotW * 0.65));

  for (let i = 0; i < list.length; i += 1) {
    const r = list[i];
    const num = Number(r && r.numerator ? r.numerator : 0);
    const den = Number(r && r.denominator ? r.denominator : 1);
    const ratio = Number.isFinite(num) && Number.isFinite(den) && den > 0
      ? Math.max(0, Math.min(1, num / den))
      : 0;
    const bh = clampCoord(ratio * plotH, 2, plotH);
    const bx = clampCoord(padL + i * slotW + (slotW - barW) / 2, padL, width - padR - barW);
    const by = clampCoord(height - padB - bh, padT, height - padB);

    const rect = svgEl("rect", {
      x: bx,
      y: by,
      width: clampCoord(barW, 4, plotW),
      height: bh,
      rx: 3,
      ry: 3,
      class: violSet.has(i) ? "svg-node-failed" : "svg-node-committed",
    });
    rect.appendChild(svgEl("title", {}, "Model #" + (i + 1) + ": " + String(r.numerator) + "/" + String(r.denominator)));
    svg.appendChild(rect);
    svg.appendChild(
      svgEl("text", { x: bx + barW / 2, y: height - padB + 16, "text-anchor": "middle", class: "svg-axis-text" },
        "M" + (i + 1))
    );
  }

  return svg;
}
