/* MEKreflect Studio - Bounded SVG Chart & Pipeline Graph Builders
 * Strictly uses document.createElementNS("http://www.w3.org/2000/svg", tag)
 * against the strict SVG element and attribute allowlist.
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

/**
 * Build a typed proof-carrying pipeline graph using distinct shapes for execution (rect)
 * and evidence status (diamond polygon).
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
