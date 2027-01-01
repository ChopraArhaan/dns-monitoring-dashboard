import cytoscape, { type Core, type ElementDefinition, type NodeSingular } from "cytoscape";
import { useEffect, useMemo, useRef, useState } from "react";
import type { GraphNode, GraphResponse } from "../types";

interface RelationshipGraphProps {
  graph: GraphResponse;
  onExpandNode: (nodeId: string) => void;
  onCollapseReset: () => void;
}

const NODE_COLORS: Record<string, string> = {
  client: "#38bdf8",
  domain: "#a78bfa",
  ip: "#34d399",
  asn: "#fbbf24",
};

/**
 * Deterministic O(V + E) clustered radial layout for graphs with >250 nodes.
 * Preserves hub-and-cluster topology (clients/hubs near center, IPs/ASNs in middle
 * ring, domains fanned around their primary connected hub) instead of flattening
 * into an unstructured grid.
 */
function computeClusteredPositions(
  nodes: GraphNode[],
  edges: GraphResponse["edges"],
): Record<string, { x: number; y: number }> {
  const byId = new Map<string, GraphNode>();
  const degree = new Map<string, number>();
  const primaryHub = new Map<string, string>();
  const adjacency = new Map<string, string[]>();

  for (const n of nodes) {
    byId.set(n.id, n);
    degree.set(n.id, 0);
    adjacency.set(n.id, []);
  }
  for (const e of edges) {
    if (!byId.has(e.source) || !byId.has(e.target)) continue;
    degree.set(e.source, (degree.get(e.source) ?? 0) + 1);
    degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
    adjacency.get(e.source)?.push(e.target);
    adjacency.get(e.target)?.push(e.source);
  }

  // Pick anchor hubs: explicit hubs or client/asn nodes, sorted by degree desc
  const anchors = nodes
    .filter((n) => n.is_hub || n.kind === "client" || n.kind === "asn")
    .sort((a, b) => (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0));
  const anchorSet = new Set(anchors.map((a) => a.id));
  if (anchors.length === 0 && nodes.length > 0) {
    anchors.push(nodes[0]);
    anchorSet.add(nodes[0].id);
  }

  // Assign every non-anchor node to its highest-degree adjacent anchor
  const clusters = new Map<string, GraphNode[]>();
  for (const a of anchors) clusters.set(a.id, []);
  const orphans: GraphNode[] = [];

  for (const n of nodes) {
    if (anchorSet.has(n.id)) continue;
    const nbrs = adjacency.get(n.id) ?? [];
    let bestAnchor = "";
    let bestDeg = -1;
    for (const nbr of nbrs) {
      if (anchorSet.has(nbr)) {
        const d = degree.get(nbr) ?? 0;
        if (d > bestDeg) {
          bestDeg = d;
          bestAnchor = nbr;
        }
      }
    }
    if (bestAnchor) {
      primaryHub.set(n.id, bestAnchor);
      clusters.get(bestAnchor)?.push(n);
    } else {
      orphans.push(n);
    }
  }

  const positions: Record<string, { x: number; y: number }> = {};
  const anchorCount = Math.max(1, anchors.length);
  const ringRadius = Math.max(260, Math.sqrt(nodes.length) * 18);

  anchors.forEach((anchor, idx) => {
    const theta = (2 * Math.PI * idx) / anchorCount;
    const ax = Math.cos(theta) * ringRadius * 0.52;
    const ay = Math.sin(theta) * ringRadius * 0.52;
    positions[anchor.id] = { x: ax, y: ay };

    const members = clusters.get(anchor.id) ?? [];
    const ips = members.filter((m) => m.kind === "ip");
    const others = members.filter((m) => m.kind !== "ip");
    const sectorSpan = Math.min(Math.PI * 0.85, (2 * Math.PI) / anchorCount + 0.18);

    const placeArc = (list: GraphNode[], baseRadius: number, ringStep: number) => {
      list.forEach((m, j) => {
        const ring = Math.floor(j / 24);
        const posInRing = j % 24;
        const countInRing = Math.min(24, list.length - ring * 24);
        const frac = countInRing <= 1 ? 0 : posInRing / (countInRing - 1) - 0.5;
        const ang = theta + frac * sectorSpan;
        const r = baseRadius + ring * ringStep;
        positions[m.id] = { x: ax + Math.cos(ang) * r, y: ay + Math.sin(ang) * r };
      });
    };

    placeArc(ips, 120, 38);
    placeArc(others, 220, 36);
  });

  if (orphans.length > 0) {
    const outerR = ringRadius * 1.45;
    orphans.forEach((o, idx) => {
      const ang = (2 * Math.PI * idx) / orphans.length;
      positions[o.id] = { x: Math.cos(ang) * outerR, y: Math.sin(ang) * outerR };
    });
  }

  return positions;
}

export function RelationshipGraph({
  graph,
  onExpandNode,
  onCollapseReset,
}: RelationshipGraphProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const [selected, setSelected] = useState<GraphNode | null>(null);
  const [onlyAlerted, setOnlyAlerted] = useState(false);
  const [kindFilter, setKindFilter] = useState<Record<string, boolean>>({
    client: true,
    domain: true,
    ip: true,
    asn: true,
  });

  const filtered = useMemo(() => {
    const nodes = graph.nodes.filter((n) => {
      if (onlyAlerted && !n.alerted) return false;
      const k = n.kind.toLowerCase();
      return kindFilter[k] ?? true;
    });
    const nodeIds = new Set(nodes.map((n) => n.id));
    const edges = graph.edges.filter((e) => nodeIds.has(e.source) && nodeIds.has(e.target));
    return { nodes, edges };
  }, [graph, onlyAlerted, kindFilter]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const useClusteredPreset = filtered.nodes.length > 250;
    const presetPositions = useClusteredPreset
      ? computeClusteredPositions(filtered.nodes, filtered.edges)
      : null;

    const elements: ElementDefinition[] = [
      ...filtered.nodes.map((n) => ({
        data: {
          id: n.id,
          label: n.label || n.id,
          kind: n.kind,
          alerted: n.alerted ? "true" : "false",
          is_hub: n.is_hub ? "true" : "false",
        },
        ...(presetPositions ? { position: presetPositions[n.id] } : {}),
      })),
      ...filtered.edges.map((e, idx) => ({
        data: {
          id: `e-${idx}-${e.source}-${e.target}`,
          source: e.source,
          target: e.target,
          label: `${e.relation} (${e.count})`,
        },
      })),
    ];

    const cy = cytoscape({
      container: el,
      elements,
      layout: useClusteredPreset
        ? { name: "preset", fit: true, padding: 28, animate: false }
        : { name: "cose", animate: false },
      minZoom: 0.08,
      maxZoom: 4,
      hideEdgesOnViewport: useClusteredPreset,
      textureOnViewport: useClusteredPreset,
      style: [
        {
          selector: "node",
          style: {
            "background-color": (ele: NodeSingular) =>
              ele.data("alerted") === "true"
                ? "#ef4444"
                : (NODE_COLORS[String(ele.data("kind")).toLowerCase()] ?? "#94a3b8"),
            label: useClusteredPreset ? "" : "data(label)",
            color: "#e2e8f0",
            "font-size": 10,
            "text-valign": "bottom",
            "text-margin-y": 4,
            width: (ele: NodeSingular) =>
              ele.data("alerted") === "true"
                ? useClusteredPreset
                  ? 14
                  : 28
                : useClusteredPreset
                  ? 8
                  : 20,
            height: (ele: NodeSingular) =>
              ele.data("alerted") === "true"
                ? useClusteredPreset
                  ? 14
                  : 28
                : useClusteredPreset
                  ? 8
                  : 20,
            "border-width": (ele: NodeSingular) => (ele.data("alerted") === "true" ? 2 : 1),
            "border-color": (ele: NodeSingular) =>
              ele.data("alerted") === "true" ? "#fca5a5" : "#1e293b",
          },
        },
        {
          selector: "edge",
          style: {
            width: useClusteredPreset ? 0.6 : 1.5,
            opacity: useClusteredPreset ? 0.35 : 0.9,
            "line-color": "#475569",
            "target-arrow-color": "#475569",
            "target-arrow-shape": useClusteredPreset ? "none" : "triangle",
            "curve-style": useClusteredPreset ? "haystack" : "bezier",
          },
        },
      ],
    });

    cy.on("tap", "node", (evt) => {
      const id = String(evt.target.id());
      const found = filtered.nodes.find((n) => n.id === id) ?? null;
      setSelected(found);
    });
    cy.on("dbltap", "node", (evt) => {
      onExpandNode(String(evt.target.id()));
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [filtered, onExpandNode]);

  const zoomBy = (factor: number) => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({
      level: cy.zoom() * factor,
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
  };

  const searchHref = selected
    ? selected.kind === "client" || selected.kind === "ip"
      ? `/?tab=search&client_ip=${encodeURIComponent(selected.label)}`
      : `/?tab=search&domain=${encodeURIComponent(selected.label)}`
    : "/?tab=search";

  return (
    <div style={{ marginTop: "0.75rem" }}>
      <div
        style={{
          display: "flex",
          gap: "0.65rem",
          flexWrap: "wrap",
          alignItems: "center",
          marginBottom: "0.5rem",
        }}
      >
        <label>
          <input
            type="checkbox"
            checked={onlyAlerted}
            onChange={(e) => setOnlyAlerted(e.target.checked)}
          />{" "}
          Alerted only
        </label>
        {Object.keys(kindFilter).map((kind) => (
          <label key={kind}>
            <input
              type="checkbox"
              checked={kindFilter[kind]}
              onChange={(e) => setKindFilter((prev) => ({ ...prev, [kind]: e.target.checked }))}
            />{" "}
            {kind}
          </label>
        ))}
        <button type="button" className="btn btn-secondary" onClick={() => zoomBy(1.25)}>
          Zoom +
        </button>
        <button type="button" className="btn btn-secondary" onClick={() => zoomBy(0.8)}>
          Zoom −
        </button>
        <button type="button" className="btn btn-secondary" onClick={() => cyRef.current?.fit()}>
          Fit
        </button>
        <button type="button" className="btn btn-secondary" onClick={onCollapseReset}>
          Collapse / Reset
        </button>
        <span className="muted">
          {filtered.nodes.length} nodes · {filtered.edges.length} edges
        </span>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: selected ? "1fr 260px" : "1fr",
          gap: "0.75rem",
        }}
      >
        <div
          ref={containerRef}
          role="img"
          aria-label="Interactive DNS relationship graph canvas. Double-click a node to expand neighbors or switch to Accessible Table View."
          style={{
            height: "420px",
            width: "100%",
            borderRadius: "8px",
            border: "1px solid var(--border, #334155)",
            background: "rgba(15, 23, 42, 0.65)",
          }}
        />
        {selected && (
          <aside
            className="card"
            aria-label="Selected graph node details"
            style={{ padding: "0.75rem" }}
          >
            <h3 style={{ margin: "0 0 0.4rem", fontSize: "1rem" }}>Node Details</h3>
            <p style={{ margin: "0.2rem 0" }}>
              <strong>ID:</strong> <code>{selected.id}</code>
            </p>
            <p style={{ margin: "0.2rem 0" }}>
              <strong>Kind:</strong> {selected.kind}
            </p>
            <p style={{ margin: "0.2rem 0" }}>
              <strong>Alerted:</strong>{" "}
              <span className={`badge ${selected.alerted ? "badge-error" : "badge-ok"}`}>
                {selected.alerted ? "Yes" : "No"}
              </span>
            </p>
            <p style={{ margin: "0.2rem 0" }}>
              <strong>Hub:</strong> {selected.is_hub ? "Yes" : "No"}
            </p>
            <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap", marginTop: "0.6rem" }}>
              <button type="button" className="btn" onClick={() => onExpandNode(selected.id)}>
                Expand
              </button>
              <a className="btn btn-secondary" href={searchHref}>
                Open in Search
              </a>
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
