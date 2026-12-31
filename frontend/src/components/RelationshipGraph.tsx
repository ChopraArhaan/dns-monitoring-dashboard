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

    const elements: ElementDefinition[] = [
      ...filtered.nodes.map((n) => ({
        data: {
          id: n.id,
          label: n.label || n.id,
          kind: n.kind,
          alerted: n.alerted ? "true" : "false",
          is_hub: n.is_hub ? "true" : "false",
        },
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
      layout: { name: filtered.nodes.length > 250 ? "grid" : "cose", animate: false },
      style: [
        {
          selector: "node",
          style: {
            "background-color": (ele: NodeSingular) =>
              ele.data("alerted") === "true"
                ? "#ef4444"
                : (NODE_COLORS[String(ele.data("kind")).toLowerCase()] ?? "#94a3b8"),
            label: "data(label)",
            color: "#e2e8f0",
            "font-size": 10,
            "text-valign": "bottom",
            "text-margin-y": 4,
            width: (ele: NodeSingular) => (ele.data("alerted") === "true" ? 28 : 20),
            height: (ele: NodeSingular) => (ele.data("alerted") === "true" ? 28 : 20),
            "border-width": (ele: NodeSingular) => (ele.data("alerted") === "true" ? 2 : 1),
            "border-color": (ele: NodeSingular) =>
              ele.data("alerted") === "true" ? "#fca5a5" : "#1e293b",
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": "#475569",
            "target-arrow-color": "#475569",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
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
