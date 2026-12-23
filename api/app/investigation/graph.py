"""Bounded server-side relationship graph builder with hub filtering & truncation."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.psl import registered_domain
from app.models.alert import Alert
from app.models.dns_event import DnsEvent

DEFAULT_HUB_NODES = frozenset(
    {
        "google.com",
        "googleapis.com",
        "cloudflare.com",
        "cloudflare-dns.com",
        "amazonaws.com",
        "microsoft.com",
        "akamai.net",
        "fastly.net",
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "9.9.9.9",
    }
)


def _node_id(kind: str, value: str) -> str:
    return f"{kind}:{value}"


def _extract_ips(answers: list[Any] | None) -> list[str]:
    ips: list[str] = []
    for ans in answers or []:
        if isinstance(ans, dict) and str(ans.get("rtype", "")).upper() in ("A", "AAAA"):
            v = str(ans.get("value", "")).strip()
            if v:
                ips.append(v)
    return ips


async def build_graph_neighbors(
    session: AsyncSession,
    *,
    seed_node: str | None = None,
    hops: int = 1,
    window_hours: int = 24,
    min_count: int = 1,
    group_etld1: bool = True,
    hide_hubs: bool = True,
    max_nodes: int = 250,
    max_edges: int = 500,
) -> dict[str, Any]:
    """Return bounded neighborhood graph (client <-> domain <-> IP <-> alert)."""
    clamped_hops = max(1, min(2, hops))
    clamped_hours = max(1, min(168, window_hours))
    since = datetime.now(UTC) - timedelta(hours=clamped_hours)

    events = (
        (
            await session.execute(
                select(DnsEvent)
                .where(DnsEvent.timestamp >= since)
                .order_by(DnsEvent.timestamp.desc())
                .limit(2000)
            )
        )
        .scalars()
        .all()
    )

    alerts = (
        (await session.execute(select(Alert).where(Alert.last_seen >= since).limit(500)))
        .scalars()
        .all()
    )
    alerted_domains = {(a.domain or "").strip().lower().rstrip(".") for a in alerts if a.domain}
    alerted_clients = {(a.client_ip or "").strip().lower() for a in alerts if a.client_ip}

    edge_stats: dict[tuple[str, str, str], dict[str, Any]] = {}
    node_meta: dict[str, dict[str, Any]] = {}
    adj: dict[str, set[str]] = defaultdict(set)

    def add_node(nid: str, kind: str, label: str, malicious: bool = False) -> None:
        if nid not in node_meta:
            node_meta[nid] = {
                "id": nid,
                "kind": kind,
                "label": label,
                "is_hub": label.lower() in DEFAULT_HUB_NODES,
                "alerted": malicious,
            }
        elif malicious:
            node_meta[nid]["alerted"] = True

    def add_edge(src: str, dst: str, rel: str, rtype: str, ts: datetime) -> None:
        key = (src, dst, rel)
        ts_iso = ts.isoformat()
        if key not in edge_stats:
            edge_stats[key] = {
                "source": src,
                "target": dst,
                "relation": rel,
                "count": 1,
                "rtypes": {rtype} if rtype else set(),
                "first_seen": ts_iso,
                "last_seen": ts_iso,
            }
        else:
            st = edge_stats[key]
            st["count"] += 1
            if rtype:
                st["rtypes"].add(rtype)
            if ts_iso < st["first_seen"]:
                st["first_seen"] = ts_iso
            if ts_iso > st["last_seen"]:
                st["last_seen"] = ts_iso
        adj[src].add(dst)
        adj[dst].add(src)

    for ev in events:
        client = ev.client_ip.strip().lower()
        raw_dom = (ev.qname_norm or ev.qname or "").strip().lower().rstrip(".")
        if not raw_dom:
            continue
        dom = (registered_domain(raw_dom) or raw_dom) if group_etld1 else raw_dom
        if hide_hubs and (dom in DEFAULT_HUB_NODES or client in DEFAULT_HUB_NODES):
            continue

        c_id = _node_id("client", client)
        d_id = _node_id("domain", dom)
        add_node(c_id, "client", client, malicious=(client in alerted_clients))
        add_node(
            d_id,
            "domain",
            dom,
            malicious=(dom in alerted_domains or raw_dom in alerted_domains),
        )
        ts = ev.timestamp if ev.timestamp.tzinfo else ev.timestamp.replace(tzinfo=UTC)
        add_edge(c_id, d_id, "queried", ev.qtype, ts)

        for ip in _extract_ips(ev.answers):
            if hide_hubs and ip in DEFAULT_HUB_NODES:
                continue
            i_id = _node_id("ip", ip)
            add_node(i_id, "ip", ip)
            add_edge(d_id, i_id, "resolved_to", ev.qtype, ts)

    for a in alerts:
        if a.domain:
            dom = a.domain.strip().lower().rstrip(".")
            if group_etld1:
                dom = registered_domain(dom) or dom
            d_id = _node_id("domain", dom)
            a_id = _node_id("alert", str(a.id))
            add_node(a_id, "alert", f"Alert #{a.id}: {a.detector_id or a.detector}", malicious=True)
            add_node(d_id, "domain", dom, malicious=True)
            ts = a.last_seen if a.last_seen.tzinfo else a.last_seen.replace(tzinfo=UTC)
            add_edge(a_id, d_id, "flagged", "", ts)

    # Neighborhood BFS when seed_node is supplied
    selected_nodes: set[str]
    if seed_node and seed_node in node_meta:
        selected_nodes = {seed_node}
        frontier = {seed_node}
        for _ in range(clamped_hops):
            nxt: set[str] = set()
            for n in frontier:
                nxt.update(adj.get(n, set()))
            selected_nodes.update(nxt)
            frontier = nxt
    else:
        selected_nodes = set(node_meta.keys())

    # Filter edges by min_count and selected nodes
    filtered_edges = [
        {
            "source": st["source"],
            "target": st["target"],
            "relation": st["relation"],
            "count": st["count"],
            "rtypes": sorted(st["rtypes"]),
            "first_seen": st["first_seen"],
            "last_seen": st["last_seen"],
        }
        for st in edge_stats.values()
        if st["count"] >= min_count
        and st["source"] in selected_nodes
        and st["target"] in selected_nodes
    ]
    filtered_edges.sort(key=lambda e: int(e["count"]), reverse=True)

    truncated = False
    if len(filtered_edges) > max_edges:
        filtered_edges = filtered_edges[:max_edges]
        truncated = True

    active_node_ids = {e["source"] for e in filtered_edges} | {e["target"] for e in filtered_edges}
    if seed_node and seed_node in node_meta:
        active_node_ids.add(seed_node)

    nodes_out = [node_meta[nid] for nid in sorted(active_node_ids) if nid in node_meta]
    if len(nodes_out) > max_nodes:
        nodes_out = nodes_out[:max_nodes]
        kept_ids = {n["id"] for n in nodes_out}
        filtered_edges = [
            e for e in filtered_edges if e["source"] in kept_ids and e["target"] in kept_ids
        ]
        truncated = True

    return {
        "nodes": nodes_out,
        "edges": filtered_edges,
        "truncated": truncated,
        "limits": {"max_nodes": max_nodes, "max_edges": max_edges, "hops": clamped_hops},
        "window_hours": clamped_hours,
        "hide_hubs": hide_hubs,
        "group_etld1": group_etld1,
    }
