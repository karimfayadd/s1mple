import json
import sys
import urllib.parse
from collections import defaultdict

from intel import classify_finding, max_severity


def registrable(url):
    host = urllib.parse.urlparse(url).netloc.split(":")[0].lower()
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


class Visualizer:
    def __init__(self, db):
        self.db = db

    def _star_links(self, groups, link_type, skip_keys=None):
        links = []
        skip_keys = skip_keys or set()
        for key, rows in groups.items():
            if not key or key in skip_keys or len(rows) < 2:
                continue
            hub = rows[0]["url"]
            for other in rows[1:]:
                if other["url"] != hub:
                    links.append({
                        "source": hub,
                        "target": other["url"],
                        "type": link_type,
                        "label": f"{link_type}: {key}",
                    })
        return links

    def export_html(self, filepath):
        all_obs = self.db.get_all_observations()
        all_subs = self.db.get_subdomains()
        nodes = []

        for obs in all_obs:
            exposure = [x for x in (obs["exposure"] or "").split(",") if x]
            try:
                secrets = json.loads(obs["secrets"]) if obs["secrets"] else {}
            except Exception:
                secrets = {}
            findings = exposure + list(secrets.keys())
            severity = obs["severity"] or max_severity(findings)
            hot = [x for x in findings if classify_finding(x) in ("critical", "high")]
            node = {
                "id": obs["url"],
                "group": obs["dna_hash"] or "unknown",
                "title": obs["title"] or "No Title",
                "favicon": obs["favicon"],
                "phash": obs["phash"],
                "ip": obs["ip"] or "Unknown",
                "asn": obs["asn"] or "",
                "cname": obs["cname"] or "",
                "status": obs["status_code"] or 0,
                "score": obs["security_score"] or 0,
                "severity": severity,
                "findings": {"exposure": exposure, "secrets": list(secrets.keys())},
                "has_vulns": bool(hot),
                "body_hash": obs["body_hash"] or "",
            }
            nodes.append(node)

        links = []
        skip = {"Unknown", "Unknown-DNA", "None", "", None, "unknown"}

        by_dna = defaultdict(list)
        by_ip = defaultdict(list)
        by_fav = defaultdict(list)
        by_body = defaultdict(list)
        by_root = defaultdict(list)
        for obs in all_obs:
            by_dna[obs["dna_hash"]].append(obs)
            if obs["ip"]:
                by_ip[obs["ip"]].append(obs)
            if obs["favicon"] not in skip:
                by_fav[str(obs["favicon"])].append(obs)
            if obs["body_hash"]:
                by_body[obs["body_hash"]].append(obs)
            by_root[registrable(obs["url"])].append(obs)

        links.extend(self._star_links(by_dna, "DNA", skip))
        links.extend(self._star_links(by_ip, "IP", skip))
        links.extend(self._star_links(by_fav, "Favicon", skip))
        links.extend(self._star_links(by_body, "HTML", skip))

        for sub_row in all_subs:
            parent, sub = sub_row["domain"], sub_row["subdomain"]
            source_node = next((n["id"] for n in nodes if urllib.parse.urlparse(n["id"]).netloc == sub), None)
            target_node = next((n["id"] for n in nodes if urllib.parse.urlparse(n["id"]).netloc == parent), None)
            if source_node and target_node and source_node != target_node:
                links.append({"source": source_node, "target": target_node, "type": "Subdomain", "label": "Subdomain"})

        try:
            import imagehash
            for root, group in by_root.items():
                hashed = [obs for obs in group if obs["phash"]]
                for i, o1 in enumerate(hashed):
                    for o2 in hashed[i + 1:]:
                        try:
                            dist = imagehash.hex_to_hash(o1["phash"]) - imagehash.hex_to_hash(o2["phash"])
                            if dist < 5:
                                links.append({
                                    "source": o1["url"],
                                    "target": o2["url"],
                                    "type": "Visuals",
                                    "label": f"pHash Δ{dist}",
                                })
                        except Exception:
                            continue
        except ImportError:
            pass

        # De-duplicate links
        uniq = {}
        for link in links:
            key = tuple(sorted((link["source"], link["target"]))) + (link["type"],)
            uniq[key] = link
        links = list(uniq.values())

        graph_data = json.dumps({"nodes": nodes, "links": links})

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>S1MPLE Infrastructure Intelligence Graph</title>
    <script src="https://d3js.org/d3.v7.min.js"></script>
    <style>
        body {{ margin: 0; background: #010409; color: #c9d1d9; font-family: 'Segoe UI', system-ui; overflow: hidden; }}
        header {{ position: absolute; top: 20px; left: 20px; z-index: 10; background: rgba(13, 17, 23, 0.8); padding: 15px; border-radius: 8px; border: 1px solid #30363d; backdrop-filter: blur(4px); }}
        .controls {{ position: absolute; top: 20px; right: 20px; z-index: 10; display: flex; gap: 10px; }}
        input {{ background: #0d1117; border: 1px solid #30363d; color: white; padding: 8px 12px; border-radius: 6px; outline: none; }}
        button {{ background: #238636; border: none; color: white; padding: 8px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; }}
        button:hover {{ background: #2ea043; }}
        button.active {{ background: #f85149; }}
        button.active:hover {{ background: #da3633; }}
        .legend {{ position: absolute; bottom: 20px; left: 20px; background: rgba(13, 17, 23, 0.8); padding: 15px; border-radius: 8px; border: 1px solid #30363d; font-size: 12px; }}
        .node {{ stroke: #010409; stroke-width: 2px; cursor: pointer; }}
        @keyframes pulsate {{
            0% {{ stroke-width: 4px; stroke-opacity: 1; }}
            50% {{ stroke-width: 10px; stroke-opacity: 0.6; }}
            100% {{ stroke-width: 4px; stroke-opacity: 1; }}
        }}
        .node.vuln {{ stroke: #f85149; stroke-width: 4px; animation: pulsate 1.5s infinite; }}
        .node:hover {{ stroke-width: 4px; }}
        .link {{ stroke: #444c56; stroke-opacity: 0.4; stroke-width: 1.5px; }}
        .link.subdomain {{ stroke-dasharray: 5,5; stroke: #58a6ff; }}
        .link.ip {{ stroke: #d2a8ff; }}
        .label {{ font-size: 11px; fill: #8b949e; pointer-events: none; text-shadow: 0 1px 2px rgba(0,0,0,0.8); }}
        .copy-btn {{ background: #21262d; border: 1px solid #30363d; color: #c9d1d9; padding: 4px 8px; border-radius: 4px; font-size: 10px; cursor: pointer; margin-top: 5px; }}
        #tooltip {{ position: absolute; visibility: hidden; background: #161b22; border: 1px solid #30363d; padding: 12px; border-radius: 8px; font-size: 13px; z-index: 100; box-shadow: 0 10px 30px rgba(0,0,0,0.5); max-width: 360px; }}
        #sidebar {{ position: absolute; top: 100px; left: 20px; width: 280px; max-height: calc(100vh - 150px); background: rgba(13, 17, 23, 0.95); border: 1px solid #30363d; padding: 15px; border-radius: 8px; overflow-y: auto; z-index: 10; display: none; backdrop-filter: blur(4px); }}
        .vuln-item {{ padding: 10px; border-bottom: 1px solid #30363d; cursor: pointer; }}
        .vuln-item:hover {{ background: #1c2128; }}
        .vuln-item h4 {{ margin: 0 0 5px 0; font-size: 13px; color: #f85149; word-break: break-all; }}
        .vuln-item p {{ margin: 0; font-size: 11px; color: #8b949e; }}
    </style>
</head>
<body>
    <header><h1>S1MPLE</h1><p>Infrastructure map</p></header>
    <div class="controls">
        <input type="text" id="search" placeholder="Search URL, IP, or DNA...">
        <button onclick="copyAllFindings()">Copy findings</button>
        <button id="toggleBtn" onclick="toggleVulns()">Filter Vulns</button>
        <button onclick="resetView()">Reset View</button>
    </div>
    <div id="sidebar"></div>
    <div class="legend">
        <b>Connections</b><br>
        <span style="color:#444c56">━━</span> DNA / HTML / Favicon<br>
        <span style="color:#d2a8ff">━━</span> Shared IP<br>
        <span style="color:#58a6ff">----</span> Subdomain<br>
        Pulse = high-severity findings
    </div>
    <div id="tooltip"></div>
    <svg id="canvas"></svg>
    <script>
        const data = {graph_data};
        let width = window.innerWidth, height = window.innerHeight;

        const svg = d3.select("#canvas").attr("width", width).attr("height", height);
        const zoom = d3.zoom().scaleExtent([0.1, 8]).on("zoom", e => container.attr("transform", e.transform));
        svg.call(zoom);

        function copyAllFindings() {{
            const text = data.nodes.filter(n => n.has_vulns).map(n => n.id + ": " + n.findings.exposure.concat(n.findings.secrets).join(", ")).join("\\n");
            navigator.clipboard.writeText(text);
            alert("Copied");
        }}

        const container = svg.append("g");
        const simulation = d3.forceSimulation(data.nodes)
            .force("link", d3.forceLink(data.links).id(d => d.id).distance(140))
            .force("charge", d3.forceManyBody().strength(-320))
            .force("center", d3.forceCenter(width / 2, height / 2))
            .force("collision", d3.forceCollide().radius(42));

        const color = d3.scaleOrdinal(d3.schemeTableau10);
        const link = container.append("g").attr("class", "links")
            .selectAll("line").data(data.links).enter().append("line")
            .attr("class", d => "link " + (d.type === "Subdomain" ? "subdomain" : d.type === "IP" ? "ip" : ""));

        const node = container.append("g").attr("class", "nodes")
            .selectAll("circle").data(data.nodes).enter().append("circle")
            .attr("class", d => "node " + (d.has_vulns ? "vuln" : ""))
            .attr("r", d => d.has_vulns ? 12 : 8)
            .attr("fill", d => color(d.group))
            .on("mouseover", (e, d) => {{
                const findings = d.has_vulns ? `<br><b style="color:#f85149">Findings:</b> ${{d.findings.exposure.concat(d.findings.secrets).join(", ")}}` : "";
                d3.select("#tooltip").style("visibility", "visible")
                    .html(`<b>URL:</b> ${{d.id}}<br>
                          <b>IP:</b> ${{d.ip}} ${{d.asn || ""}}<br>
                          <b>Status:</b> ${{d.status}} | Score ${{d.score}}/100 | ${{d.severity}}<br>
                          <b>DNA:</b> <span style="color:${{color(d.group)}}">${{d.group}}</span><br>
                          <b>Title:</b> ${{d.title}}
                          ${{findings}}`);
            }})
            .on("mousemove", e => d3.select("#tooltip").style("top", (e.pageY-10)+"px").style("left", (e.pageX+10)+"px"))
            .on("mouseout", () => d3.select("#tooltip").style("visibility", "hidden"))
            .call(d3.drag().on("start", dragStart).on("drag", dragged).on("end", dragEnd));

        const label = container.append("g").attr("class", "labels")
            .selectAll("text").data(data.nodes).enter().append("text")
            .attr("class", "label").attr("dx", 14).attr("dy", ".35em")
            .text(d => d.id.replace(/^https?:\\/\\//, ''));

        simulation.on("tick", () => {{
            link.attr("x1", d => d.source.x).attr("y1", d => d.source.y).attr("x2", d => d.target.x).attr("y2", d => d.target.y);
            node.attr("cx", d => d.x).attr("cy", d => d.y);
            label.attr("x", d => d.x).attr("y", d => d.y);
        }});

        function dragStart(e, d) {{ if (!e.active) simulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; }}
        function dragged(e, d) {{ d.fx = e.x; d.fy = e.y; }}
        function dragEnd(e, d) {{ if (!e.active) simulation.alphaTarget(0); d.fx = null; d.fy = null; }}
        function resetView() {{ svg.transition().duration(750).call(zoom.transform, d3.zoomIdentity); }}
        function focusNode(id) {{
            const target = data.nodes.find(n => n.id === id);
            if (target) {{
                const k = 2;
                const x = width / 2 - target.x * k;
                const y = height / 2 - target.y * k;
                svg.transition().duration(1000).call(zoom.transform, d3.zoomIdentity.translate(x, y).scale(k));
            }}
        }}
        function toggleVulns() {{
            const btn = d3.select("#toggleBtn");
            const active = !btn.classed("active");
            btn.classed("active", active).text(active ? "Show All" : "Filter Vulns");
            node.transition().duration(500).style("opacity", d => active ? (d.has_vulns ? 1 : 0.05) : 1);
            label.transition().duration(500).style("opacity", d => active ? (d.has_vulns ? 1 : 0.05) : 1);
            link.transition().duration(500).style("opacity", d => active ? (d.source.has_vulns && d.target.has_vulns ? 0.4 : 0.05) : 0.4);
        }}

        const vulnNodes = data.nodes.filter(n => n.has_vulns);
        if (vulnNodes.length > 0) {{
            const sidebar = d3.select("#sidebar").style("display", "block");
            sidebar.append("div").style("font-weight", "bold").style("margin-bottom", "10px").style("color", "#f85149").text("Findings (" + vulnNodes.length + ")");
            vulnNodes.forEach(n => {{
                const item = sidebar.append("div").attr("class", "vuln-item");
                item.on("click", () => focusNode(n.id));
                item.append("h4").text(n.id.replace(/^https?:\\/\\//, ''));
                const findings = n.findings.exposure.concat(n.findings.secrets).join(", ");
                item.append("p").text((n.severity || "high") + " · " + findings);
                item.append("button").attr("class", "copy-btn").text("Copy URL & Findings").on("click", (e) => {{
                    e.stopPropagation();
                    navigator.clipboard.writeText(n.id + " | " + findings);
                }});
            }});
        }}

        d3.select("#search").on("keyup", function() {{
            const term = this.value.toLowerCase();
            const onlyVulns = d3.select("#toggleBtn").classed("active");
            const match = d => (d.id + " " + d.group + " " + (d.ip || "") + " " + (d.title || "")).toLowerCase().includes(term);
            node.style("opacity", d => (match(d) && (!onlyVulns || d.has_vulns)) ? 1 : 0.1);
            label.style("opacity", d => (match(d) && (!onlyVulns || d.has_vulns)) ? 1 : 0.1);
            link.style("opacity", d => ((match(d.source) || match(d.target)) && (!onlyVulns || (d.source.has_vulns && d.target.has_vulns))) ? 1 : 0.1);
        }});

        window.addEventListener("resize", () => {{
            width = window.innerWidth; height = window.innerHeight;
            svg.attr("width", width).attr("height", height);
            simulation.force("center", d3.forceCenter(width / 2, height / 2)).restart();
        }});
    </script>
</body>
</html>"""
        with open(filepath, "w", encoding="utf-8") as handle:
            handle.write(html_content)
        print(f"[+] graph exported: {filepath}", file=sys.stderr)
