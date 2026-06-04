import json
import os
import imagehash
import urllib.parse

class Visualizer:
    def __init__(self, db):
        self.db = db

    def export_html(self, filepath):
        all_obs = self.db.get_all_observations()
        all_subs = self.db.get_subdomains()
        nodes = []
        links = []
        
        # Pre-calculate nodes
        for obs in all_obs:
            exposure = obs['exposure'].split(",") if obs['exposure'] else []
            secrets = json.loads(obs['secrets']) if obs['secrets'] else {}
            has_vulns = len(exposure) > 0 or len(secrets) > 0
            
            nodes.append({
                "id": obs['url'], 
                "group": obs['dna_hash'], 
                "title": obs['title'] or "No Title",
                "favicon": obs['favicon'],
                "phash": obs['phash'],
                "ip": obs['ip'] or "Unknown",
                "findings": {"exposure": exposure, "secrets": list(secrets.keys())},
                "has_vulns": has_vulns
            })

        # Link Subdomains to Parent Domains
        for sub_row in all_subs:
            parent, sub = sub_row['domain'], sub_row['subdomain']
            
            # Find actual node URLs (IDs) that match these hostnames precisely
            source_node = next((n['id'] for n in nodes if urllib.parse.urlparse(n['id']).netloc == sub), None)
            target_node = next((n['id'] for n in nodes if urllib.parse.urlparse(n['id']).netloc == parent), None)
            
            if source_node and target_node and source_node != target_node:
                links.append({"source": source_node, "target": target_node, "type": "Subdomain"})

        # Multi-pivot Relationship Engine (Pro linking)
        for i in range(len(all_obs)):
            for j in range(i + 1, len(all_obs)):
                o1, o2 = all_obs[i], all_obs[j]
                reasons = []
                
                # Link by DNA
                if o1['dna_hash'] == o2['dna_hash'] and o1['dna_hash'] != "Unknown-DNA":
                    reasons.append("DNA")
                # Link by Favicon
                if o1['favicon'] == o2['favicon'] and o1['favicon'] not in [None, "None", "Unknown", ""]:
                    reasons.append("Favicon")
                # Link by Visual Similarity (pHash distance)
                if o1['phash'] and o2['phash']:
                    try:
                        dist = imagehash.hex_to_hash(o1['phash']) - imagehash.hex_to_hash(o2['phash'])
                        if dist < 5: reasons.append("Visuals")
                    except: pass
                
                if reasons:
                    links.append({"source": o1['url'], "target": o2['url'], "type": "DNA", "label": ", ".join(reasons)})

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
        .node {{ stroke: #010409; stroke-width: 2px; cursor: pointer; transition: all 0.3s; }}
        @keyframes pulsate {{
            0% {{ stroke-width: 4px; stroke-opacity: 1; }}
            50% {{ stroke-width: 10px; stroke-opacity: 0.6; }}
            100% {{ stroke-width: 4px; stroke-opacity: 1; }}
        }}
        .node.vuln {{ stroke: #f85149; stroke-width: 4px; animation: pulsate 1.5s infinite; }}
        .node:hover {{ r: 16px !important; stroke-width: 4px; }}
        .link {{ stroke: #444c56; stroke-opacity: 0.4; stroke-width: 1.5px; }}
        .link.subdomain {{ stroke-dasharray: 5,5; stroke: #58a6ff; }}
        .label {{ font-size: 11px; fill: #8b949e; pointer-events: none; text-shadow: 0 1px 2px rgba(0,0,0,0.8); }}
        .copy-btn {{ background: #21262d; border: 1px solid #30363d; color: #c9d1d9; padding: 4px 8px; border-radius: 4px; font-size: 10px; cursor: pointer; margin-top: 5px; }}
        #tooltip {{ position: absolute; visibility: hidden; background: #161b22; border: 1px solid #30363d; padding: 12px; border-radius: 8px; font-size: 13px; z-index: 100; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }}
        #sidebar {{ position: absolute; top: 100px; left: 20px; width: 280px; max-height: calc(100vh - 150px); background: rgba(13, 17, 23, 0.95); border: 1px solid #30363d; padding: 15px; border-radius: 8px; overflow-y: auto; z-index: 10; display: none; backdrop-filter: blur(4px); }}
        .vuln-item {{ padding: 10px; border-bottom: 1px solid #30363d; cursor: pointer; transition: background 0.2s; }}
        .vuln-item:hover {{ background: #1c2128; }}
        .vuln-item h4 {{ margin: 0 0 5px 0; font-size: 13px; color: #f85149; word-break: break-all; }}
        .vuln-item p {{ margin: 0; font-size: 11px; color: #8b949e; }}
    </style>
</head>
<body>
    <header><h1>S1MPLE Intelligence</h1><p>Recon Discovery Map</p></header>
    <div class="controls">
        <input type="text" id="search" placeholder="Search URL or DNA...">
        <button onclick="copyAllFindings()">Copy All Findings</button>
        <button id="toggleBtn" onclick="toggleVulns()">Filter Vulns</button>
        <button onclick="resetView()">Reset View</button>
    </div>
    <div id="sidebar"></div>
    <div class="legend">
        <b>Connection Types:</b><br>
        <span style="color:#444c56">━━</span> Infrastructure/DNA<br>
        <span style="color:#58a6ff">----</span> Subdomain Relationship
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
            alert("All findings copied to clipboard");
        }}

        const container = svg.append("g");

        const simulation = d3.forceSimulation(data.nodes)
            .force("link", d3.forceLink(data.links).id(d => d.id).distance(150))
            .force("charge", d3.forceManyBody().strength(-400))
            .force("center", d3.forceCenter(width / 2, height / 2))
            .force("collision", d3.forceCollide().radius(50));

        const color = d3.scaleOrdinal(d3.schemeTableau10);

        const link = container.append("g").attr("class", "links")
            .selectAll("line").data(data.links).enter().append("line")
            .attr("class", d => "link " + (d.type === "Subdomain" ? "subdomain" : ""));

        const node = container.append("g").attr("class", "nodes")
            .selectAll("circle").data(data.nodes).enter().append("circle")
            .attr("class", d => "node " + (d.has_vulns ? "vuln" : ""))
            .attr("r", d => d.has_vulns ? 12 : 9)
            .attr("fill", d => color(d.group))
            .on("mouseover", (e, d) => {{
                const findings = d.has_vulns ? `<br><b style="color:#f85149">Findings:</b> ${{d.findings.exposure.concat(d.findings.secrets).join(", ")}}` : "";
                d3.select("#tooltip").style("visibility", "visible")
                    .html(`<b>URL:</b> ${{d.id}}<br>
                          <b>IP:</b> ${{d.ip}}<br>
                          <b>DNA Hash:</b> <span style="color:${{color(d.group)}}">${{d.group}}</span><br>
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

        // Populate Sidebar with vulnerabilities
        const vulnNodes = data.nodes.filter(n => n.has_vulns);
        if (vulnNodes.length > 0) {{
            const sidebar = d3.select("#sidebar").style("display", "block");
            sidebar.append("div").style("font-weight", "bold").style("margin-bottom", "10px").style("color", "#f85149").text("CRITICAL FINDINGS (" + vulnNodes.length + ")");
            vulnNodes.forEach(n => {{
                const item = sidebar.append("div").attr("class", "vuln-item");
                item.on("click", () => focusNode(n.id));
                item.append("h4").text(n.id.replace(/^https?:\/\//, ''));
                const findings = n.findings.exposure.concat(n.findings.secrets).join(", ");
                item.append("p").text(findings);
                item.append("button").attr("class", "copy-btn").text("Copy URL & Findings").on("click", (e) => {{
                    e.stopPropagation();
                    navigator.clipboard.writeText(n.id + " | " + findings);
                }});
            }});
        }}

        d3.select("#search").on("keyup", function() {{
            const term = this.value.toLowerCase();
            const onlyVulns = d3.select("#toggleBtn").classed("active");
            node.style("opacity", d => ( (d.id.toLowerCase().includes(term) || d.group.toLowerCase().includes(term)) && (!onlyVulns || d.has_vulns) ) ? 1 : 0.1);
            label.style("opacity", d => ( (d.id.toLowerCase().includes(term) || d.group.toLowerCase().includes(term)) && (!onlyVulns || d.has_vulns) ) ? 1 : 0.1);
            link.style("opacity", d => ( (d.source.id.toLowerCase().includes(term) || d.target.id.toLowerCase().includes(term)) && (!onlyVulns || (d.source.has_vulns && d.target.has_vulns)) ) ? 1 : 0.1);
        }});

        window.addEventListener("resize", () => {{
            width = window.innerWidth; height = window.innerHeight;
            svg.attr("width", width).attr("height", height);
            simulation.force("center", d3.forceCenter(width / 2, height / 2)).restart();
        }});
    </script>
</body>
</html>"""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_content)
        print(f"[+] Interactive infrastructure graph exported to: {filepath}")