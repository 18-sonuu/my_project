from pathlib import Path
import os
import tempfile
from flask import Flask, render_template, request, send_file, flash, redirect, url_for
from werkzeug.utils import secure_filename

from packet_analyzer.dpi import DPIEngine, DPIConfig

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "packet-analyzer-demo-key")
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

ALLOWED_EXTENSIONS = {"pcap", "cap"}


def allowed_file(name: str) -> bool:
    return "." in name and name.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def run_analysis(path: str, block_domains: list[str], block_apps: list[str], block_ips: list[str], block_ports: list[int]):
    engine = DPIEngine(DPIConfig(verbose=False))
    engine.initialize()
    for value in block_domains:
        if value.strip():
            engine.block_domain(value.strip())
    for value in block_apps:
        if value.strip():
            engine.block_app(value.strip())
    for value in block_ips:
        if value.strip():
            engine.block_ip(value.strip())
    for value in block_ports:
        try:
            engine.block_port(int(value))
        except (TypeError, ValueError):
            pass

    output_path = path + ".filtered.pcap"
    engine.process_file(path, output_path)

    stats = dict(engine.stats)
    total = stats["total_packets"]
    stats["drop_rate"] = round((100 * stats["dropped_packets"] / total) if total else 0, 2)

    conn_stats = engine.tracker.stats()
    applications = {}
    domains = {}
    blocked = []
    for conn in engine.tracker.connections.values():
        app_name = conn.app_type.value
        applications[app_name] = applications.get(app_name, 0) + 1
        if conn.sni:
            domains[conn.sni] = domains.get(conn.sni, 0) + 1
        if getattr(conn, "state", None) and str(conn.state).endswith("BLOCKED"):
            blocked.append({"app": app_name, "domain": conn.sni or "—"})

    return stats, conn_stats, applications, domains, blocked, output_path


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "GET":
        return render_template("index.html")

    upload = request.files.get("pcap_file")
    if not upload or not upload.filename:
        flash("Please choose a PCAP file.", "error")
        return redirect(url_for("index"))
    if not allowed_file(upload.filename):
        flash("Only .pcap and .cap files are supported.", "error")
        return redirect(url_for("index"))

    workdir = tempfile.mkdtemp(prefix="packet_analyzer_")
    filename = secure_filename(upload.filename)
    input_path = os.path.join(workdir, filename)
    upload.save(input_path)

    def lines(name):
        values = []
        for value in request.form.getlist(name):
            values.extend(line.strip() for line in value.splitlines() if line.strip())
        return values

    block_domains = lines("block_domain")
    block_apps = lines("block_app")
    block_ips = lines("block_ip")
    block_ports = lines("block_port")

    try:
        stats, conn_stats, applications, domains, blocked, output_path = run_analysis(
            input_path, block_domains, block_apps, block_ips, block_ports
        )
    except Exception as exc:
        flash(f"Analysis failed: {exc}", "error")
        return redirect(url_for("index"))

    return render_template(
        "results.html",
        filename=filename,
        stats=stats,
        conn_stats=conn_stats,
        applications=sorted(applications.items(), key=lambda x: x[1], reverse=True),
        domains=sorted(domains.items(), key=lambda x: x[1], reverse=True)[:20],
        blocked=blocked,
        download_name=Path(filename).stem + "_filtered.pcap",
        output_path=output_path,
    )


@app.route("/download")
def download():
    path = request.args.get("path", "")
    name = request.args.get("name", "filtered.pcap")
    if not path or not os.path.isfile(path) or not path.endswith(".filtered.pcap"):
        flash("Filtered PCAP is no longer available. Please analyze the file again.", "error")
        return redirect(url_for("index"))
    return send_file(path, as_attachment=True, download_name=secure_filename(name), mimetype="application/vnd.tcpdump.pcap")


@app.errorhandler(413)
def too_large(_):
    flash("File is too large. Maximum upload size is 50 MB.", "error")
    return redirect(url_for("index"))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=True)
