"""Export a publishable, numeric snapshot from the running PostgreSQL container."""

import csv
import hashlib
import io
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "demo-data"
TABLES = {
    "applications": "id, title, package_name, category, crawl_enabled, network_analysis_enabled, created_at, updated_at",
    "app_metrics": "id, app_id, min_installs, real_installs, score, ratings, reviews_count, version, ad_supported, store_updated_at, scraped_at",
    "reviews": "review_id, app_id, user_name, score, thumbs_up_count, content, review_at, scraped_at",
    "network_metrics": "id, app_id, scenario, pcap_filename, pcap_hash, handshake_rtt_avg, retransmission_count, zero_window_event_count, tcp_reset_drops, total_transferred_bytes, total_payload_bytes, overhead_ratio, dominant_server_port, analyzed_at",
}


def read_table(table, columns):
    sql = f"COPY (SELECT {columns} FROM {table} ORDER BY 1) TO STDOUT WITH CSV HEADER"
    command = ["docker", "exec", "sahabino_postgres", "sh", "-c",
               'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -c "$1"',
               "sh", sql]
    result = subprocess.run(command, capture_output=True, check=True)
    return list(csv.DictReader(io.StringIO(result.stdout.decode("utf-8"))))


def write_table(name, rows, columns):
    with (OUTPUT / f"{name}.csv").open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def hour_utc(value):
    if not value:
        return ""
    normalized = value.replace(" ", "T")
    if normalized.endswith("+00"):
        normalized += ":00"
    normalized = re.sub(r"\.(\d{1,5})(?=[+-])", lambda match: "." + match.group(1).ljust(6, "0"), normalized)
    timestamp = datetime.fromisoformat(normalized)
    return timestamp.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0).isoformat()


def main():
    OUTPUT.mkdir(exist_ok=True)
    source = {table: read_table(table, columns) for table, columns in TABLES.items()}
    app_ids = {row["id"]: str(index) for index, row in enumerate(source["applications"], 1)}

    applications = []
    for row in source["applications"]:
        applications.append({**row, "id": app_ids[row["id"]]})

    metrics = []
    for index, row in enumerate(source["app_metrics"], 1):
        metrics.append({**row, "id": str(index), "app_id": app_ids[row["app_id"]]})

    reviews = []
    for index, row in enumerate(source["reviews"], 1):
        reviews.append({
            "review_id": f"demo-review-{index:06d}",
            "app_id": app_ids[row["app_id"]],
            "score": row["score"],
            "thumbs_up_count": row["thumbs_up_count"],
            "review_at": hour_utc(row["review_at"]),
            "scraped_at": hour_utc(row["scraped_at"]),
        })

    network = []
    for index, row in enumerate(source["network_metrics"], 1):
        synthetic = f"demo-capture-{index:03d}"
        network.append({**row, "id": str(index), "app_id": app_ids[row["app_id"]],
                        "pcap_filename": synthetic,
                        "pcap_hash": hashlib.sha256(synthetic.encode("ascii")).hexdigest()})

    for name, rows in (("applications", applications), ("app_metrics", metrics),
                       ("reviews", reviews), ("network_metrics", network)):
        write_table(name, rows, list(rows[0]))

    summary = {
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "counts": {name: len(rows) for name, rows in source.items()},
        "ranges_utc": {
            "app_metrics.scraped_at": [min(row["scraped_at"] for row in metrics), max(row["scraped_at"] for row in metrics)],
            "reviews.review_at": [min(row["review_at"] for row in reviews if row["review_at"]), max(row["review_at"] for row in reviews if row["review_at"])],
            "network_metrics.analyzed_at": [min(row["analyzed_at"] for row in network), max(row["analyzed_at"] for row in network)],
        },
    }
    (OUTPUT / "manifest.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
