"""Export selected Metabase cards and dashboards via its local API.

Usage: python scripts/export_metabase.py PATH_TO_PRIVATE_LOGIN_FILE
The login file contains the admin email and password on separate lines.
"""

import json
import re
import sys
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "metabase-export"
BASE = "http://localhost:3000/api"


def request(path, session=None, payload=None):
    headers = {"Content-Type": "application/json"}
    if session:
        headers["X-Metabase-Session"] = session
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    with urllib.request.urlopen(urllib.request.Request(BASE + path, data=body, headers=headers), timeout=30) as response:
        return json.load(response)


def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60] or "item"


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main(login_path):
    credentials = Path(login_path).read_text(encoding="utf-8").splitlines()
    if len(credentials) < 2:
        raise ValueError("Login file must contain email and password on separate lines")
    session = request("/session", payload={"username": credentials[0], "password": credentials[1]})["id"]
    cards = request("/card", session)
    dashboards = request("/dashboard", session)
    if isinstance(cards, dict):
        cards = cards["data"]
    if isinstance(dashboards, dict):
        dashboards = dashboards["data"]
    # Collection 2 contains Metabase's bundled sample data, unrelated to Sahabino.
    cards = [card for card in cards if card.get("collection_id") in {6, 7, 8, 9}]
    dashboards = [dashboard for dashboard in dashboards if dashboard.get("collection_id") in {6, 7, 8, 9}]
    if len(cards) != 28 or len(dashboards) != 7:
        raise ValueError(f"Expected 28 cards and 7 dashboards; API returned {len(cards)} and {len(dashboards)}")

    OUTPUT.mkdir(exist_ok=True)
    (OUTPUT / "questions").mkdir(exist_ok=True)
    (OUTPUT / "dashboards").mkdir(exist_ok=True)
    existing_questions = {
        data["source_id"]: (path.stem, data)
        for path in (OUTPUT / "questions").glob("*.json")
        if (data := json.loads(path.read_text(encoding="utf-8"))).get("source_id") is not None
    }
    existing_dashboards = {
        data["source_id"]: (path.stem, data)
        for path in (OUTPUT / "dashboards").glob("*.json")
        if (data := json.loads(path.read_text(encoding="utf-8"))).get("source_id") is not None
    }
    card_names = {}
    for index, listing in enumerate(sorted(cards, key=lambda card: card["id"]), 1):
        card = request(f"/card/{listing['id']}", session)
        query = card["dataset_query"]
        native_stages = [stage for stage in query.get("stages", []) if "native" in stage]
        native = native_stages[0] if len(native_stages) == 1 else query.get("native")
        if not native:
            raise ValueError(f"Question {index} is not a native SQL question")
        stem, previous = existing_questions.get(card["id"], (f"{index:02d}-{slug(card['name'])}", {}))
        card_names[card["id"]] = stem
        sql = native.get("query", native.get("native"))
        (OUTPUT / "questions" / f"{stem}.sql").write_text(sql.rstrip() + "\n", encoding="utf-8")
        write_json(OUTPUT / "questions" / f"{stem}.json", {
            "name": card["name"],
            "source_id": card["id"],
            "source_collection_id": card["collection_id"],
            "original_name": previous.get("original_name", card["name"]),
            "description": card.get("description"),
            "display": card.get("display"),
            "visualization_settings": card.get("visualization_settings", {}),
            "template_tags": native.get("template-tags", {}),
            "database_id": query.get("database"),
            "parameters": card.get("parameters", []),
        })

    card_total = 0
    for index, listing in enumerate(sorted(dashboards, key=lambda dashboard: dashboard["id"]), 1):
        dashboard = request(f"/dashboard/{listing['id']}", session)
        dashcards = dashboard.get("dashcards", dashboard.get("ordered_cards", []))
        card_total += len(dashcards)
        layout = []
        for item in dashcards:
            card_id = item.get("card_id")
            if card_id is not None and card_id not in card_names:
                raise ValueError(f"Dashboard references unexported question {card_id}")
            mappings = []
            for mapping in item.get("parameter_mappings", []):
                mappings.append({**mapping, "card_id": card_names.get(mapping.get("card_id"))})
            layout.append({
                "question": card_names.get(card_id),
                "row": item.get("row"), "col": item.get("col"),
                "size_x": item.get("size_x"), "size_y": item.get("size_y"),
                "visualization_settings": item.get("visualization_settings", {}),
                "parameter_mappings": mappings,
                "series": [card_names.get(series["id"]) for series in item.get("series", [])],
                "text": item.get("visualization_settings", {}).get("text"),
            })
        stem, previous = existing_dashboards.get(dashboard["id"],
                                                 (f"{index:02d}-{slug(dashboard['name'])}", {}))
        write_json(OUTPUT / "dashboards" / f"{stem}.json", {
            "name": dashboard["name"],
            "source_id": dashboard["id"],
            "source_collection_id": dashboard["collection_id"],
            "original_name": previous.get("original_name", dashboard["name"]),
            "description": dashboard.get("description"),
            "parameters": dashboard.get("parameters", []),
            "width": dashboard.get("width"),
            "auto_apply_filters": dashboard.get("auto_apply_filters"),
            "tabs": dashboard.get("tabs", []),
            "cards": layout,
        })
    write_json(OUTPUT / "manifest.json", {"questions": len(cards), "dashboards": len(dashboards),
                                               "dashboard_cards": card_total})
    write_json(OUTPUT / "collections.json", {
        str(collection["id"]): collection["name"]
        for collection in request("/collection", session)
        if collection["id"] in {5, 6, 7, 8, 9}
    })
    print(f"Exported {len(cards)} questions and {len(dashboards)} dashboards")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Pass the path to a private login file")
    main(sys.argv[1])
