"""Rebuild the exported questions and dashboards in an initialized demo Metabase."""

import argparse
import json
import urllib.error
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EXPORT = ROOT / "metabase-export"
DATA = ROOT / "demo-data" / "manifest.json"


def read_env(path):
    values = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


class Metabase:
    def __init__(self, base):
        self.base = base.rstrip("/") + "/api"
        self.session = None

    def call(self, method, path, payload=None):
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"}
        if self.session:
            headers["X-Metabase-Session"] = self.session
        request = urllib.request.Request(self.base + path, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                content = response.read()
                return json.loads(content) if content else None
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"Metabase {method} {path}: HTTP {error.code}: {error.read().decode('utf-8', errors='replace')[:500]}") from error


def entries(result):
    return result["data"] if isinstance(result, dict) else result


def fixed_sql(sql, manifest):
    ranges = manifest["ranges_utc"]
    start = min(value[0][:10] for value in ranges.values())
    end = max(value[1][:10] for value in ranges.values())
    # The upper bound is exclusive. A fixed date after the latest observation
    # keeps the original query semantics and leaves dashboard filters editable.
    from datetime import date, timedelta
    end = (date.fromisoformat(end) + timedelta(days=1)).isoformat()
    sql = sql.replace("CURRENT_TIMESTAMP - INTERVAL '7 days'", f"TIMESTAMPTZ '{start} 00:00:00+00'")
    sql = sql.replace("CURRENT_TIMESTAMP", f"TIMESTAMPTZ '{end} 00:00:00+00'")
    return sql


def remap_source_ids(value, source_card_ids):
    """Replace Metabase's embedded card:ID references in card overrides."""
    if isinstance(value, dict):
        return {key: remap_source_ids(item, source_card_ids) for key, item in value.items()}
    if isinstance(value, list):
        return [remap_source_ids(item, source_card_ids) for item in value]
    if isinstance(value, str) and value.startswith("card:"):
        source_id = int(value.split(":", 1)[1])
        return f"card:{source_card_ids[source_id]}"
    return value


def main(env_path, login_path):
    env = read_env(env_path)
    login = login_path.read_text(encoding="utf-8-sig").splitlines()
    if len(login) < 2:
        raise ValueError("Login file needs email and password on separate lines")
    api = Metabase(f"http://127.0.0.1:{env.get('DEMO_METABASE_PORT', '3001')}")
    api.session = api.call("POST", "/session", {"username": login[0], "password": login[1]})["id"]

    databases = entries(api.call("GET", "/database"))
    database = next((item for item in databases if item["name"] == "Sahabino Demo"), None)
    if database is None:
        database = api.call("POST", "/database", {
            "name": "Sahabino Demo", "engine": "postgres",
            "details": {"host": "postgres", "port": 5432, "dbname": "sahabino_demo_db",
                        "user": env.get("DEMO_POSTGRES_USER", "sahabino_demo"),
                        "password": env["DEMO_POSTGRES_PASSWORD"]},
            "is_full_sync": True, "is_on_demand": False,
        })
    db_id = database["id"]

    collection_names = json.loads((EXPORT / "collections.json").read_text(encoding="utf-8"))
    collections = entries(api.call("GET", "/collection"))
    parent = next((item for item in collections if item["name"] in
                   ("Sahabino Demo", collection_names["5"])), None)
    if parent is None:
        parent = api.call("POST", "/collection", {"name": collection_names["5"], "color": "#509EE2"})
    elif parent["name"] != collection_names["5"]:
        parent = api.call("PUT", f"/collection/{parent['id']}", {"name": collection_names["5"]})
    collection_ids = {5: parent["id"]}
    collections = entries(api.call("GET", "/collection"))
    for source_id in (6, 8, 9, 7):
        name = collection_names[str(source_id)]
        child = next((item for item in collections if item["name"] == name
                      and item.get("location") == f"/{parent['id']}/"), None)
        if child is None:
            child = api.call("POST", "/collection", {"name": name, "parent_id": parent["id"]})
        collection_ids[source_id] = child["id"]

    relevant_ids = set(collection_ids.values())
    existing_cards = {item["name"]: item for item in entries(api.call("GET", "/card"))
                      if item.get("collection_id") in relevant_ids}
    manifest = json.loads(DATA.read_text(encoding="utf-8"))
    card_ids = {}
    source_card_ids = {}
    changed = 0
    for path in sorted((EXPORT / "questions").glob("*.json")):
        metadata = json.loads(path.read_text(encoding="utf-8"))
        sql = fixed_sql(path.with_suffix(".sql").read_text(encoding="utf-8"), manifest)
        query = {"database": db_id, "lib/type": "mbql/query",
                 "stages": [{"native": sql, "lib/type": "mbql.stage/native",
                             "template-tags": metadata["template_tags"]}]}
        payload = {"name": metadata["name"], "description": metadata["description"],
                   "collection_id": collection_ids[metadata["source_collection_id"]], "dataset_query": query,
                   "display": metadata["display"],
                   "visualization_settings": metadata["visualization_settings"],
                   "parameters": metadata["parameters"]}
        current = existing_cards.get(metadata["name"]) or existing_cards.get(metadata["original_name"])
        if current:
            card = api.call("PUT", f"/card/{current['id']}", payload)
        else:
            card = api.call("POST", "/card", payload)
        card_ids[path.stem] = card["id"]
        source_card_ids[metadata["source_id"]] = card["id"]
        changed += 1

    existing_dashboards = {item["name"]: item for item in entries(api.call("GET", "/dashboard"))
                           if item.get("collection_id") in relevant_ids}
    placements = 0
    for path in sorted((EXPORT / "dashboards").glob("*.json")):
        definition = json.loads(path.read_text(encoding="utf-8"))
        current = existing_dashboards.get(definition["name"]) or existing_dashboards.get(definition["original_name"])
        if current is None:
            current = api.call("POST", "/dashboard", {"name": definition["name"],
                "description": definition["description"],
                "collection_id": collection_ids[definition["source_collection_id"]]})
        existing = api.call("GET", f"/dashboard/{current['id']}")
        old_cards = {}
        for old in existing.get("dashcards", []):
            old_cards.setdefault((old.get("card_id"), old.get("row"), old.get("col")), []).append(old["id"])
        dashcards = []
        for item in definition["cards"]:
            card_id = card_ids[item["question"]]
            mappings = [{**mapping, "card_id": card_ids[mapping["card_id"]]}
                        for mapping in item["parameter_mappings"]]
            previous = old_cards.get((card_id, item["row"], item["col"]), [])
            dashcards.append({"id": previous.pop() if previous else -(len(dashcards) + 1),
                "card_id": card_id, "row": item["row"], "col": item["col"],
                "size_x": item["size_x"], "size_y": item["size_y"],
                "visualization_settings": remap_source_ids(item["visualization_settings"], source_card_ids),
                "parameter_mappings": mappings})
        api.call("PUT", f"/dashboard/{current['id']}", {
            "name": definition["name"], "description": definition["description"],
            "collection_id": collection_ids[definition["source_collection_id"]],
            "parameters": definition["parameters"], "dashcards": dashcards,
            "width": definition["width"],
            "auto_apply_filters": definition["auto_apply_filters"]})
        placements += len(dashcards)
    print(f"Provisioned {changed} questions, 7 dashboards and {placements} card placements")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", type=Path, required=True)
    parser.add_argument("--login", type=Path, required=True)
    arguments = parser.parse_args()
    main(arguments.env, arguments.login)
