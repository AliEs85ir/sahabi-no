"""Apply reviewed Persian display copy to the existing live Metabase and export files.

The numeric IDs identify the original 28 questions and seven dashboards. SQL,
technical template-tag names, parameter IDs, card IDs and layout stay unchanged.
"""

import argparse
import copy
import json
from pathlib import Path

from metabase_fa_content import AXES, COLLECTIONS, COLUMNS, DASHBOARDS, FILTERS, FILTER_VALUES, QUESTIONS
from provision_demo import Metabase


ROOT = Path(__file__).resolve().parents[1]
EXPORT = ROOT / "metabase-export"


def localized_settings(settings, card_id, column_names):
    result = copy.deepcopy(settings)
    columns = result.setdefault("column_settings", {})
    for name in column_names:
        if name not in COLUMNS:
            raise ValueError(f"Missing Persian label for column {name}")
        columns.setdefault(json.dumps(["name", name], separators=(",", ":")), {})["column_title"] = COLUMNS[name]
    if card_id in AXES:
        result["graph.x_axis.title_text"], result["graph.y_axis.title_text"] = AXES[card_id]
    return result


def translated_parameters(parameters):
    result = copy.deepcopy(parameters)
    for parameter in result:
        key = parameter.get("slug")
        if key in FILTERS:
            parameter["name"] = FILTERS[key]
        choices = parameter.get("values_source_config", {}).get("values", [])
        for choice in choices:
            if len(choice) > 1 and choice[1] in FILTER_VALUES:
                choice[1] = FILTER_VALUES[choice[1]]
    return result


def main(login_path):
    login = login_path.read_text(encoding="utf-8-sig").splitlines()
    api = Metabase("http://127.0.0.1:3000")
    api.session = api.call("POST", "/session", {"username": login[0], "password": login[1]})["id"]

    question_files = sorted((EXPORT / "questions").glob("*.json"))
    dashboard_files = sorted((EXPORT / "dashboards").glob("*.json"))
    if len(question_files) != 28 or len(dashboard_files) != 7:
        raise ValueError("Unexpected export inventory")
    updates = {}
    for card_id in QUESTIONS:
        path = question_files[card_id - 40]
        metadata = json.loads(path.read_text(encoding="utf-8"))
        card = api.call("GET", f"/card/{card_id}")
        if card["name"] not in (metadata.get("original_name", metadata["name"]), QUESTIONS[card_id][0]):
            raise ValueError(f"Question {card_id} no longer matches the export")
        query = copy.deepcopy(card["dataset_query"])
        stages = [stage for stage in query.get("stages", []) if "native" in stage]
        if len(stages) != 1 or stages[0]["native"].rstrip() != path.with_suffix(".sql").read_text(encoding="utf-8").rstrip():
            raise ValueError(f"SQL changed for question {card_id}; inspect before localization")
        for tag in stages[0]["template-tags"]:
            tag["display-name"] = FILTERS[tag["name"]]
        columns = [column["name"] for column in card["result_metadata"] or []]
        metadata.update({
            "source_id": card_id,
            "source_collection_id": card["collection_id"],
            "original_name": metadata.get("original_name", metadata["name"]),
            "name": QUESTIONS[card_id][0],
            "description": QUESTIONS[card_id][1],
            "visualization_settings": localized_settings(card["visualization_settings"], card_id, columns),
            "template_tags": stages[0]["template-tags"],
            "parameters": translated_parameters(card.get("parameters", [])),
        })
        updates[path] = metadata

    for dashboard_id in DASHBOARDS:
        path = dashboard_files[dashboard_id - 2]
        definition = json.loads(path.read_text(encoding="utf-8"))
        dashboard = api.call("GET", f"/dashboard/{dashboard_id}")
        if dashboard["name"] not in (definition.get("original_name", definition["name"]), DASHBOARDS[dashboard_id][0]):
            raise ValueError(f"Dashboard {dashboard_id} no longer matches the export")
        definition.update({
            "source_id": dashboard_id,
            "source_collection_id": dashboard["collection_id"],
            "original_name": definition.get("original_name", definition["name"]),
            "name": DASHBOARDS[dashboard_id][0],
            "description": DASHBOARDS[dashboard_id][1],
            "parameters": translated_parameters(dashboard["parameters"]),
        })
        for item in definition["cards"]:
            if item["visualization_settings"].get("visualization", {}).get("display") == "bar":
                settings = item["visualization_settings"]["visualization"]["settings"]
                settings["graph.x_axis.title_text"] = "زمان خزش (UTC)"
                settings["graph.y_axis.title_text"] = "تغییر نصب در سطل‌های مجاور (تعداد)"
        updates[path] = definition

    # All validation above completes before the first API write.
    for card_id in QUESTIONS:
        metadata = updates[question_files[card_id - 40]]
        current = api.call("GET", f"/card/{card_id}")
        query = copy.deepcopy(current["dataset_query"])
        next(stage for stage in query["stages"] if "native" in stage)["template-tags"] = metadata["template_tags"]
        api.call("PUT", f"/card/{card_id}", {
            "name": metadata["name"], "description": metadata["description"],
            "dataset_query": query, "parameters": metadata["parameters"],
            "visualization_settings": metadata["visualization_settings"],
        })
    for dashboard_id in DASHBOARDS:
        definition = updates[dashboard_files[dashboard_id - 2]]
        current = api.call("GET", f"/dashboard/{dashboard_id}")
        payload = {"name": definition["name"], "description": definition["description"],
                   "parameters": definition["parameters"]}
        if dashboard_id == 5:
            dashcards = []
            for item in current["dashcards"]:
                if item["card_id"] == 52:
                    matching = next(card for card in definition["cards"]
                                    if card["question"] == "13-install-count-changes"
                                    and card["row"] == item["row"] and card["col"] == item["col"])
                    if matching["visualization_settings"].get("visualization"):
                        item["visualization_settings"] = matching["visualization_settings"]
                dashcards.append({key: item[key] for key in ("id", "card_id", "row", "col", "size_x", "size_y",
                                 "visualization_settings", "parameter_mappings")})
            payload["dashcards"] = dashcards
        api.call("PUT", f"/dashboard/{dashboard_id}", payload)
    for collection_id, name in COLLECTIONS.items():
        api.call("PUT", f"/collection/{collection_id}", {"name": name})

    for path, data in updates.items():
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (EXPORT / "collections.json").write_text(
        json.dumps({str(key): value for key, value in COLLECTIONS.items()}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    print("Localized 5 collections, 7 dashboards and 28 existing questions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--login", type=Path, required=True, help="Private two-line Metabase admin login file")
    main(parser.parse_args().login)
