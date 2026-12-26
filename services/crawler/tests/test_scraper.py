from datetime import timedelta
from urllib.error import HTTPError

from google_play_scraper.exceptions import ExtraHTTPError

from tests.builders import REVIEWED_AT, StubPlayStore, raw_review, stub_scraper


def test_falls_back_to_the_proxy_store_then_returns_none_if_both_fail():
    play_store = StubPlayStore(not_found=True)

    metrics = stub_scraper(play_store).get_app_metrics("com.nonexistent.app")

    assert metrics is None
    assert len(play_store.detail_calls) == 2
    assert play_store.detail_calls[1]["country"] == "ir"
    assert play_store.detail_calls[1]["lang"] == "fa"


def test_deduplicates_reviews_across_locales_and_sorts_them_newest_first():
    newer = raw_review("newer", REVIEWED_AT + timedelta(hours=1))
    older = raw_review("older")

    records = stub_scraper(StubPlayStore(raw_reviews=[older, newer])).get_latest_reviews(
        "org.telegram.messenger", count=10
    )

    assert [record["review_id"] for record in records] == ["newer", "older"]


def test_returns_at_most_the_requested_review_count():
    records = stub_scraper(StubPlayStore(review_count=3)).get_latest_reviews("org.telegram.messenger", count=2)

    assert len(records) == 2


def test_retries_transient_app_failure(monkeypatch):
    monkeypatch.setattr("scraper.time.sleep", lambda _: None)
    play_store = StubPlayStore(app_payload={"score": 4.5})
    calls = 0

    def fetch_details(package_name, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ExtraHTTPError("Status code 503 returned")
        return play_store.fetch_app_details(package_name, **kwargs)

    scraper = stub_scraper(play_store)
    scraper.fetch_app_details = fetch_details

    assert scraper.get_app_metrics("org.telegram.messenger").score == 4.5
    assert calls == 2


def test_does_not_retry_permanent_http_error(monkeypatch):
    monkeypatch.setattr("scraper.time.sleep", lambda _: None)
    calls = 0

    def fetch_details(package_name, **kwargs):
        nonlocal calls
        calls += 1
        raise HTTPError("https://example.invalid", 403, "Forbidden", {}, None)

    scraper = StubPlayStore()
    client = stub_scraper(scraper)
    client.fetch_app_details = fetch_details

    assert client.get_app_metrics("org.telegram.messenger") is None
    assert calls == 1


def test_paginates_reviews_and_deduplicates_between_pages(monkeypatch):
    monkeypatch.setattr("scraper.time.sleep", lambda _: None)
    calls = []

    def fetch_page(package_name, **kwargs):
        calls.append(kwargs)
        if (kwargs["lang"], kwargs["country"]) != ("fa", "ir"):
            return [], None
        if kwargs["continuation_token"] is None:
            return [raw_review("older"), raw_review("repeat")], "next"
        return [raw_review("repeat"), raw_review("newer", REVIEWED_AT + timedelta(hours=1))], None

    client = stub_scraper(StubPlayStore())
    client.fetch_reviews_page = fetch_page

    records = client.get_latest_reviews("org.telegram.messenger", count=3)

    assert [record["review_id"] for record in records] == ["newer", "older", "repeat"]
    assert [call["continuation_token"] for call in calls[:2]] == [None, "next"]
    assert calls[0]["count"] == 3


def test_keeps_earlier_reviews_when_later_page_fails(monkeypatch):
    monkeypatch.setattr("scraper.time.sleep", lambda _: None)
    calls = 0

    def fetch_page(package_name, **kwargs):
        nonlocal calls
        calls += 1
        if kwargs["continuation_token"] is None:
            return [raw_review("saved")], "next"
        raise ExtraHTTPError("Status code 503 returned")

    client = stub_scraper(StubPlayStore())
    client.fetch_reviews_page = fetch_page
    client.max_retries = 1

    records = client.get_latest_reviews("org.telegram.messenger", count=2)

    assert [record["review_id"] for record in records] == ["saved"]
    assert calls == 15
