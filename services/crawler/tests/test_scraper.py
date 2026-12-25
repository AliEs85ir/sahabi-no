from datetime import timedelta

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
