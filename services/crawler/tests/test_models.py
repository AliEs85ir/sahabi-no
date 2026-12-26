from datetime import UTC, datetime

import pytest

from models import AppMetrics, Review

from tests.builders import REVIEWED_AT, STORE_UPDATED_EPOCH_SECONDS, raw_review

SCRAPED_AT = "2026-11-14T10:00:00+00:00"


def test_translates_a_full_app_payload_into_the_metrics_model():
    app_payload = {
        "minInstalls": 1000000,
        "realInstalls": 950000,
        "score": 4.567,
        "ratings": 50000,
        "reviews": 3000,
        "version": "3.2.1",
        "adSupported": True,
        "updated": STORE_UPDATED_EPOCH_SECONDS,
    }

    metrics = AppMetrics.from_scraped_payload(app_payload, SCRAPED_AT)

    assert metrics.min_installs == 1000000
    assert metrics.real_installs == 950000
    assert metrics.score == 4.57
    assert metrics.ratings == 50000
    assert metrics.reviews_count == 3000
    assert metrics.version == "3.2.1"
    assert metrics.ad_supported is True
    assert metrics.store_updated_at == datetime.fromtimestamp(STORE_UPDATED_EPOCH_SECONDS, tz=UTC).isoformat()
    assert metrics.scraped_at == SCRAPED_AT


def test_minimal_app_payload_preserves_missing_nullable_values():
    metrics = AppMetrics.from_scraped_payload({}, SCRAPED_AT)

    assert metrics.min_installs is None
    assert metrics.score is None
    assert metrics.version is None
    assert metrics.ad_supported is None
    assert metrics.store_updated_at is None
    assert metrics.to_record()["score"] is None


def test_translates_a_full_review_payload_into_the_review_model():
    review = Review.from_scraped_payload(raw_review("r1"), SCRAPED_AT)

    assert review.review_id == "r1"
    assert review.user_name == "Reviewer"
    assert review.score == 5
    assert review.thumbs_up_count == 1
    assert review.content == "content r1"
    assert review.review_at == REVIEWED_AT.isoformat()
    assert review.scraped_at == SCRAPED_AT


def test_review_without_an_id_is_dropped():
    assert Review.from_scraped_payload({"userName": "Reviewer"}, SCRAPED_AT) is None


def test_missing_review_fields_remain_null_in_storage_record():
    review = Review.from_scraped_payload({"reviewId": "r2"}, SCRAPED_AT)

    assert review is not None
    assert review.to_record() == {
        "review_id": "r2", "user_name": None, "score": None,
        "thumbs_up_count": None, "content": None, "review_at": None,
        "scraped_at": SCRAPED_AT,
    }


def test_metrics_storage_record_uses_database_column_names():
    metrics = AppMetrics.from_scraped_payload({"reviews": 3, "adSupported": False}, SCRAPED_AT)

    assert metrics.to_record()["reviews_count"] == 3
    assert metrics.to_record()["ad_supported"] is False


def test_converts_local_naive_review_timestamp_to_utc():
    local_timestamp = datetime.fromtimestamp(1731574800)

    review = Review.from_scraped_payload({"reviewId": "r3", "at": local_timestamp}, SCRAPED_AT)

    assert review.review_at == datetime.fromtimestamp(1731574800, tz=UTC).isoformat()


def test_rejects_out_of_range_score():
    with pytest.raises(ValueError, match="score"):
        AppMetrics.from_scraped_payload({"score": 6}, SCRAPED_AT)
