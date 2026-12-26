from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


def _validate_scraped_at(scraped_at: str) -> None:
    timestamp = datetime.fromisoformat(scraped_at)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("scraped_at must include a timezone")


@dataclass(frozen=True)
class Review:
    """One Play Store review, translated from the raw scraper payload into the reviews-table shape."""

    review_id: str
    user_name: str | None
    score: int | None
    thumbs_up_count: int | None
    content: str | None
    review_at: str | None
    scraped_at: str

    @classmethod
    def from_scraped_payload(cls, payload: dict[str, Any], scraped_at: str) -> "Review | None":
        review_id = payload.get("reviewId")
        if not isinstance(review_id, str) or not review_id.strip():
            return None
        _validate_scraped_at(scraped_at)
        reviewed_at = payload.get("at")
        if reviewed_at is not None:
            if not isinstance(reviewed_at, datetime):
                raise TypeError("review timestamp must be a datetime")
            if reviewed_at.tzinfo is None or reviewed_at.utcoffset() is None:
                raise ValueError("review timestamp must include a timezone")
        return cls(
            review_id=review_id,
            user_name=payload.get("userName"),
            score=payload.get("score"),
            thumbs_up_count=payload.get("thumbsUpCount"),
            content=payload.get("content"),
            review_at=reviewed_at.isoformat() if reviewed_at is not None else None,
            scraped_at=scraped_at,
        )

    def to_record(self) -> dict[str, Any]:
        return {
            "review_id": self.review_id,
            "user_name": self.user_name,
            "score": self.score,
            "thumbs_up_count": self.thumbs_up_count,
            "content": self.content,
            "review_at": self.review_at,
            "scraped_at": self.scraped_at,
        }


@dataclass(frozen=True)
class AppMetrics:
    """One app's store metrics, translated from the raw scraper payload into the app_metrics-table shape."""

    min_installs: int | None
    real_installs: int | None
    score: float | None
    ratings: int | None
    reviews_count: int | None
    version: str | None
    ad_supported: bool | None
    store_updated_at: str | None
    scraped_at: str

    @classmethod
    def from_scraped_payload(cls, payload: dict[str, Any], scraped_at: str) -> "AppMetrics":
        _validate_scraped_at(scraped_at)
        updated = payload.get("updated")
        score = payload.get("score")
        if score is not None and not 0 <= score <= 5:
            raise ValueError("score must be between 0 and 5")
        return cls(
            min_installs=payload.get("minInstalls"),
            real_installs=payload.get("realInstalls"),
            score=round(score, 2) if score is not None else None,
            ratings=payload.get("ratings"),
            reviews_count=payload.get("reviews"),
            version=payload.get("version"),
            ad_supported=payload.get("adSupported"),
            store_updated_at=datetime.fromtimestamp(updated, tz=UTC).isoformat() if updated is not None else None,
            scraped_at=scraped_at,
        )

    def to_record(self) -> dict[str, Any]:
        return {
            "min_installs": self.min_installs,
            "real_installs": self.real_installs,
            "score": self.score,
            "ratings": self.ratings,
            "reviews_count": self.reviews_count,
            "version": self.version,
            "ad_supported": self.ad_supported,
            "store_updated_at": self.store_updated_at,
            "scraped_at": self.scraped_at,
        }

