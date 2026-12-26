import random
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.error import HTTPError, URLError

from configs import (
    AIMD_DECREASE_STEP,
    AIMD_INCREASE_FACTOR,
    BASE_BACKOFF,
    COUNTRY_CODE,
    INITIAL_ADAPTIVE_DELAY,
    LANG_CODE,
    MAX_ADAPTIVE_DELAY,
    MAX_BACKOFF,
    MAX_RETRIES,
    MIN_JITTER_SECONDS,
    MIN_ADAPTIVE_DELAY,
    POLITE_JITTER_RANGE,
    PROXY_COUNTRY_CODE,
    PROXY_LANG_CODE,
    RATE_LIMIT_MARKERS,
    REVIEW_LOCALES,
    REVIEWS_BATCH_SIZE,
    TARGET_REVIEWS_COUNT,
)
from google_play_scraper import Sort, app, reviews
from google_play_scraper.exceptions import ExtraHTTPError, NotFoundError
from models import AppMetrics, Review

from utils.logging_setup import get_logger

logger = get_logger(__name__)


class PlayStoreScraper:
    """Fetches app metrics and reviews from the Play Store with retry/backoff."""

    def __init__(
        self,
        fetch_app_details: Callable[..., Any] = app,
        fetch_reviews_page: Callable[..., Any] = reviews,
    ) -> None:
        """Accept the Play Store calls as injectable dependencies; the defaults hit the real store."""
        self.fetch_app_details = fetch_app_details
        self.fetch_reviews_page = fetch_reviews_page

        self.max_retries = MAX_RETRIES
        self.base_backoff = BASE_BACKOFF
        self.max_backoff = MAX_BACKOFF

        self.adaptive_delay = INITIAL_ADAPTIVE_DELAY
        self.min_delay = MIN_ADAPTIVE_DELAY
        self.max_delay = MAX_ADAPTIVE_DELAY

    @staticmethod
    def _is_retryable(error: Exception) -> bool:
        if isinstance(error, HTTPError):
            return error.code == 429 or error.code >= 500
        if isinstance(error, (TimeoutError, ConnectionError, URLError)):
            return True
        if isinstance(error, ExtraHTTPError):
            message = str(error)
            status = re.search(r"Status code (\d{3})", message)
            return (status is not None and (status.group(1) == "429" or int(status.group(1)) >= 500)) or any(
                marker.lower() in message.lower() for marker in RATE_LIMIT_MARKERS
            )
        return False

    def _fetch_with_retry(self, fetch: Callable[..., Any], package_name: str, **kwargs: Any) -> Any:
        for attempt in range(self.max_retries + 1):
            try:
                result = fetch(package_name, **kwargs)
                self.adaptive_delay = max(self.min_delay, self.adaptive_delay - AIMD_DECREASE_STEP)
                return result
            except Exception as error:
                if not self._is_retryable(error) or attempt == self.max_retries:
                    raise
                if any(marker.lower() in str(error).lower() for marker in RATE_LIMIT_MARKERS):
                    self.adaptive_delay = min(self.max_delay, self.adaptive_delay * AIMD_INCREASE_FACTOR)
                backoff = min(self.max_backoff, self.base_backoff * 2**attempt)
                time.sleep(backoff + random.uniform(MIN_JITTER_SECONDS, backoff))

    def get_app_metrics(self, package_name: str) -> AppMetrics | None:
        for lang, country in ((LANG_CODE, COUNTRY_CODE), (PROXY_LANG_CODE, PROXY_COUNTRY_CODE)):
            try:
                payload = self._fetch_with_retry(self.fetch_app_details, package_name, lang=lang, country=country)
                if payload is not None:
                    return AppMetrics.from_scraped_payload(payload, datetime.now(UTC).isoformat())
            except NotFoundError:
                continue
            except Exception:
                logger.exception("Failed to fetch app details for %s in %s/%s", package_name, lang, country)
                return None
        return None

    def get_latest_reviews(self, package_name: str, count: int = TARGET_REVIEWS_COUNT) -> list[dict[str, Any]]:
        limit = min(max(count, 0), TARGET_REVIEWS_COUNT)
        if limit == 0:
            return []

        collected: dict[str, Review] = {}
        scraped_at = datetime.now(UTC).isoformat()
        for lang, country in REVIEW_LOCALES:
            token = None
            seen_tokens: set[str] = set()
            fetched_count = 0
            while fetched_count < limit:
                page_size = min(REVIEWS_BATCH_SIZE, limit - fetched_count)
                try:
                    page, next_token = self._fetch_with_retry(
                        self.fetch_reviews_page, package_name,
                        lang=lang, country=country, sort=Sort.NEWEST,
                        count=page_size, continuation_token=token,
                    )
                except Exception:
                    logger.exception("Failed to fetch reviews for %s in %s/%s", package_name, lang, country)
                    break
                if not page:
                    break
                fetched_count += len(page)
                for payload in page:
                    try:
                        review = Review.from_scraped_payload(payload, scraped_at)
                    except (TypeError, ValueError):
                        logger.warning("Skipping invalid review for %s", package_name)
                        continue
                    if review is not None and review.review_id not in collected:
                        collected[review.review_id] = review

                cursor = getattr(next_token, "token", next_token)
                if not cursor or str(cursor) in seen_tokens:
                    break
                seen_tokens.add(str(cursor))
                token = next_token
                time.sleep(self.adaptive_delay + random.uniform(*POLITE_JITTER_RANGE))

        oldest = datetime.min.replace(tzinfo=UTC)
        ordered = sorted(
            collected.values(),
            key=lambda review: datetime.fromisoformat(review.review_at) if review.review_at else oldest,
            reverse=True,
        )
        return [review.to_record() for review in ordered[:limit]]
