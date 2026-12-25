import random
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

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
    MIN_ADAPTIVE_DELAY,
    MIN_JITTER_SECONDS,
    POLITE_JITTER_RANGE,
    PROXY_COUNTRY_CODE,
    PROXY_LANG_CODE,
    RATE_LIMIT_MARKERS,
    REVIEW_LOCALES,
    REVIEWS_BATCH_SIZE,
    TARGET_REVIEWS_COUNT,
)
from google_play_scraper import Sort, app, reviews
from google_play_scraper.exceptions import NotFoundError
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

    def _execute_with_resilience(self, operation: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run one Play Store call with retries, exponential backoff and adaptive-delay tuning."""
        retries = 0

        while retries < self.max_retries:
            try:
                result = operation(*args, **kwargs)
                self.adaptive_delay = max(self.min_delay, self.adaptive_delay - AIMD_DECREASE_STEP)
                return result
            except NotFoundError:
                raise
            except Exception as error:
                retries += 1
                self.adaptive_delay = min(self.max_delay, self.adaptive_delay * AIMD_INCREASE_FACTOR)
                wait_seconds = self._backoff_wait_seconds(retries)
                reason = "Rate limited (429)" if self._is_rate_limited(error) else f"Transient error: {error}"
                logger.warning(
                    "%s; retrying in %.2fs (attempt %d/%d)",
                    reason,
                    wait_seconds,
                    retries,
                    self.max_retries,
                )
                time.sleep(wait_seconds)

        logger.error("Operation failed permanently after %d attempts.", self.max_retries)
        return None

    def _backoff_wait_seconds(self, attempt: int) -> float:
        """Compute the jittered exponential-backoff wait for one failed attempt."""
        calculated_wait = min(self.max_backoff, self.base_backoff * (2**attempt))
        return random.uniform(MIN_JITTER_SECONDS, calculated_wait)

    @staticmethod
    def _is_rate_limited(error: Exception) -> bool:
        """Check whether one error looks like an HTTP 429 rate limit."""
        return any(marker in str(error) for marker in RATE_LIMIT_MARKERS)

    def _fetch_app_data(self, package_name: str, lang_code: str, country_code: str) -> dict[str, Any] | None:
        """Fetch one app's raw store payload for one locale; None when the app is unavailable there."""
        try:
            return self._execute_with_resilience(
                self.fetch_app_details, package_name, lang=lang_code, country=country_code
            )
        except NotFoundError:
            return None

    def _fetch_reviews(self, package_name: str, lang_code: str, country_code: str, limit: int) -> list[dict[str, Any]]:
        """Fetch up to limit reviews for one locale, following continuation tokens."""
        collected: list[dict[str, Any]] = []
        continuation_token: str | None = None

        while len(collected) < limit:
            try:
                result = self._execute_with_resilience(
                    self.fetch_reviews_page,
                    package_name,
                    lang=lang_code,
                    country=country_code,
                    sort=Sort.NEWEST,
                    count=min(REVIEWS_BATCH_SIZE, limit - len(collected)),
                    continuation_token=continuation_token,
                )
            except NotFoundError:
                logger.warning(
                    "App '%s' unavailable (lang=%s, country=%s); skipping.",
                    package_name,
                    lang_code,
                    country_code,
                )
                break

            if not result or not result[0]:
                break

            batch_reviews, continuation_token = result
            collected.extend(batch_reviews)

            if not continuation_token:
                break

            time.sleep(self.adaptive_delay + random.uniform(*POLITE_JITTER_RANGE))

        return collected

    def get_app_metrics(self, package_name: str) -> AppMetrics | None:
        """Fetch one app's store metrics, falling back to the proxy store when unavailable."""
        app_data = self._fetch_app_data(package_name, LANG_CODE, COUNTRY_CODE)
        if not app_data:
            logger.warning(
                "App '%s' unavailable (lang=%s, country=%s); trying the proxy store.",
                package_name,
                LANG_CODE,
                COUNTRY_CODE,
            )
            app_data = self._fetch_app_data(package_name, PROXY_LANG_CODE, PROXY_COUNTRY_CODE)

        if not app_data:
            logger.warning("App '%s' unavailable in both primary and proxy stores.", package_name)
            return None

        return AppMetrics.from_scraped_payload(app_data, datetime.now(UTC).isoformat())

    def get_latest_reviews(self, package_name: str, count: int = TARGET_REVIEWS_COUNT) -> list[dict[str, Any]]:
        """Collect the newest reviews across all configured locales, deduplicated and newest first."""
        scraped_at = datetime.now(UTC).isoformat()
        all_reviews: dict[str, Review] = {}

        for lang_code, country_code in REVIEW_LOCALES:
            for raw_review in self._fetch_reviews(package_name, lang_code, country_code, count):
                review = Review.from_scraped_payload(raw_review, scraped_at)
                if review:
                    all_reviews.setdefault(review.review_id, review)

        if not all_reviews:
            logger.warning("No reviews collected for %s across any locale.", package_name)
            return []

        newest_first = sorted(all_reviews.values(), key=lambda review: review.review_at or "", reverse=True)
        return [review.to_record() for review in newest_first[:count]]
