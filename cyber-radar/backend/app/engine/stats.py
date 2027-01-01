"""Statistical tests for time series. Pure functions, no database.

Three simple methods, each with a baseline a person can check:
  rolling    the point against the mean and standard deviation of the points before it
  seasonal   the point against the same hour on earlier days, for series with a daily rhythm
  shift      the mean of the latest points against the mean before them, for slow level changes
"""

import statistics
from dataclasses import dataclass
from datetime import datetime, timedelta

Point = tuple[datetime, float]


@dataclass(frozen=True)
class Thresholds:
    z: float = 4.0  # standard deviations
    min_change: float = 0.2  # smallest relative change worth reporting
    window: int = 72  # points in a rolling baseline
    min_samples: int = 24
    shift_points: int = 6


@dataclass(frozen=True)
class Finding:
    at: datetime
    method: str
    baseline: float
    spread: float
    observed: float
    score: float
    threshold: float
    sample_size: int

    @property
    def difference(self) -> float:
        return self.observed - self.baseline

    @property
    def confidence(self) -> str:
        if self.sample_size < 7:
            return "low"
        ratio = abs(self.score) / self.threshold
        if self.method != "seasonal" and self.sample_size < 48:
            return "medium" if ratio >= 1.5 else "low"
        return "high" if ratio >= 2 else "medium" if ratio >= 1.25 else "low"


def _score(value: float, sample: list[float]) -> tuple[float, float, float]:
    mean = statistics.fmean(sample)
    # A flat history has no spread. Half a percent of the level keeps tiny ripples from scoring as huge.
    spread = max(statistics.stdev(sample), abs(mean) * 0.005, 1e-9)
    return mean, spread, (value - mean) / spread


def _large(value: float, mean: float, t: Thresholds) -> bool:
    return abs(value - mean) >= t.min_change * max(abs(mean), 1e-9)


def rolling(points: list[Point], t: Thresholds, recent: int) -> list[Finding]:
    found: list[Finding] = []
    flagged: set[int] = set()
    for i in range(max(t.min_samples, len(points) - recent), len(points)):
        # Points already flagged stay out of the baseline, so a long event does not become normal.
        sample = [points[j][1] for j in range(max(0, i - t.window), i) if j not in flagged]
        if len(sample) < t.min_samples:
            continue
        at, value = points[i]
        mean, spread, z = _score(value, sample)
        if abs(z) >= t.z and _large(value, mean, t):
            flagged.add(i)
            found.append(Finding(at, "rolling", mean, spread, value, z, t.z, len(sample)))
    return found


def seasonal(points: list[Point], t: Thresholds, recent: int, min_days: int = 5) -> list[Finding]:
    lookup = dict(points)
    found = []
    for at, value in points[-recent:]:
        sample = [lookup[p] for d in range(1, 29) if (p := at - timedelta(days=d)) in lookup]
        if len(sample) < min_days:
            continue
        mean, spread, z = _score(value, sample)
        if abs(z) >= t.z and _large(value, mean, t):
            found.append(Finding(at, "seasonal", mean, spread, value, z, t.z, len(sample)))
    return found


def shift(points: list[Point], t: Thresholds) -> list[Finding]:
    n = t.shift_points
    if len(points) < n + t.min_samples:
        return []
    values = [v for _, v in points]
    sample, latest = values[-(n + t.window) : -n], values[-n:]
    mean, spread, _ = _score(0, sample)
    level = statistics.fmean(latest)
    z = (level - mean) / spread
    same_side = all((v > mean) == (level > mean) for v in latest)
    if same_side and abs(z) >= t.z and _large(level, mean, t):
        return [Finding(points[-n][0], "shift", mean, spread, level, z, t.z, len(sample))]
    return []


def detect(points: list[Point], t: Thresholds, daily_rhythm: bool, recent: int = 48) -> list[Finding]:
    points = sorted(points)
    found = seasonal(points, t, recent) if daily_rhythm else rolling(points, t, recent)
    return found or shift(points, t)
