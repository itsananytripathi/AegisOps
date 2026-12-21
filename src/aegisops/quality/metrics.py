"""Lightweight in-process latency and counter metrics for operational visibility."""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager


class MetricsRegistry:
    """Thread-safe counters and bounded latency samples."""

    def __init__(self, max_samples: int = 500) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, int] = defaultdict(int)
        self._latencies: dict[str, list[float]] = defaultdict(list)
        self._max_samples = max_samples

    def inc(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[name] += amount

    def observe_ms(self, name: str, duration_ms: float) -> None:
        with self._lock:
            samples = self._latencies[name]
            samples.append(round(duration_ms, 2))
            if len(samples) > self._max_samples:
                del samples[0]

    @contextmanager
    def timer(self, name: str) -> Iterator[None]:
        start = time.perf_counter()
        try:
            yield
        finally:
            self.observe_ms(name, (time.perf_counter() - start) * 1000.0)

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            latency_summary: dict[str, dict[str, float]] = {}
            for key, values in self._latencies.items():
                if not values:
                    continue
                ordered = sorted(values)
                p95_idx = min(len(ordered) - 1, int(0.95 * len(ordered)))
                latency_summary[key] = {
                    "count": float(len(ordered)),
                    "avg_ms": round(sum(ordered) / len(ordered), 2),
                    "p95_ms": ordered[p95_idx],
                    "max_ms": ordered[-1],
                }
            return {
                "counters": dict(self._counters),
                "latencies": latency_summary,
            }


metrics = MetricsRegistry()
