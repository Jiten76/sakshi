"""A hard spending cap for a keyed recording session.

``SpendMeter`` prices every model call from the response's real ``usage`` and refuses
to send a call that could take total spend past the cap. The check runs BEFORE each
call against a worst case for that call (the full ``max_tokens`` of output plus the
largest input seen so far, with headroom), so the cap holds even on the call that
would have crossed it. Cache reads and writes are priced at the full input rate: an
over-estimate, never an under-estimate.

Prices are per million tokens, Anthropic first-party API, as published for these
models on 2026-12-17. A model not in the table is refused rather than guessed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

#: (input $/1M tokens, output $/1M tokens)
PRICES: dict[str, tuple[float, float]] = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-sonnet-5-5": (2.00, 10.00),
}


class BudgetExhausted(RuntimeError):
    """The next call could cross the spending cap, so it was not sent."""


def _input_tokens(usage: Any) -> int:
    total = 0
    for name in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"):
        total += int(getattr(usage, name, 0) or 0)
    return total


@dataclass
class SpendMeter:
    """Running spend in US dollars against a hard cap."""

    cap_usd: float
    spent_usd: float = 0.0
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    largest_input: int = 20_000
    by_model: dict[str, float] = field(default_factory=dict)

    def _price(self, model: str) -> tuple[float, float]:
        if model not in PRICES:
            raise BudgetExhausted(f"no price on file for {model!r}; refusing to spend blind")
        return PRICES[model]

    def worst_case(self, model: str, max_tokens: int) -> float:
        p_in, p_out = self._price(model)
        return (2 * self.largest_input * p_in + max_tokens * p_out) / 1_000_000

    def before_call(self, model: str, max_tokens: int) -> None:
        if self.spent_usd + self.worst_case(model, max_tokens) > self.cap_usd:
            raise BudgetExhausted(
                f"spent ${self.spent_usd:.4f}; one more {model} call could cross the "
                f"${self.cap_usd:.2f} cap"
            )

    def charge(self, model: str, usage: Any) -> float:
        p_in, p_out = self._price(model)
        n_in = _input_tokens(usage)
        n_out = int(getattr(usage, "output_tokens", 0) or 0)
        cost = (n_in * p_in + n_out * p_out) / 1_000_000
        self.spent_usd += cost
        self.calls += 1
        self.input_tokens += n_in
        self.output_tokens += n_out
        self.largest_input = max(self.largest_input, n_in)
        self.by_model[model] = self.by_model.get(model, 0.0) + cost
        return cost

    def summary(self) -> dict[str, Any]:
        return {
            "cap_usd": self.cap_usd,
            "spent_usd": round(self.spent_usd, 4),
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "by_model_usd": {k: round(v, 4) for k, v in sorted(self.by_model.items())},
            "prices_per_million": {k: list(v) for k, v in sorted(PRICES.items())},
        }
