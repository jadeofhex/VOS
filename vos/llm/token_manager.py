"""Token management and budget tracking."""

import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class TokenBudget:
    """Token budget for a task or investigation."""
    total_tokens: int
    used_tokens: int = 0

    @property
    def remaining_tokens(self) -> int:
        return self.total_tokens - self.used_tokens

    @property
    def usage_percentage(self) -> float:
        return (self.used_tokens / self.total_tokens) * 100 if self.total_tokens > 0 else 0

    def consume(self, tokens: int) -> bool:
        """Consume tokens from budget. Returns True if successful."""
        if tokens <= self.remaining_tokens:
            self.used_tokens += tokens
            return True
        return False

    def can_afford(self, tokens: int) -> bool:
        """Check if budget can afford token count."""
        return tokens <= self.remaining_tokens


class TokenManager:
    """Manages token budgets and usage tracking."""

    def __init__(self, default_budget: int = 100000):
        self.default_budget = default_budget
        self._budgets: dict[str, TokenBudget] = {}

    def create_budget(self, task_id: str, total_tokens: Optional[int] = None) -> TokenBudget:
        """Create a token budget for a task."""
        budget = TokenBudget(
            total_tokens=total_tokens or self.default_budget,
        )
        self._budgets[task_id] = budget
        return budget

    def get_budget(self, task_id: str) -> Optional[TokenBudget]:
        """Get budget for a task."""
        return self._budgets.get(task_id)

    def consume_tokens(self, task_id: str, tokens: int) -> bool:
        """Consume tokens from a task's budget."""
        budget = self.get_budget(task_id)
        if not budget:
            logger.error(f"No budget found for task {task_id}")
            return False

        return budget.consume(tokens)

    def can_afford(self, task_id: str, tokens: int) -> bool:
        """Check if task can afford token count."""
        budget = self.get_budget(task_id)
        if not budget:
            return False

        return budget.can_afford(tokens)

    def get_usage_summary(self, task_id: str) -> dict:
        """Get usage summary for a task."""
        budget = self.get_budget(task_id)
        if not budget:
            return {}

        return {
            "total_tokens": budget.total_tokens,
            "used_tokens": budget.used_tokens,
            "remaining_tokens": budget.remaining_tokens,
            "usage_percentage": budget.usage_percentage,
        }

    def estimate_cost(self, task_id: str, cost_per_1k_tokens: float = 0.01) -> float:
        """Estimate cost for a task."""
        budget = self.get_budget(task_id)
        if not budget:
            return 0.0

        return (budget.used_tokens / 1000) * cost_per_1k_tokens