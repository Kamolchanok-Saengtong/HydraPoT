"""How many cloud-model calls attackers may cost: per day and per session.

Every cloud call is billed to the operator, and the attacker decides how many
there are: a bot flood against a cloud-backed sensor is an unbounded bill. Past
a limit the command is routed as if the cloud model were off (local model, else
Cowrie), so the attacker sees an answer either way and never a refusal.
"""
import time

from core import storage

COUNTER = "cloud_calls"
WARN_EVERY_S = 3600          # say so in the log, but not once per command


class CloudBudget:
    def __init__(self, daily: int = 0, per_session: int = 0, instance: str = "default", log=print):
        self.daily = max(0, int(daily or 0))           # 0 = no limit
        self.per_session = max(0, int(per_session or 0))
        self.instance = instance
        self.log = log
        self.used = 0                                   # this session's calls

    def allows(self) -> bool:
        """May this session's next command go to the cloud model?"""
        if self.per_session and self.used >= self.per_session:
            return self._refuse(f"this session used its {self.per_session} cloud calls")
        if self.daily and self.today() >= self.daily:
            return self._refuse(f"{self.daily} cloud calls in the last 24 h")
        return True

    def spend(self) -> None:
        """One real call made. Shared through the database, so every session and a
        restarted honeypot count against the same day."""
        self.used += 1
        storage.bump_counter(COUNTER, instance=self.instance)

    def today(self) -> int:
        return storage.counter_total(COUNTER, hours=24, instance=self.instance)

    def _refuse(self, why: str) -> bool:
        global _warned_at
        now = time.monotonic()
        if self.log and now - _warned_at >= WARN_EVERY_S:
            _warned_at = now
            self.log(f"[budget] cloud limit reached ({why}); the local model or Cowrie answers instead")
        return False


_warned_at = -WARN_EVERY_S        # operator log throttle only; no attacker-visible state
