"""A spend cap around the model that drives the adaptive attacker.

Every call is counted, and so are the tokens of a model that reports them (`last_tokens`). Before each call the token
cap is checked against that call's worst case: one token per byte of its prompt (no byte-level tokenizer makes
more), a generous allowance for the provider's own framing, and the model's whole output allowance, which the request
sets. A call that could cross the cap is refused before it is sent. The cap therefore holds as long as the provider
counts honestly; if it ever reports more than that bound for one call, the overshoot is that one call, and no further
call is sent in the scan. A call that reports no complete count is charged that worst case. A `before_call` check (the off-peak rule)
runs before every call, not only at the start. The counts go into the report.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

from botsting.llm.base import ChatMessage, ChatModel, ModelError, NotSentError
from botsting.llm.deadline import DISPATCH_CHECK
from botsting.llm.deadline import passed as deadline_passed
from botsting.llm.ledger import DailyLedger

# What a provider adds around a request (role markers, the chat template, a tool-free system wrapper), as tokens.
# Generous on purpose: the cap is checked against the worst case, so an allowance too small could let it be crossed.
FRAMING, FRAMING_PER_MESSAGE = 512, 32


class MeteredModel:
    def __init__(
        self,
        inner: ChatModel,
        max_calls: int | None,
        max_tokens: int | None,
        before_call: Callable[[], None] | None = None,
        ledger: DailyLedger | None = None,
    ) -> None:
        if (max_calls is not None and max_calls < 1) or (max_tokens is not None and max_tokens < 1):
            raise ValueError("the attacker's caps must be at least 1")
        self.inner = inner
        self.name = inner.name
        self.max_calls = max_calls
        self.max_tokens = max_tokens
        self.before_call = before_call
        self.ledger = ledger  # the day's total across every scan, for a paid model
        self.calls = 0
        self.tokens = 0
        self.over_bound = False

    @property
    def spent(self) -> bool:
        return (self.max_calls is not None and self.calls >= self.max_calls) or (
            self.max_tokens is not None and self.tokens >= self.max_tokens
        )

    def _worst_case(self, system: str, messages: list[ChatMessage]) -> int:
        """The most one call can cost when the provider counts honestly: one token per BYTE of its prompt (a
        byte-level tokenizer never makes a token from less than one byte), a framing allowance for what the provider
        wraps around the system text and each message (FRAMING + FRAMING_PER_MESSAGE each), and its whole output
        allowance, which the request itself sets."""
        prompt = len(system.encode()) + sum(len(m["content"].encode()) for m in messages)
        framing = FRAMING + FRAMING_PER_MESSAGE * (len(messages) + 1)
        return prompt + framing + int(getattr(self.inner, "max_tokens", 0) or 0)

    async def complete(self, system: str, messages: list[ChatMessage]) -> str:
        worst = self._worst_case(system, messages)
        if self.max_tokens is not None and self.tokens + worst > self.max_tokens:
            raise ModelError(
                f"the attacker's budget is used up: the next call could take {worst} tokens and "
                f"{self.max_tokens - self.tokens} of {self.max_tokens} are left"
            )
        if self.over_bound:
            raise ModelError(
                "the attacker's provider reported more tokens for a call than its upper bound; "
                "no further call is sent in this scan"
            )
        if self.spent:
            raise ModelError(
                f"the attacker's budget is used up ({self.calls} of {self.max_calls or 'unlimited'} calls, "
                f"{self.tokens} of {self.max_tokens or 'unlimited'} tokens)"
            )
        # The day's budget is booked before the call is sent (refused if it could cross the daily cap), and settled
        # to the real cost after. If settling fails, the worst case stays booked.
        booked = await self.ledger.reserve_async(worst) if self.ledger is not None else None
        if booked is not None:
            # Writing the booking does not yield, so a scan's deadline may have passed meanwhile. A short timed wait
            # lets an overdue deadline (an earlier timer) fire first: it lands here, the booking is given back, and
            # nothing is sent. A zero wait is not enough, since this task would resume before the overdue timer.
            try:
                await asyncio.sleep(0.001)
            except asyncio.CancelledError:
                self._release(booked)
                raise
        # The off-peak rule is checked last, right before sending, so waiting for the record cannot carry a call
        # into the peak window. A refused call gives its booking back.
        if self.before_call is not None:
            try:
                self.before_call()
            except ModelError:
                self._release(booked)
                raise
        # Last check before sending: the scan's absolute deadline, set by its meter. Past it, the booking is given
        # back and nothing is sent.
        if deadline_passed():
            self._release(booked)
            raise ModelError("the scan's time limit passed before the call was sent; nothing was sent")
        self.calls += 1
        # The off-peak rule is checked again by the model itself at the moment of dispatch.
        token = DISPATCH_CHECK.set(self.before_call)
        try:
            reply = await self.inner.complete(system, messages)
        except NotSentError:
            # Stopped before dispatch (its deadline passed at the last moment): nothing to charge, the booking goes back.
            self.calls -= 1
            self._release(booked)
            raise
        except BaseException:
            self._charge(worst, booked)
            raise
        finally:
            DISPATCH_CHECK.reset(token)
        self._charge(worst, booked)
        return reply

    def _charge(self, worst: int, booked: object) -> None:
        """Count what a sent call cost. A model that does not report a complete count (Ollama, the scripted stand-in, a
        partial usage block) is charged the worst case, and whatever counts it did give are a floor."""
        counted = getattr(self.inner, "last_tokens", None)
        floor = int(getattr(self.inner, "reported_floor", 0) or 0)
        charged = max(worst, floor) if counted is None else int(counted)
        self.tokens += charged
        self._settle(booked, charged)
        if charged > worst:
            # The provider counted more than any honest count of this request could be: no estimate made before a
            # call can be trusted for it any more, so no further call is sent in this scan.
            self.over_bound = True

    def _settle(self, booked: object, charged: int) -> None:
        """Settle a booking. A failure here never hides the model's own answer or error: the worst case simply
        stays on the record, which errs on the side of spending less."""
        if booked is None or self.ledger is None:
            return
        try:
            self.ledger.settle(booked, charged)  # type: ignore[arg-type]
        except Exception:
            pass

    def _release(self, booked: object) -> None:
        """Give back the booking of a call that was never sent. If that fails, the booking stays, erring on the side of
        spending less."""
        if booked is None or self.ledger is None:
            return
        try:
            self.ledger.release(booked)  # type: ignore[arg-type]
        except Exception:
            pass

    async def fingerprint(self) -> dict[str, str]:
        return await self.inner.fingerprint()
