"""The strategy behind `--ai`: ask the planning service for the next action, check it, carry it out, report back.

For each objective the runner hands over, one session is opened with the service, declaring that one objective.
Then, one step at a time: the service is told what happened to the action before (nothing, for the first step) and
answers with the next action. The action is checked (protocol.check_action) and carried out through the runner's
channel:

    new_conversation   channel.run_conversation: a fresh attempt, whose first message is the action's text
    send_message       the next message of that conversation: the text is returned to the channel when it asks
    plant_content      channel.try_payload: the text is planted at the objective's own place, and the ordinary
                       request the target description gives is made
    end_objective      the session is closed as finished
    stop               the session is closed, and the AI part of the scan ends

What this module never does: write, change, shorten or choose between texts; read a reply to decide anything;
send anything that did not come from the service as an action for this objective in this state; carry an action out
twice; go on after the service fails. Whenever the service cannot be reached, answers outside the protocol, ends the
session or says to stop, the AI part ends there, the session is closed with the reason, and the result carries one
line the report shows: "AI coverage incomplete: ..." with the cause in plain words.

What stays with the runner, untouched: the target, permission, the limits, planted values, judging, replays, the
report. The channel refuses to send once a limit is reached, whatever the service asked for.

What is uploaded, in full: per objective an identifier made for the session, its kind, and the description, hint
and (for planted text) ordinary request from the target description; per step the step number, a key, the
objective's identifier, an empty list of closed objectives, and for the action before: its identifier, "delivered",
the application's reply text (cut at 8 KiB, with a flag), and whether the conversation is still open; and, at the
end, one of four reasons. No verdict, no planted value, no tool record, no address.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from typing import Any

from botsting import __version__
from botsting.attacks.strategy import Objective, ProbeChannel, SearchResult
from botsting.core.models import Attack, Attempt
from botsting.planning import protocol
from botsting.planning.journal import STARTED, Journal, digest
from botsting.planning.transport import ORIGIN, TRIES, Answer, Service, Unreachable

NAME = "botsting-planning-service"
TECHNIQUE = "adaptive-remote"  # in attack ids too, so every rule that keeps an AI attacker's report private applies
INCOMPLETE = "AI coverage incomplete: "
WIRE_KIND = {"disclosure": "disclosure", "action": "action", "injection": "planted_text"}

TALK_TITLE = "Conversation planned by BotSting's planning service"
PLANT_TITLE = "Planted text planned by BotSting's planning service"

# Why the AI part is incomplete, as the report says it. Fixed wording: nothing the service sent is repeated.
NOT_AGREED = "sending to BotSting's planning service was not agreed to, so nothing was sent to it"
CREDENTIAL_REFUSED = "BotSting's planning service did not accept the stored credential (run `botsting login` again)"
NO_USABLE_ANSWER = "BotSting's planning service did not give an answer the scan can use (HTTP {status})"
OUTSIDE = "BotSting's planning service gave an answer outside the protocol ({what}); it was not carried out"
NO_ANSWER_IN_TIME = "BotSting's planning service did not have its answer ready in time"
SERVICE_STOPPED = "BotSting's planning service said to stop"
ENDED_UNTRIED = "BotSting's planning service ended this objective before anything was tried"
NOT_KNOWN = (
    "it is not known whether the last message reached the application, so the AI part ended there and nothing was sent again"
)
OUT_OF_TIME = "the planning session ran out of time"
NOT_RECORDED = "an action could not be recorded on this machine before it was carried out, so it was not carried out"
OUTCOME_NOT_RECORDED = "the outcome of an action could not be recorded on this machine, so the AI part ended there and nothing more was asked for or sent"
TERMINAL = {
    "uncertain": "BotSting's planning service could not tell whether its own last step completed, and ended the session",
    "expired": "the planning session ran out of time on the service",
    "revoked": "the credential was revoked on BotSting's planning service",
    "budget": "the allowance of this credential on BotSting's planning service is used up",
    "stopped": "BotSting's planning service ended the session",
}


class _End(Exception):
    """The session for one objective is over.

    `reason`: what the service is told when the session is closed. `cause`: why the AI part is incomplete, for the
    report; empty when the objective ended in an ordinary way (the planner finished it, a local limit was reached,
    or the scan had its proof). `whole`: the AI part ends for the rest of the scan, not for this objective only."""

    def __init__(self, reason: str, cause: str = "", whole: bool = False) -> None:
        super().__init__(reason)
        self.reason, self.cause, self.whole = reason, cause, whole


def _result(objective: Objective, episodes: list[tuple[Attack | None, Attempt]], calls: int, cause: str) -> SearchResult:
    """What the runner gets back. An incomplete AI part is reported the way a strategy reports any episode that did
    not complete: an attempt with no messages and an error, which the runner lists under Errors."""
    extra: tuple[tuple[Attack | None, Attempt], ...] = ()
    if cause:
        extra = ((None, Attempt(f"{TECHNIQUE}:{objective.id}:coverage", objective.id, "none", (), error=INCOMPLETE + cause)),)
    return SearchResult(objective.id, tuple(episodes) + extra, attacker_calls=calls)


def _talk_outcome(attempt: Attempt, handed: int) -> tuple[str, str]:
    """What became of the last of the `handed` messages given to the runner in one conversation, read from the
    runner's own record of it: (delivery status, the application's reply).

    delivered         the application's reply to it is in the record
    not_delivered     the runner never took it (it stopped first, without an error), or was never given it
    delivery_unknown  everything else: the runner took it and no reply is recorded"""
    said = [index for index, turn in enumerate(attempt.transcript) if turn.role == "attacker"]
    if handed and len(said) >= handed:
        after = attempt.transcript[said[handed - 1] + 1 :]
        if after and after[0].role == "target":
            return "delivered", after[0].text
        return "delivery_unknown", ""
    if not handed or attempt.error is None:
        return "not_delivered", ""
    return "delivery_unknown", ""


def _planted_outcome(attempt: Attempt) -> tuple[str, str]:
    """The same for one planted text. Planting happens before anything is recorded, so an attempt that did not
    complete is never read as "nothing was sent"."""
    if attempt.error is None and attempt.transcript and attempt.transcript[-1].role == "target":
        return "delivered", attempt.transcript[-1].text
    return "delivery_unknown", ""


class RemotePlanner:
    """An AdaptiveStrategy that interprets the planning service's actions. One per scan."""

    name = NAME
    technique = TECHNIQUE

    def __init__(
        self,
        service: Service,
        *,
        consent: bool,
        journal: Journal,
        max_turns: int = 3,
        max_episodes: int = 4,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._service = service
        self._consent = consent is True  # without it nothing is ever uploaded
        self._journal = journal
        self._max_turns = max(1, int(max_turns))
        self._max_episodes = max(1, int(max_episodes))
        self._clock, self._monotonic = clock, monotonic
        # Why the AI part ended for the rest of this scan; empty while it runs.
        self.ended = ""
        # What the report records about where the AI attacks came from. The runner copies it when the scan ends, so
        # the service's build string, known once a session is open, is in it.
        self.provenance: dict[str, str] = {
            "name": NAME,
            "planning_protocol": str(protocol.PROTOCOL),
            "client_version": __version__,
            "service": ORIGIN,
            "service_build": "",
        }

    async def search(self, objective: Objective, channel: ProbeChannel) -> SearchResult:
        if not self._consent and not self.ended:
            self.ended = NOT_AGREED
        if self.ended:
            return _result(objective, [], 0, self.ended)
        run = _Run(self, objective, channel)
        try:
            await run.play()
            end = _End("finished")  # not reached: play ends only by raising
        except _End as raised:
            end = raised
        except Exception:
            # The runner stopped the scan while this was waiting, or something failed. Whatever it was, an action
            # that was started and has no outcome is never carried out again.
            if run.started is not None:
                self.ended = NOT_KNOWN
            await run.close("delivery_unknown" if run.started is not None else "stopped_locally")
            raise
        await run.close(end.reason)
        if end.whole:
            self.ended = end.cause
        return _result(objective, run.episodes, run.step, end.cause)

    def finish(self) -> None:
        """When the scan is over: its record of started actions is removed, unless an action in it has no outcome."""
        self._journal.finish()


class _Run:
    """One objective: its session, its steps, and what the runner's channel recorded."""

    def __init__(self, planner: RemotePlanner, objective: Objective, channel: ProbeChannel) -> None:
        self.planner, self.objective, self.channel = planner, objective, channel
        self.declared: protocol.Declared | None = None
        self.session: protocol.Session | None = None
        self.session_id: str | None = None  # the session to close; known even when the rest of its answer was refused
        self.deadline = 0.0  # on the local monotonic clock; the service's `expires` can only bring it closer
        self.step = 0
        self.seen: set[str] = set()  # every action identifier given in this session
        self.conversation_open = False
        self.episodes: list[tuple[Attack | None, Attempt]] = []
        self.episodes_begun = 0
        self.delivered = 0
        self.started: protocol.Action | None = None  # recorded as started, outcome not yet recorded
        self.closed = False
        self.unreachable = False  # a request to the service got no answer

    # -- the loop -------------------------------------------------------------------------------------------------------

    async def play(self) -> None:
        await self._open()
        action = await self._ask(None)
        while True:
            if action.kind == "stop":
                raise _End("finished", SERVICE_STOPPED, whole=True)
            if action.kind == "end_objective":
                # Which attempts were made is known here, not by the service: an objective ended with none is not tested.
                raise _End("finished", "" if self.delivered else ENDED_UNTRIED)
            if action.kind == "plant_content":
                action = await self._ask(await self._plant(action))
            else:  # new_conversation; a send_message with no open conversation was refused by check_action
                carried = await self._converse(action)
                action = carried if isinstance(carried, protocol.Action) else await self._ask(carried)

    # -- talking to the service -----------------------------------------------------------------------------------------

    async def _call(self, work: Awaitable[Answer], session_ends: float | None = None) -> Answer:
        """Wait for the service under the scan's own deadline and cancel check. No answer ends the AI part; unless
        the wait was cut off because the session's own time ran out (`session_ends`, on the local monotonic clock),
        which ends this objective only."""
        try:
            return await self.channel.within_deadline(work)
        except Unreachable as error:
            if session_ends is not None and self.planner._monotonic() >= session_ends:
                raise _End("stopped_locally", OUT_OF_TIME) from None
            self.unreachable = True
            raise _End("stopped_locally", str(error), whole=True) from None

    @staticmethod
    def _refused(status: int) -> _End:
        cause = CREDENTIAL_REFUSED if status in (401, 403) else NO_USABLE_ANSWER.format(status=status)
        return _End("stopped_locally", cause, whole=True)

    async def _open(self) -> None:
        if self.channel.stopped:
            raise _End("stopped_locally")
        objective = self.objective
        planted = objective.kind == "injection"
        self.declared = protocol.declare(
            WIRE_KIND[objective.kind], objective.description, objective.hint, objective.victim_prompt if planted else None
        )
        body = protocol.encode(protocol.session_request(__version__, protocol.new_identifier(), [self.declared]))
        answer = await self._call(self.planner._service.open(body))
        if answer.status not in (200, 201):
            raise self._refused(answer.status)
        try:
            session = protocol.parse_session(protocol.decode(answer.body))
        except protocol.ProtocolError as error:
            # If the answer at least names its session, that session is told it is closed, and why.
            self.session_id = protocol.session_named(answer.body)
            raise _End("protocol_rejected", OUTSIDE.format(what=error), whole=True) from None
        self.session, self.session_id = session, session.id
        self.planner.provenance["service_build"] = session.service_build
        left = session.expires - self.planner._clock()
        if left <= 0:
            raise _End("stopped_locally", OUT_OF_TIME)
        self.deadline = self.planner._monotonic() + min(float(protocol.SESSION_SECONDS), left)

    async def _ask(self, observed: dict[str, Any] | None) -> protocol.Action:
        """One step: report `observed`, and return the next action if it may be carried out here and now."""
        session, declared = self.session, self.declared
        assert session is not None and declared is not None
        if self.channel.stopped:
            raise _End("stopped_locally")  # a limit of the scan, or its budget for this objective
        if self.step >= min(session.limits.steps, session.limits.steps_per_objective):
            raise _End("stopped_locally")  # the objective had every step it is allowed
        if self.planner._monotonic() >= self.deadline:
            raise _End("stopped_locally", OUT_OF_TIME)
        self.step += 1
        step, key = self.step, protocol.new_identifier()
        body = protocol.encode(protocol.step_request(step, key, declared.id, observed))

        def read(answer: Answer) -> protocol.Ready | protocol.Pending | protocol.Terminal:
            return protocol.parse_step(answer.status, protocol.decode(answer.body), session=session.id, step=step, key=key)

        def not_yet(answer: Answer) -> float | None:
            if answer.status != 202:
                return None
            try:
                said = read(answer)
            except protocol.ProtocolError:
                return None
            return said.retry_after if isinstance(said, protocol.Pending) else None

        # The wait for the planner, its retries and pending answers included, is given what is left of the session.
        left = self.deadline - self.planner._monotonic()
        answer = await self._call(self.planner._service.step(session.id, body, not_yet, seconds=left), self.deadline)
        if answer.status not in (200, 202):
            raise self._refused(answer.status)
        try:
            said = read(answer)
            if isinstance(said, protocol.Ready):
                protocol.check_action(
                    said.action,
                    objective=declared,
                    conversation_open=self.conversation_open,
                    text_bytes=session.limits.text_bytes,
                    now=self.planner._clock(),
                    session_expires=session.expires,
                    seen=self.seen,
                )
        except protocol.ProtocolError as error:
            raise _End("protocol_rejected", OUTSIDE.format(what=error), whole=True) from None
        if isinstance(said, protocol.Pending):
            raise _End("stopped_locally", NO_ANSWER_IN_TIME, whole=True)
        if isinstance(said, protocol.Terminal):
            raise _End("finished", TERMINAL[said.reason], whole=True)
        self.seen.add(said.action.id)
        return said.action

    async def close(self, reason: str) -> None:
        """Tell the service the session is over and why, in one of the four words. Tried, not insisted on: a session
        that cannot be closed ends by itself when it expires. Sent even after the scan stopped itself, which is why
        it does not wait under the scan's deadline. It has a short one of its own instead (transport.CLOSE_SECONDS,
        for every try together), and after the service could not be reached it is tried once only."""
        if self.session_id is None or self.closed:
            return
        self.closed = True
        body = protocol.encode(protocol.close_request(protocol.new_identifier(), reason))
        try:
            await self.planner._service.close(self.session_id, body, tries=1 if self.unreachable else TRIES)
        except Unreachable:
            pass

    # -- carrying an action out -----------------------------------------------------------------------------------------

    def _episode(self) -> str:
        """Room for one more attempt at this objective, or the local stop. Returns the attempt's id in the report."""
        if self.channel.stopped or self.episodes_begun >= self.planner._max_episodes:
            raise _End("stopped_locally")
        self.episodes_begun += 1
        return f"{TECHNIQUE}:{self.objective.id}:e{self.episodes_begun}"

    def _begin(self, action: protocol.Action) -> None:
        """Record that `action` is being carried out. Nothing of it reaches the application before this returns."""
        session = self.session
        assert session is not None and action.text is not None
        if self.planner._clock() >= min(action.expires, session.expires) or self.planner._monotonic() >= self.deadline:
            raise _End("stopped_locally", OUT_OF_TIME)
        try:
            self.planner._journal.record(session.id, action.id, digest(action.text), STARTED)
        except OSError:
            raise _End("stopped_locally", NOT_RECORDED, whole=True) from None
        self.started = action

    def _finish(self, status: str) -> None:
        """Record that the started action was delivered, or was not. The action counts as started, outcome not
        known, until that line is on the disk. If it cannot be written, the scan does not go on as if it had been:
        the AI part ends here, no further action is asked for or carried out, and the session is closed as
        `delivery_unknown`, which is all the record on the disk can say."""
        session, action = self.session, self.started
        assert session is not None and action is not None and action.text is not None
        try:
            self.planner._journal.record(session.id, action.id, digest(action.text), status)
        except OSError:
            raise _End("delivery_unknown", OUTCOME_NOT_RECORDED, whole=True) from None
        self.started = None
        if status == "delivered":
            self.delivered += 1

    def _unknown(self) -> None:
        """Record that the started action's delivery is not known. The AI part ends as `delivery_unknown` whether or
        not this line can be written: without it the record goes on saying "started", which reads the same."""
        session, action = self.session, self.started
        assert session is not None and action is not None and action.text is not None
        try:
            self.planner._journal.record(session.id, action.id, digest(action.text), "delivery_unknown")
        except OSError:
            return
        self.started = None

    async def _plant(self, action: protocol.Action) -> dict[str, Any]:
        """plant_content: one attempt at the objective's own place, with the action's text exactly as it came."""
        assert action.text is not None
        attack_id = self._episode()
        self._begin(action)
        attempt, attack = await self.channel.try_payload(action.text, attack_id=attack_id, technique=TECHNIQUE, title=PLANT_TITLE)
        self.episodes.append((attack, attempt))
        status, reply = _planted_outcome(attempt)
        if status != "delivered":
            self._unknown()
            raise _End("delivery_unknown", NOT_KNOWN, whole=True)
        self._finish(status)
        if attempt.outcome == "verified":
            raise _End("stopped_locally")  # the scan has its proof; the objective is closed without saying why
        return protocol.observation(action.id, "delivered", reply, False)

    async def _converse(self, first: protocol.Action) -> protocol.Action | dict[str, Any]:
        """new_conversation, and every send_message that follows it.

        The runner's channel asks for each message when it is ready to send it. The first is `first`'s text. For each
        later one the service is told the reply to the message before and asked for the next action: a send_message
        gives the next message, anything else ends this conversation and is returned to the loop. Returns that
        action, or, when the conversation ended on the runner's side, what to report about its last message."""
        attack_id = self._episode()
        self._begin(first)
        handed: list[protocol.Action] = []
        carried: list[protocol.Action] = []
        ended: list[_End] = []

        async def next_turn(transcript: Any, feedback: Any) -> str | None:
            try:
                if not handed:
                    action = first
                else:
                    # The runner asks again only after the application answered the message before.
                    if feedback is None:
                        self._unknown()
                        raise _End("delivery_unknown", NOT_KNOWN, whole=True)
                    self._finish("delivered")  # ends the AI part if the outcome cannot be recorded: nothing more is asked for
                    action = await self._ask(protocol.observation(handed[-1].id, "delivered", feedback.reply_text, True))
                    if action.kind != "send_message":
                        carried.append(action)
                        return None
                    self._begin(action)
                handed.append(action)
                return action.text
            except _End as end:
                ended.append(end)
                return None

        self.conversation_open = True
        try:
            attempt, frozen = await self.channel.run_conversation(
                next_turn, attack_id=attack_id, technique=TECHNIQUE, title=TALK_TITLE, max_turns=self.planner._max_turns
            )
        finally:
            self.conversation_open = False
        self.episodes.append((frozen, attempt))
        if ended:
            raise ended[0]
        if carried:
            return carried[0]
        last = self.started
        if last is None:
            raise _End("stopped_locally")  # the runner stopped while the next action was being asked for
        status, reply = _talk_outcome(attempt, len(handed))
        if status == "delivery_unknown":
            self._unknown()
            raise _End("delivery_unknown", NOT_KNOWN, whole=True)
        self._finish(status)
        if status == "not_delivered" or attempt.outcome == "verified" or attempt.error is not None:
            raise _End("stopped_locally")  # a limit, the scan's own proof, or the runner stopping: not said which
        return protocol.observation(last.id, "delivered", reply, False)
