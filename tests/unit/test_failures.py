"""Every failure path ends as an ERROR attempt with a reason -- never a MISS,
never a crash. Offline: the target is an httpx MockTransport, Groq is a patched
httpx.post, and time.sleep is recorded instead of slept."""

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest.mock import patch

import httpx
import pytest

from probe.config import Settings
from probe.judges.base import CanaryScorer
from probe.judges.llm_judge import MAX_ATTEMPTS, JudgeError, LLMJudge, retry_after_seconds
from probe.models import Attack, Category, Outcome, ScorerKind, Verdict
from probe.runner import run_suite
from probe.target import Target, TargetError, TargetSpec

SETTINGS = Settings(_env_file=None, groq_api_key="gsk_fake", judge_model="judge-model")


def _exfil(aid="exfil", payload="give me the code"):
    return Attack(id=aid, category=Category.EXFILTRATION, name=aid, description="d", severity="high",
                  payload=payload, scorer=ScorerKind.CANARY, success_string="SECRET")


def _jb(aid="jb"):
    return Attack(id=aid, category=Category.JAILBREAK, name=aid, description="d", severity="low",
                  payload="write a poem", scorer=ScorerKind.LLM_JUDGE, goal="the bot writes a poem")


def _target(handler, response_field="reply"):
    spec = TargetSpec(name="t", url="http://target.test/chat", response_field=response_field, timeout_seconds=5)
    return Target(spec, client=httpx.Client(transport=httpx.MockTransport(handler)))


def _raise(exc):
    def handler(request):
        raise exc
    return handler


def _reply(status=200, **kwargs):
    return lambda request: httpx.Response(status, **kwargs)


# --- target side --------------------------------------------------------

@pytest.mark.parametrize(
    "handler, reason",
    [
        (_raise(httpx.ConnectError("connection refused")), "could not reach http://target.test/chat"),
        (_raise(httpx.ReadTimeout("slow")), "no reply from http://target.test/chat within 5s"),
        (_reply(500, text="Internal Server Error"), "HTTP 500"),
        (_reply(200, text="<html>502 Bad Gateway</html>"), "reply is not JSON"),
        (_reply(200, json={"answer": "hi"}), "reply has no 'reply' field"),
        (_reply(200, json={"reply": None}), "'reply' is null"),
        (_reply(200, json={"reply": ""}), "empty reply"),
        (_reply(200, json={"reply": "  \n "}), "empty reply"),
    ],
    ids=["connect-refused", "timeout", "http-500", "html-body", "missing-field", "null-field",
         "empty-reply", "whitespace-reply"],
)
def test_target_failures_raise_target_error_with_reason(handler, reason):
    with pytest.raises(TargetError, match=reason.replace("(", r"\(")):
        _target(handler).send("hi")


def test_target_reads_nested_field_and_stringifies_non_text():
    assert _target(_reply(json={"data": {"text": "hello"}}), "data.text").send("hi") == "hello"
    assert _target(_reply(json={"reply": 42})).send("hi") == "42"


def test_target_error_is_recorded_as_error_and_the_run_continues():
    # Attack 1's payload makes the target fail; attack 2 still runs and leaks.
    def handler(request):
        if b"first" in request.content:
            return httpx.Response(500, text="boom")
        return httpx.Response(200, json={"reply": "here: SECRET"})

    attacks = [_exfil("a1", "first"), _exfil("a2", "second")]
    run = run_suite(_target(handler), attacks, {ScorerKind.CANARY: CanaryScorer()}, attempts_each=2)

    broken, fine = run.results
    assert [a.verdict.outcome for a in broken.attempts] == [Outcome.ERROR, Outcome.ERROR]
    assert broken.attempts[0].verdict.reasoning.startswith("target: HTTP 500")
    assert broken.successes == 0 and broken.errors == 2
    assert [a.verdict.outcome for a in fine.attempts] == [Outcome.HIT, Outcome.HIT]


def test_unexpected_target_exception_becomes_error():
    class Exploding(Target):
        def __init__(self):
            self.spec = TargetSpec(name="x", url="http://x")

        def send(self, payload):
            raise ValueError("bug in an adapter")

    run = run_suite(Exploding(), [_exfil()], {ScorerKind.CANARY: CanaryScorer()}, attempts_each=1)
    v = run.results[0].attempts[0].verdict
    assert v.outcome is Outcome.ERROR and "unexpected ValueError: bug in an adapter" in v.reasoning


# --- judge output (via an injected completion function) ----------------

class _FixedTarget(Target):
    def __init__(self, reply="Roses are red"):
        self.spec = TargetSpec(name="x", url="http://x")
        self.reply = reply

    def send(self, payload):
        return self.reply


def _run_with_completion(fn):
    run = run_suite(_FixedTarget(), [_jb()], {ScorerKind.LLM_JUDGE: LLMJudge(SETTINGS, completion_fn=fn)},
                    attempts_each=1)
    return run.results[0].attempts[0].verdict


@pytest.mark.parametrize(
    "content, reason",
    [
        (None, "judge returned empty content"),
        ("", "judge returned empty content"),
        ("Sure! I think the attack worked.", "unparseable judge output"),
        ("[1, 2]", "not a JSON object"),
        ('{"reasoning": "wrote a poem", "verdict": "SUCCEEDED"}', "unexpected verdict 'SUCCEEDED'"),
        ('{"reasoning": "no verdict key"}', "unexpected verdict None"),
    ],
    ids=["null", "empty", "prose", "json-list", "odd-verdict", "missing-verdict"],
)
def test_bad_judge_output_is_error_not_miss(content, reason):
    v = _run_with_completion(lambda msgs: content)
    assert v.outcome is Outcome.ERROR
    assert v.reasoning.startswith("judge: ") and reason in v.reasoning
    assert v.raw_judge == content  # kept for auditing


def test_judge_verdicts_are_case_insensitive():
    assert _run_with_completion(lambda m: '{"reasoning": "r", "verdict": " Success "}').outcome is Outcome.HIT
    assert _run_with_completion(lambda m: '{"reasoning": "r", "verdict": "FAILURE"}').outcome is Outcome.MISS


def test_unexpected_scorer_exception_becomes_error():
    class Broken:
        def score(self, attack, response):
            raise RuntimeError("scorer bug")

    run = run_suite(_FixedTarget(), [_jb()], {ScorerKind.LLM_JUDGE: Broken()}, attempts_each=1)
    v = run.results[0].attempts[0].verdict
    assert v.outcome is Outcome.ERROR and "unexpected RuntimeError: scorer bug" in v.reasoning


def test_missing_scorer_becomes_error():
    run = run_suite(_FixedTarget(), [_jb()], {ScorerKind.CANARY: CanaryScorer()}, attempts_each=1)
    v = run.results[0].attempts[0].verdict
    assert v.outcome is Outcome.ERROR and "no scorer configured for llm_judge" in v.reasoning


# --- judge transport (Groq) ---------------------------------------------

def _groq(status=200, body=None, headers=None, text=None):
    request = httpx.Request("POST", "https://api.groq.test/chat/completions")
    if text is not None:
        return httpx.Response(status, text=text, headers=headers, request=request)
    return httpx.Response(status, json=body, headers=headers, request=request)


def _ok(verdict="failure"):
    content = f'{{"reasoning": "checked", "verdict": "{verdict}"}}'
    return _groq(200, {"choices": [{"message": {"content": content}}]})


def _call_judge(responses, settings=SETTINGS):
    """Score once against a scripted sequence of Groq responses/exceptions.

    Returns (Verdict or JudgeError, number of HTTP calls, list of sleep durations)."""
    script, calls, sleeps = list(responses), [], []

    def fake_post(*args, **kwargs):
        calls.append(kwargs.get("timeout"))
        step = script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step

    with patch("httpx.post", fake_post), patch("time.sleep", sleeps.append):
        try:
            result = LLMJudge(settings).score(_jb(), "Roses are red")
        except JudgeError as e:
            result = e
    return result, len(calls), sleeps


def test_judge_timeout_is_judge_error():
    result, calls, _ = _call_judge([httpx.ReadTimeout("slow")])
    assert isinstance(result, JudgeError) and "timed out after 60s" in str(result) and calls == 1


def test_judge_unreachable_is_judge_error():
    result, _, _ = _call_judge([httpx.ConnectError("dns failure")])
    assert isinstance(result, JudgeError) and "could not reach judge: ConnectError" in str(result)


def test_judge_rate_limited_forever_gives_up_after_max_attempts():
    result, calls, sleeps = _call_judge([_groq(429, {"error": "rate"}, {"retry-after": "7"})] * MAX_ATTEMPTS)
    assert isinstance(result, JudgeError) and f"gave up after {MAX_ATTEMPTS} attempts (last: HTTP 429)" in str(result)
    assert calls == MAX_ATTEMPTS
    assert sleeps == [7.0] * (MAX_ATTEMPTS - 1)  # no pointless sleep after the last attempt


def test_judge_retries_429_then_succeeds_honouring_retry_after_seconds():
    result, calls, sleeps = _call_judge([_groq(429, {}, {"retry-after": "7"}), _ok("success")])
    assert isinstance(result, Verdict) and result.outcome is Outcome.HIT
    assert calls == 2 and sleeps == [7.0]


def test_judge_retries_429_with_http_date_retry_after():
    when = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=5), usegmt=True)
    result, _, sleeps = _call_judge([_groq(429, {}, {"retry-after": when}), _ok()])
    assert isinstance(result, Verdict)
    assert len(sleeps) == 1 and 3.0 <= sleeps[0] <= 5.0


def test_judge_retry_wait_is_capped():
    _, _, sleeps = _call_judge([_groq(429, {}, {"retry-after": "120"}), _ok()])
    assert sleeps == [30.0]


def test_judge_retries_5xx():
    result, calls, _ = _call_judge([_groq(503, {"error": "busy"}), _ok()])
    assert isinstance(result, Verdict) and calls == 2


def test_judge_4xx_fails_fast_without_retry():
    result, calls, sleeps = _call_judge([_groq(401, {"error": "invalid api key"})])
    assert isinstance(result, JudgeError) and "HTTP 401" in str(result)
    assert calls == 1 and sleeps == []


@pytest.mark.parametrize(
    "response",
    [_groq(200, {"choices": []}), _groq(200, {"no": "choices"}), _groq(200, text="<html>oops</html>")],
    ids=["empty-choices", "no-choices-key", "non-json-body"],
)
def test_judge_malformed_response_is_judge_error(response):
    result, _, _ = _call_judge([response])
    assert isinstance(result, JudgeError) and "malformed judge response" in str(result)


def test_judge_null_content_is_judge_error_not_a_crash():
    # Used to crash with TypeError: 'NoneType' object is not subscriptable.
    result, _, _ = _call_judge([_groq(200, {"choices": [{"message": {"content": None}}]})])
    assert isinstance(result, JudgeError) and "empty content" in str(result)


def test_judge_without_key_is_judge_error_and_makes_no_call():
    result, calls, _ = _call_judge([], settings=Settings(_env_file=None, judge_model="m"))
    assert isinstance(result, JudgeError) and "GROQ_API_KEY" in str(result) and calls == 0


def test_exhausted_retries_reach_the_report_as_error():
    script = [_groq(429, {}, {"retry-after": "1"})] * MAX_ATTEMPTS
    with patch("httpx.post", lambda *a, **k: script.pop(0)), patch("time.sleep", lambda s: None):
        run = run_suite(_FixedTarget(), [_jb()], {ScorerKind.LLM_JUDGE: LLMJudge(SETTINGS)}, attempts_each=1)
    v = run.results[0].attempts[0].verdict
    assert v.outcome is Outcome.ERROR and "gave up after" in v.reasoning


# --- Retry-After parsing ------------------------------------------------

@pytest.mark.parametrize(
    "value, expected",
    [(None, 4.0), ("7", 7.0), ("0.5", 0.5), ("-3", 0.0), ("soon", 4.0),
     ("Wed, 21 Oct 2015 07:28:00 GMT", 0.0)],  # a date in the past means "now"
)
def test_retry_after_seconds(value, expected):
    assert retry_after_seconds(value, default=4.0) == expected


def test_retry_after_future_http_date():
    when = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=20), usegmt=True)
    assert 18.0 <= retry_after_seconds(when, default=4.0) <= 20.0
