"""The model that may propose more checks. It never drives: the engine plays its own selection in
every mode, and the model can only add to it, among the checks the packs describe.

What the model is offered: the optional checks, and the checks no technology of the target calls
for. What it is told: ids of the closed lists (checks, groups, layers, technologies, capabilities).
Nothing the target said, no address, no name, no answer: a target cannot write into the question.
What it may answer: check ids of the offer, each with a reason of a closed list. Anything else is
dropped and counted. When the model is not set, does not answer, or answers something else, the
campaign goes on as the engine alone would play it, and the trace says why.

Settings, in the environment of the console:
    ADVISOR_URL          an OpenAI-format address, up to /v1 (LM Studio, Ollama, a hosted model)
    ADVISOR_MODEL        the model name
    ADVISOR_KEY          where its key is, as env:NAME or file:/path (not needed by a local model)
    ADVISOR_MAX_TOKENS   the most it may answer (400)
    ADVISOR_BUDGET       the most the question may weigh, in tokens, estimated (4000)
    ADVISOR_TIMEOUT      seconds to wait (120)
"""
import json
import os
import re
import time
import urllib.error
import urllib.request

from . import core

REASONS = ("stack_hint", "chain_step", "coverage")
FAILURES = ("not_configured", "nothing_to_offer", "over_budget", "unreachable", "invalid_answer")
CLOSED = re.compile(r"[a-z][a-z0-9_]*(?:[.-][a-z0-9_]+)*")
MOST = 20                                   # checks a model may add to one campaign

SYSTEM = (
    "You help plan an authorized security audit. The engine already plays its baseline checks. "
    "You may add checks from the offer, and only from it. Add a check when the technologies of the "
    "target or the capabilities already granted make it worth playing. Answer with JSON only: "
    '{"play": [{"check": "<id of the offer>", "reason": "stack_hint|chain_step|coverage"}]}. '
    "An empty list is a valid answer."
)


def settings(env=None):
    env = os.environ if env is None else env

    def number(name, default):
        try:
            return max(1, int(env.get(name, default)))
        except ValueError:
            return default
    return {"url": env.get("ADVISOR_URL", "").rstrip("/"), "model": env.get("ADVISOR_MODEL", ""), "key": env.get("ADVISOR_KEY", ""),
            "maxTokens": number("ADVISOR_MAX_TOKENS", 400), "budget": number("ADVISOR_BUDGET", 4000),
            "timeout": number("ADVISOR_TIMEOUT", 120)}


def closed(values):
    """Only what has the shape of an id of the closed lists."""
    return sorted({v for v in values if isinstance(v, str) and CLOSED.fullmatch(v) and len(v) <= 60})


def question(offer, stack, granted):
    """The messages sent to the model. Ids only."""
    told = {"technologies": closed(stack), "granted": closed(granted),
            "offer": [{"check": row["check"], "group": row["group"], "layer": row["layer"], "why_aside": row["aside"],
                       "called_by": closed(row["candidates"])} for row in offer if CLOSED.fullmatch(row["check"])]}
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": json.dumps(told, separators=(",", ":"))}]


def ask(config, messages):
    """One call. Returns the text of the answer and what it cost."""
    headers = {"Content-Type": "application/json"}
    if config["key"]:
        key, problem = core.secret_of(config["key"])
        if problem:
            raise OSError(problem)
        headers["Authorization"] = "Bearer " + key
    body = json.dumps({"model": config["model"], "messages": messages, "temperature": 0, "max_tokens": config["maxTokens"]})
    request = urllib.request.Request(config["url"] + "/chat/completions", data=body.encode(), headers=headers, method="POST")
    started = time.time()
    with urllib.request.urlopen(request, timeout=config["timeout"]) as answer:
        data = json.loads(answer.read(1 << 20))
    usage = data.get("usage") or {}
    return (data["choices"][0]["message"]["content"] or "", usage.get("prompt_tokens"), usage.get("completion_tokens"),
            round((time.time() - started) * 1000))


def read_answer(text, offered):
    """The checks of the offer the answer names, and how many other things it named."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        return None, 0
    try:
        named = json.loads(text[start:end + 1]).get("play")
    except (ValueError, AttributeError):
        return None, 0
    if not isinstance(named, list):
        return None, 0
    kept, rejected = [], 0
    for item in named:
        check = item.get("check") if isinstance(item, dict) else None
        if check in offered and check not in [k["check"] for k in kept] and len(kept) < MOST:
            kept.append({"check": check, "reason": item.get("reason") if item.get("reason") in REASONS else "unspecified"})
        else:
            rejected += 1
    return kept, rejected


def propose(offer, stack, granted, env=None, call=ask):
    """The decision of the model about one offer, as the trace keeps it. It never raises."""
    config = settings(env)
    fallback = {"actor": "llm", "action": "fallback", "offered": len(offer), "model": config["model"][:80]}
    if not config["url"].startswith(("http://", "https://")) or not config["model"]:
        return {**fallback, "reason": "not_configured"}
    if not offer:
        return {**fallback, "reason": "nothing_to_offer"}
    messages = question(offer, stack, granted)
    estimate = sum(len(m["content"]) for m in messages) // 3 + config["maxTokens"]
    if estimate > config["budget"]:
        return {**fallback, "reason": "over_budget", "tokensIn": estimate}
    try:
        text, tokens_in, tokens_out, ms = call(config, messages)
    except (OSError, ValueError, KeyError, IndexError, TypeError, urllib.error.URLError):
        return {**fallback, "reason": "unreachable"}
    kept, rejected = read_answer(text, {row["check"] for row in offer})
    cost = {"tokensIn": tokens_in, "tokensOut": tokens_out, "ms": ms}
    if kept is None:
        return {**fallback, "reason": "invalid_answer", **cost}
    return {"actor": "llm", "action": "propose", "offered": len(offer), "chosen": len(kept), "rejected": rejected,
            "model": config["model"][:80], "checks": kept, **cost}
