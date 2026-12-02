"""Scoring of eval results against the frozen labels (T-24). Pure functions, no I/O.

Accuracy (SPEC s3): a case is correct when the HTTP status and the verdict (200) or the error
code (422) equal the label. Contradiction and reason codes are reported separately, never
counted in accuracy. A false green is a green answer where the label is anything but green.
"""

import math
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from fraudweave.eval import SYNTHETIC_WARNING
from fraudweave.eval.dataset import LABELERS, DesignEntry, EvalLabel, Outcome

TARGET_ACCURACY = 0.95
TARGET_FALSE_GREEN = 0


@dataclass(frozen=True, slots=True)
class Rate:
    correct: int
    total: int

    @property
    def value(self) -> float | None:
        return self.correct / self.total if self.total else None

    def text(self) -> str:
        value = self.value
        return "n/a (0 cases)" if value is None else f"{value:.1%} ({self.correct}/{self.total})"


def _bisect(predicate: Callable[[float], bool], steps: int = 100) -> float:
    """Smallest p in [0, 1] where a monotone predicate turns true."""
    low, high = 0.0, 1.0
    for _ in range(steps):
        mid = (low + high) / 2
        if predicate(mid):
            high = mid
        else:
            low = mid
    return (low + high) / 2


def _binom_cdf(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p), each term in log space.

    Plain `comb * p**i` overflows a float for n above about 1030 and is slow on big integers.
    """
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    log_p, log_q = math.log(p), math.log1p(-p)
    base = math.lgamma(n + 1)
    total = 0.0
    for i in range(k + 1):
        log_term = base - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * log_p + (n - i) * log_q
        total += math.exp(log_term)
    return min(total, 1.0)


def clopper_pearson(k: int, n: int, confidence: float = 0.95) -> tuple[float, float]:
    """Exact two-sided binomial interval for k successes in n trials.

    Reported next to point rates because a small eval set says little about "0 false greens":
    0/128 only bounds the true rate below about 2.8%. Pure Python, no scipy.
    """
    if n <= 0:
        raise ValueError("n must be positive")
    if not 0 <= k <= n:
        raise ValueError("k must be between 0 and n")
    tail = (1 - confidence) / 2
    # P(X >= k | p) rises with p, P(X <= k | p) falls with p, so each side is one bisection.
    lower = 0.0 if k == 0 else _bisect(lambda p: 1 - _binom_cdf(k - 1, n, p) >= tail)
    upper = 1.0 if k == n else _bisect(lambda p: _binom_cdf(k, n, p) < tail)
    return lower, upper


@dataclass(frozen=True, slots=True)
class Score:
    accuracy: Rate
    valid_accuracy: Rate  # cases labelled 200
    invalid_accuracy: Rate  # cases labelled 422
    clean_accuracy: Rate
    noise_accuracy: Rate
    action_match: Rate  # among cases where accuracy holds and the label is a 200
    codes_match: Rate  # same contradiction set and every labelled reason present
    false_green: list[str]
    false_red: list[str]
    wrong: list[str]
    confusion: dict[tuple[str, str], int]
    labeler_agreement: Rate
    labeler_kappa: float | None
    adjudicated: int  # labels decided by TV3 (initial disagreements + post-freeze corrections)
    labeler_disagreements: int  # cases where L1 and L2 disagreed before adjudication
    noise_share: Rate
    non_green_labels: int  # labels whose expected verdict is not green (422 labels included)
    green_wrong_reason: list[str]  # green on green, labelled reasons missing (report only)
    by_mode: dict[str, Rate]
    by_topic: dict[str, Rate]
    by_noise_kind: dict[str, Rate]

    @property
    def passes(self) -> bool:
        value = self.accuracy.value
        return (
            value is not None
            and value >= TARGET_ACCURACY
            and len(self.false_green) <= TARGET_FALSE_GREEN
        )


def _key_text(outcome: Outcome) -> str:
    status, value = outcome.key()
    return f"{status}:{value}"


def _codes_match(observed: Outcome, expected: Outcome) -> bool:
    return set(observed.contradiction_codes) == set(expected.contradiction_codes) and set(
        expected.reason_codes
    ) <= set(observed.reason_codes)


def cohen_kappa(pairs: Sequence[tuple[str, str]]) -> float | None:
    """Cohen's kappa for two raters over nominal categories; None when undefined."""
    if not pairs:
        return None
    n = len(pairs)
    observed = sum(a == b for a, b in pairs) / n
    left = Counter(a for a, _ in pairs)
    right = Counter(b for _, b in pairs)
    expected = sum(left[c] * right[c] for c in set(left) | set(right)) / (n * n)
    if expected == 1:
        return None
    return (observed - expected) / (1 - expected)


def score(
    labels: Mapping[str, EvalLabel],
    design: Mapping[str, DesignEntry],
    observed: Mapping[str, Outcome],
    *,
    modes: Mapping[str, str] | None = None,
) -> Score:
    """Compare every observed outcome with its label. Missing results count as wrong.

    `modes` maps case id to the request mode; without it the by-mode table stays empty.
    """
    ids = sorted(labels)
    hits: dict[str, bool] = {}
    false_green: list[str] = []
    false_red: list[str] = []
    confusion: Counter[tuple[str, str]] = Counter()
    action = [0, 0]
    codes = [0, 0]
    green_wrong_reason: list[str] = []
    for case_id in ids:
        expected = labels[case_id].expected
        got = observed.get(case_id)
        got_key = _key_text(got) if got else "missing"
        confusion[(_key_text(expected), got_key)] += 1
        hit = got is not None and got.key() == expected.key()
        hits[case_id] = hit
        if got is not None and got.verdict == "green" and expected.verdict != "green":
            false_green.append(case_id)
        if (
            got is not None
            and got.verdict == "green"
            and expected.verdict == "green"
            and not set(expected.reason_codes) <= set(got.reason_codes)
        ):
            green_wrong_reason.append(case_id)
        if got is not None and got.verdict == "red" and expected.verdict != "red":
            false_red.append(case_id)
        if hit and expected.http_status == 200 and got is not None:
            action[1] += 1
            action[0] += got.recommended_action == expected.recommended_action
            codes[1] += 1
            codes[0] += _codes_match(got, expected)

    def rate(selected: list[str]) -> Rate:
        return Rate(sum(hits[i] for i in selected), len(selected))

    def strata(groups: Mapping[str, list[str]]) -> dict[str, Rate]:
        return {name: rate(members) for name, members in sorted(groups.items())}

    by_mode_ids: dict[str, list[str]] = {}
    by_topic_ids: dict[str, list[str]] = {}
    by_noise_ids: dict[str, list[str]] = {}
    for i in ids:
        if modes is not None and i in modes:
            by_mode_ids.setdefault(modes[i], []).append(i)
        for topic in design[i].topics:
            by_topic_ids.setdefault(topic, []).append(i)
        for kind in design[i].noise:
            by_noise_ids.setdefault(kind, []).append(i)

    valid = {i for i in ids if labels[i].expected.http_status == 200}
    noisy = {i for i in ids if design[i].noise}
    pairs = [
        (_key_text(labels[i].votes[LABELERS[0]]), _key_text(labels[i].votes[LABELERS[1]]))
        for i in ids
    ]
    return Score(
        accuracy=rate(ids),
        valid_accuracy=rate([i for i in ids if i in valid]),
        invalid_accuracy=rate([i for i in ids if i not in valid]),
        clean_accuracy=rate([i for i in ids if i not in noisy]),
        noise_accuracy=rate([i for i in ids if i in noisy]),
        action_match=Rate(action[0], action[1]),
        codes_match=Rate(codes[0], codes[1]),
        false_green=false_green,
        false_red=false_red,
        wrong=[i for i in ids if not hits[i]],
        confusion=dict(confusion),
        labeler_agreement=Rate(sum(a == b for a, b in pairs), len(pairs)),
        labeler_kappa=cohen_kappa(pairs),
        adjudicated=sum(labels[i].decided_by == "TV3" for i in ids),
        labeler_disagreements=sum(a != b for a, b in pairs),
        noise_share=Rate(len(noisy), len(ids)),
        non_green_labels=sum(labels[i].expected.verdict != "green" for i in ids),
        green_wrong_reason=green_wrong_reason,
        by_mode=strata(by_mode_ids),
        by_topic=strata(by_topic_ids),
        by_noise_kind=strata(by_noise_ids),
    )


def _interval_text(k: int, n: int, *, upper_only: bool) -> str:
    if n == 0:
        return "n/a (0 cases)"
    low, high = clopper_pearson(k, n)
    return f"upper bound {high:.2%}" if upper_only else f"{low:.1%} to {high:.1%}"


def _strata_table(title: str, rates: Mapping[str, Rate]) -> list[str]:
    if not rates:
        return []
    rows = [f"| {name} | {rate.text()} |" for name, rate in rates.items()]
    note = ["A case can appear in several rows.", ""] if title != "Mode" else []
    return [
        f"## Accuracy by {title.lower()}",
        "",
        f"| {title} | Accuracy |",
        "| --- | --- |",
        *rows,
        "",
        *note,
    ]


def render_report(
    result: Score,
    *,
    policy_version: str,
    evaluation_instant: str,
    drift: list[str] | None = None,
    label_revision: int = 1,
    label_corrections: int = 0,
) -> str:
    """Markdown report. The first line is always the synthetic warning (SPEC s3, D-023)."""
    acc_ci = _interval_text(result.accuracy.correct, result.accuracy.total, upper_only=False)
    green_ci = _interval_text(len(result.false_green), result.non_green_labels, upper_only=True)
    kappa = "n/a" if result.labeler_kappa is None else f"{result.labeler_kappa:.3f}"
    lines = [
        f"> {SYNTHETIC_WARNING}",
        "",
        "# SafeTransfer eval (T-24)",
        "",
        f"- Policy: `{policy_version}`; evaluation instant (fixed): `{evaluation_instant}`",
        f"- Labels: AI-assisted. Two AI labelers (same model family, fresh context, no code) "
        f"wrote them from the written decision table; TV3 adjudicated with AI support: "
        f"{result.labeler_disagreements} initial labeler disagreement(s) decided, "
        f"{label_corrections} post-freeze label correction(s) (labels revision {label_revision}). "
        f"Not human-only labeling; the labelers may have inferred intent from case order",
        f"- Labeler agreement before adjudication: {result.labeler_agreement.text()}, "
        f"Cohen's kappa {kappa}",
        f"- Cases with input noise: {result.noise_share.text()}",
        f"- Product files changed since the freeze (drift): {', '.join(drift or []) or 'none'}",
        "",
        "| Metric | Value | Target |",
        "| --- | --- | --- |",
        f"| Accuracy | {result.accuracy.text()} | >= {TARGET_ACCURACY:.0%} |",
        f"| Accuracy 95% CI (Clopper-Pearson) | {acc_ci} | |",
        f"| False green | {len(result.false_green)} | {TARGET_FALSE_GREEN} |",
        f"| False green rate (scored cases only) | "
        f"{len(result.false_green)}/{result.non_green_labels} "
        f"non-green labels, 95% CI {green_ci} | |",
        f"| False red | {len(result.false_red)} | (reported) |",
        f"| Valid-input accuracy (label 200) | {result.valid_accuracy.text()} | |",
        f"| Invalid-input accuracy (label 422) | {result.invalid_accuracy.text()} | |",
        f"| Clean-input accuracy | {result.clean_accuracy.text()} | |",
        f"| Noisy-input accuracy | {result.noise_accuracy.text()} | |",
        f"| Action match (correct 200 cases) | {result.action_match.text()} | |",
        f"| Codes match (correct 200 cases) | {result.codes_match.text()} | |",
        "",
        f"Result: {'PASS' if result.passes else 'FAIL'} "
        f"(false green: {', '.join(result.false_green) or 'none'}; "
        f"wrong: {', '.join(result.wrong) or 'none'}; "
        f"false red: {', '.join(result.false_red) or 'none'})",
        "",
        f"Green missing a labelled reason (not counted wrong): "
        f"{', '.join(result.green_wrong_reason) or 'none'}",
        "",
        *_strata_table("Mode", result.by_mode),
        *_strata_table("Topic", result.by_topic),
        *_strata_table("Noise kind", result.by_noise_kind),
        "## Confusion (label -> observed)",
        "",
        "| Label | Observed | Cases |",
        "| --- | --- | --- |",
    ]
    lines += [f"| {e} | {o} | {n} |" for (e, o), n in sorted(result.confusion.items())]
    return "\n".join(lines) + "\n"
