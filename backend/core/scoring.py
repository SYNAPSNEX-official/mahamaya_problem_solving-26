"""Transparent, point-based review-priority scoring.

Scores are heuristic review aids built from visible rule points. They are NOT
calibrated probabilities and must not be presented as proof of wrongdoing.
"""

DISCLAIMER = (
    "Review-priority scores are transparent rule-based indicators for human "
    "review. They are not calibrated probabilities and are not proof of "
    "wrongdoing."
)

URL_SIGNAL_WEIGHTS = {
    "shortener": 2,
    "ip_literal": 2,
    "punycode": 2,
    "userinfo": 2,
    "lookalike": 1,
    "credential_path": 1,
    "insecure_http": 0,
}


def _event_level(score):
    if score <= 0:
        return "none"
    if score <= 2:
        return "low"
    if score <= 5:
        return "medium"
    return "high"


def _priority_level(score):
    if score <= 0:
        return "none"
    if score <= 3:
        return "low"
    if score <= 7:
        return "medium"
    return "high"


def _format_matches(matches):
    return ", ".join(f"'{m}'" for m in matches)


def score_event(analysis, module="combined"):
    """Score one event from its indicator analysis and URL signals."""
    indicators = []
    if module in ("cyberbullying", "combined"):
        indicators.extend(analysis.get("bullying_indicators", []))
    if module in ("scam", "combined"):
        indicators.extend(analysis.get("scam_indicators", []))

    components = []
    reasons = []
    for ind in indicators:
        points = int(ind["weight"])
        components.append(
            {
                "signal": ind["label"],
                "category": ind["category"],
                "points": points,
                "detail": "Matched: " + _format_matches(ind["matched"]),
            }
        )
        reasons.append(f"{ind['label']} (matched {_format_matches(ind['matched'])})")

    if module in ("scam", "combined"):
        for url_info in analysis.get("url_analysis", []):
            for signal in url_info.get("signals", []):
                points = URL_SIGNAL_WEIGHTS.get(signal["code"], 0)
                if points <= 0:
                    continue
                components.append(
                    {
                        "signal": signal["label"],
                        "category": "scam",
                        "points": points,
                        "detail": url_info["url"],
                    }
                )
                reasons.append(f"{signal['label']} ({url_info['url']})")

    score = sum(component["points"] for component in components)
    return {
        "score": score,
        "level": _event_level(score),
        "components": components,
        "reasons": reasons,
        "disclaimer": DISCLAIMER,
    }


def score_signals(
    *,
    category="combined",
    flagged_events=0,
    distinct_days=0,
    distinct_targets=0,
    repeated_target=False,
    repeated_target_detail="",
    shared_url=False,
    shared_url_detail="",
    shared_template=False,
    shared_template_detail="",
    multi_target=False,
    similar_messages=False,
):
    """Score a behavioural pattern using a fixed, visible point table."""
    components = []

    if flagged_events > 0:
        event_points = min(int(flagged_events), 4)
        components.append(
            {
                "signal": "Flagged message indicators",
                "points": event_points,
                "detail": f"{flagged_events} event(s) with matched indicators (capped at 4 points)",
            }
        )

    if flagged_events >= 2 and distinct_days >= 2:
        day_points = min(distinct_days - 1, 3)
        components.append(
            {
                "signal": "Activity across multiple days",
                "points": day_points,
                "detail": f"{distinct_days} distinct day(s) with flagged events",
            }
        )

    if repeated_target:
        components.append(
            {
                "signal": "Repeated targeting of the same account/target",
                "points": 3,
                "detail": repeated_target_detail or "Multiple flagged events toward the same target",
            }
        )

    if shared_url:
        components.append(
            {
                "signal": "Shared suspicious link or domain",
                "points": 2,
                "detail": shared_url_detail or "Flagged events share a URL/domain",
            }
        )

    if shared_template:
        components.append(
            {
                "signal": "Repeated or near-duplicate message template",
                "points": 2,
                "detail": shared_template_detail or "Flagged events normalise to the same template",
            }
        )

    if multi_target:
        components.append(
            {
                "signal": "Similar flagged messages sent to multiple targets",
                "points": 2,
                "detail": f"{distinct_targets} distinct target(s) received flagged messages",
            }
        )

    if similar_messages:
        components.append(
            {
                "signal": "High text similarity between messages",
                "points": 1,
                "detail": "Lightweight TF-IDF cosine similarity met the review threshold",
            }
        )

    score = sum(component["points"] for component in components)
    reasons = [
        f"{component['signal']} (+{component['points']}: {component['detail']})"
        for component in components
    ]
    return {
        "score": score,
        "level": _priority_level(score),
        "components": components,
        "reasons": reasons,
        "disclaimer": DISCLAIMER,
    }
