"""Generate an evidence-grounded markdown summary from analysis results."""

from .analysis import CAMPAIGN_DISCLAIMER, GENERAL_DISCLAIMER, NETWORK_DISCLAIMER
from .scoring import DISCLAIMER as SCORE_DISCLAIMER


def _cell(value, limit=120):
    text = "" if value is None else str(value)
    text = " ".join(text.split()).replace("|", "\\|")
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def _risk_line(risk):
    return (
        f"{risk['level'].capitalize()} review priority "
        f"(heuristic score {risk['score']}; not a calibrated probability)"
    )


def build_markdown(result):
    """Return a concise markdown evidence report."""
    overview = result["overview"]
    evidence = result["evidence"]
    events_by_id = {event["event_id"]: event for event in result["events"]}
    lines = []

    lines.append("# Digital Threat Investigation — Evidence Summary")
    lines.append("")
    lines.append(f"- **Dataset:** {overview['dataset_name']} (`{overview['dataset_id']}`)")
    lines.append(f"- **Analysis module:** {overview['module']}")
    lines.append(f"- **Generated at (UTC):** {evidence['generated_at']}")
    lines.append(f"- **Total events analysed:** {overview['total_events']}")
    lines.append(f"- **Flagged events:** {overview['flagged_events']}")
    lines.append("")
    lines.append(f"> {GENERAL_DISCLAIMER}")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append(
        f"- Accounts: {overview['accounts']} · Targets: {overview['targets']} · "
        f"Days with activity: {overview['distinct_days']}"
    )
    lines.append(
        f"- Repeated patterns: {overview['repeated_patterns']} · "
        f"Possible scam campaign clusters: {overview['campaign_clusters']} · "
        f"Isolated toxicity observations: {overview['isolated_toxicity_observations']}"
    )
    distribution = overview["event_risk_distribution"]
    lines.append(
        f"- Flagged-event review priority mix: Low {distribution['low']}, "
        f"Medium {distribution['medium']}, High {distribution['high']}"
    )
    if overview["date_range"]["start"]:
        lines.append(
            f"- Date range: {overview['date_range']['start']} to {overview['date_range']['end']}"
        )
    lines.append("")

    lines.append("## Findings for human review")
    lines.append("")
    findings = evidence["findings"]
    if not findings:
        lines.append(
            "No repeated-pattern or possible-campaign findings met the review "
            "thresholds for the selected module. Individual flagged events are "
            "listed in the event explorer."
        )
        lines.append("")

    for finding in findings:
        lines.append(f"### {finding['id']} — {finding['title']}")
        lines.append("")
        lines.append(f"- **Category:** {finding['category']} ({finding['pattern_type']})")
        lines.append(f"- **Review priority:** {_risk_line(finding['risk'])}")
        lines.append(
            "- **Accounts:** "
            + ", ".join(f"`{item}`" for item in finding["account_ids"])
        )
        lines.append(
            "- **Targets:** "
            + ", ".join(f"`{item}`" for item in finding["target_ids"])
        )
        lines.append(
            "- **Supporting event IDs:** "
            + ", ".join(f"`{item}`" for item in finding["event_ids"])
        )

        lines.append("- **Reasons (score components):**")
        if finding["risk"]["reasons"]:
            for reason in finding["risk"]["reasons"]:
                lines.append(f"  - {reason}")
        else:
            lines.append("  - No scoring signals recorded.")
        if finding.get("matched_terms"):
            lines.append(
                "- **Matched indicator terms:** "
                + ", ".join(f"`{term}`" for term in finding["matched_terms"])
            )
        if finding.get("indicator_labels"):
            lines.append(
                "- **Indicator types:** " + "; ".join(finding["indicator_labels"])
            )
        if finding.get("shared_domains") and finding["pattern_type"] == "possible_campaign":
            domains = ", ".join(
                f"{item['domain']} ({item['count']}x)" for item in finding["shared_domains"]
            )
            lines.append(f"- **Shared link domains:** {domains}")
        if finding.get("shared_templates") and finding["pattern_type"] == "possible_campaign":
            lines.append(
                f"- **Repeated templates:** {len(finding['shared_templates'])} template(s)"
            )

        lines.append("")
        lines.append("| Event ID | Timestamp (UTC) | From | To | Message (truncated) | Event review priority |")
        lines.append("|---|---|---|---|---|---|")
        for event_id in finding["event_ids"]:
            event = events_by_id.get(event_id)
            if not event:
                continue
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{event_id}`",
                        _cell(event["timestamp"], 30),
                        f"`{_cell(event['account_id'], 40)}`",
                        f"`{_cell(event['target_id'], 40)}`",
                        _cell(event["message"], 140),
                        f"{event['risk']['level']} ({event['risk']['score']})",
                    ]
                )
                + " |"
            )
        lines.append("")
        lines.append(f"**Uncertainty:** {finding['uncertainty']}")
        lines.append("")
        lines.append("**Alternative explanations to consider:**")
        for alternative in finding["alternative_explanations"]:
            lines.append(f"- {alternative}")
        lines.append("")

    if evidence.get("isolated_observations"):
        lines.append("## Isolated observations (not repeated patterns)")
        lines.append("")
        lines.append(
            "These are single flagged hostile messages. On their own they do not "
            "establish persistent harassment or repeated targeting."
        )
        lines.append("")
        for observation in evidence["isolated_observations"]:
            event_ids = ", ".join(f"`{item}`" for item in observation["event_ids"])
            lines.append(
                f"- `{observation['account_id']}` → `{observation['target_id']}` "
                f"(event {event_ids}; event review priority: "
                f"{observation['event_risk_level']}): {observation['reason']}"
            )
        lines.append("")

    lines.append("## Methodology and limitations")
    lines.append("")
    lines.append(
        "- Indicators come from configurable keyword/regex rules and simple URL "
        "parsing; they can produce false positives and miss paraphrased abuse or scams."
    )
    lines.append(
        "- Message similarity uses a lightweight TF-IDF cosine calculation and "
        "template normalisation (URLs and numbers replaced)."
    )
    lines.append(
        "- Two accounts normalising to the same template, or sharing a domain, is a "
        "lead for review and not evidence of common ownership or coordination."
    )
    lines.append(
        "- Results depend entirely on the supplied dataset and time window; absence "
        "of a pattern does not prove absence of harm."
    )
    lines.append(
        "- The interface must not be used to identify real people, contact users, "
        "or make claims of guilt."
    )
    lines.append("")
    lines.append("## Disclaimers")
    lines.append("")
    for disclaimer in [GENERAL_DISCLAIMER, SCORE_DISCLAIMER, CAMPAIGN_DISCLAIMER, NETWORK_DISCLAIMER]:
        lines.append(f"- {disclaimer}")
    lines.append("")

    return "\n".join(lines)
