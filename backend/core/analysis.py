"""Behaviour, temporal, similarity, campaign and evidence analysis."""

import math
import re
from collections import Counter, defaultdict

import pandas as pd

from .datasets import utc_now_iso
from .indicators import analyse_message
from .scoring import DISCLAIMER as SCORE_DISCLAIMER
from .scoring import score_event, score_signals

MODULES = ("cyberbullying", "scam", "combined")
NETWORK_DISCLAIMER = (
    "Interaction map only. Edges show observed sender-to-target messages in this "
    "dataset. The graph does not prove common ownership, coordination, or wrongdoing."
)
CAMPAIGN_DISCLAIMER = (
    "Campaign clusters are automated leads for human review based on shared "
    "templates, links, timing or text similarity. They do not prove coordination, "
    "common ownership, or intent."
)
GENERAL_DISCLAIMER = (
    "This proof of concept provides rule-based indicators for human review, not "
    "definitive classifications, accusations, or calibrated risk probabilities."
)

_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def normalise_template(text):
    """Normalise a message into a simple template string for grouping."""
    value = (text or "").lower()
    value = _URL_RE.sub(" <url> ", value)
    value = re.sub(r"\d+", " <num> ", value)
    value = re.sub(r"[^a-z0-9<>\s]", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def _tokenize(text):
    return _TOKEN_RE.findall((text or "").lower())


class TfidfIndex:
    """Small standard-library TF-IDF cosine similarity index."""

    def __init__(self, texts):
        token_lists = [_tokenize(text) for text in texts]
        doc_count = len(token_lists)
        doc_freq = Counter()
        for tokens in token_lists:
            doc_freq.update(set(tokens))
        self.idf = {
            token: math.log((1 + doc_count) / (1 + freq)) + 1.0
            for token, freq in doc_freq.items()
        }
        self.vectors = []
        for tokens in token_lists:
            counts = Counter(tokens)
            length = len(tokens) or 1
            vector = {
                token: (count / length) * self.idf[token]
                for token, count in counts.items()
            }
            norm = math.sqrt(sum(value * value for value in vector.values())) or 1.0
            self.vectors.append({token: value / norm for token, value in vector.items()})

    def similarity(self, i, j):
        vec_a = self.vectors[i]
        vec_b = self.vectors[j]
        if len(vec_a) > len(vec_b):
            vec_a, vec_b = vec_b, vec_a
        return sum(value * vec_b.get(token, 0.0) for token, value in vec_a.items())


def _max_similarity(indices, tfidf):
    best = 0.0
    for pos, i in enumerate(indices):
        for j in indices[pos + 1:]:
            best = max(best, tfidf.similarity(i, j))
    return round(best, 3)


def _distinct_days(event_list):
    return sorted({event["date"] for event in event_list})


def _aggregate_indicators(event_list, category):
    key = "bullying_indicators" if category == "cyberbullying" else "scam_indicators"
    labels = set()
    matched = set()
    subcategories = set()
    for event in event_list:
        for indicator in event["_analysis"][key]:
            labels.add(indicator["label"])
            subcategories.add(indicator["subcategory"])
            matched.update(indicator["matched"])
    return {
        "indicator_labels": sorted(labels),
        "subcategories": sorted(subcategories),
        "matched_terms": sorted(matched),
    }


def build_analysis(df, dataset_info, module="combined"):
    """Run the full analysis pipeline and return every API section."""
    if module not in MODULES:
        raise ValueError(f"Unsupported module: {module}")

    allow_bullying = module in ("cyberbullying", "combined")
    allow_scam = module in ("scam", "combined")

    raw_records = df.to_dict(orient="records")
    tfidf = TfidfIndex([record.get("message", "") for record in raw_records])

    events = []
    for index, row in enumerate(raw_records):
        timestamp = pd.to_datetime(row["timestamp"], utc=True)
        message = row.get("message") or ""
        url = row.get("url") or ""
        analysis = analyse_message(message, url)
        risk = score_event(analysis, module)

        bullying_flag = allow_bullying and bool(analysis["bullying_indicators"])
        scam_flag = allow_scam and (
            bool(analysis["scam_indicators"])
            or any(item["suspicious"] for item in analysis["url_analysis"])
        )

        indicators = []
        if allow_bullying:
            indicators.extend(analysis["bullying_indicators"])
        if allow_scam:
            indicators.extend(analysis["scam_indicators"])

        event = {
            "event_id": row["event_id"],
            "account_id": row["account_id"],
            "target_id": row["target_id"],
            "timestamp": timestamp.isoformat(),
            "date": timestamp.strftime("%Y-%m-%d"),
            "message": message,
            "platform": row.get("platform") or "unspecified",
            "url": url,
            "indicators": indicators,
            "url_analysis": analysis["url_analysis"] if allow_scam else [],
            "flags": {"cyberbullying": bullying_flag, "scam": scam_flag},
            "flagged": bullying_flag or scam_flag,
            "risk": risk,
            "_analysis": analysis,
            "_template": normalise_template(message),
            "_index": index,
        }
        events.append(event)

    # ------------------------------------------------------------------
    # Account/target pair summaries and repeated patterns
    # ------------------------------------------------------------------
    pair_groups = defaultdict(list)
    for event in events:
        pair_groups[(event["account_id"], event["target_id"])].append(event)

    pairs = []
    behaviour_findings = []
    isolated_observations = []

    for (account_id, target_id), group in sorted(pair_groups.items()):
        b_events = [event for event in group if event["flags"]["cyberbullying"]]
        s_events = [event for event in group if event["flags"]["scam"]]
        b_days = _distinct_days(b_events)
        s_days = _distinct_days(s_events)
        flagged = sorted(
            {id(event): event for event in b_events + s_events}.values(),
            key=lambda event: event["timestamp"],
        )
        flagged_days = _distinct_days(flagged)

        # Scam-oriented signals within the pair.
        s_domains = Counter()
        for event in s_events:
            for url_info in event["url_analysis"]:
                if url_info.get("domain"):
                    s_domains[url_info["domain"]] += 1
        template_counts = Counter(event["_template"] for event in s_events)
        repeated_template = any(count >= 2 for count in template_counts.values())
        shared_domain = any(count >= 2 for count in s_domains.values())
        scam_indices = [event["_index"] for event in s_events]
        scam_similarity = _max_similarity(scam_indices, tfidf) if len(scam_indices) > 1 else 0.0

        repeated_bullying = len(b_events) >= 3 and len(b_days) >= 2
        repeated_scam = len(s_events) >= 2 and (
            repeated_template or shared_domain or len(s_days) >= 2 or scam_similarity >= 0.75
        )

        bully_risk = score_signals(
            category="cyberbullying",
            flagged_events=len(b_events),
            distinct_days=len(b_days),
            distinct_targets=1 if b_events else 0,
            repeated_target=repeated_bullying,
            repeated_target_detail=(
                f"{len(b_events)} hostile event(s) toward {target_id} "
                f"across {len(b_days)} day(s)"
            ),
        )
        scam_risk = score_signals(
            category="scam",
            flagged_events=len(s_events),
            distinct_days=len(s_days),
            distinct_targets=1 if s_events else 0,
            shared_url=shared_domain,
            shared_url_detail=", ".join(
                f"{domain} ({count}x)" for domain, count in s_domains.items() if count >= 2
            ),
            shared_template=repeated_template,
            shared_template_detail="Messages normalise to the same template"
            if repeated_template
            else "",
            similar_messages=scam_similarity >= 0.75,
        )

        category_risks = {}
        if allow_bullying:
            category_risks["cyberbullying"] = bully_risk
        if allow_scam:
            category_risks["scam"] = scam_risk
        chosen_risk = max(
            category_risks.values(),
            key=lambda item: item["score"],
            default={"score": 0, "level": "none", "components": [], "reasons": [],
                     "disclaimer": SCORE_DISCLAIMER},
        )

        flagged_indices = [event["_index"] for event in flagged]
        max_similarity = (
            _max_similarity(flagged_indices, tfidf) if len(flagged_indices) > 1 else 0.0
        )

        pair = {
            "account_id": account_id,
            "target_id": target_id,
            "event_count": len(group),
            "flagged_events": len(flagged),
            "bullying_events": len(b_events),
            "scam_events": len(s_events),
            "distinct_days": len(flagged_days),
            "distinct_days_total": len(_distinct_days(group)),
            "first_seen": min(event["timestamp"] for event in group),
            "last_seen": max(event["timestamp"] for event in group),
            "event_ids": [event["event_id"] for event in sorted(group, key=lambda e: e["timestamp"])],
            "flagged_event_ids": [event["event_id"] for event in flagged],
            "repeated_bullying": repeated_bullying,
            "repeated_scam": repeated_scam,
            "max_message_similarity": max_similarity,
            "risk": chosen_risk,
            "category_risks": category_risks,
        }
        pairs.append(pair)

        if allow_bullying and repeated_bullying:
            evidence = _aggregate_indicators(b_events, "cyberbullying")
            behaviour_findings.append(
                {
                    "id": f"F-BULLY-{len(behaviour_findings) + 1:02d}",
                    "category": "cyberbullying",
                    "pattern_type": "repeated_targeting",
                    "title": (
                        f"Repeated hostile interaction: {account_id} toward {target_id}"
                    ),
                    "account_ids": [account_id],
                    "target_ids": [target_id],
                    "event_ids": [event["event_id"] for event in b_events],
                    "risk": bully_risk,
                    "metrics": {
                        "hostile_events": len(b_events),
                        "distinct_days": len(b_days),
                        "first_seen": min(event["timestamp"] for event in b_events),
                        "last_seen": max(event["timestamp"] for event in b_events),
                        "max_message_similarity": round(
                            _max_similarity([e["_index"] for e in b_events], tfidf)
                            if len(b_events) > 1 else 0.0,
                            3,
                        ),
                    },
                    **evidence,
                    "uncertainty": (
                        "Rule matches indicate potentially hostile language; tone, "
                        "context, private jokes or quoted speech could produce false "
                        "positives. Repetition is based only on the supplied dataset."
                    ),
                    "alternative_explanations": [
                        "Messages may be part of a mutual argument or quoted content.",
                        "Keywords can be matched out of context (sarcasm, fiction, reporting).",
                        "The observed events may not represent the full interaction history.",
                    ],
                    "disclaimer": SCORE_DISCLAIMER,
                }
            )

        if allow_bullying and len(b_events) == 1:
            b_event = b_events[0]
            isolated_observations.append(
                {
                    "type": "isolated_toxicity",
                    "account_id": account_id,
                    "target_id": target_id,
                    "event_ids": [b_event["event_id"]],
                    "event_risk_level": b_event["risk"]["level"],
                    "reason": (
                        "A single hostile message was flagged. One toxic message does "
                        "not establish persistent harassment or repeated targeting."
                    ),
                }
            )

        if allow_scam and repeated_scam:
            evidence = _aggregate_indicators(s_events, "scam")
            behaviour_findings.append(
                {
                    "id": f"F-SCAM-PAIR-{len([f for f in behaviour_findings if f['category'] == 'scam']) + 1:02d}",
                    "category": "scam",
                    "pattern_type": "repeated_suspicious_pair",
                    "title": (
                        f"Repeated suspicious messages: {account_id} toward {target_id}"
                    ),
                    "account_ids": [account_id],
                    "target_ids": [target_id],
                    "event_ids": [event["event_id"] for event in s_events],
                    "risk": scam_risk,
                    "metrics": {
                        "flagged_events": len(s_events),
                        "distinct_days": len(s_days),
                        "shared_domains": sorted(
                            domain for domain, count in s_domains.items() if count >= 2
                        ),
                        "repeated_template": repeated_template,
                        "max_message_similarity": scam_similarity,
                        "first_seen": min(event["timestamp"] for event in s_events),
                        "last_seen": max(event["timestamp"] for event in s_events),
                    },
                    **evidence,
                    "uncertainty": (
                        "Scam indicators are rule-based language and URL heuristics; "
                        "legitimate account notices can use urgent wording."
                    ),
                    "alternative_explanations": [
                        "A legitimate service notice or reminder could match the same wording.",
                        "A message may be forwarded from someone else rather than authored by the sender.",
                    ],
                    "disclaimer": SCORE_DISCLAIMER,
                }
            )

    pairs.sort(key=lambda item: (-item["risk"]["score"], -item["event_count"], item["account_id"]))

    # ------------------------------------------------------------------
    # Scam campaign clusters and grouping views
    # ------------------------------------------------------------------
    scam_events = [event for event in events if event["flags"]["scam"]]
    scam_accounts = sorted({event["account_id"] for event in scam_events})
    parent = {account: account for account in scam_accounts}

    def find(node):
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(a, b):
        root_a, root_b = find(a), find(b)
        if root_a != root_b:
            parent[root_b] = root_a

    # Union accounts sharing a message template.
    template_accounts = defaultdict(set)
    for event in scam_events:
        template_accounts[event["_template"]].add(event["account_id"])
    for accounts in template_accounts.values():
        ordered = sorted(accounts)
        for other in ordered[1:]:
            union(ordered[0], other)

    # Union accounts sharing a URL domain.
    domain_accounts = defaultdict(set)
    for event in scam_events:
        for url_info in event["url_analysis"]:
            if url_info.get("domain"):
                domain_accounts[url_info["domain"]].add(event["account_id"])
    for accounts in domain_accounts.values():
        ordered = sorted(accounts)
        for other in ordered[1:]:
            union(ordered[0], other)

    # Union accounts whose flagged messages are highly similar.
    for i, first in enumerate(scam_events):
        for second in scam_events[i + 1:]:
            if first["account_id"] == second["account_id"]:
                continue
            similarity = tfidf.similarity(first["_index"], second["_index"])
            if similarity >= 0.8:
                union(first["account_id"], second["account_id"])

    component_events = defaultdict(list)
    for event in scam_events:
        component_events[find(event["account_id"])].append(event)

    campaign_clusters = []
    for _, group in component_events.items():
        if len(group) < 2:
            continue
        accounts = sorted({event["account_id"] for event in group})
        targets = sorted({event["target_id"] for event in group})
        days = _distinct_days(group)

        domain_counts = Counter()
        for event in group:
            for url_info in event["url_analysis"]:
                if url_info.get("domain"):
                    domain_counts[url_info["domain"]] += 1
        template_groups = defaultdict(list)
        for event in group:
            template_groups[event["_template"]].append(event)

        shared_domains = [
            {"domain": domain, "count": count}
            for domain, count in sorted(domain_counts.items(), key=lambda item: (-item[1], item[0]))
        ]
        shared_templates = [
            {
                "template": template,
                "count": len(items),
                "event_ids": [event["event_id"] for event in items],
                "account_ids": sorted({event["account_id"] for event in items}),
            }
            for template, items in sorted(
                template_groups.items(), key=lambda item: (-len(item[1]), item[0])
            )
            if len(items) >= 2
        ]
        has_shared_domain = any(count >= 2 for count in domain_counts.values())
        has_shared_template = bool(shared_templates)
        multi_target = len(targets) >= 2 and len(group) >= 2

        risk = score_signals(
            category="scam",
            flagged_events=len(group),
            distinct_days=len(days),
            distinct_targets=len(targets),
            shared_url=has_shared_domain,
            shared_url_detail=", ".join(
                f"{entry['domain']} ({entry['count']}x)" for entry in shared_domains if entry["count"] >= 2
            ),
            shared_template=has_shared_template,
            shared_template_detail=(
                f"{len(shared_templates)} repeated template(s) across {len(group)} event(s)"
                if has_shared_template else ""
            ),
            multi_target=multi_target,
        )
        evidence = _aggregate_indicators(group, "scam")
        max_similarity = round(
            _max_similarity([event["_index"] for event in group], tfidf)
            if len(group) > 1 else 0.0,
            3,
        )
        campaign_clusters.append(
            {
                "id": "",
                "category": "scam",
                "pattern_type": "possible_campaign",
                "title": (
                    f"Possible scam campaign lead: {len(accounts)} account(s), "
                    f"{len(targets)} target(s)"
                ),
                "account_ids": accounts,
                "target_ids": targets,
                "event_ids": [event["event_id"] for event in sorted(group, key=lambda e: e["timestamp"])],
                "risk": risk,
                "metrics": {
                    "flagged_events": len(group),
                    "distinct_days": len(days),
                    "distinct_targets": len(targets),
                    "multi_account": len(accounts) >= 2,
                    "max_message_similarity": max_similarity,
                    "first_seen": min(event["timestamp"] for event in group),
                    "last_seen": max(event["timestamp"] for event in group),
                },
                "shared_domains": shared_domains,
                "shared_templates": shared_templates,
                **evidence,
                "uncertainty": (
                    "Shared templates, domains, timing or wording similarity may reflect "
                    "copying, forwarding, or a common public script rather than one actor."
                ),
                "alternative_explanations": [
                    "Unrelated accounts may copy the same publicly posted message or template.",
                    "Messages may be forwarded or reposted without coordination.",
                    "Legitimate account or security notices can use urgent wording and links.",
                ],
                "disclaimer": CAMPAIGN_DISCLAIMER,
            }
        )

    campaign_clusters.sort(
        key=lambda item: (-item["risk"]["score"], -item["metrics"]["flagged_events"], item["account_ids"])
    )
    for index, cluster in enumerate(campaign_clusters, start=1):
        cluster["id"] = f"F-SCAM-CLUSTER-{index:02d}"

    # Shared domains view (all suspicious flagged events with URLs).
    domain_groups = defaultdict(list)
    for event in scam_events:
        for url_info in event["url_analysis"]:
            if url_info.get("domain"):
                domain_groups[url_info["domain"]].append(event)
    shared_domains_view = []
    for domain, group in domain_groups.items():
        urls = sorted({url_info["url"] for event in group for url_info in event["url_analysis"]
                       if url_info.get("domain") == domain})
        shared_domains_view.append(
            {
                "domain": domain,
                "count": len(group),
                "event_ids": [event["event_id"] for event in group],
                "account_ids": sorted({event["account_id"] for event in group}),
                "target_ids": sorted({event["target_id"] for event in group}),
                "urls": urls,
                "repeated": len(group) >= 2,
            }
        )
    shared_domains_view.sort(key=lambda item: (-item["count"], item["domain"]))

    # Repeated templates view.
    scam_template_groups = defaultdict(list)
    for event in scam_events:
        scam_template_groups[event["_template"]].append(event)
    repeated_templates = []
    for template, group in scam_template_groups.items():
        if len(group) < 2:
            continue
        repeated_templates.append(
            {
                "template": template,
                "count": len(group),
                "event_ids": [event["event_id"] for event in group],
                "account_ids": sorted({event["account_id"] for event in group}),
                "target_ids": sorted({event["target_id"] for event in group}),
            }
        )
    repeated_templates.sort(key=lambda item: (-item["count"], item["template"]))

    # Accounts sending suspicious messages to multiple targets.
    multi_target_accounts = []
    account_scam_events = defaultdict(list)
    for event in scam_events:
        account_scam_events[event["account_id"]].append(event)
    for account_id, group in account_scam_events.items():
        targets = sorted({event["target_id"] for event in group})
        if len(targets) < 2 or len(group) < 2:
            continue
        days = _distinct_days(group)
        domains = Counter(
            url_info["domain"] for event in group for url_info in event["url_analysis"]
            if url_info.get("domain")
        )
        templates = Counter(event["_template"] for event in group)
        risk = score_signals(
            category="scam",
            flagged_events=len(group),
            distinct_days=len(days),
            distinct_targets=len(targets),
            shared_url=any(count >= 2 for count in domains.values()),
            shared_template=any(count >= 2 for count in templates.values()),
            multi_target=True,
        )
        multi_target_accounts.append(
            {
                "account_id": account_id,
                "scam_events": len(group),
                "distinct_targets": len(targets),
                "target_ids": targets,
                "event_ids": [event["event_id"] for event in group],
                "risk": risk,
            }
        )
    multi_target_accounts.sort(key=lambda item: (-item["risk"]["score"], -item["scam_events"]))

    campaigns_section = {
        "module": module,
        "enabled": allow_scam,
        "clusters": campaign_clusters if allow_scam else [],
        "shared_domains": shared_domains_view if allow_scam else [],
        "repeated_templates": repeated_templates if allow_scam else [],
        "multi_target_accounts": multi_target_accounts if allow_scam else [],
        "disclaimer": CAMPAIGN_DISCLAIMER,
    }
    if not allow_scam:
        campaigns_section["note"] = "Scam analysis is not enabled for the selected module."

    # ------------------------------------------------------------------
    # Account and target summaries
    # ------------------------------------------------------------------
    repeated_bullying_accounts = {
        finding["account_ids"][0]
        for finding in behaviour_findings
        if finding["pattern_type"] == "repeated_targeting"
    }

    account_groups = defaultdict(list)
    for event in events:
        account_groups[event["account_id"]].append(event)

    accounts_summary = []
    for account_id, group in sorted(account_groups.items()):
        flagged = [event for event in group if event["flagged"]]
        b_events = [event for event in group if event["flags"]["cyberbullying"]]
        s_events = [event for event in group if event["flags"]["scam"]]
        flagged_days = _distinct_days(flagged)
        flagged_targets = sorted({event["target_id"] for event in flagged})

        domains = Counter(
            url_info["domain"] for event in s_events for url_info in event["url_analysis"]
            if url_info.get("domain")
        )
        templates = Counter(event["_template"] for event in flagged)
        risk = score_signals(
            category=module,
            flagged_events=len(flagged),
            distinct_days=len(flagged_days),
            distinct_targets=len(flagged_targets),
            repeated_target=account_id in repeated_bullying_accounts and allow_bullying,
            repeated_target_detail="Repeated hostile interaction with at least one target",
            shared_url=any(count >= 2 for count in domains.values()) and allow_scam,
            shared_template=any(count >= 2 for count in templates.values()) and bool(flagged),
            multi_target=len(flagged_targets) >= 2 and len(flagged) >= 2,
        )
        accounts_summary.append(
            {
                "account_id": account_id,
                "total_events": len(group),
                "flagged_events": len(flagged),
                "bullying_events": len(b_events),
                "scam_events": len(s_events),
                "distinct_targets": len(flagged_targets),
                "target_ids": flagged_targets,
                "distinct_days": len(flagged_days),
                "first_seen": min(event["timestamp"] for event in group),
                "last_seen": max(event["timestamp"] for event in group),
                "flagged_event_ids": [event["event_id"] for event in flagged],
                "risk": risk,
            }
        )
    accounts_summary.sort(key=lambda item: (-item["risk"]["score"], -item["flagged_events"], item["account_id"]))

    target_groups = defaultdict(list)
    for event in events:
        target_groups[event["target_id"]].append(event)
    level_rank = {"none": 0, "low": 1, "medium": 2, "high": 3}
    targets_summary = []
    for target_id, group in sorted(target_groups.items()):
        flagged = [event for event in group if event["flagged"]]
        max_risk = max(
            (event["risk"]["level"] for event in group),
            key=lambda level: level_rank.get(level, 0),
            default="none",
        )
        targets_summary.append(
            {
                "target_id": target_id,
                "total_events": len(group),
                "flagged_events": len(flagged),
                "distinct_accounts": len({event["account_id"] for event in flagged}),
                "account_ids": sorted({event["account_id"] for event in flagged}),
                "first_seen": min(event["timestamp"] for event in group),
                "last_seen": max(event["timestamp"] for event in group),
                "flagged_event_ids": [event["event_id"] for event in flagged],
                "max_event_risk_level": max_risk,
            }
        )
    targets_summary.sort(key=lambda item: (-item["flagged_events"], item["target_id"]))

    behaviour_section = {
        "module": module,
        "pairs": pairs,
        "accounts": accounts_summary,
        "targets": targets_summary,
        "repeated_patterns": behaviour_findings,
        "isolated_observations": isolated_observations,
        "summary": {
            "pairs": len(pairs),
            "repeated_patterns": len(behaviour_findings),
            "isolated_observations": len(isolated_observations),
        },
        "note": (
            "A repeated pattern requires multiple flagged events. A single hostile "
            "message is reported as an isolated observation, not persistent harassment."
        ),
    }

    # ------------------------------------------------------------------
    # Timeline
    # ------------------------------------------------------------------
    day_groups = defaultdict(lambda: {"total": 0, "flagged": 0, "cyberbullying": 0, "scam": 0})
    for event in events:
        bucket = day_groups[event["date"]]
        bucket["total"] += 1
        if event["flagged"]:
            bucket["flagged"] += 1
        if event["flags"]["cyberbullying"]:
            bucket["cyberbullying"] += 1
        if event["flags"]["scam"]:
            bucket["scam"] += 1
    timeline_series = [
        {"date": date, **counts}
        for date, counts in sorted(day_groups.items())
    ]
    timeline_section = {
        "module": module,
        "bucket": "day",
        "series": timeline_series,
        "start": min((event["timestamp"] for event in events), default=None),
        "end": max((event["timestamp"] for event in events), default=None),
        "distinct_days": len(day_groups),
    }

    # ------------------------------------------------------------------
    # Evidence findings (bullying repeated + scam campaign clusters)
    # ------------------------------------------------------------------
    findings = list(behaviour_findings)
    if allow_scam:
        findings.extend(campaign_clusters)
    findings.sort(key=lambda item: (-item["risk"]["score"], item["id"]))

    evidence_section = {
        "generated_at": utc_now_iso(),
        "dataset_id": dataset_info["id"],
        "dataset_name": dataset_info["name"],
        "module": module,
        "summary_counts": {
            "total_findings": len(findings),
            "repeated_cyberbullying_patterns": sum(
                1 for item in findings if item["pattern_type"] == "repeated_targeting"
            ),
            "scam_related_findings": sum(
                1 for item in findings if item["category"] == "scam"
            ),
            "isolated_observations": len(isolated_observations),
        },
        "findings": findings,
        "isolated_observations": isolated_observations if allow_bullying else [],
        "disclaimers": [GENERAL_DISCLAIMER, SCORE_DISCLAIMER, CAMPAIGN_DISCLAIMER],
    }

    # ------------------------------------------------------------------
    # Overview
    # ------------------------------------------------------------------
    indicator_counts = Counter()
    indicator_labels = {}
    for event in events:
        for indicator in event["indicators"]:
            key = (indicator["category"], indicator["subcategory"])
            indicator_counts[key] += 1
            indicator_labels[key] = indicator["label"]

    flagged_events = [event for event in events if event["flagged"]]
    event_risk_distribution = Counter(event["risk"]["level"] for event in flagged_events)

    overview_section = {
        "dataset_id": dataset_info["id"],
        "dataset_name": dataset_info["name"],
        "module": module,
        "generated_at": utc_now_iso(),
        "total_events": len(events),
        "accounts": len(account_groups),
        "targets": len(target_groups),
        "flagged_events": len(flagged_events),
        "unflagged_events": len(events) - len(flagged_events),
        "bullying_flagged_events": sum(1 for event in events if event["flags"]["cyberbullying"]),
        "scam_flagged_events": sum(1 for event in events if event["flags"]["scam"]),
        "repeated_patterns": sum(
            1 for finding in findings if finding["pattern_type"] != "possible_campaign"
        ),
        "repeated_cyberbullying_patterns": sum(
            1 for finding in findings if finding["pattern_type"] == "repeated_targeting"
        ),
        "campaign_clusters": len(campaign_clusters) if allow_scam else 0,
        "isolated_toxicity_observations": len(isolated_observations) if allow_bullying else 0,
        "event_risk_distribution": {
            "low": int(event_risk_distribution.get("low", 0)),
            "medium": int(event_risk_distribution.get("medium", 0)),
            "high": int(event_risk_distribution.get("high", 0)),
        },
        "indicator_counts": [
            {
                "category": category,
                "subcategory": subcategory,
                "label": indicator_labels[(category, subcategory)],
                "events": count,
            }
            for (category, subcategory), count in sorted(
                indicator_counts.items(), key=lambda item: (-item[1], item[0])
            )
        ],
        "date_range": {
            "start": min((event["timestamp"] for event in events), default=None),
            "end": max((event["timestamp"] for event in events), default=None),
        },
        "distinct_days": len(day_groups),
        "disclaimers": [GENERAL_DISCLAIMER, SCORE_DISCLAIMER, CAMPAIGN_DISCLAIMER],
    }

    public_events = [_public_event(event) for event in events]
    network_section = build_network(public_events, pairs)
    evidence_section["network_disclaimer"] = NETWORK_DISCLAIMER

    result = {
        "dataset": {
            "id": dataset_info["id"],
            "name": dataset_info["name"],
            "source": dataset_info.get("source", "builtin"),
        },
        "module": module,
        "generated_at": overview_section["generated_at"],
        "overview": overview_section,
        "events": public_events,
        "behaviour": behaviour_section,
        "timeline": timeline_section,
        "network": network_section,
        "campaigns": campaigns_section,
        "evidence": evidence_section,
        "disclaimers": [GENERAL_DISCLAIMER, SCORE_DISCLAIMER, CAMPAIGN_DISCLAIMER],
    }
    return result


def _public_event(event):
    return {
        "event_id": event["event_id"],
        "account_id": event["account_id"],
        "target_id": event["target_id"],
        "timestamp": event["timestamp"],
        "date": event["date"],
        "message": event["message"],
        "platform": event["platform"],
        "url": event["url"],
        "indicators": event["indicators"],
        "url_analysis": event["url_analysis"],
        "flags": event["flags"],
        "flagged": event["flagged"],
        "risk": event["risk"],
    }


def build_network(events, pairs):
    """Build sender->target interaction graph data.

    Uses NetworkX when available and falls back to plain dictionaries, so the
    core analysis remains runnable without optional dependencies.
    """
    nodes = {}
    edges = {}

    def ensure_node(node_id, label, node_type, event):
        if node_id not in nodes:
            nodes[node_id] = {
                "id": node_id,
                "label": label,
                "type": node_type,
                "event_count": 0,
                "flagged_events": 0,
                "repeated_pair": False,
            }
        nodes[node_id]["event_count"] += 1
        if event["flagged"]:
            nodes[node_id]["flagged_events"] += 1

    repeated_pairs = {
        (pair["account_id"], pair["target_id"])
        for pair in pairs
        if pair["repeated_bullying"] or pair["repeated_scam"]
    }

    for event in events:
        account_node = f"account:{event['account_id']}"
        target_node = f"target:{event['target_id']}"
        ensure_node(account_node, event["account_id"], "account", event)
        ensure_node(target_node, event["target_id"], "target", event)
        key = (account_node, target_node)
        if key not in edges:
            edges[key] = {
                "source": account_node,
                "target": target_node,
                "source_label": event["account_id"],
                "target_label": event["target_id"],
                "weight": 0,
                "flagged_weight": 0,
                "bullying_count": 0,
                "scam_count": 0,
                "event_ids": [],
            }
        edge = edges[key]
        edge["weight"] += 1
        edge["event_ids"].append(event["event_id"])
        if event["flagged"]:
            edge["flagged_weight"] += 1
        if event["flags"]["cyberbullying"]:
            edge["bullying_count"] += 1
        if event["flags"]["scam"]:
            edge["scam_count"] += 1

    repeated_node_pairs = {
        (f"account:{account}", f"target:{target}") for account, target in repeated_pairs
    }
    for edge_key in edges:
        if edge_key in repeated_node_pairs:
            nodes[edge_key[0]]["repeated_pair"] = True
            nodes[edge_key[1]]["repeated_pair"] = True

    node_list = sorted(nodes.values(), key=lambda item: (item["type"], item["label"]))
    edge_list = sorted(edges.values(), key=lambda item: (-item["flagged_weight"], -item["weight"], item["source_label"]))

    # Optional NetworkX cross-check/construction of graph statistics.
    graph_stats = {"library": "builtin"}
    try:
        import networkx as nx  # type: ignore

        graph = nx.DiGraph()
        for node in node_list:
            graph.add_node(node["id"], label=node["label"], node_type=node["type"])
        for edge in edge_list:
            graph.add_edge(edge["source"], edge["target"], weight=edge["weight"])
        graph_stats = {
            "library": "networkx",
            "nodes": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            "weakly_connected_components": nx.number_weakly_connected_components(graph),
        }
    except Exception:
        pass

    return {
        "directed": True,
        "nodes": node_list,
        "edges": edge_list,
        "stats": graph_stats,
        "disclaimer": NETWORK_DISCLAIMER,
    }


def query_events(events, q="", account_id="", target_id="", risk_level="", flag="",
                 page=1, page_size=50):
    """Filter and paginate public event records."""
    query = (q or "").strip().lower()
    account = (account_id or "").strip().lower()
    target = (target_id or "").strip().lower()
    level = (risk_level or "").strip().lower()
    flag_filter = (flag or "").strip().lower()

    filtered = []
    for event in events:
        if account and event["account_id"].lower() != account:
            continue
        if target and event["target_id"].lower() != target:
            continue
        if level and event["risk"]["level"] != level:
            continue
        if flag_filter:
            if flag_filter == "flagged":
                if not event["flagged"]:
                    continue
            elif flag_filter == "cyberbullying":
                if not event["flags"]["cyberbullying"]:
                    continue
            elif flag_filter == "scam":
                if not event["flags"]["scam"]:
                    continue
        if query:
            haystack = " ".join(
                str(event.get(field, "")) for field in
                ("event_id", "account_id", "target_id", "message", "platform", "url")
            ).lower()
            if query not in haystack:
                continue
        filtered.append(event)

    total = len(filtered)
    total_pages = max(1, math.ceil(total / page_size)) if total else 1
    start = (page - 1) * page_size
    end = start + page_size
    return {
        "items": filtered[start:end],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }
