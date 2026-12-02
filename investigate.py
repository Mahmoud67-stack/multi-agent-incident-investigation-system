"""Local log analysis with evidence, timeline and hypothesis agents."""

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import median
from urllib.request import urlopen

REVISION = "dd61d0952749ee7963bde24220d1be5ede023033"
SOURCE = f"https://raw.githubusercontent.com/logpai/loghub/{REVISION}/Apache/Apache_2k.log"
MAX_BYTES = 1_000_000
APACHE = re.compile(r"^\[([^\]]{1,50})\] \[([a-z]+)\] (.*)$")
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PATH = re.compile(r"(?:https?://|/)[^\s\]>,]+")
ID = re.compile(r"\b[0-9a-fA-F]{12,}\b|\b\d+\b")
SIGNALS = {
    "capacity pressure": {"exhausted", "memory", "capacity", "workers"},
    "upstream availability": {"timeout", "refused", "upstream", "connection"},
    "file or permission problem": {"permission", "denied", "missing", "file"},
    "application subsystem failure": {"exception", "segmentation", "failed"},
}


@dataclass(frozen=True)
class Event:
    line: int
    at: datetime
    severity: str
    template: str


def parse(data):
    if len(data) > MAX_BYTES:
        raise ValueError("log exceeds byte limit")
    rows = []
    skipped = 0
    for number, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
        match = APACHE.fullmatch(line)
        if not match:
            skipped += 1
            continue
        raw, severity, message = match.groups()
        try:
            at = datetime.strptime(raw, "%a %b %d %H:%M:%S %Y")
        except ValueError:
            skipped += 1
            continue
        redact = ID.sub("<id>", PATH.sub("<path>", IP.sub("<address>", message)))
        rows.append(Event(number, at, severity, " ".join(redact.lower().split())[:240]))
    return sorted(rows, key=lambda e: (e.at, e.line)), skipped


class Tools:
    """Agents can query the parsed events through a fixed, read-only tool map."""

    def __init__(self, rows):
        self.rows = tuple(rows)
        self.trace = []

    def call(self, agent, tool):
        methods = {"error-groups": self.groups, "hour-counts": self.hours}
        if tool not in methods:
            raise ValueError("tool not available")
        self.trace.append({"agent": agent, "tool": tool})
        return methods[tool]()

    def groups(self):
        groups = defaultdict(list)
        for event in self.rows:
            if event.severity in {"error", "crit", "alert", "emerg"}:
                groups[event.template].append(event)
        return sorted(groups.values(), key=lambda rows: (-len(rows), rows[0].at))

    def hours(self):
        counts = defaultdict(list)
        for event in self.rows:
            hour = event.at.replace(minute=0, second=0)
            counts[hour]
            if event.severity in {"error", "crit", "alert", "emerg"}:
                counts[hour].append(event)
        return counts


def evidence_agent(tools):
    known = set().union(*SIGNALS.values())
    return [
        {
            "fingerprint": hashlib.sha256(group[0].template.encode()).hexdigest()[:16],
            "signals": sorted(known & set(re.findall(r"[a-z]+", group[0].template))),
            "count": len(group),
            "first_seen": group[0].at.isoformat(),
            "last_seen": group[-1].at.isoformat(),
            "evidence_lines": [event.line for event in group[:3]],
        }
        for group in tools.call("evidence", "error-groups")[:10]
    ]


def timeline_agent(tools):
    by_hour = tools.call("timeline", "hour-counts")
    if not by_hour:
        return []
    center = median(map(len, by_hour.values()))
    mad = median(abs(len(rows) - center) for rows in by_hour.values())
    threshold = center + max(3, 3 * mad)
    return [
        {
            "hour": hour.isoformat(),
            "error_count": len(rows),
            "spike": len(rows) > threshold,
            "evidence_lines": [event.line for event in rows[:3]],
        }
        for hour, rows in sorted(by_hour.items())
    ]


def hypothesis_agent(groups, timeline):
    candidates = []
    spikes = {row["hour"] for row in timeline if row["spike"]}
    for group in groups:
        words = set(group["signals"])
        for topic, signals in SIGNALS.items():
            matching = sorted(words & signals)
            if not matching:
                continue
            hour = group["first_seen"][:13] + ":00:00"
            score = min(0.8, 0.2 + 0.1 * len(matching) + 0.1 * (hour in spikes))
            candidates.append(
                {
                    "hypothesis": topic,
                    "support_score": round(score, 2),
                    "matched_terms": matching,
                    "evidence_lines": group["evidence_lines"],
                }
            )
    return sorted(candidates, key=lambda item: -item["support_score"])[:5]


def investigate(data, source):
    rows, skipped = parse(data)
    tools = Tools(rows)
    groups = evidence_agent(tools)
    timeline = timeline_agent(tools)
    observed = Counter(event.severity for event in rows)
    return {
        "source": source,
        "sha256": hashlib.sha256(data).hexdigest(),
        "parsed": len(rows),
        "skipped": skipped,
        "severity_counts": dict(observed),
        "tool_trace": tools.trace,
        "error_groups": groups,
        "timeline": timeline,
        "hypotheses": hypothesis_agent(groups, timeline),
        "limitation": "Keyword support and temporal co-occurrence do not establish root cause.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--sample", action="store_true")
    source.add_argument("--log", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.sample:
        with urlopen(SOURCE, timeout=20) as response:
            raw = response.read(MAX_BYTES + 1)
        label = SOURCE
    else:
        with args.log.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        label = args.log.name
    report = investigate(raw, label)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
