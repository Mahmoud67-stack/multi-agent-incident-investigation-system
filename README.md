# Multi-Agent Incident Investigation System

Analyze Apache logs locally with cooperating evidence, timeline, and hypothesis agents.
The agents are deterministic components. They call two read-only tools from a fixed registry
and produce a trace of those calls, grouping fingerprints, hourly counts and tentative causes.

```powershell
python -m unittest -v
python investigate.py --sample --output report.json
python investigate.py --log local-apache.log --output local-report.json
```

The sample mode fetches just the pinned 2,000-line Apache sample from [Loghub](https://github.com/logpai/loghub)
without credentials. It records the exact source and file hash. Raw log lines remain local.
Each report cites line numbers, which can be inspected in the source. Reports show normalized
fingerprints and known signal terms, rather than echoing unfiltered messages.

The spike rule compares occupied hours using the median and median absolute deviation. Apache
sample timestamps have no offset and are shown as recorded. Hypothesis scores are bounded
heuristic support. They do not confirm a root cause or authorize remediation.
