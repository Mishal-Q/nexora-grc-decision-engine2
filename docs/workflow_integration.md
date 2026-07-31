Workflow Integration — Where Nexora Fits in a Real Company

This document exists to answer the question every recruiter is silently asking when they look at a portfolio scanner: "Okay, but how would this actually get used?" A tool that only runs from a CLI on a laptop is a demo. A tool with a defined place in a workflow is infrastructure.

The Workflow

 ┌──────────────┐     ┌────────────────┐     ┌──────────────────┐     ┌───────────────────┐
 │  Developer    │     │  CI/CD pipeline  │     │  Nexora scan      │     │  Decision routed   │
 │  pushes infra │────►│  triggers on      │────►│  produces score,  │────►│  by urgency         │
 │  config change│     │  merge/deploy     │     │  findings,        │     │                     │
 └──────────────┘     └────────────────┘     │  decisions        │     └───────────┬─────────┘
                                               └──────────────────┘                 │
                        ┌────────────────────────────────────────────────────────────┘
                        ▼
        ┌───────────────────────────┬───────────────────────────┬───────────────────────────┐
        │  IMMEDIATE / URGENT        │  PLANNED                    │  MONITOR                   │
        │  → BLOCK / MITIGATE        │  → MITIGATE                 │  → ACCEPT                  │
        │  → deploy is halted or     │  → ticket created in        │  → logged, dashboarded,    │
        │    flagged, security       │    backlog with SLA         │    re-checked on next scan │
        │    on-call notified        │                              │                             │
        └─────────────┬─────────────┴───────────────┬─────────────┴───────────────┬─────────────┘
                       ▼                             ▼                             ▼
              Security team actions           Owning team (per          Passive — no human
              within the stated                'owner' field)           action required unless
              urgency window                    schedules the fix        re-scan escalates it



Step-by-step, in plain terms





A developer changes cloud infrastructure — say, they spin up a new S3 bucket or open a port for a debugging session and forget to close it.



The config is exported and run through Nexora — in a mature setup this would be a CI/CD step that runs on every deploy or on a scheduled interval (e.g. nightly); in this portfolio version it is a manual python main.py config.json run or upload through the Streamlit demo.



Nexora produces a score, findings, and — critically — decisions, not just a report to read later. Each decision already states its urgency and its owner.



Findings route by urgency, not by severity alone. An IMMEDIATE decision (typically BLOCK) should halt the deploy pipeline or page the on-call security engineer directly — it does not sit in a backlog. A PLANNED decision becomes a ticket with an SLA. A MONITOR decision is logged and re-checked on the next scan, with no human interrupted.



The owner field routes the work to the right team — Cloud Platform Team, Identity & Access Team, Network / Infrastructure Team, or Security Operations Team — rather than dumping every finding on a single generalist queue.



Action is taken, the config is updated, and the next scan closes the loop. This is exactly what the What-If Simulation page demonstrates: run the same pipeline again post-fix and confirm the score, findings, and financial exposure have actually dropped — not just assumed to have dropped.



Where this maps onto real tools







Nexora concept



Real-world equivalent in a mature org





main.py / Streamlit manual run



Scheduled Lambda / GitHub Action running on a cron or on every terraform apply





Decision.owner



Routing rule into Jira/ServiceNow (e.g. owner == "Identity & Access Team" → auto-assign to that team's board)





Decision.urgency == "IMMEDIATE"



PagerDuty / Opsgenie alert to security on-call, or a CI pipeline gate that fails the build





What-If Simulation



The "re-run scan after merge" step that confirms remediation actually worked, closing the ticket automatically





attack_engine.py chains



Feeds a SIEM correlation rule or a threat-intel briefing for the security team's weekly review



Why this matters for the interview

This is the answer to "how would you extend this in production?" (Interview Question 9 in your prep list) — but it also proves, before anyone asks, that you weren't just building a scanner that outputs a table. You were thinking about who receives the output and what they do next. That's the difference between a script and a GRC system.