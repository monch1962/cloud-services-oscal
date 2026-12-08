# LLM-Based Security Assessment for AWS Services

This script runs LLM-generated security assessments against each AWS service in the OSCAL component-definition file, using 20 security assessment prompts tailored to an Australian water utility's context.

## Setup

Install dependencies:
```bash
pip install langchain-deepseek jsonschema regex
```

Set the DeepSeek API key:
```bash
export DEEPSEEK_API_KEY="your-api-key-here"
```

## Usage

Run assessments on all AWS services (up to 500 LLM calls by default):
```bash
python scripts/assess-with-llm.py
```

Assess only one service:
```bash
python scripts/assess-with-llm.py --only-service "AWS Lambda"
```

Dry-run mode (simulates LLM calls without using API):
```bash
python scripts/assess-with-llm.py --dry-run
```

Custom call budget:
```bash
python scripts/assess-with-llm.py --max-calls 1000
```

## How It Works

1. **Loads services** from `aws/aws-services.component-definition.oscal.json`
2. **For each service**, runs 20 security assessment prompts via DeepSeek
3. **Semantic deduplication**: uses LLM to check if new controls duplicate existing ones (by meaning, not by wording)
4. **Adds novel controls** to the service's `control-implementations` in OSCAL format
5. **Validates schema** after each service is processed (OSCAL 1.2.3)
6. **Commits to git** with a message per service
7. **Tracks progress** in `.assessment-progress.json` for resumability

## Resumability

If the script is interrupted:
- Progress is saved in `.assessment-progress.json`
- Completed services are skipped on the next run
- The next run picks up where it left off
- OSCAL file is always valid (commits after each service)

## Assessments (20 total)

Each assessment generates a JSON object that becomes a `control-implementation`:

1. Regulatory Controls
2. Service Overview & Features
3. Data Encryption
4. Breach Detection & Prevention
5. Service Levels (SLA)
6. Data Disposal
7. Deny Internet Access
8. Access Control & RBAC
9. Managed Roles
10. Service-Linked Roles
11. Accidental Deletion Prevention
12. Data Exfiltration Prevention
13. Field-Level Security
14. Cost Control Options
15. Performance Improvements
16. Emergency Access
17. Disable Service Options
18. Anomalous Behaviour Detection
19. Throttling
20. High Availability
21. Data Isolation (dev/test vs production)

## Control Source

Each LLM-generated control is documented with:
- **Source**: "LLM-generated security assessment (Australian water utility context)"
- **Description**: Assessment category and service name
- **Props**: Assessment category and source identifier

Existing controls from AWS Security Hub and Prowler are preserved; new controls are only added if they address different requirements semantically.

## Limitations

- Currently configured for AWS services only (can be extended to Azure/GCP)
- Requires DeepSeek API key (or use `--dry-run` for testing)
- Semantic deduplication relies on LLM judgment, not strict matching
- LLM calls are expensive (500 calls budget = ~25 fully assessed services)
