#!/usr/bin/env python3
"""
Assess AWS cloud services against security controls using an LLM.

Fetches the AWS component-definition OSCAL file, runs 20 security assessment
prompts for each service via DeepSeek LLM, deduplicates against existing
controls semantically, and adds novel controls to the OSCAL file.

Maintains progress, validates OSCAL schema at every write, and commits to git
after each service is fully assessed. Respects a global LLM call budget (default 500).

Usage:
    python scripts/assess-with-llm.py [--max-calls 500] [--only-service "Service Name"] [--dry-run]
"""

import json
import hashlib
import uuid
import os
import subprocess
import sys
import argparse
from pathlib import Path
from datetime import datetime
from typing import Optional, Any
import urllib.request
import time

# LLM imports
os.environ.setdefault("DEEPSEEK_API_KEY", os.environ.get("DEEPSEEK_API_KEY", ""))
try:
    from langchain_deepseek import ChatDeepSeek
except ImportError:
    print("Error: langchain-deepseek not installed. Run: pip install langchain-deepseek")
    sys.exit(1)

REPO_ROOT = Path(__file__).resolve().parents[1]
OSCAL_FILE = REPO_ROOT / "aws" / "aws-services.component-definition.oscal.json"
PROGRESS_FILE = REPO_ROOT / ".assessment-progress.json"
SCHEMA_CACHE = REPO_ROOT / "data" / "oscal_component_schema.json"

SCHEMA_URL = "https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_component_schema.json"
TEMPERATURE = 0.05
LLM_CALL_BUDGET = 500

# Assessment prompts: each returns JSON with a specific key
ASSESSMENTS = [
    {
        "name": "regulatory_controls",
        "key": "relevant_regulatory_controls",
        "prompt": """
Identify the regulatory controls that apply to your employer from a cloud
service security perspective.
Create a JSON object with the key name 'relevant_regulatory_controls', followed by
an array of objects containing the following information:
- the key name 'regulator' with a value in text containing the name of the regulator,
- the key name 'control_id' with a value in text containing the regulator's control ID,
- the key name 'description' with a value in text describing the control and how it applies.
"""
    },
    {
        "name": "service_overview",
        "key": "service_overview",
        "prompt": """
You have been engaged to evaluate the security of the {SERVICE} cloud service.

Create a JSON object with the key name 'service_overview', followed by a paragraph
of text (50-100 words) describing what the cloud service does.

Also identify key features in a 'features' array, related services in 'related_services',
and key vendor documentation in 'key_vendor_documentation' (array of {title, link} pairs).

Identify how the service can be secured from both internal and external attacks,
and provide links to vendor documentation.

Generate output as a JSON object.
"""
    },
    {
        "name": "data_encryption",
        "key": "data_encryption",
        "prompt": """
For the {SERVICE} cloud service:

- Establish how VPCs or VNets can be used to protect the service,
- Identify whether vendor-managed or customer-managed secrets can protect data,
- Identify what controls for encrypting data at rest and in transit (TLS 1.2+),
- Establish whether data sovereignty controls can meet applicable regulations.

Provide links to vendor documentation for each.

Generate output as a JSON object with key value 'data_encryption'.
"""
    },
    {
        "name": "breach_detection",
        "key": "control_breach_detection_prevention",
        "prompt": """
For the {SERVICE} cloud service:

Identify what cloud vendor tools & options are available to:
- Detect when security controls have been breached,
- Prevent controls from being breached.

Provide details of how each option can be implemented.

Generate output as a JSON object with key value 'control_breach_detection_prevention'.
"""
    },
    {
        "name": "service_levels",
        "key": "service_levels",
        "prompt": """
For the {SERVICE} cloud service:

Explain which cloud vendor SLAs apply and how they relate to availability,
disaster recovery, RTO and RPO obligations.
Provide links to those vendor SLAs.

Generate output as a JSON object with key value 'service_levels'.
"""
    },
    {
        "name": "data_disposal",
        "key": "data_disposal",
        "prompt": """
You have the following security control requirement for the {SERVICE} cloud service:

"Establish and maintain a robust data disposal logging mechanism to systematically
record and monitor the secure destruction or deletion of sensitive information."

Explain how this can be met by {SERVICE}'s native capabilities and any additional
cloud services. Include configuration settings and links to vendor documentation.

Generate output as a JSON object with key value 'data_disposal'.
"""
    },
    {
        "name": "deny_internet_access",
        "key": "deny_internet_access",
        "prompt": """
You have the following security control requirement for the {SERVICE} cloud service:

"Deny internet inbound access wherever it is possible."

Explain how this can be met by {SERVICE}'s native capabilities and any additional
cloud services. Include configuration settings and links to vendor documentation.

Generate output as a JSON object with key value 'deny_internet_access'.
"""
    },
    {
        "name": "access_control",
        "key": "restrict_overly_permissive_authorisation",
        "prompt": """
You have the following security control requirement for the {SERVICE} cloud service:

"Restrict cloud platform and resources access based on a user's role within our
environment, which helps mitigate overly permissive authorisation to users."

Explain how this can be met by {SERVICE}'s native capabilities and any additional
cloud services. Include configuration settings and links to vendor documentation.

Generate output as a JSON object with key value 'restrict_overly_permissive_authorisation'.
"""
    },
    {
        "name": "managed_roles",
        "key": "managed_roles",
        "prompt": """
What are the names of the managed roles for the {SERVICE} cloud service defined by
the cloud service provider, what permissions are assigned to each, and what are the
security implications of granting these managed roles to different groups of users?

Generate output as a JSON object with key value 'managed_roles'.
"""
    },
    {
        "name": "service_linked_roles",
        "key": "service_linked_roles",
        "prompt": """
What are the names of any service-linked roles for the {SERVICE} cloud service
defined by the cloud service provider, and what are the security implications of
users being allowed to assume these service-linked roles?

Include links to relevant vendor documentation.

Generate output as a JSON object with key value 'service_linked_roles'.
"""
    },
    {
        "name": "accidental_deletion",
        "key": "prevent_accidental_deletion",
        "prompt": """
You have the following security control requirement for the {SERVICE} cloud service:

"Configuration control to prevent accidental deletion of the service. The service
and configuration need to be recoverable in case of deletion."

Explain how this can be met by {SERVICE}'s native capabilities and any additional
cloud services. Include configuration settings and links to vendor documentation.

Generate output as a JSON object with key value 'prevent_accidental_deletion'.
"""
    },
    {
        "name": "data_exfiltration",
        "key": "prevent_data_exfiltration",
        "prompt": """
You have the following security control requirement for the {SERVICE} cloud service:

"Identify controls to prevent data exfiltration from the {SERVICE} cloud service."

Explain how this can be met by {SERVICE}'s native capabilities and any additional
cloud services. Include configuration settings and links to vendor documentation.

Generate output as a JSON object with key value 'prevent_data_exfiltration'.
"""
    },
    {
        "name": "field_level_security",
        "key": "field_level_security",
        "prompt": """
You have the following security control requirement for the {SERVICE} cloud service:

"If the {SERVICE} cloud service stores data, identify methods to protect sensitive
data fields within the {SERVICE} cloud service."

Explain how this can be met by {SERVICE}'s native capabilities and any additional
cloud services. Include configuration settings and links to vendor documentation.

Generate output as a JSON object with key value 'field_level_security'.
"""
    },
    {
        "name": "cost_control",
        "key": "cost_control_options",
        "prompt": """
What options exist to manage the costs for the {SERVICE} cloud service? Include
options to temporarily suspend or shutdown instances if that reduces costs.

Explain how each option could be implemented, identify security implications,
and provide links to vendor documentation.

Generate output as a JSON object with key value 'cost_control_options'.
"""
    },
    {
        "name": "performance",
        "key": "performance_improvement_options",
        "prompt": """
What options exist to improve the performance or throughput for the {SERVICE}
cloud service? Include configuration options available to tune performance.

Explain how each option could be implemented, identify security implications,
and provide links to vendor documentation.

Generate output as a JSON object with key value 'performance_improvement_options'.
"""
    },
    {
        "name": "emergency_access",
        "key": "emergency_access",
        "prompt": """
What options exist to implement emergency access to the {SERVICE} cloud service?

Explain how each option could be implemented, ensure activities are logged and
available for analysis, identify security implications, explain how to address them,
and provide links to vendor documentation.

Generate output as a JSON object with key value 'emergency_access'.
"""
    },
    {
        "name": "disable_service",
        "key": "disable_service_options",
        "prompt": """
You need to handle unexpected outages by disabling access to the {SERVICE}
cloud service while problems are investigated.

What options exist to temporarily disable access to {SERVICE} while still allowing
quick re-enablement once the problem is resolved?

Provide links to relevant vendor documentation.

Generate output as a JSON object with key value 'disable_service_options'.
"""
    },
    {
        "name": "anomalous_behavior",
        "key": "anomalous_behaviour_detection",
        "prompt": """
What options exist to identify and report on any anomalous behaviour for the
{SERVICE} cloud service?

Identify what could be considered anomalous, explain how each option could be
implemented, identify security implications, provide links to vendor documentation,
and list potential anomalies that could be identified.

Generate output as a JSON object with key value 'anomalous_behaviour_detection'.
"""
    },
    {
        "name": "throttling",
        "key": "throttling_options",
        "prompt": """
If the {SERVICE} cloud service can be used to process data stored on a different
service, what options exist to throttle {SERVICE} so that the backend service
doesn't get overwhelmed?

Provide links to relevant vendor documentation.

Generate output as a JSON object with key value 'throttling_options'.
"""
    },
    {
        "name": "high_availability",
        "key": "high_availability",
        "prompt": """
What options exist to implement high availability for the {SERVICE} cloud service?

How can the configuration of these options be tested? Provide links to relevant
vendor documentation.

Generate output as a JSON object with key value 'high_availability'.
"""
    },
    {
        "name": "data_isolation",
        "key": "data_isolation",
        "prompt": """
You have multiple development, test, and production environments. You need to
manage the risk of comingling data between dev/test and production.

What options exist to isolate test data from production data for the {SERVICE}
cloud service?

Provide links to relevant vendor documentation.

Generate output as a JSON object with key value 'data_isolation'.
"""
    },
]

CONTEXT = """
You are a cloud security architect employed by an Australian water supply retailer.
Your job is to define security standards for the use of cloud services at the
corporation, and to protect the corporation's reputation and data from internal and
external threats.
"""


class ProgressTracker:
    """Track assessment progress across runs."""

    def __init__(self, path: Path):
        self.path = path
        self.data = self._load()

    def _load(self) -> dict:
        if self.path.exists():
            return json.loads(self.path.read_text())
        return {"version": 1, "completed_services": {}, "call_count": 0, "last_updated": None}

    def save(self):
        self.data["last_updated"] = datetime.now().isoformat()
        self.path.write_text(json.dumps(self.data, indent=2))

    def mark_complete(self, service_uuid: str, service_title: str):
        self.data["completed_services"][service_uuid] = {
            "title": service_title,
            "completed_at": datetime.now().isoformat()
        }
        self.save()

    def is_complete(self, service_uuid: str) -> bool:
        return service_uuid in self.data["completed_services"]

    def increment_calls(self, count: int):
        self.data["call_count"] += count
        self.save()

    def get_call_count(self) -> int:
        return self.data["call_count"]


def load_oscal() -> dict:
    """Load the OSCAL component-definition file."""
    return json.loads(OSCAL_FILE.read_text())


def save_oscal(doc: dict):
    """Save the OSCAL component-definition file."""
    OSCAL_FILE.write_text(json.dumps(doc, indent=2) + "\n")


def validate_oscal_schema(doc: dict) -> tuple[bool, list[str]]:
    """Validate OSCAL document against the 1.2.3 schema."""
    if not SCHEMA_CACHE.exists():
        print(f"Downloading OSCAL schema from {SCHEMA_URL}...")
        req = urllib.request.Request(SCHEMA_URL, headers={"User-Agent": "assess-with-llm"})
        SCHEMA_CACHE.write_bytes(urllib.request.urlopen(req, timeout=60).read())

    schema = json.loads(SCHEMA_CACHE.read_text())

    try:
        import regex as _regex
        import jsonschema._keywords as _kw
        _kw.re = _regex
        from jsonschema import Draft7Validator
        errors = list(Draft7Validator(schema).iter_errors(doc))
        return (not errors, [e.message for e in errors])
    except ImportError:
        print("Warning: jsonschema or regex not installed; skipping schema validation")
        return (True, [])


def git_commit(message: str) -> bool:
    """Commit changes to git."""
    try:
        subprocess.run(
            ["git", "-C", str(REPO_ROOT), "add", str(OSCAL_FILE)],
            check=True,
            capture_output=True
        )
        subprocess.run(
            ["git", "-C", str(REPO_ROOT), "commit", "-m", message],
            check=True,
            capture_output=True
        )
        return True
    except subprocess.CalledProcessError as e:
        print(f"Git commit failed: {e.stderr.decode()}")
        return False


def initialize_llm(dry_run: bool = False) -> Optional[ChatDeepSeek]:
    """Initialize the DeepSeek LLM. In dry-run mode, return None."""
    if dry_run:
        return None
    
    api_key = os.environ.get("DEEPSEEK_API_KEY")
    if not api_key:
        raise ValueError("DEEPSEEK_API_KEY environment variable not set")
    return ChatDeepSeek(
        model="deepseek-chat",
        temperature=TEMPERATURE,
        max_retries=5,
        timeout=60
    )


def assess_service(llm: Optional[ChatDeepSeek], service_title: str, dry_run: bool = False) -> dict:
    """
    Run all 20 assessments for a service.
    
    Returns: {assessment_name: {assessment_key: result}, ...}
    """
    results = {}
    
    if dry_run:
        # Return mock data for dry-run
        for assessment in ASSESSMENTS:
            results[assessment["name"]] = {
                assessment["key"]: {
                    "summary": f"[DRY-RUN] Mock assessment result for {assessment['name']}",
                    "recommendation": "This is a simulated response in dry-run mode"
                }
            }
        return results
    
    for assessment in ASSESSMENTS:
        prompt = assessment["prompt"].replace("{SERVICE}", service_title)
        try:
            response = llm.invoke(CONTEXT + prompt)
            text = response.content
            # Try to extract JSON
            try:
                # Find JSON object in response
                start = text.find("{")
                end = text.rfind("}") + 1
                if start >= 0 and end > start:
                    json_str = text[start:end]
                    parsed = json.loads(json_str)
                    results[assessment["name"]] = parsed
                else:
                    print(f"  Warning: No JSON found in {assessment['name']} response")
                    results[assessment["name"]] = {}
            except json.JSONDecodeError as e:
                print(f"  Warning: Failed to parse JSON in {assessment['name']}: {e}")
                results[assessment["name"]] = {}
        except Exception as e:
            print(f"  Error in {assessment['name']}: {e}")
            results[assessment["name"]] = {}
    return results


def semantic_duplicate_check(llm: Optional[ChatDeepSeek], existing_controls: list, new_control: dict, dry_run: bool = False) -> bool:
    """
    Check if a new control semantically duplicates an existing control.
    
    Returns True if the new control is redundant (should skip).
    In dry-run mode, always return False (add all controls).
    """
    if not existing_controls or dry_run:
        return False

    if not llm:
        return False

    # Build a summary of existing controls
    existing_summary = "\n".join([
        f"- {c.get('description', '')}" for c in existing_controls
    ])

    new_summary = json.dumps(new_control, indent=2)

    prompt = f"""
Given the following existing security controls:

{existing_summary}

And this new control to consider:

{new_summary}

Does the new control address the same security requirement as any of the existing
controls? Answer with only "yes" or "no".
"""

    try:
        response = llm.invoke(prompt)
        answer = response.content.strip().lower()
        return "yes" in answer
    except Exception as e:
        print(f"  Warning: Semantic check failed: {e}")
        return False


def add_control_implementations(
    llm: Optional[ChatDeepSeek],
    component: dict,
    assessments: dict,
    service_title: str,
    dry_run: bool = False
) -> int:
    """
    Add novel controls from assessments to a component.
    
    Returns: number of controls added
    """
    added = 0

    # Get existing controls for this service
    existing_impls = component.get("control-implementations", [])
    all_existing_reqs = []
    for impl in existing_impls:
        all_existing_reqs.extend(impl.get("implemented-requirements", []))

    # Process each assessment
    for assessment_name, assessment_result in assessments.items():
        if not assessment_result:
            continue

        # Create a control-implementation for this assessment
        ci_uuid = str(uuid.uuid4())
        ci = {
            "uuid": ci_uuid,
            "source": "LLM-generated security assessment (Australian water utility context)",
            "description": f"Security assessment for {service_title}: {assessment_name}",
            "implemented-requirements": []
        }

        # Extract requirements from assessment result
        # Assessment result is a dict like {key: data, ...}
        # We need to convert it into implemented-requirements
        
        # For now, create one implemented-requirement per assessment
        req_uuid = str(uuid.uuid4())
        req = {
            "uuid": req_uuid,
            "control-id": f"llm-{assessment_name}",
            "description": json.dumps(assessment_result, indent=2),
            "props": [
                {"name": "assessment-category", "value": assessment_name},
                {"name": "source", "value": "LLM-generated"}
            ]
        }

        # Check for semantic duplicate
        if semantic_duplicate_check(llm, all_existing_reqs, req, dry_run=dry_run):
            print(f"    Skipping {assessment_name}: semantically duplicate")
            continue

        ci["implemented-requirements"].append(req)
        component.setdefault("control-implementations", []).append(ci)
        all_existing_reqs.append(req)
        added += 1

    return added


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-calls", type=int, default=LLM_CALL_BUDGET,
                        help="Maximum LLM calls (default 500)")
    parser.add_argument("--only-service", type=str, default=None,
                        help="Assess only one service by title")
    parser.add_argument("--dry-run", action="store_true",
                        help="Dry run: don't make LLM calls, just validate the structure")
    args = parser.parse_args()

    print(f"AWS Service Security Assessment Tool")
    print(f"Budget: {args.max_calls} LLM calls")
    print(f"OSCAL file: {OSCAL_FILE}")
    print()

    # Initialize
    progress = ProgressTracker(PROGRESS_FILE)
    llm = initialize_llm(dry_run=args.dry_run)
    if args.dry_run:
        print("(dry-run mode: LLM calls simulated)")
        print()
    doc = load_oscal()

    services = doc["component-definition"]["components"]
    total_services = len(services)
    assessed = 0
    skipped = 0
    call_count = progress.get_call_count()

    for i, component in enumerate(services, 1):
        service_uuid = component["uuid"]
        service_title = component["title"]

        # Filter by --only-service if specified
        if args.only_service and args.only_service.lower() not in service_title.lower():
            continue

        # Skip already-completed services
        if progress.is_complete(service_uuid):
            print(f"[{i}/{total_services}] {service_title} - SKIPPED (already assessed)")
            skipped += 1
            continue

        # Check call budget
        if call_count >= args.max_calls:
            print(f"\n[STOP] LLM call budget ({args.max_calls}) reached")
            print(f"Progress: {assessed} assessed, {skipped} skipped, {call_count} calls")
            break

        print(f"[{i}/{total_services}] Assessing {service_title}...")

        # Run assessments
        try:
            assessments = assess_service(llm, service_title, dry_run=args.dry_run)
            call_count += len(ASSESSMENTS)

            # Add controls
            added = add_control_implementations(llm, component, assessments, service_title, dry_run=args.dry_run)
            call_count += added  # Count semantic checks as LLM calls

            # Validate schema
            valid, errors = validate_oscal_schema(doc)
            if not valid:
                print(f"  ERROR: OSCAL schema invalid after assessment!")
                print(f"  Errors: {errors[:3]}")
                sys.exit(1)

            # Save and commit
            save_oscal(doc)
            git_commit(f"Add LLM-generated controls for {service_title}")
            progress.mark_complete(service_uuid, service_title)
            progress.increment_calls(call_count - progress.get_call_count())

            print(f"  Added {added} controls, committed")
            assessed += 1

        except KeyboardInterrupt:
            print(f"\n[INTERRUPTED] at {service_title}")
            print(f"Progress saved. Resume with: python scripts/assess-with-llm.py")
            sys.exit(0)
        except Exception as e:
            print(f"  ERROR: {e}")
            continue

    print()
    print(f"Assessment complete: {assessed} services assessed, {skipped} skipped")
    print(f"LLM calls used: {call_count}/{args.max_calls}")


if __name__ == "__main__":
    main()
