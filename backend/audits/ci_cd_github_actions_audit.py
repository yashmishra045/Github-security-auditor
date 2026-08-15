import os
import json
import logging
import subprocess
import requests
import tempfile
import yaml
import uuid
import re
from datetime import datetime, timedelta, timezone
from typing import Dict, List
from github import Github, GithubException
import configparser
from utils.logging_setup import get_logger
from utils.report_writer import save_audit_report
from audit_utils import check_audit_state

logger = get_logger("6.ci_cd_github_actions_audit_report.log")

# --- Utility & Setup ---
def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

def gen_entry_id(prefix, entity):
    return f"{prefix}-{entity}-{uuid.uuid4().hex[:8]}"

SEVERITIES = {"critical", "high", "medium", "low", "info"}

def format_result(entity: str, status: str, severity: str, reason: str, remediation: str = "", user_login: str = "", user_email: str = "", error_code: str = "") -> Dict:
    return {
        "id": gen_entry_id("cicd", entity),
        "timestamp": utcnow(),
        "entity": entity,
        "user_login": user_login,
        "user_email": user_email,
        "status": status,
        "severity": severity,
        "reason": reason,
        "remediation": remediation,
        "error_code": error_code
    }

def init_task_report(task_name: str) -> Dict:
    return {"task": task_name, "status": "completed", "results": []}

# --- Config ---
config = configparser.ConfigParser()
config.read(os.path.join(os.path.dirname(__file__), 'config.ini'))
GITHUB_TOKEN = os.getenv('GITHUB_TOKEN', config.get('GitHub', 'token', fallback=None))
ORG_NAME = config.get('GitHub', 'org_name', fallback=None)
WEBHOOK_URL = config.get('SIEM', 'endpoint', fallback=None)
if not GITHUB_TOKEN or not ORG_NAME:
    logger.error("GitHub token or organization name not configured.")
    exit(1)

# --- Initialize GitHub API ---
try:
    gh = Github(GITHUB_TOKEN)
    org = gh.get_organization(ORG_NAME)
except GithubException as e:
    logger.error(f"Failed to initialize GitHub client: {e}")
    exit(1)

WORKFLOW_FILE_EXTENSIONS = ['.yml', '.yaml']
TRUSTED_ACTION_ORGS = [ORG_NAME.lower(), 'actions', 'github']
MAX_TOKEN_AGE_DAYS = 90
ARTIFACT_RETENTION_DAYS = 90

# --- Task 1: Secret Management ---
def check_secret_management() -> Dict:
    report = init_task_report("Secret Management")
    headers = {"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github+json"}
    try:
        logger.info("Starting secret management audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for secret management")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 20 repos
            if i % 20 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            try:
                secrets = repo.get_secrets()
                if secrets.totalCount > 0:
                    report["results"].append(format_result(
                        entity=f"{repo.name}/secrets",
                        status="compliant",
                        severity="info",
                        reason="Repository has configured GitHub Secrets",
                        remediation="No action needed",
                        user_login="",
                        user_email=""
                    ))
                else:
                    report["results"].append(format_result(
                        entity=f"{repo.name}/secrets",
                        status="pending",
                        severity="info",
                        reason="No GitHub Secrets configured",
                        remediation="Add required secrets in repository Settings > Secrets and variables > Actions",
                        user_login="",
                        user_email=""
                    ))
                resp = requests.get(f"https://api.github.com/repos/{ORG_NAME}/{repo.name}/actions/permissions", headers=headers)
                if resp.status_code == 200:
                    perms = resp.json()
                    enabled = perms.get("enabled", False)
                    if enabled:
                        report["results"].append(format_result(
                            entity=f"{repo.name}/actions",
                            status="compliant",
                            severity="info",
                            reason="GitHub Actions enabled and restricted",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                    else:
                        report["results"].append(format_result(
                            entity=f"{repo.name}/actions",
                            status="pending",
                            severity="info",
                            reason="GitHub Actions not enabled or unrestricted",
                            remediation="Enable and restrict GitHub Actions in repository settings",
                            user_login="",
                            user_email=""
                        ))
                else:
                    report["results"].append(format_result(
                        entity=f"{repo.name}/actions",
                        status="error",
                        severity="info",
                        reason=f"Failed to check Actions permissions: HTTP {resp.status_code}",
                        remediation="Verify repository permissions and GitHub API access",
                        user_login="",
                        user_email="",
                        error_code=f"HTTP_{resp.status_code}"
                    ))
            except GithubException as e:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="low",
                    reason=f"Failed to check secret management: {str(e)}",
                    remediation="Verify GitHub API access and repository permissions",
                    user_login="",
                    user_email=""
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Verify GitHub API authentication and organization permissions",
            user_login="",
            user_email=""
        ))
    return report

# --- Task 2: Workflow Permissions ---
def check_workflow_permissions() -> Dict:
    report = init_task_report("Workflow Permissions")
    try:
        logger.info("Starting workflow permissions audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for workflow permissions")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 15 repos (workflow analysis is more intensive)
            if i % 15 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    subprocess.run(['git', 'clone', '--depth', '1', f"https://{GITHUB_TOKEN}:x-oauth-basic@github.com/{ORG_NAME}/{repo.name}.git", tmpdir],
                                  check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
                    wf_dir = os.path.join(tmpdir, '.github', 'workflows')
                    if not os.path.exists(wf_dir):
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="pending",
                            severity="info",
                            reason="No workflow files detected",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                        continue
                    for root, _, files in os.walk(wf_dir):
                        for file in files:
                            if not any(file.endswith(ext) for ext in WORKFLOW_FILE_EXTENSIONS):
                                continue
                            wf_path = os.path.join(root, file)
                            try:
                                with open(wf_path, 'r') as f:
                                    workflow = yaml.safe_load(f) or {}
                                permissions = workflow.get('permissions', {})
                                if not permissions:
                                    report["results"].append(format_result(
                                        entity=f"{repo.name}/.github/workflows/{file}",
                                        status="non-compliant",
                                        severity="high",
                                        reason="No permissions block defined in workflow",
                                        remediation="Add a permissions block with least privilege at job or workflow level",
                                        user_login="",
                                        user_email=""
                                    ))
                                elif any(val == 'write' for val in permissions.values()):
                                    report["results"].append(format_result(
                                        entity=f"{repo.name}/.github/workflows/{file}",
                                        status="non-compliant",
                                        severity="high",
                                        reason=f"Workflow uses write permissions: {permissions}",
                                        remediation="Restrict workflow permissions to read-only where possible",
                                        user_login="",
                                        user_email=""
                                    ))
                                else:
                                    report["results"].append(format_result(
                                        entity=f"{repo.name}/.github/workflows/{file}",
                                        status="compliant",
                                        severity="info",
                                        reason=f"Workflow permissions restricted: {permissions}",
                                        remediation="No action needed",
                                        user_login="",
                                        user_email=""
                                    ))
                            except Exception as err:
                                report["results"].append(format_result(
                                    entity=f"{repo.name}/.github/workflows/{file}",
                                    status="error",
                                    severity="low",
                                    reason=f"Failed to parse workflow YAML: {str(err)}",
                                    remediation="Verify workflow file syntax and YAML format",
                                    user_login="",
                                    user_email=""
                                ))
            except Exception as e:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="low",
                    reason=f"Failed to check workflow permissions: {str(e)}",
                    remediation="Verify repository access and GitHub API permissions",
                    user_login="",
                    user_email=""
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Verify GitHub API authentication and organization permissions",
            user_login="",
            user_email=""
        ))
    return report

# --- Task 3 & 4: Pin Third-party Actions and Pin Action Versions ---
def check_action_pinning() -> Dict:
    report = init_task_report("Pin Third-party Actions and Versions")
    try:
        logger.info("Starting action pinning audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for action pinning")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 15 repos
            if i % 15 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    subprocess.run(['git', 'clone', f"https://{GITHUB_TOKEN}:x-oauth-basic@github.com/{ORG_NAME}/{repo.name}.git", tmpdir],
                                  check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    wf_dir = os.path.join(tmpdir, '.github', 'workflows')
                    if not os.path.exists(wf_dir):
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="pending",
                            severity="info",
                            reason="No workflow files detected",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                        continue
                    for root, _, files in os.walk(wf_dir):
                        for file in files:
                            if not any(file.endswith(ext) for ext in WORKFLOW_FILE_EXTENSIONS):
                                continue
                            wf_path = os.path.join(root, file)
                            try:
                                with open(wf_path, 'r') as f:
                                    workflow = yaml.safe_load(f) or {}
                                for job in (workflow.get('jobs', {}) or {}).values():
                                    for step in job.get('steps', []) or []:
                                        action = step.get('uses', '')
                                        if not action:
                                            continue
                                        parts = action.split('/')
                                        if len(parts) < 2:
                                            report["results"].append(format_result(
                                                entity=f"{repo.name}/.github/workflows/{file}",
                                                status="non-compliant",
                                                severity="high",
                                                reason=f"Invalid action format: {action}",
                                                remediation="Use correct action format: org/action@version",
                                                user_login="",
                                                user_email=""
                                            ))
                                            continue
                                        org_name = parts[0].lower()
                                        version = action.split('@')[1] if '@' in action else ''
                                        if org_name not in TRUSTED_ACTION_ORGS:
                                            report["results"].append(format_result(
                                                entity=f"{repo.name}/.github/workflows/{file}",
                                                status="non-compliant",
                                                severity="high",
                                                reason=f"Untrusted third-party action: {action}",
                                                remediation="Replace with trusted or organization-approved actions",
                                                user_login="",
                                                user_email=""
                                            ))
                                        elif version in ['main', 'master', 'latest', ''] or len(version) < 8:
                                            report["results"].append(format_result(
                                                entity=f"{repo.name}/.github/workflows/{file}",
                                                status="non-compliant",
                                                severity="high",
                                                reason=f"Unpinned or floating action version: {action}",
                                                remediation="Pin action to a specific SHA or semantic version",
                                                user_login="",
                                                user_email=""
                                            ))
                                        elif len(version) != 40 and not (version.startswith('v') and re.match(r'^v\d+\.\d+\.\d+', version)):
                                            report["results"].append(format_result(
                                                entity=f"{repo.name}/.github/workflows/{file}",
                                                status="non-compliant",
                                                severity="medium",
                                                reason=f"Action not pinned to SHA or semantic version: {action}",
                                                remediation="Pin action to an exact SHA or semantic version (e.g., v1.2.3)",
                                                user_login="",
                                                user_email=""
                                            ))
                                        else:
                                            report["results"].append(format_result(
                                                entity=f"{repo.name}/.github/workflows/{file}",
                                                status="compliant",
                                                severity="info",
                                                reason=f"Action properly pinned: {action}",
                                                remediation="No action needed",
                                                user_login="",
                                                user_email=""
                                            ))
                            except Exception as err:
                                report["results"].append(format_result(
                                    entity=f"{repo.name}/.github/workflows/{file}",
                                    status="error",
                                    severity="low",
                                    reason=f"Failed to parse workflow YAML: {str(err)}",
                                    remediation="Verify workflow file syntax and YAML format",
                                    user_login="",
                                    user_email=""
                                ))
            except Exception as e:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="low",
                    reason=f"Failed to check action pinning: {str(e)}",
                    remediation="Verify repository access and GitHub API permissions",
                    user_login="",
                    user_email=""
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Verify GitHub API authentication and organization permissions",
            user_login="",
            user_email=""
        ))
    return report

# --- Task 5: Restrict External Actions ---
def check_external_actions() -> Dict:
    report = init_task_report("Restrict External Actions")
    headers = {"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github+json"}
    try:
        logger.info("Starting external actions audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for external actions")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 25 repos (API calls are lighter)
            if i % 25 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            try:
                resp = requests.get(f"https://api.github.com/repos/{ORG_NAME}/{repo.name}/actions/permissions", headers=headers)
                if resp.status_code == 200:
                    allowed = resp.json().get('allowed_actions', 'all')
                    if allowed in ('local_only', 'selected'):
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="compliant",
                            severity="info",
                            reason=f"External actions restricted to {allowed}",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                    else:
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="non-compliant",
                            severity="medium",
                            reason=f"External actions not restricted (allowed: {allowed})",
                            remediation="Set allowed_actions to 'local_only' or 'selected' in repository settings",
                            user_login="",
                            user_email=""
                        ))
                else:
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="error",
                        severity="info",
                        reason=f"Failed to check external actions: HTTP {resp.status_code}",
                        remediation="Verify repository permissions and GitHub API access",
                        user_login="",
                        user_email="",
                        error_code=f"HTTP_{resp.status_code}"
                    ))
            except GithubException as e:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="low",
                    reason=f"Failed to check external actions: {str(e)}",
                    remediation="Verify GitHub API access and repository permissions",
                    user_login="",
                    user_email=""
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Verify GitHub API authentication and organization permissions",
            user_login="",
            user_email=""
        ))
    return report

# --- Task 6 & 7: Self-hosted Runners and Isolation ---
def check_self_hosted_runners() -> Dict:
    report = init_task_report("Self-hosted Runners and Isolation")
    headers = {"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github+json"}
    try:
        logger.info("Starting self-hosted runners audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for self-hosted runners")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 30 repos
            if i % 30 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            try:
                runners = repo.get_self_hosted_runners()
                if runners.totalCount == 0:
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="compliant",
                        severity="info",
                        reason="No self-hosted runners detected",
                        remediation="No action needed",
                        user_login="",
                        user_email=""
                    ))
                    continue
                for runner in runners:
                    labels = [label.name.lower() for label in getattr(runner, "labels", [])]
                    if "isolated" not in labels:
                        report["results"].append(format_result(
                            entity=f"{repo.name}/{runner.name}",
                            status="non-compliant",
                            severity="high",
                            reason=f"Self-hosted runner '{runner.name}' lacks isolation label",
                            remediation="Add 'isolated' label to runner and ensure network/VM isolation",
                            user_login="",
                            user_email=""
                        ))
                    else:
                        report["results"].append(format_result(
                            entity=f"{repo.name}/{runner.name}",
                            status="compliant",
                            severity="info",
                            reason=f"Self-hosted runner '{runner.name}' has isolation label",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                response = requests.get(f"https://api.github.com/repos/{ORG_NAME}/{repo.name}/actions/runners", headers=headers)
                if response.status_code == 200:
                    for runner_data in response.json().get("runners", []):
                        updated_at = datetime.strptime(runner_data['updated_at'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
                        if (datetime.now(timezone.utc) - updated_at).days > MAX_TOKEN_AGE_DAYS:
                            report["results"].append(format_result(
                                entity=f"{repo.name}/{runner_data['name']}",
                                status="non-compliant",
                                severity="medium",
                                reason=f"Runner registration token for '{runner_data['name']}' not rotated in over {MAX_TOKEN_AGE_DAYS} days",
                                remediation="Rotate or re-register runner to refresh authentication token",
                                user_login="",
                                user_email=""
                            ))
            except GithubException as e:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="low",
                    reason=f"Failed to check self-hosted runners: {str(e)}",
                    remediation="Verify GitHub API access and repository permissions",
                    user_login="",
                    user_email=""
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Verify GitHub API authentication and organization permissions",
            user_login="",
            user_email=""
        ))
    return report

# --- Task 8: Use Reusable Workflows ---
def check_reusable_workflows() -> Dict:
    report = init_task_report("Reusable Workflows")
    try:
        logger.info("Starting reusable workflows audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for reusable workflows")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 15 repos
            if i % 15 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    subprocess.run(['git', 'clone', f"https://{GITHUB_TOKEN}:x-oauth-basic@github.com/{ORG_NAME}/{repo.name}.git", tmpdir],
                                  check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    wf_dir = os.path.join(tmpdir, '.github', 'workflows')
                    reusable_found = False
                    if os.path.exists(wf_dir):
                        for root, _, files in os.walk(wf_dir):
                            for file in files:
                                if not any(file.endswith(ext) for ext in WORKFLOW_FILE_EXTENSIONS):
                                    continue
                                wf_path = os.path.join(root, file)
                                with open(wf_path, "r") as f:
                                    workflow = yaml.safe_load(f) or {}
                                for job in workflow.get("jobs", {}).values():
                                    if isinstance(job, dict) and job.get("uses") and f"{ORG_NAME}/" in job["uses"]:
                                        reusable_found = True
                                        report["results"].append(format_result(
                                            entity=f"{repo.name}/.github/workflows/{file}",
                                            status="compliant",
                                            severity="info",
                                            reason=f"Reusable workflow found: {job['uses']}",
                                            remediation="No action needed",
                                            user_login="",
                                            user_email=""
                                        ))
                        if not reusable_found:
                            report["results"].append(format_result(
                                entity=repo.name,
                                status="non-compliant",
                                severity="info",
                                reason="No reusable workflows detected",
                                remediation="Refactor common jobs into reusable workflows in organization repository",
                                user_login="",
                                user_email=""
                            ))
                    else:
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="pending",
                            severity="info",
                            reason="No workflow files present",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
            except Exception as e:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="low",
                    reason=f"Failed to check reusable workflows: {str(e)}",
                    remediation="Verify repository access and GitHub API permissions",
                    user_login="",
                    user_email=""
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Verify GitHub API authentication and organization permissions",
            user_login="",
            user_email=""
        ))
    return report

# --- Task 9: Artifact Handling ---
def check_artifact_handling() -> Dict:
    report = init_task_report("Artifact Handling")
    headers = {"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github+json"}
    try:
        logger.info("Starting artifact handling audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for artifact handling")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 10 repos (artifact analysis is intensive)
            if i % 10 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            try:
                resp = requests.get(f"https://api.github.com/repos/{ORG_NAME}/{repo.name}/actions/permissions", headers=headers)
                if resp.status_code == 200:
                    retention = resp.json().get("artifact_retention_days", 90)
                    if retention > ARTIFACT_RETENTION_DAYS:
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="non-compliant",
                            severity="info",
                            reason=f"Artifact retention period ({retention} days) exceeds recommended {ARTIFACT_RETENTION_DAYS} days",
                            remediation=f"Set artifact retention to {ARTIFACT_RETENTION_DAYS} days or less in repository settings",
                            user_login="",
                            user_email=""
                        ))
                    else:
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="compliant",
                            severity="info",
                            reason=f"Artifact retention period acceptable: {retention} days",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                art_resp = requests.get(f"https://api.github.com/repos/{ORG_NAME}/{repo.name}/actions/artifacts", headers=headers)
                if art_resp.status_code == 200:
                    for art in art_resp.json().get('artifacts', [])[:3]:
                        art_url, art_name = art.get('archive_download_url'), art.get('name')
                        with tempfile.TemporaryDirectory() as tmpdir:
                            art_path = os.path.join(tmpdir, f"{art_name}.zip")
                            r = requests.get(art_url, headers=headers, stream=True, timeout=30)
                            if r.status_code != 200:
                                report["results"].append(format_result(
                                    entity=f"{repo.name}/{art_name}",
                                    status="error",
                                    severity="info",
                                    reason=f"Failed to download artifact {art_name}: HTTP {r.status_code}",
                                    remediation="Verify artifact access and GitHub API permissions",
                                    user_login="",
                                    user_email="",
                                    error_code=f"HTTP_{r.status_code}"
                                ))
                                continue
                            with open(art_path, "wb") as f:
                                f.write(r.content)
                            result = subprocess.run(
                                ["gitleaks", "detect", "--source", art_path, "--report-format", "json"],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
                            )
                            try:
                                findings = json.loads(result.stdout) if result.stdout else []
                                findings = findings.get("Findings", []) if isinstance(findings, dict) else findings
                                if findings:
                                    for finding in findings:
                                        report["results"].append(format_result(
                                            entity=f"{repo.name}/{art_name}",
                                            status="non-compliant",
                                            severity="high",
                                            reason=f"Secret detected in artifact {art_name}: {finding.get('Description', 'Unknown secret')}",
                                            remediation="Purge artifact and rotate any exposed secrets",
                                            user_login="",
                                            user_email=""
                                        ))
                                else:
                                    report["results"].append(format_result(
                                        entity=f"{repo.name}/{art_name}",
                                        status="compliant",
                                        severity="info",
                                        reason=f"No secrets detected in artifact {art_name}",
                                        remediation="No action needed",
                                        user_login="",
                                        user_email=""
                                    ))
                            except Exception as e:
                                report["results"].append(format_result(
                                    entity=f"{repo.name}/{art_name}",
                                    status="error",
                                    severity="info",
                                    reason=f"Failed to parse Gitleaks output for artifact {art_name}: {str(e)}",
                                    remediation="Verify Gitleaks installation and artifact format",
                                    user_login="",
                                    user_email=""
                                ))
            except Exception as e:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="low",
                    reason=f"Failed to check artifact handling: {str(e)}",
                    remediation="Verify GitHub API access and repository permissions",
                    user_login="",
                    user_email=""
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Verify GitHub API authentication and organization permissions",
            user_login="",
            user_email=""
        ))
    return report

# --- Task 10: Audit Workflow Configurations ---
def check_workflow_configurations() -> Dict:
    report = init_task_report("Audit Workflow Configurations")
    try:
        logger.info("Starting workflow configurations audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for workflow configurations")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 15 repos
            if i % 15 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    subprocess.run(['git', 'clone', f"https://{GITHUB_TOKEN}:x-oauth-basic@github.com/{ORG_NAME}/{repo.name}.git", tmpdir],
                                  check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    wf_dir = os.path.join(tmpdir, '.github', 'workflows')
                    if not os.path.exists(wf_dir):
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="compliant",
                            severity="info",
                            reason="No workflow files present",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                        continue
                    for root, _, files in os.walk(wf_dir):
                        for file in files:
                            if not any(file.endswith(ext) for ext in WORKFLOW_FILE_EXTENSIONS):
                                continue
                            wf_path = os.path.join(root, file)
                            try:
                                with open(wf_path, "r") as f:
                                    workflow = yaml.safe_load(f) or {}
                                on_events = workflow.get("on", {})
                                if not on_events:
                                    report["results"].append(format_result(
                                        entity=f"{repo.name}/.github/workflows/{file}",
                                        status="non-compliant",
                                        severity="high",
                                        reason="No workflow triggers defined",
                                        remediation="Define triggers under 'on' (e.g., push, pull_request, schedule)",
                                        user_login="",
                                        user_email=""
                                    ))
                                elif workflow.get('permissions', {}).get('contents') == 'write':
                                    report["results"].append(format_result(
                                        entity=f"{repo.name}/.github/workflows/{file}",
                                        status="non-compliant",
                                        severity="high",
                                        reason="Workflow grants write permissions to repository contents",
                                        remediation="Reduce permissions to read-only unless write access is required",
                                        user_login="",
                                        user_email=""
                                    ))
                                else:
                                    report["results"].append(format_result(
                                        entity=f"{repo.name}/.github/workflows/{file}",
                                        status="compliant",
                                        severity="info",
                                        reason="Workflow configuration is valid",
                                        remediation="No action needed",
                                        user_login="",
                                        user_email=""
                                    ))
                            except Exception as err:
                                report["results"].append(format_result(
                                    entity=f"{repo.name}/.github/workflows/{file}",
                                    status="error",
                                    severity="critical",
                                    reason=f"Failed to parse workflow YAML: {str(err)}",
                                    remediation="Verify workflow file syntax and YAML format",
                                    user_login="",
                                    user_email=""
                                ))
            except Exception as e:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="low",
                    reason=f"Failed to check workflow configurations: {str(e)}",
                    remediation="Verify repository access and GitHub API permissions",
                    user_login="",
                    user_email=""
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Verify GitHub API authentication and organization permissions",
            user_login="",
            user_email=""
        ))
    return report

# --- Run All Audit Tasks ---
def run_ci_cd_audit() -> List[Dict]:
    tasks = [
        check_secret_management,
        check_workflow_permissions,
        check_action_pinning,
        check_external_actions,
        check_self_hosted_runners,
        check_reusable_workflows,
        check_artifact_handling,
        check_workflow_configurations
    ]
    
    report = []
    total_tasks = len(tasks)
    
    logger.info(f"Starting CI/CD GitHub Actions audit with {total_tasks} tasks")
    logger.info(f"Tasks to execute: {[task.__name__ for task in tasks]}")
    
    for i, task in enumerate(tasks, 1):
        # Check for pause/stop before each task
        audit_state = check_audit_state(logger)
        if audit_state == 'stopped':
            logger.info(f"Audit stopped by user after completing {i-1}/{total_tasks} tasks")
            break
        
        logger.info(f"[{i}/{total_tasks}] Starting task: {task.__name__}")
        
        try:
            task_start_time = datetime.now()
            task_report = task()
            task_duration = (datetime.now() - task_start_time).total_seconds()
            
            if task_report:
                findings_count = len([r for r in task_report.get('results', []) if r.get('status') == 'non-compliant'])
                total_results = len(task_report.get('results', []))
                
                logger.info(f"[{i}/{total_tasks}] Completed {task.__name__} in {task_duration:.1f}s: {findings_count} issues found in {total_results} checks")
                report.append(task_report)
            else:
                logger.warning(f"[{i}/{total_tasks}] Task {task.__name__} returned no report")
                
        except Exception as e:
            logger.error(f"[{i}/{total_tasks}] Exception in {task.__name__}: {str(e)}")
            # Create error report for failed task
            error_report = init_task_report(task.__name__)
            error_report["status"] = "error"
            error_report["results"].append(format_result(
                entity="task-level",
                status="error",
                severity="high",
                reason=f"Task execution failed: {str(e)}",
                remediation="Check system resources, network connectivity, and GitHub API access",
                user_login="",
                user_email=""
            ))
            report.append(error_report)
    
    # Generate summary
    total_findings = sum(len([r for r in task_report.get('results', []) if r.get('status') == 'non-compliant']) 
                        for task_report in report)
    total_checks = sum(len(task_report.get('results', [])) for task_report in report)
    
    logger.info(f"CI/CD GitHub Actions audit completed: {len(report)} tasks executed")
    logger.info(f"Summary: {total_findings} issues found across {total_checks} total checks")
    
    return report

if __name__ == "__main__":
    try:
        logger.info("=== Starting CI/CD & GitHub Actions Audit ===")
        logger.info(f"Organization: {ORG_NAME}")
        logger.info(f"GitHub Token: {'✓ Configured' if GITHUB_TOKEN else '✗ Missing'}")
        
        report = run_ci_cd_audit()
        
        # Save to database
        try:
            from utils.db_writer import save_audit_report_to_db
            result = save_audit_report_to_db(report, "6.ci_cd_github_actions_audit_report", org_name=ORG_NAME)
            logger.info(f"Database save result: {result}")
        except Exception as db_error:
            logger.error(f"Database save failed: {db_error}")
        
        logger.info("=== CI/CD & GitHub Actions Audit Completed Successfully ===")
        
    except KeyboardInterrupt:
        logger.info("Audit interrupted by user")
    except Exception as e:
        logger.error(f"Fatal error in CI/CD audit: {str(e)}")
        raise