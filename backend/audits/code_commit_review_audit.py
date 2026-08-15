import os
import json
import uuid
import logging
from datetime import datetime, timezone
from typing import List, Dict
from github import Github, GithubException
import configparser
from utils.logging_setup import get_logger
from utils.report_writer import save_audit_report
from audit_utils import check_audit_state
import requests

logger = get_logger("7.code_commit_review_audit_report.log")

# --- Helper functions ---
def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

def gen_entry_id(prefix, entity):
    return f"{prefix}-{entity}-{uuid.uuid4().hex[:8]}"

SEVERITIES = {"critical", "high", "medium", "low", "info"}

def format_result(entity: str, status: str, severity: str, reason: str, remediation: str = "", user_login: str = "", user_email: str = "", error_code: str = "") -> Dict:
    return {
        "id": gen_entry_id("commit", entity),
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

# --- Audit functions ---
def get_branch_protection(branch, repo_name):
    try:
        return branch.get_protection()
    except GithubException as e:
        if e.status == 403 and "Upgrade to GitHub Pro" in str(e.data):
            logger.warning(f"{repo_name}: Skipped (GitHub Free plan restriction).")
            return "skipped"
        elif e.status == 404 and "Branch not protected" in str(e.data):
            logger.warning(f"{repo_name}: Branch 'main' is not protected.")
            return "not_protected"
        raise

# 1. Require Signed Commits on protected branches
def require_signed_commits() -> Dict:
    report = init_task_report("Require Signed Commits")
    try:
        logger.info("Starting signed commits audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for signed commits requirement")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 25 repos
            if i % 25 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            branch_name = repo.default_branch
            branch = None
            try:
                branch = repo.get_branch(branch_name)
            except GithubException:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="skipped",
                    severity="info",
                    reason=f"Default branch '{branch_name}' not found",
                    remediation="Ensure the branch exists or set a valid default branch",
                    user_login="",
                    user_email=""
                ))
                continue

            protection = get_branch_protection(branch, repo.name)
            if protection == "skipped":
                report["results"].append(format_result(
                    entity=f"{repo.name}/{branch_name}",
                    status="skipped",
                    severity="info",
                    reason=f"GitHub Free plan restriction for branch '{branch_name}'",
                    remediation="Upgrade to GitHub Pro or higher to enable branch protection",
                    user_login="",
                    user_email=""
                ))
                continue
            elif protection == "not_protected":
                report["results"].append(format_result(
                    entity=f"{repo.name}/{branch_name}",
                    status="non-compliant",
                    severity="high",
                    reason=f"Branch '{branch_name}' has no protection rules",
                    remediation=f"Enable branch protection for '{branch_name}' in repository settings",
                    user_login="",
                    user_email=""
                ))
                continue

            # Check required_signatures directly as a boolean
            if not protection.required_signatures:
                report["results"].append(format_result(
                    entity=f"{repo.name}/{branch_name}",
                    status="non-compliant",
                    severity="high",
                    reason=f"Signed commits not required for branch '{branch_name}'",
                    remediation="Enable 'Require signed commits' in branch protection settings",
                    user_login="",
                    user_email=""
                ))
            else:
                report["results"].append(format_result(
                    entity=f"{repo.name}/{branch_name}",
                    status="compliant",
                    severity="info",
                    reason=f"Signed commits required for branch '{branch_name}'",
                    remediation="No action needed",
                    user_login="",
                    user_email=""
                ))

    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to check signed commits: {str(e)}",
            remediation="Check GitHub API access and organization permissions",
            user_login="",
            user_email=""
        ))
        logger.error(f"Exception in require_signed_commits: {e}")

    return report
# 2. Code Scanning Analysis (Check if enabled, state of alerts)
def check_code_scanning() -> Dict:
    report = init_task_report("Code Scanning")
    headers = {"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github+json"}
    try:
        logger.info("Starting code scanning audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for code scanning")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 30 repos (API calls are lighter)
            if i % 30 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            code_scanning_url = f"https://api.github.com/repos/{ORG_NAME}/{repo.name}/code-scanning/alerts"
            try:
                response = requests.get(code_scanning_url, headers=headers)
                status_code = response.status_code
                if status_code == 200:
                    alerts = response.json()
                    if not alerts:
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="compliant",
                            severity="info",
                            reason="Code scanning enabled with no open alerts",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                    else:
                        for alert in alerts:
                            vuln_rule = alert.get("rule", {}).get("id", "UnknownRule")
                            severity = alert.get("rule", {}).get("severity", "medium").lower()
                            tool_name = alert.get("tool", {}).get("name", "unknown")
                            state = alert.get("state", "open")
                            report["results"].append(format_result(
                                entity=f"{repo.name}/{vuln_rule}",
                                status="non-compliant" if state == "open" else "info",
                                severity=severity if severity in SEVERITIES else "medium",
                                reason=f"Open alert {vuln_rule} detected by {tool_name} (severity: {severity})",
                                remediation="Investigate and remediate the alert via GitHub code scanning UI",
                                user_login="",
                                user_email=""
                            ))
                elif status_code == 404:
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="pending",
                        severity="info",
                        reason="Code scanning not enabled",
                        remediation="Enable code scanning with GitHub Advanced Security or other tooling",
                        user_login="",
                        user_email="",
                        error_code="HTTP_404"
                    ))
                else:
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="error",
                        severity="info",
                        reason=f"Failed to check code scanning: HTTP {status_code}",
                        remediation="Verify API permissions and GitHub service status",
                        user_login="",
                        user_email="",
                        error_code=f"HTTP_{status_code}"
                    ))
            except Exception as e:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="info",
                    reason=f"Exception when querying code scanning alerts: {str(e)}",
                    remediation="Retry or verify API permissions",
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

# 3. Secure Code Review Practices (Branch protection PR review settings)
def check_secure_code_review() -> Dict:
    report = init_task_report("Secure Code Review Practices")
    try:
        logger.info("Starting secure code review practices audit")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Auditing {total_repos} repositories for secure code review practices")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 20 repos
            if i % 20 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info(f"Audit stopped - processed {i}/{total_repos} repositories")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: {i}/{total_repos} repositories processed")
            branches = repo.get_branches()
            protected_branches = [b for b in branches if b.protected]
            if not protected_branches:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="non-compliant",
                    severity="info",
                    reason="No protected branches found",
                    remediation="Enable branch protection with required pull request reviews",
                    user_login="",
                    user_email=""
                ))
                continue
            for branch in protected_branches:
                try:
                    protection = branch.get_protection()
                    pr_reviews = protection.required_pull_request_reviews
                    compliant = True
                    reasons = []
                    remediation_msgs = []
                    if not pr_reviews:
                        compliant = False
                        reasons.append("No required pull request reviews configured")
                        remediation_msgs.append("Enable required pull request reviews in branch protection rules")
                    else:
                        approvals = getattr(pr_reviews, "required_approving_review_count", 0)
                        if approvals < 2:
                            compliant = False
                            reasons.append(f"Insufficient approving reviews required ({approvals})")
                            remediation_msgs.append("Require at least two approving review before merging")
                        if not getattr(pr_reviews, "dismiss_stale_reviews", False):
                            compliant = False
                            reasons.append("Stale review dismissal not enabled")
                            remediation_msgs.append("Enable dismissal of stale reviews on code changes")
                        if not getattr(pr_reviews, "require_code_owner_reviews", False):
                            compliant = False
                            reasons.append("Code owner reviews not required")
                            remediation_msgs.append("Enable required code owner reviews for protected branches")
                    if compliant:
                        report["results"].append(format_result(
                            entity=f"{repo.name}/{branch.name}",
                            status="compliant",
                            severity="info",
                            reason="Branch has strong pull request review policies",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                    else:
                        report["results"].append(format_result(
                            entity=f"{repo.name}/{branch.name}",
                            status="non-compliant",
                            severity="high",
                            reason="; ".join(reasons),
                            remediation=" ".join(remediation_msgs),
                            user_login="",
                            user_email=""
                        ))
                except GithubException as e:
                    report["results"].append(format_result(
                        entity=f"{repo.name}/{branch.name}",
                        status="pending",
                        severity="info",
                        reason="Unable to access branch protection data",
                        remediation="Ensure branch is protected and accessible via API",
                        user_login="",
                        user_email="",
                        error_code=str(e.status) if hasattr(e, "status") else ""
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

# --- Main execution ---
def run_code_commit_review_audit() -> List[Dict]:
    tasks = [
        require_signed_commits,
        check_code_scanning,
        check_secure_code_review,
    ]
    
    report = []
    total_tasks = len(tasks)
    
    logger.info(f"Starting Code & Commit Review audit with {total_tasks} tasks")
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
    
    logger.info(f"Code & Commit Review audit completed: {len(report)} tasks executed")
    logger.info(f"Summary: {total_findings} issues found across {total_checks} total checks")
    
    return report

if __name__ == "__main__":
    try:
        logger.info("=== Starting Code & Commit Review Audit ===")
        logger.info(f"Organization: {ORG_NAME}")
        logger.info(f"GitHub Token: {'✓ Configured' if GITHUB_TOKEN else '✗ Missing'}")
        
        report = run_code_commit_review_audit()
        
        # Save to database
        try:
            from utils.db_writer import save_audit_report_to_db
            result = save_audit_report_to_db(report, "7.code_commit_review_audit_report", org_name=ORG_NAME)
            logger.info(f"Database save result: {result}")
        except Exception as db_error:
            logger.error(f"Database save failed: {db_error}")
        
        logger.info("=== Code & Commit Review Audit Completed Successfully ===")
        
    except KeyboardInterrupt:
        logger.info("Audit interrupted by user")
    except Exception as e:
        logger.error(f"Fatal error in Code & Commit Review audit: {str(e)}")
        raise