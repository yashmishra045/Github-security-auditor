import os
import logging
import json
import uuid
import subprocess
from datetime import datetime, timezone
from github import Github, GithubException
from typing import Dict, List
import configparser
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.logging_setup import get_logger
from utils.report_writer import save_audit_report
from audit_utils import check_audit_state

logger = get_logger("2.configuration_visibility_audit_report.log")

# ---- Logging & Config ----
config = configparser.ConfigParser()
config_path = os.path.join(os.path.dirname(__file__), 'config.ini')
config.read(config_path)

GITHUB_TOKEN = os.getenv('GITHUB_TOKEN', config.get('GitHub', 'token', fallback=None))
ORG_NAME = config.get('GitHub', 'org_name', fallback='RealisticAuditTestOrg')
if not GITHUB_TOKEN:
    logger.error("GitHub token not found. Set GITHUB_TOKEN env or update config.ini.")
    exit(1)

# ---- GitHub Client ----
try:
    gh = Github(GITHUB_TOKEN)
    org = gh.get_organization(ORG_NAME)
except GithubException as e:
    logger.error(f"Failed to initialize GitHub client: {e}")
    exit(1)

# ---- Parallel Processing Configuration ----
MAX_WORKERS = min(32, (os.cpu_count() or 1) + 4)  # Optimal thread count
REPO_BATCH_SIZE = 15  # Process repos in batches to avoid rate limits

# ---- Helper Functions ----
def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

def chunk_list(lst, chunk_size):
    """Split list into chunks of specified size"""
    for i in range(0, len(lst), chunk_size):
        yield lst[i:i + chunk_size]

def process_single_repo_permissions(repo, org_admins):
    """Process a single repository for permissions audit"""
    results = {
        "disable_visibility_changes": [],
        "manage_repository_permissions": [],
        "restrict_repository_deletion": [],
        "restrict_issue_discussion_permissions": []
    }
    
    try:
        if not repo or not org_admins:
            return results
        
        repo_settings = repo.raw_data if repo.raw_data else {}
        has_issues = repo_settings.get("has_issues", False)
        has_discussions = repo_settings.get("has_discussions", False)
        
        repo_violations = {"visibility": False, "permissions": False, "deletion": False, "issues_discussions": False}
    
        for collab in repo.get_collaborators():
            perm = repo.get_collaborator_permission(collab)
            is_org_admin = collab.login in org_admins
            
            if perm == "admin" and not is_org_admin:
                if not repo_violations["visibility"]:
                    repo_violations["visibility"] = True
                    results["disable_visibility_changes"].append(format_result(
                        entity=f"{repo.name}/{collab.login}",
                        status="non-compliant",
                        severity="high",
                        reason=f"User {collab.login} has admin permission on repo but is not an org admin",
                        remediation="Restrict admin access to organization admins or trusted users",
                        user_login=collab.login,
                        user_email=collab.email or ""
                    ))
                
                results["restrict_repository_deletion"].append(format_result(
                    entity=f"{repo.name}/{collab.login}",
                    status="non-compliant",
                    severity="high",
                    reason=f"User {collab.login} can delete repo (admin rights)",
                    remediation="Limit repo admin/delete rights to minimum required users only.",
                    user_login=collab.login,
                    user_email=collab.email or ""
                ))
                
                results["restrict_issue_discussion_permissions"].append(format_result(
                    entity=f"{repo.name}/{collab.login}",
                    status="non-compliant",
                    severity="high",
                    reason=f"User {collab.login} has admin access, allowing management of issues/discussions",
                    remediation="Remove admin access or assign to trusted organization admins",
                    user_login=collab.login,
                    user_email=collab.email or ""
                ))
                
                repo_violations["permissions"] = True
                repo_violations["deletion"] = True
                repo_violations["issues_discussions"] = True
            
            if perm in ["admin", "write"] and not is_org_admin:
                if not repo_violations["permissions"]:
                    repo_violations["permissions"] = True
                
                results["manage_repository_permissions"].append(format_result(
                    entity=f"{repo.name}/{collab.login}",
                    status="non-compliant",
                    severity="high",
                    reason=f"User {collab.login} has excessive {perm} permission",
                    remediation="Review all admin/write access. Use teams for RBAC, grant minimum required.",
                    user_login=collab.login,
                    user_email=collab.email or ""
                ))
            
            elif perm == "write" and (has_issues or has_discussions):
                if not repo_violations["issues_discussions"]:
                    repo_violations["issues_discussions"] = True
                
                results["restrict_issue_discussion_permissions"].append(format_result(
                    entity=f"{repo.name}/{collab.login}",
                    status="non-compliant",
                    severity="medium",
                    reason=f"User {collab.login} has write access, allowing issue creation and discussion participation",
                    remediation="Restrict write access or configure repository settings to limit issue/discussion actions",
                    user_login=collab.login,
                    user_email=collab.email or ""
                ))
        
        if not any(repo_violations.values()):
            for report_key, compliant_reason in [
                ("disable_visibility_changes", "Only admins can change repository visibility"),
                ("manage_repository_permissions", "Repository permissions follow RBAC principles"),
                ("restrict_repository_deletion", "Repository deletion restricted to admins"),
                ("restrict_issue_discussion_permissions", "Issue and discussion permissions restricted to authorized users")
            ]:
                results[report_key].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason=compliant_reason,
                    remediation="No action needed"
                ))
        
        return results
    except Exception as e:
        logger.error(f"Error processing repository {repo.name if repo else 'unknown'}: {e}")
        return results

def gen_entry_id(prefix, entity):
    return f"{prefix}-{entity}-{uuid.uuid4().hex[:8]}"

SEVERITIES = {"critical", "high", "medium", "low", "info"}

def format_result(entity: str, status: str, severity: str, reason: str, remediation: str = "", user_login: str = "", user_email: str = "", error_code: str = "") -> Dict:
    return {
        "id": gen_entry_id("cfgvis", entity),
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

# ---- Audit Tasks ----

# 1. Ensure Correct Visibility (Secrets in Public or Internal Repos)
def scan_with_trufflehog(git_url: str) -> bool:
    try:
        result = subprocess.run(
            ["trufflehog", "git", f"--repo={git_url}", "--branch=*", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=300
        )
        return bool(result.returncode == 0 and result.stdout.strip())
    except subprocess.TimeoutExpired:
        logger.warning(f"Timeout scanning {git_url}")
        return False
    except Exception as e:
        logger.error(f"Error scanning {git_url}: {e}")
        return False

def ensure_correct_visibility() -> Dict:
    report = init_task_report("Ensure Correct Visibility")
    try:
        repos = list(org.get_repos())
        logger.info(f"Starting visibility audit for {len(repos)} repositories")
        
        public_repos = 0
        internal_repos = 0
        private_repos = 0
        secrets_found = 0
        
        for i, repo in enumerate(repos):
            if i % 10 == 0 and check_audit_state(logger) == 'stopped':
                logger.info(f"Audit stopped at repository {i}/{len(repos)}")
                return report
                
            vis_type = "private" if repo.private else "public"
            if hasattr(repo, "visibility"):
                vis_type = repo.visibility
                
            if vis_type == "public":
                public_repos += 1
            elif vis_type == "internal":
                internal_repos += 1
            else:
                private_repos += 1
                
            if vis_type in ["public", "internal"]:
                logger.info(f"✓ {repo.name}: Scanning {vis_type} repository for secrets")
                found_secrets = scan_with_trufflehog(repo.clone_url)
                if found_secrets:
                    secrets_found += 1
                    logger.warning(f"✓ {repo.name}: non-compliant - Secrets found in {vis_type} repository")
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="non-compliant",
                        severity="high",
                        reason=f"Secrets found in {vis_type} repository",
                        remediation=f"Make {repo.name} private immediately and rotate any exposed secrets."
                    ))
                else:
                    logger.info(f"✓ {repo.name}: compliant - No secrets found in {vis_type} repository")
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="compliant",
                        severity="info",
                        reason=f"No secrets found in {vis_type} repository",
                        remediation="No action needed"
                    ))
            else:
                logger.info(f"✓ {repo.name}: compliant - Repository is private")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason="Repository is private",
                    remediation="No action needed"
                ))
                
            if (i + 1) % 50 == 0:
                logger.info(f"Progress: {i + 1}/{len(repos)} repositories processed")
                
        logger.info(f"Visibility audit completed: {public_repos} public, {internal_repos} internal, {private_repos} private repositories")
        logger.info(f"Secrets found in {secrets_found} repositories")
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=str(e)
        ))
    return report

# 2. Disable Forking
def disable_forking() -> Dict:
    report = init_task_report("Disable Forking")
    try:
        repos = list(org.get_repos())
        logger.info(f"Starting forking audit for {len(repos)} repositories")
        
        forking_enabled = 0
        forking_disabled = 0
        
        for i, repo in enumerate(repos):
            if i % 10 == 0 and check_audit_state(logger) == 'stopped':
                logger.info(f"Audit stopped at repository {i}/{len(repos)}")
                return report
                
            if repo.allow_forking:
                forking_enabled += 1
                logger.warning(f"✓ {repo.name}: non-compliant - Forking is enabled")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="non-compliant",
                    severity="high",
                    reason="Forking is enabled",
                    remediation="Disable forking at org level via Enterprise settings or per repository."
                ))
            else:
                forking_disabled += 1
                logger.info(f"✓ {repo.name}: compliant - Forking is disabled")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason="Forking is disabled",
                    remediation="No action needed"
                ))
                
            if (i + 1) % 50 == 0:
                logger.info(f"Progress: {i + 1}/{len(repos)} repositories processed")
                
        logger.info(f"Forking audit completed: {forking_enabled} repos with forking enabled, {forking_disabled} repos with forking disabled")
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=str(e)
        ))
    return report


# 3. Consolidated Repository Permissions Audit
def audit_repository_permissions() -> Dict:
    """Consolidated audit for all repository permission-related checks"""
    reports = {
        "disable_visibility_changes": init_task_report("Disable Visibility Changes"),
        "manage_repository_permissions": init_task_report("Manage Repository Permissions"),
        "restrict_repository_deletion": init_task_report("Restrict Repository Deletion"),
        "restrict_issue_discussion_permissions": init_task_report("Restrict Issue and Discussion Permissions")
    }
    
    try:
        logger.info("Starting consolidated repository permissions audit")
        
        # Check org-level visibility settings first
        org_settings = org.raw_data
        members_can_change_visibility = org_settings.get("members_can_change_repo_visibility", True)
        
        if members_can_change_visibility:
            logger.warning(f"✓ {ORG_NAME}: non-compliant - Organization allows non-admins to change repository visibility")
            reports["disable_visibility_changes"]["results"].append(format_result(
                entity=ORG_NAME,
                status="non-compliant",
                severity="critical",
                reason="Organization allows non-admins to change repository visibility",
                remediation="Enable 'Restrict changes to repository visibility' in organization settings"
            ))

        # Single API call to get org admins
        logger.info("Fetching organization admins for permission validation")
        org_admins = {member.login for member in org.get_members(role="admin")}
        logger.info(f"Found {len(org_admins)} organization admins")
        
        repos = list(org.get_repos())
        logger.info(f"Checking permissions for {len(repos)} repositories")
        
        # Counters for summary
        stats = {
            "visibility_violations": 0,
            "excessive_permissions": 0,
            "deletion_risks": 0,
            "issue_discussion_risks": 0,
            "compliant_repos": 0
        }

        processed = 0
        logger.info(f"Processing {len(repos)} repositories in parallel batches of {REPO_BATCH_SIZE}")
        
        for batch in chunk_list(repos, REPO_BATCH_SIZE):
            if check_audit_state(logger) == 'stopped':
                logger.info(f"Audit stopped at repository {processed}/{len(repos)}")
                break
                
            # Process batch in parallel
            with ThreadPoolExecutor(max_workers=min(len(batch), MAX_WORKERS)) as executor:
                future_to_repo = {executor.submit(process_single_repo_permissions, repo, org_admins): repo for repo in batch}
                
                for future in as_completed(future_to_repo):
                    try:
                        result = future.result()
                        # Merge results into reports
                        if result:
                            for report_type, results in result.items():
                                reports[report_type]["results"].extend(results)
                    except Exception as e:
                        repo = future_to_repo[future]
                        logger.error(f"Error processing {repo.name}: {e}")
                        for report in reports.values():
                            report["results"].append(format_result(
                                entity=repo.name,
                                status="error",
                                severity="low",
                                reason=f"Processing error: {str(e)}"
                            ))
                            
            processed += len(batch)
            logger.info(f"Progress: {processed}/{len(repos)} repositories processed")
        
        # Calculate final stats from results
        stats["compliant_repos"] = sum(1 for r in reports["disable_visibility_changes"]["results"] if r.get("status") == "compliant")
        stats["visibility_violations"] = sum(1 for r in reports["disable_visibility_changes"]["results"] if r.get("status") == "non-compliant")
        stats["excessive_permissions"] = sum(1 for r in reports["manage_repository_permissions"]["results"] if r.get("status") == "non-compliant")
        stats["deletion_risks"] = sum(1 for r in reports["restrict_repository_deletion"]["results"] if r.get("status") == "non-compliant")
        stats["issue_discussion_risks"] = sum(1 for r in reports["restrict_issue_discussion_permissions"]["results"] if r.get("status") == "non-compliant")
        
        # Log summary statistics
        logger.info(f"Repository permissions audit completed:")
        logger.info(f"  - {stats['compliant_repos']} compliant repositories")
        logger.info(f"  - {stats['visibility_violations']} visibility change violations")
        logger.info(f"  - {stats['excessive_permissions']} excessive permission violations")
        logger.info(f"  - {stats['deletion_risks']} deletion risks")
        logger.info(f"  - {stats['issue_discussion_risks']} issue/discussion risks")
        
    except GithubException as e:
        for report in reports.values():
            report["status"] = "error"
            report["results"].append(format_result(
                entity="org-level",
                status="error",
                severity="low",
                reason=str(e)
            ))
    
    return list(reports.values())

# Legacy function for backward compatibility
def disable_visibility_changes() -> Dict:
    report = init_task_report("Disable Visibility Changes")
    try:
        logger.info("Starting visibility changes audit")
        org_settings = org.raw_data
        members_can_change_visibility = org_settings.get("members_can_change_repo_visibility", True)
        
        if members_can_change_visibility:
            logger.warning(f"✓ {ORG_NAME}: non-compliant - Organization allows non-admins to change repository visibility")
            report["results"].append(format_result(
                entity=ORG_NAME,
                status="non-compliant",
                severity="critical",
                reason="Organization allows non-admins to change repository visibility",
                remediation="Enable 'Restrict changes to repository visibility' in organization settings"
            ))
            return report

        # Get the set of organization admins for efficient lookup (single API call)
        logger.info("Fetching organization admins for permission validation")
        org_admins = {member.login for member in org.get_members(role="admin")}
        logger.info(f"Found {len(org_admins)} organization admins")
        
        repos = list(org.get_repos())
        logger.info(f"Checking visibility change permissions for {len(repos)} repositories")
        
        non_compliant_repos = 0
        compliant_repos = 0

        for i, repo in enumerate(repos):
            if i % 10 == 0 and check_audit_state(logger) == 'stopped':
                logger.info(f"Audit stopped at repository {i}/{len(repos)}")
                return report
                
            flagged = False
            for collab in repo.get_collaborators():
                perm = repo.get_collaborator_permission(collab)
                if perm == "admin" and collab.login not in org_admins:
                    non_compliant_repos += 1
                    logger.warning(f"✓ {repo.name}/{collab.login}: non-compliant - Non-org admin has admin permission")
                    report["results"].append(format_result(
                        entity=f"{repo.name}/{collab.login}",
                        status="non-compliant",
                        severity="high",
                        reason=f"User {collab.login} has admin permission on repo but is not an org admin",
                        remediation="Restrict admin access to organization admins or trusted users",
                        user_login=collab.login,
                        user_email=collab.email or ""
                    ))
                    flagged = True
            if not flagged:
                compliant_repos += 1
                logger.info(f"✓ {repo.name}: compliant - Only admins can change repository visibility")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason="Only admins can change repository visibility",
                    remediation="No action needed"
                ))
                
            if (i + 1) % 50 == 0:
                logger.info(f"Progress: {i + 1}/{len(repos)} repositories processed")
                
        logger.info(f"Visibility changes audit completed: {compliant_repos} compliant, {non_compliant_repos} non-compliant repositories")
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=str(e)
        ))
    return report

# 4. Manage Repository Permissions
def manage_repository_permissions() -> Dict:
    report = init_task_report("Manage Repository Permissions")
    try:
        logger.info("Starting repository permissions audit")
        # Get the set of organization admins for efficient lookup (single API call)
        org_admins = {member.login for member in org.get_members(role="admin")}
        logger.info(f"Found {len(org_admins)} organization admins")
        
        repos = list(org.get_repos())
        logger.info(f"Checking permissions for {len(repos)} repositories")
        
        excessive_permissions = 0
        compliant_repos = 0

        for i, repo in enumerate(repos):
            if i % 10 == 0 and check_audit_state(logger) == 'stopped':
                logger.info(f"Audit stopped at repository {i}/{len(repos)}")
                return report
                
            flagged = False
            for collab in repo.get_collaborators():
                perm = repo.get_collaborator_permission(collab)
                # Only flag if the user has admin or write permission and is not an org admin
                if perm in ["admin", "write"] and collab.login not in org_admins:
                    excessive_permissions += 1
                    logger.warning(f"✓ {repo.name}/{collab.login}: non-compliant - User has excessive {perm} permission")
                    report["results"].append(format_result(
                        entity=f"{repo.name}/{collab.login}",
                        status="non-compliant",
                        severity="high",
                        reason=f"User {collab.login} has excessive {perm} permission",
                        remediation="Review all admin/write access. Use teams for RBAC, grant minimum required.",
                        user_login=collab.login,
                        user_email=collab.email or ""
                    ))
                    flagged = True
            if not flagged:
                compliant_repos += 1
                logger.info(f"✓ {repo.name}: compliant - Repository permissions follow RBAC principles")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason="Repository permissions follow RBAC principles",
                    remediation="No action needed"
                ))
                
            if (i + 1) % 50 == 0:
                logger.info(f"Progress: {i + 1}/{len(repos)} repositories processed")
                
        logger.info(f"Repository permissions audit completed: {compliant_repos} compliant repos, {excessive_permissions} excessive permissions found")
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=str(e)
        ))
    return report

# 5. Restrict Repository Deletion
def restrict_repository_deletion() -> Dict:
    report = init_task_report("Restrict Repository Deletion")
    try:
        logger.info("Starting repository deletion restrictions audit")
        # Get the set of organization admins for efficient lookup
        org_admins = {member.login for member in org.get_members(role="admin")}
        logger.info(f"Found {len(org_admins)} organization admins")
        
        repos = list(org.get_repos())
        logger.info(f"Checking deletion permissions for {len(repos)} repositories")
        
        deletion_risks = 0
        secure_repos = 0

        for i, repo in enumerate(repos):
            if i % 10 == 0 and check_audit_state(logger) == 'stopped':
                logger.info(f"Audit stopped at repository {i}/{len(repos)}")
                return report
                
            flagged = False
            for collab in repo.get_collaborators():
                perm = repo.get_collaborator_permission(collab)
                # Only flag if the user has admin permission and is not an org admin
                if perm == "admin" and collab.login not in org_admins:
                    deletion_risks += 1
                    logger.warning(f"✓ {repo.name}/{collab.login}: non-compliant - User can delete repo (admin rights)")
                    report["results"].append(format_result(
                        entity=f"{repo.name}/{collab.login}",
                        status="non-compliant",
                        severity="high",
                        reason=f"User {collab.login} can delete repo (admin rights)",
                        remediation="Limit repo admin/delete rights to minimum required users only.",
                        user_login=collab.login,
                        user_email=collab.email or ""
                    ))
                    flagged = True
            if not flagged:
                secure_repos += 1
                logger.info(f"✓ {repo.name}: compliant - Repository deletion restricted to admins")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason="Repository deletion restricted to admins",
                    remediation="No action needed"
                ))
                
            if (i + 1) % 50 == 0:
                logger.info(f"Progress: {i + 1}/{len(repos)} repositories processed")
                
        logger.info(f"Repository deletion audit completed: {secure_repos} secure repos, {deletion_risks} deletion risks found")
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=str(e)
        ))
    return report

# 6. Update .gitignore
'''def update_gitignore() -> Dict:
    report = init_task_report("Update .gitignore")
    sensitive_patterns = ['*.env', 'config.yaml', '*.key', '*.pem', '*.log']
    try:
        for repo in org.get_repos():
            try:
                # Use the repository's default branch
                gitignore_file = repo.get_contents(".gitignore", ref=repo.default_branch)
                content = gitignore_file.decoded_content.decode()
                missing = [pattern for pattern in sensitive_patterns if pattern not in content]
                if missing:
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="non-compliant",
                        severity="medium",
                        reason=f"Missing patterns in .gitignore: {', '.join(missing)}",
                        remediation=f"Add to .gitignore: {', '.join(missing)}"
                    ))
                else:
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="compliant",
                        severity="info",
                        reason="All sensitive patterns present in .gitignore",
                        remediation="No action needed"
                    ))
            except GithubException as e:
                if getattr(e, "status", 0) == 404:
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="pending",
                        severity="info",
                        reason="No .gitignore file found",
                        remediation=f"Create a .gitignore with at least: {' '.join(sensitive_patterns)}"
                    ))
                else:
                    raise
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=str(e)
        ))
    return report
'''
# Restrict Issue and Discussion Permissions
def restrict_issue_discussion_permissions() -> Dict:
    report = init_task_report("Restrict Issue and Discussion Permissions")
    try:
        # Get the set of organization admins for efficient lookup
        org_admins = {member.login for member in org.get_members(role="admin")}

        for repo in org.get_repos():
            flagged = False
            # Check repository settings for issues and discussions
            repo_settings = repo.raw_data
            has_issues = repo_settings.get("has_issues", False)
            has_discussions = repo_settings.get("has_discussions", False)
            
            # Check for collaborators with excessive permissions
            for collab in repo.get_collaborators():
                perm = repo.get_collaborator_permission(collab)
                if perm == "admin" and collab.login not in org_admins:
                    report["results"].append(format_result(
                        entity=f"{repo.name}/{collab.login}",
                        status="non-compliant",
                        severity="high",
                        reason=f"User {collab.login} has admin access, allowing management of issues/discussions",
                        remediation="Remove admin access or assign to trusted organization admins",
                        user_login=collab.login,
                        user_email=collab.email or ""
                    ))
                    flagged = True
                elif perm == "write" and (has_issues or has_discussions):
                    # Optionally flag write access if organization policy restricts issue/discussion contributions
                    report["results"].append(format_result(
                        entity=f"{repo.name}/{collab.login}",
                        status="non-compliant",
                        severity="medium",
                        reason=f"User {collab.login} has write access, allowing issue creation and discussion participation",
                        remediation="Restrict write access or configure repository settings to limit issue/discussion actions",
                        user_login=collab.login,
                        user_email=collab.email or ""
                    ))
                    flagged = True
            
            if not flagged:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason="Issue and discussion permissions restricted to authorized users",
                    remediation="No action needed"
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=str(e)
        ))
    return report

# 8. Audit Webhook Configurations
def audit_webhook_configurations() -> Dict:
    report = init_task_report("Audit Webhook Configurations")
    try:
        for repo in org.get_repos():
            flagged = False
            for hook in repo.get_hooks():
                url = hook.config.get("url", "")
                if url.startswith("http://"):
                    report["results"].append(format_result(
                        entity=f"{repo.name}/webhook-{hook.id}",
                        status="non-compliant",
                        severity="high",
                        reason=f"Insecure webhook URL: {url}",
                        remediation="Change webhook to HTTPS and rotate secret now."
                    ))
                    flagged = True
                if hook.events == ["*"]:
                    report["results"].append(format_result(
                        entity=f"{repo.name}/webhook-{hook.id}",
                        status="non-compliant",
                        severity="medium",
                        reason="Excessive webhook permissions: all events enabled",
                        remediation="Narrow webhook event subscription to only what the app/bot needs."
                    ))
                    flagged = True
            if not flagged:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason="All webhooks securely configured",
                    remediation="No action needed"
                ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=str(e)
        ))
    return report

'''# 9. Add SECURITY.md File
def add_security_md() -> Dict:
    report = init_task_report("Add SECURITY.md File")
    content = (
        "# Security Policy\n\n"
        "## Reporting a Vulnerability\n\n"
        "Please report security issues by contacting security@example.com.\n"
        "We take all reports seriously and will respond as quickly as possible."
    )
    try:
        for repo in org.get_repos():
            default_branch = repo.default_branch
            try:
                repo.get_branch(default_branch)
            except GithubException:
                report["results"].append(format_result(
                    entity=repo.name,
                    status="skipped",
                    severity="info",
                    reason=f"No default branch ({default_branch}) found",
                    remediation="Ensure the default branch exists or set a valid default branch."
                ))
                continue
            try:
                repo.get_contents("SECURITY.md", ref=default_branch)
                report["results"].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason="SECURITY.md file exists",
                    remediation="No action needed"
                ))
            except GithubException as e:
                if getattr(e, "status", 0) == 404:
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="non-compliant",
                        severity="medium",
                        reason="SECURITY.md file missing",
                        remediation="Create SECURITY.md file with security reporting instructions"
                    ))
                else:
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="non-compliant",
                        severity="info",
                        reason=f"Error checking SECURITY.md: {str(e)}"
                    ))
    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=str(e)
        ))
    return report'''

# ---- Main: Run All Tasks ----
def run_configuration_visibility_audit() -> List[Dict]:
    individual_tasks = [
        ensure_correct_visibility,
        disable_forking,
        #update_gitignore,
        audit_webhook_configurations,
    ]
    
    report = []
    total_tasks = len(individual_tasks) + 1  # +1 for consolidated permissions audit
    
    logger.info(f"Starting Configuration & Visibility audit with {total_tasks} tasks")
    
    # Run individual tasks with enhanced monitoring
    for i, task in enumerate(individual_tasks, 1):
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
                "task-level",
                "error",
                "high",
                f"Task execution failed: {str(e)}",
                remediation="Check system resources and GitHub API access"
            ))
            report.append(error_report)
    
    # Run consolidated permissions audit (returns multiple reports)
    if check_audit_state(logger) != 'stopped':
        logger.info(f"[{total_tasks}/{total_tasks}] Starting consolidated repository permissions audit")
        
        try:
            task_start_time = datetime.now()
            permission_reports = audit_repository_permissions()
            task_duration = (datetime.now() - task_start_time).total_seconds()
            
            total_permission_findings = sum(len([r for r in pr.get('results', []) if r.get('status') == 'non-compliant']) for pr in permission_reports)
            total_permission_checks = sum(len(pr.get('results', [])) for pr in permission_reports)
            
            logger.info(f"[{total_tasks}/{total_tasks}] Completed permissions audit in {task_duration:.1f}s: {total_permission_findings} issues found in {total_permission_checks} checks")
            report.extend(permission_reports)
            
        except Exception as e:
            logger.error(f"[{total_tasks}/{total_tasks}] Exception in permissions audit: {str(e)}")
    
    # Generate summary
    total_findings = sum(len([r for r in task_report.get('results', []) if r.get('status') == 'non-compliant']) 
                        for task_report in report)
    total_checks = sum(len(task_report.get('results', [])) for task_report in report)
    
    logger.info(f"Configuration & Visibility audit completed: {len(report)} tasks executed")
    logger.info(f"Summary: {total_findings} issues found across {total_checks} total checks")
    
    return report

if __name__ == "__main__":
    report = run_configuration_visibility_audit()
    try:
        # Try to save to database first
        from utils.db_writer import save_audit_report_to_db
        result = save_audit_report_to_db(report, "2.configuration_visibility_audit_report", org_name=ORG_NAME)
        logger.info(result)
        logger.info("Configuration and Visibility audit completed successfully.")
    except Exception as e:
        logger.error(f"Failed to save audit report to database: {e}")
        # Fallback to file-based saving if database fails
        try:
            path = save_audit_report(report, "2.configuration_visibility_audit_report.json")
            logger.info(f"Fallback: JSON report saved to {path}")
        except Exception as file_error:
            logger.error(f"Both database and file saving failed: {file_error}")
            logger.info("Audit completed but results could not be saved")