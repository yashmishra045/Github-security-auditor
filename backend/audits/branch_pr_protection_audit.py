import os
import json
import logging
import uuid
from datetime import datetime, timezone, timedelta
from typing import List, Dict
import configparser
from concurrent.futures import ThreadPoolExecutor, as_completed
from github import Github, GithubException
from utils.logging_setup import get_logger
from utils.report_writer import save_audit_report
from audit_utils import check_audit_state

logger = get_logger("3.branch_pr_protection_audit_report.log")

# === Config and Initialization ===
config = configparser.ConfigParser()
config_path = os.path.join(os.path.dirname(__file__), 'config.ini')
config.read(config_path)

GITHUB_TOKEN = os.getenv('GITHUB_TOKEN', config.get('GitHub', 'token', fallback=None))
ORG_NAME = config.get('GitHub', 'org_name', fallback='RealisticAuditTestOrg')

if not GITHUB_TOKEN:
    logger.error("GitHub token not found. Set GITHUB_TOKEN environment variable or update config.ini.")
    exit(1)

# === GitHub Client ===
try:
    gh = Github(GITHUB_TOKEN)
    org = gh.get_organization(ORG_NAME)
except GithubException as e:
    logger.error(f"Failed to connect to GitHub org {ORG_NAME}: {e}")
    exit(1)

# == Utility Functions ==

def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

def gen_entry_id(prefix, entity):
    return f"{prefix}-{entity}-{uuid.uuid4().hex[:8]}"

SEVERITIES = {"critical", "high", "medium", "low", "info"}

def format_result(entity: str, status: str, severity: str, reason: str, remediation: str = "", user_login: str = "", user_email: str = "", error_code: str = "") -> Dict:
    return {
        "id": gen_entry_id("brproc", entity),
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

# ---- Parallel Processing Configuration ----
MAX_WORKERS = min(32, (os.cpu_count() or 1) + 4)
REPO_BATCH_SIZE = 20

def chunk_list(lst, chunk_size):
    """Split list into chunks of specified size"""
    for i in range(0, len(lst), chunk_size):
        yield lst[i:i + chunk_size]

def get_repo_protection_data(repo):
    """Consolidated function to fetch all protection data for a repository"""
    data = {
        'repo': repo,
        'default_branch': None,
        'protection': None,
        'branches': [],
        'protected_branches': [],
        'error': None
    }
    
    if not repo:
        data['error'] = "Repository object is None"
        return data
    
    try:
        # Get default branch
        try:
            data['default_branch'] = repo.get_branch(repo.default_branch)
        except GithubException:
            data['error'] = f"Default branch '{repo.default_branch}' not found"
            return data
        
        # Get all branches
        data['branches'] = list(repo.get_branches())
        data['protected_branches'] = [b for b in data['branches'] if b.protected]
        
        # Get protection for default branch
        if data['default_branch']:
            try:
                data['protection'] = data['default_branch'].get_protection()
            except GithubException as e:
                if e.status == 403 and "Upgrade to GitHub Pro" in str(e.data):
                    data['error'] = "GitHub Free plan restriction"
                elif e.status == 404:
                    data['error'] = "Branch not protected"
                else:
                    data['error'] = f"Protection check failed: {str(e)}"
                    
    except Exception as e:
        data['error'] = f"Repository access failed: {str(e)}"
    
    return data

def process_single_repo_audit(repo_data):
    """Process all audits for a single repository using consolidated data"""
    results = {
        'signed_commits': [],
        'force_pushes': [],
        'pr_reviews': [],
        'branch_creation': [],
        'status_checks': [],
        #'stale_branches': []
    }
    
    try:
        if not repo_data:
            return results
        
        repo = repo_data['repo']
        protection = repo_data['protection']
        default_branch = repo_data['default_branch']
        protected_branches = repo_data['protected_branches']
        branches = repo_data['branches']
        error = repo_data['error']
        
        branch_name = repo.default_branch
    
        # Handle repository-level errors
        if error and "not found" in error:
            for audit_type in results.keys():
                results[audit_type].append(format_result(
                    entity=repo.name,
                    status="skipped",
                    severity="info",
                    reason=error,
                    remediation="Ensure the branch exists or set a valid default branch"
                ))
            return results
        
        # 1. Signed Commits Audit
        if error == "GitHub Free plan restriction":
            results['signed_commits'].append(format_result(
                entity=f"{repo.name}/{branch_name}",
                status="skipped",
                severity="info",
                reason="GitHub Free plan restriction",
                remediation="Upgrade to GitHub Pro or higher to enable branch protection"
            ))
        elif error == "Branch not protected" or not protection:
            results['signed_commits'].append(format_result(
                entity=f"{repo.name}/{branch_name}",
                status="non-compliant",
                severity="high",
                reason=f"Branch '{branch_name}' has no protection rules",
                remediation=f"Enable branch protection for '{branch_name}' in repository settings"
            ))
        else:
            if not protection.required_signatures:
                results['signed_commits'].append(format_result(
                    entity=f"{repo.name}/{branch_name}",
                    status="non-compliant",
                    severity="high",
                    reason=f"Signed commits not required for branch '{branch_name}'",
                    remediation="Enable 'Require signed commits' in branch protection settings"
                ))
            else:
                results['signed_commits'].append(format_result(
                    entity=f"{repo.name}/{branch_name}",
                    status="compliant",
                    severity="info",
                    reason=f"Signed commits required for branch '{branch_name}'",
                    remediation="No action needed"
                ))
        
        # 2. Force Pushes Audit
        if protected_branches:
            for branch in protected_branches:
                try:
                    branch_protection = branch.get_protection()
                    allowed = branch_protection.allow_force_pushes
                    if allowed and allowed.enabled:
                        results['force_pushes'].append(format_result(
                            entity=f"{repo.name}/{branch.name}",
                            status="non-compliant",
                            severity="high",
                            reason="Force pushes allowed on branch",
                            remediation="Disable force pushes for branch protection"
                        ))
                    else:
                        results['force_pushes'].append(format_result(
                            entity=f"{repo.name}/{branch.name}",
                            status="compliant",
                            severity="info",
                            reason="Force pushes disallowed",
                            remediation="No action needed"
                        ))
                except Exception:
                    pass
        else:
            results['force_pushes'].append(format_result(
                entity=repo.name,
                status="non-compliant",
                severity="info",
                reason="No protected branches found",
                remediation="Consider protecting key branches"
            ))
        
        # 3. PR Reviews Audit
        if protected_branches:
            for branch in protected_branches:
                try:
                    branch_protection = branch.get_protection()
                    pr_reviews = branch_protection.required_pull_request_reviews
                    if pr_reviews is None:
                        results['pr_reviews'].append(format_result(
                            entity=f"{repo.name}/{branch.name}",
                            status="non-compliant",
                            severity="high",
                            reason="PR review not required",
                            remediation="Configure required PR reviews in branch protection"
                        ))
                    else:
                        min_approvals = getattr(pr_reviews, "required_approving_review_count", 0)
                        dismiss_stale = getattr(pr_reviews, "dismiss_stale_reviews", False)
                        require_code_owner = getattr(pr_reviews, "require_code_owner_reviews", False)
                        
                        if min_approvals < 2:
                            results['pr_reviews'].append(format_result(
                                entity=f"{repo.name}/{branch.name}",
                                status="non-compliant",
                                severity="high",
                                reason=f"Insufficient approving reviews required ({min_approvals}, minimum 2 required)",
                                remediation="Set required approving review count to 2 or more"
                            ))
                        else:
                            results['pr_reviews'].append(format_result(
                                entity=f"{repo.name}/{branch.name}",
                                status="compliant",
                                severity="info",
                                reason=f"Required approving reviews: {min_approvals}, Dismiss stale: {dismiss_stale}, Code owner reviews: {require_code_owner}",
                                remediation="No action needed"
                            ))
                except Exception:
                    pass
        else:
            results['pr_reviews'].append(format_result(
                entity=repo.name,
                status="non-compliant",
                severity="info",
                reason="No protected branches found",
                remediation="Consider protecting key branches"
            ))
        
        # 4. Branch Creation Restrictions Audit  
        if error == "Branch not protected" or not protection:
            results['branch_creation'].append(format_result(
                entity=f"{repo.name}/{branch_name}",
                status="non-compliant",
                severity="high",
                reason=f"Branch '{branch_name}' has no protection rules",
                remediation=f"Enable branch protection for '{branch_name}' in repository settings"
            ))
        elif protection:
            try:
                restrictions = protection.get_restrictions()
                has_user_restrictions = len(restrictions.users) > 0
                has_team_restrictions = len(restrictions.teams) > 0
                if has_user_restrictions or has_team_restrictions:
                    users = [u.login for u in restrictions.users]
                    teams = [t.slug for t in restrictions.teams]
                    users_str = ", ".join(users) if users else "None"
                    teams_str = ", ".join(teams) if teams else "None"
                    results['branch_creation'].append(format_result(
                        entity=f"{repo.name}/{branch_name}",
                        status="compliant",
                        severity="info",
                        reason=f"Push restricted to users: {users_str}, teams: {teams_str}",
                        remediation="No action needed"
                    ))
                else:
                    results['branch_creation'].append(format_result(
                        entity=f"{repo.name}/{branch_name}",
                        status="non-compliant",
                        severity="high",
                        reason=f"No push restrictions on branch '{branch_name}'",
                        remediation="Restrict push access to specific users or teams in branch protection settings"
                    ))
            except Exception:
                results['branch_creation'].append(format_result(
                    entity=f"{repo.name}/{branch_name}",
                    status="non-compliant",
                    severity="high",
                    reason=f"Branch '{branch_name}' has no protection rules",
                    remediation=f"Enable branch protection for '{branch_name}' in repository settings"
                ))
        
        # 5. Status Checks Audit
        if error == "Branch not protected" or not protection:
            results['status_checks'].append(format_result(
                entity=f"{repo.name}/{branch_name}",
                status="non-compliant",
                severity="high",
                reason=f"Branch '{branch_name}' has no protection rules",
                remediation=f"Enable branch protection for '{branch_name}' in repository settings"
            ))
        elif protection:
            try:
                # Access raw protection data
                protection_data = protection.raw_data
                required_checks = protection_data.get("required_status_checks")

                if not required_checks:
                    results['status_checks'].append(format_result(
                        entity=f"{repo.name}/{branch_name}",
                        status="non-compliant",
                        severity="medium",
                        reason=f"No status checks configured for branch '{branch_name}'",
                        remediation="Configure required status checks in branch protection settings"
                    ))
                else:
                    strict = required_checks.get("strict", False)
                    contexts = required_checks.get("contexts", [])

                    if not contexts:
                        results['status_checks'].append(format_result(
                            entity=f"{repo.name}/{branch_name}",
                            status="non-compliant",
                            severity="medium",
                            reason=f"No specific status check contexts configured for branch '{branch_name}'",
                            remediation="Add specific CI/CD contexts to required status checks"
                        ))
                    elif not strict:
                        results['status_checks'].append(format_result(
                            entity=f"{repo.name}/{branch_name}",
                            status="non-compliant",
                            severity="medium",
                            reason=f"Strict status checks not enforced for branch '{branch_name}'",
                            remediation="Enable strict status checks to require up-to-date branches"
                        ))
                    else:
                        contexts_list = ", ".join(contexts)
                        results['status_checks'].append(format_result(
                            entity=f"{repo.name}/{branch_name}",
                            status="compliant",
                            severity="info",
                            reason=f"Status checks required for branch '{branch_name}': {contexts_list}, strict enforcement: {strict}",
                            remediation="No action needed"
                        ))

            except GithubException as e:
                if e.status == 404:
                    results['status_checks'].append(format_result(
                        entity=f"{repo.name}/{branch_name}",
                        status="non-compliant",
                        severity="medium",
                        reason=f"Status checks not accessible for branch '{branch_name}' - may not be configured",
                        remediation="Configure required status checks in branch protection settings"
                    ))
                else:
                    results['status_checks'].append(format_result(
                        entity=f"{repo.name}/{branch_name}",
                        status="error",
                        severity="low",
                        reason=f"GitHub API error checking status checks for branch '{branch_name}': {str(e)}",
                        remediation="Check GitHub API access and branch protection settings"
                    ))
            except Exception as e:
                results['status_checks'].append(format_result(
                    entity=f"{repo.name}/{branch_name}",
                    status="error",
                    severity="low",
                    reason=f"Unexpected error checking status checks for branch '{branch_name}': {str(e)}",
                    remediation="Check branch protection settings manually"
                ))
        
        # 6. Stale Branches Audit
        '''cutoff = datetime.now(timezone.utc) - timedelta(days=90)
    protected_branch_names = [b.name for b in protected_branches]
    
    for branch in branches:
        if branch.name == repo.default_branch or branch.name in protected_branch_names:
            continue
        
        try:
            commit = repo.get_commit(branch.commit.sha)
            commit_date = commit.commit.author.date
            if commit_date.tzinfo is None:
                commit_date = commit_date.replace(tzinfo=timezone.utc)
            
            if commit_date < cutoff:
                results['stale_branches'].append(format_result(
                    entity=f"{repo.name}/{branch.name}",
                    status="non-compliant",
                    severity="medium",
                    reason=f"Branch last updated on {commit_date.isoformat()} (>90 days ago)",
                    remediation="Consider deleting or archiving stale branch"
                ))
            else:
                results['stale_branches'].append(format_result(
                    entity=f"{repo.name}/{branch.name}",
                    status="compliant",
                    severity="info",
                    reason=f"Branch last updated on {commit_date.isoformat()} (within 90 days)",
                    remediation="No action needed"
                ))
        except Exception as e:
            results['stale_branches'].append(format_result(
                entity=f"{repo.name}/{branch.name}",
                status="error",
                severity="low",
                reason=f"Error checking branch commit: {str(e)}",
                remediation="Manually verify branch activity"
            ))
    
        return results'''
        
        return results
        
    except Exception as e:
        repo_name = repo_data.get('repo', {}).name if repo_data and repo_data.get('repo') else 'unknown'
        logger.error(f"Error processing repository audit for {repo_name}: {e}")
        return results

# Individual functions removed - all audits now run in consolidated mode

# === Optimized Main Execution ===
def run_branch_pr_protection_audit() -> List[Dict]:
    reports = {
        'signed_commits': init_task_report("Require Signed Commits"),
        'force_pushes': init_task_report("Prevent Force Pushes"),
        'pr_reviews': init_task_report("Require Pull Request Reviews"),
        'branch_creation': init_task_report("Restrict Branch Creation"),
        'status_checks': init_task_report("Enforce Required Status Checks"),
        #'stale_branches': init_task_report("Delete Stale Branches")
    }
    
    total_tasks = len(reports)
    logger.info(f"Starting Branch & PR Protection audit with {total_tasks} consolidated tasks")
    
    try:
        repos = list(org.get_repos())
        logger.info(f"Starting consolidated Branch and PR Protection audit for {len(repos)} repositories")
        
        processed = 0
        for batch in chunk_list(repos, REPO_BATCH_SIZE):
            if check_audit_state(logger) == 'stopped':
                logger.info(f"Audit stopped at repository {processed}/{len(repos)}")
                break
                
            with ThreadPoolExecutor(max_workers=min(len(batch), MAX_WORKERS)) as executor:
                future_to_repo = {executor.submit(get_repo_protection_data, repo): repo for repo in batch}
                
                for future in as_completed(future_to_repo):
                    try:
                        repo_data = future.result()
                        audit_results = process_single_repo_audit(repo_data)
                        
                        if audit_results:
                            for audit_type, results in audit_results.items():
                                reports[audit_type]["results"].extend(results)
                            
                    except Exception as e:
                        repo = future_to_repo[future]
                        logger.error(f"Error processing {repo.name}: {e}")
                        error_result = format_result(
                            entity=repo.name,
                            status="error",
                            severity="low",
                            reason=f"Processing error: {str(e)}"
                        )
                        for report in reports.values():
                            report["results"].append(error_result)
                            
            processed += len(batch)
            logger.info(f"Progress: {processed}/{len(repos)} repositories processed")
            
        total_findings = sum(len([r for r in report.get('results', []) if r.get('status') == 'non-compliant']) 
                            for report in reports.values())
        total_checks = sum(len(report.get('results', [])) for report in reports.values())
        
        logger.info(f"Branch & PR Protection audit completed: {total_tasks} tasks executed")
        logger.info(f"Summary: {total_findings} issues found across {total_checks} total checks")
        
        for audit_type, report in reports.items():
            result_count = len(report["results"])
            findings = len([r for r in report.get('results', []) if r.get('status') == 'non-compliant'])
            logger.info(f"{audit_type}: {findings} issues found in {result_count} checks")
            
    except GithubException as e:
        logger.error(f"GitHub API error: {e}")
        error_result = format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"GitHub API error: {str(e)}",
            remediation="Check GitHub API access and organization permissions"
        )
        for report in reports.values():
            report["status"] = "error"
            report["results"].append(error_result)
    
    logger.info("Branch and PR Protection audit completed")
    return list(reports.values())

if __name__ == "__main__":
    report = run_branch_pr_protection_audit()
    try:
        from utils.db_writer import save_audit_report_to_db
        result = save_audit_report_to_db(report, "3.branch_pr_protection_audit_report", org_name=ORG_NAME)
        logger.info(result)
        logger.info("Branch and PR protection audit completed successfully.")
    except Exception as e:
        logger.error(f"Failed to save audit report to database: {e}")
        try:
            path = save_audit_report(report, "3.branch_pr_protection_audit_report.json")
            logger.info(f"Fallback: JSON report saved to {path}")
        except Exception as file_error:
            logger.error(f"Both database and file saving failed: {file_error}")
            logger.info("Audit completed but results could not be saved")