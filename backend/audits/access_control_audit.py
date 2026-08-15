import os
import logging
import json
from github import Github, GithubException
from datetime import datetime, timedelta, timezone
import requests
from typing import Dict, List, Optional
import configparser
import uuid
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.logging_setup import get_logger
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
from requests.exceptions import RequestException

logger = get_logger("1.access_control_audit_report.log")

# === Config & Secrets ===
config = configparser.ConfigParser()
config_path = os.path.join(os.path.dirname(__file__), 'config.ini')
config.read(config_path)

GITHUB_TOKEN = os.getenv('GITHUB_TOKEN', config.get('GitHub', 'token', fallback=None))
JUMPCLOUD_API_KEY = os.getenv('JUMPCLOUD_API_KEY', config.get('Jumpcloud', 'api_key', fallback=None))
SPLUNK_API_TOKEN = os.getenv('SPLUNK_API_TOKEN', config.get('Splunk', 'api_token', fallback=None))
ORG_NAME = config.get('GitHub', 'org_name', fallback='RealisticAuditTestOrg')
SIEM_ENDPOINT = config.get('SIEM', 'endpoint', fallback='http://localhost:8000')

if not GITHUB_TOKEN:
    logger.error("GitHub token not found. Set GITHUB_TOKEN environment variable or update config.ini.")
    exit(1)

# Initialize GitHub client
try:
    gh = Github(GITHUB_TOKEN)
    org = gh.get_organization(ORG_NAME)
except GithubException as e:
    logger.error(f"Failed to initialize GitHub client: {e}")
    exit(1)

# Add these constants at the top
MAX_WORKERS = 10  # Increased from 5 for larger orgs
BATCH_SIZE = 100  # Increased from 50 for more efficient pagination
RATE_LIMIT_BUFFER = 1000  # Higher buffer for large orgs

# Cache configuration (memory only)
CACHE_TTL = 3600  # 1 hour cache TTL

# == Helper Functions ==

def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

def gen_entry_id(prefix, entity):
    return f"{prefix}-{entity}-{uuid.uuid4().hex[:8]}"

SEVERITIES = {"critical", "high", "medium", "low", "info"}

def format_result(entity: str, status: str, severity: str, reason: str, remediation: str = "", user_login: str = "", user_email: str = "", error_code: str = "") -> Dict:
    return {
        "id": gen_entry_id("access", entity),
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

from audit_utils import check_audit_state

# Add this helper function for rate limit checking
def check_rate_limit(headers):
    """Check GitHub API rate limit and wait if needed"""
    try:
        rate_limit_check = requests.get('https://api.github.com/rate_limit', headers=headers)
        rate_limit_data = rate_limit_check.json()
        remaining = rate_limit_data['resources']['core']['remaining']
        reset_time = datetime.fromtimestamp(rate_limit_data['resources']['core']['reset'])
        
        if remaining < 10:  # Buffer of 10 requests
            wait_time = (reset_time - datetime.now()).total_seconds()
            logger.warning(f"Rate limit nearly exhausted. Waiting {wait_time:.0f} seconds until reset")
            time.sleep(min(wait_time + 5, 3600))  # Wait until reset (max 1 hour)
        return remaining
    except Exception as e:
        logger.warning(f"Rate limit check failed: {e}")
        return None

# Cache functions removed - using memory cache only

# == Task Functions ==

# 1. Enforce 2FA
def enforce_2fa() -> Dict:
    report = init_task_report("Enforce 2FA")
    try:
        headers = {"Authorization": f"Bearer {GITHUB_TOKEN}", "Accept": "application/vnd.github+json"}
        users_without_2fa = set()
        page = 1
        while True:
            url = f"https://api.github.com/orgs/{ORG_NAME}/members?filter=2fa_disabled&per_page=100&page={page}"
            response = requests.get(url, headers=headers)
            response.raise_for_status()
            data = response.json()
            if not data:
                break
            users_without_2fa.update(user["login"] for user in data)
            page += 1

        members = org.get_members()
        if not members:
            report["results"].append(format_result(
                "org-level", "compliant", "info", "No members found in organization"
            ))
            report["status"] = "completed"
            return report

        for i, member in enumerate(members):
            # Pause/stop check every 10 members
            if i % 10 == 0 and check_audit_state(logger) == 'stopped':
                return report

            email = getattr(member, "email", "") or ""
            if member.login in users_without_2fa:
                report["results"].append(format_result(
                    member.login, "non-compliant", "high", "2FA not enabled",
                    remediation="Contact user to enable 2FA.",
                    user_login=member.login, user_email=email
                ))
            else:
                report["results"].append(format_result(
                    member.login, "compliant", "info", "2FA enabled",
                    remediation="No action needed",
                    user_login=member.login, user_email=email
                ))

        report["status"] = "completed"

    except requests.RequestException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            "org-level", "error", "low", str(e), error_code="2FA_FETCH_FAIL"
        ))
        logger.error(f"Failed to fetch 2FA status: {e}")

    return report


# 2. Enforce Password Complexity
'''def enforce_password_complexity() -> Dict:
    report = init_task_report("Enforce Password Complexity")
    if JUMPCLOUD_API_KEY:
        try:
            headers = {"x-api-key": JUMPCLOUD_API_KEY}
            response = requests.get("http://localhost:8000/policies", headers=headers)
            response.raise_for_status()
            policies = response.json()
            compliant = any(
                p.get("passwordComplexity", {}).get("minimumLength", 0) >= 8
                for p in policies
            )
            if compliant:
                report["results"].append(format_result(
                    "org-level", "compliant", "info",
                    "Password complexity requirements met via Jumpcloud.", 
                    remediation="No action needed"
                ))
            else:
                report["results"].append(format_result(
                    "org-level", "non-compliant", "info",
                    "Password complexity requirements NOT met.",
                    remediation="Update password policy in SSO provider (Jumpcloud/Okta) to minimum 8+ chars, symbols, history."
                ))
        except requests.RequestException as e:
            report["status"] = "error"
            report["results"].append(format_result("org-level", "error", "info", str(e), error_code="PASSWORD_COMPLEXITY_API"))
            logger.error(f"Error checking password complexity: {e}")
    else:
        report["results"].append(format_result(
            "org-level", "pending", "low",
            "Jumpcloud API key not provided. Configure SSO provider.",
            remediation="Set up SSO/SCIM with enforced password complexity."
        ))
    return report

# 3. Enforce SSO & SCIM
def enforce_sso_scim() -> Dict:
    report = init_task_report("Enforce SSO & SCIM")
    if JUMPCLOUD_API_KEY:
        try:
            headers = {"x-api-key": JUMPCLOUD_API_KEY}
            response = requests.get(f"{SIEM_ENDPOINT}/sso", headers=headers)
            response.raise_for_status()
            sso_data = response.json()
            if sso_data.get("ssoEnabled"):
                report["results"].append(format_result(
                    "org-level", "compliant", "info",
                    f"SAML SSO enabled ({sso_data.get('samlProvider')}). SCIM provisioning enabled: {sso_data.get('scimProvisioning')}"
                ))
            else:
                report["results"].append(format_result(
                    "org-level", "non-compliant", "info",
                    "SAML SSO not enabled.",
                    remediation="Enable SAML SSO and SCIM provisioning in SSO provider and GitHub Org settings."
                ))
        except requests.RequestException as e:
            report["status"] = "error"
            report["results"].append(format_result("org-level", "error", "info", str(e), error_code="SSO_SCIM_FAIL"))
            logger.error(f"Error checking SSO/SCIM: {e}")
    else:
        report["results"].append(format_result(
            "org-level", "pending", "low",
            "Jumpcloud API key not provided. Cannot verify SSO/SCIM.",
            remediation="Integrate SSO/SCIM for centralized identity."
        ))
    return report

# 4. Limit Access to Allowed IP Addresses (IP Allowlist)
def limit_ip_access() -> Dict:
    report = init_task_report("Limit Access to Allowed IP Addresses")
    # API does not provide this directly; manual review needed
    report["results"].append(format_result(
        "org-level", "pending", "low",
        "Check organization IP allowlisting settings in Enterprise console.",
        remediation="Enforce IP allowlisting under Organization Security Settings > IP allowlist."
    ))
    return report

# 5. Enforce Conditional Access Policies
def enforce_conditional_access() -> Dict:
    report = init_task_report("Enforce Conditional Access Policies")
    if JUMPCLOUD_API_KEY:
        try:
            headers = {"x-api-key": JUMPCLOUD_API_KEY}
            response = requests.get("http://localhost:8000/conditional-access", headers=headers)
            response.raise_for_status()
            policies = response.json()
            if policies:
                report["results"].append(format_result(
                    "org-level", "compliant", "info",
                    "Conditional access policies configured via SSO provider.",
                    remediation="No action needed"
                ))
            else:
                report["results"].append(format_result(
                    "org-level", "non-compliant", "info",
                    "No conditional access policies found.",
                    remediation="Define and enforce per-app/device/location policies in SSO."
                ))
        except requests.RequestException as e:
            report["status"] = "error"
            report["results"].append(format_result("org-level", "error", "info", str(e), error_code="COND_ACCESS_API"))
            logger.error(f"Error checking conditional access: {e}")
    else:
        report["results"].append(format_result(
            "org-level", "pending", "low",
            "Jumpcloud API key not provided.",
            remediation="Configure and audit conditional access in SSO provider."
        ))
    return report'''

# 6. Manage External Contributor Permissions
def manage_external_contributors() -> Dict:
    report = init_task_report("Manage External Contributor Permissions")
    try:
        logger.info("Fetching outside collaborators...")
        outside_collaborators = list(org.get_outside_collaborators())
        logger.info(f"Found {len(outside_collaborators)} outside collaborators")
        
        if not outside_collaborators:
            logger.info("No external contributors found")
            report["results"].append(format_result(
                "org-level", "compliant", "info", "No external contributors found."
            ))
            report["status"] = "completed"
            return report

        external_logins = {c.login for c in outside_collaborators}
        logger.info(f"External contributor logins: {list(external_logins)}")
        external_permissions = {c.login: [] for c in outside_collaborators}
        perm_severity = {"read": "low", "triage": "medium", "write": "medium", "maintain": "high", "admin": "high"}

        repos = list(org.get_repos())
        logger.info(f"Checking permissions across {len(repos)} repositories...")
        
        for i, repo in enumerate(repos):
            if i % 10 == 0:
                logger.info(f"Progress: Checked {i}/{len(repos)} repositories")
                if check_audit_state(logger) == 'stopped':
                    return report

            logger.info(f"Checking repository: {repo.name}")
            try:
                collaborators = list(repo.get_collaborators())
                logger.info(f"Repository {repo.name} has {len(collaborators)} collaborators")
                
                for collab in collaborators:
                    if collab.login in external_logins:
                        logger.info(f"Found external contributor {collab.login} in repository {repo.name}")
                        try:
                            perm = repo.get_collaborator_permission(collab)
                            logger.info(f"External contributor {collab.login} has '{perm}' permission on {repo.name}")
                            if perm != "none":
                                external_permissions[collab.login].append((repo.name, perm))
                                logger.info(f"Added permission {repo.name}:{perm} for {collab.login}")
                        except GithubException as e:
                            logger.warning(f"Could not get permission for {collab.login} on {repo.name}: {e}")
            except GithubException as e:
                logger.warning(f"Could not get collaborators for {repo.name}: {e}")
                continue
        
        logger.info(f"Completed checking all {len(repos)} repositories")

        # Generate results
        logger.info(f"Generating results for {len(outside_collaborators)} external contributors")
        for collab in outside_collaborators:
            email = getattr(collab, "email", "") or ""
            permissions = external_permissions[collab.login]
            logger.info(f"Processing external contributor: {collab.login} with {len(permissions)} permissions")
            
            if permissions:
                highest_perm = max((perm_severity.get(p[1], "info") for p in permissions),
                                   key=lambda x: ["low","medium","high","critical"].index(x))
                logger.warning(f"✓ {collab.login}: non-compliant - External contributor has {len(permissions)} permissions: {', '.join([f'{r}:{p}' for r,p in permissions[:3]])}")
                report["results"].append(format_result(
                    collab.login, "non-compliant", highest_perm,
                    # Fix the format string here
                    f"External contributor permissions: {', '.join([f'{r}:{p}' for r,p in permissions[:3]])}{'...' if len(permissions)>3 else ''}",
                    remediation="Review and minimize external contributors' access.",
                    user_login=collab.login, user_email=email
                ))
            else:
                logger.info(f"✓ {collab.login}: compliant - No permissions assigned to external contributor")
                report["results"].append(format_result(
                    collab.login, "compliant", "info",
                    "No permissions assigned to external contributor.",
                    user_login=collab.login, user_email=email
                ))

        report["status"] = "completed"

    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            "org-level", "error", "info", str(e), error_code="EXTERNAL_COLL"
        ))

    return report


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=4, max=10),
    retry=retry_if_exception_type(GithubException)
)
def check_repo_permissions(repo_data):
    """Optimized repository permissions check with caching"""
    repo, excluded_accounts = repo_data
    results = []
    elevated_count = 0
    elevated_perms = {"admin": "high", "write": "medium", "maintain": "medium"}
    
    # Cache for team data to avoid repeated API calls
    team_cache = {}

    try:
        logger.info(f"Checking repository {repo.name} for elevated permissions")

        # Optimized: Get all collaborators once and filter by permission
        try:
            all_collaborators = list(repo.get_collaborators())
            logger.info(f"Found {len(all_collaborators)} total collaborators in {repo.name}")
            
            for collab in all_collaborators:
                if check_audit_state(logger) == 'stopped':
                    return results, elevated_count, False
                    
                if collab.login in excluded_accounts:
                    continue
                    
                try:
                    permission = repo.get_collaborator_permission(collab)
                    if permission in elevated_perms:
                        email = getattr(collab, "email", "") or ""
                        elevated_count += 1
                        results.append(format_result(
                            f"{repo.name}/{collab.login}", "non-compliant", elevated_perms[permission],
                            f"User has direct {permission} permission",
                            remediation=f"Review if direct {permission} permission is needed",
                            user_login=collab.login, user_email=email
                        ))
                except GithubException as e:
                    logger.warning(f"Could not get permission for {collab.login}: {e}")
                    
        except GithubException as e:
            logger.warning(f"Could not fetch collaborators for {repo.name}: {e}")

        # Optimized: Check team permissions with caching
        try:
            teams = list(repo.get_teams())
            logger.info(f"Found {len(teams)} teams with access to {repo.name}")

            for team in teams:
                try:
                    team_permission = team.permission
                    if team_permission in elevated_perms:
                        # Cache team members to avoid repeated API calls
                        if team.id not in team_cache:
                            team_cache[team.id] = list(team.get_members())
                        team_members = team_cache[team.id]
                        
                        # Add team-level result
                        results.append(format_result(
                            f"{repo.name}/team:{team.name}", 
                            "non-compliant", 
                            elevated_perms[team_permission],
                            f"Team '{team.name}' has {team_permission} permission with {len(team_members)} members",
                            remediation=f"Review if team needs {team_permission} access",
                            user_login=f"team:{team.name}"
                        ))

                        # Add individual team member results (only count, don't duplicate)
                        elevated_count += len([m for m in team_members if m.login not in excluded_accounts])

                except GithubException as e:
                    logger.warning(f"Could not fetch team {team.name} data: {e}")

        except GithubException as e:
            logger.warning(f"Could not fetch teams for {repo.name}: {e}")

        logger.info(f"Repository {repo.name} check complete: {elevated_count} elevated permissions found (direct + team-based)")
        return results, elevated_count, True

    except GithubException as e:
        logger.warning(f"Error checking permissions for {repo.name}: {e}")
        return results, 0, False


def review_access() -> Dict:
    report = init_task_report("Access Review")
    try:
        logger.info("Starting access review - fetching repositories...")
        repos = list(org.get_repos())
        logger.info(f"Found {len(repos)} repositories to review")

        if not repos:
            logger.info("No repositories found - access review complete")
            report["results"].append(format_result(
                "org-level", "compliant", "info", "No repositories found."
            ))
            report["status"] = "completed"
            return report

        total_elevated = 0
        total_repos_checked = 0
        excluded_accounts = {"gitsecure11", "github-actions[bot]", "dependabot[bot]"}
        logger.info(f"Excluded accounts from review: {list(excluded_accounts)}")
        logger.info("Starting parallel repository permission checks...")

        repo_data = [(repo, excluded_accounts) for repo in repos]

        # Keep track of cumulative elevated permissions per type
        cumulative_perms = {"admin": 0, "push": 0, "maintain": 0}

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            future_to_repo = {executor.submit(check_repo_permissions, data): data[0] for data in repo_data}

            completed = 0
            for future in as_completed(future_to_repo):
                if completed % 20 == 0 and check_audit_state(logger) == 'stopped':
                    return report

                repo = future_to_repo[future]
                logger.info(f"Processing repository: {repo.name}")
                try:
                    results, elevated_count, success = future.result(timeout=120)
                    if success:
                        total_repos_checked += 1
                        total_elevated += elevated_count
                        report["results"].extend(results)

                        # Update cumulative_perms
                        for res in results:
                            perm_level = res.get("severity")
                            if perm_level in cumulative_perms:
                                cumulative_perms[perm_level] += 1

                        logger.info(f"Repository {repo.name}: Found {elevated_count} elevated permissions")

                    completed += 1

                    # Log total repos processed
                    logger.info(f"Total repositories processed so far: {completed}/{len(repos)}")

                    # Optional: periodic progress every 10 repos
                    if completed % 10 == 0:
                        logger.info(f"Progress checkpoint: [{completed}/{len(repos)}] repositories processed, {total_elevated} elevated permissions found")

                except Exception as e:
                    logger.warning(f"Error processing repo {repo.name}: {e}")
                    completed += 1
                    logger.info(f"Total repositories processed so far: {completed}/{len(repos)}")
                    continue

        # Final summary
        logger.info(f"Access review completed: {total_repos_checked}/{len(repos)} repositories processed")
        logger.info(f"Total elevated permissions found: {total_elevated}")
        logger.info(f"Cumulative elevated permissions breakdown: {cumulative_perms}")

        report["results"].append(format_result(
            "org-level", "info", "info",
            f"Access review completed: {total_elevated} elevated permissions across {total_repos_checked} repositories.",
            remediation="Review elevated permissions listed above."
        ))
        report["status"] = "completed"

    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            "org-level", "error", "info", str(e), error_code="ACCESS_REVIEW_ERR"
        ))
        logger.error(f"Error reviewing access: {e}")

    return report

@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=4, max=10),
    retry=retry_if_exception_type(RequestException)
)
def fetch_audit_logs_batch(org_name, token, cutoff_time, batch_size=50, max_pages=None):
    """Fetch audit logs with exponential backoff retry"""
    url = f"https://api.github.com/orgs/{org_name}/audit-log"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json"
    }
    
    cutoff_date = cutoff_time.strftime('%Y-%m-%dT%H:%M:%SZ')
    logger.info(f"Fetching audit logs since {cutoff_date}")
    
    params = {
        'created': f'>={cutoff_date}',
        'per_page': batch_size
    }
    
    all_logs = []
    page = 1
    
    while True:
        try:
            if check_audit_state(logger) == 'stopped':
                break
            remaining = check_rate_limit(headers)
            logger.info(f"Fetching page {page} of audit logs (Rate limit remaining: {remaining})")
            
            params['page'] = page
            resp = requests.get(url, headers=headers, params=params)
            resp.raise_for_status()
            
            batch = resp.json()
            if not batch:
                logger.info("No more audit log entries found")
                break
                
            # Show date range of this batch
            if batch:
                first_date = batch[0].get("created_at", "")
                last_date = batch[-1].get("created_at", "")
                
                # Convert timestamps to readable dates (first=newest, last=oldest in GitHub response)
                try:
                    if isinstance(first_date, str):
                        first_dt = datetime.fromisoformat(first_date.replace("Z", "+00:00")).strftime('%Y-%m-%d %H:%M')
                    else:
                        first_dt = datetime.fromtimestamp(first_date / 1000, tz=timezone.utc).strftime('%Y-%m-%d %H:%M')
                    
                    if isinstance(last_date, str):
                        last_dt = datetime.fromisoformat(last_date.replace("Z", "+00:00")).strftime('%Y-%m-%d %H:%M')
                    else:
                        last_dt = datetime.fromtimestamp(last_date / 1000, tz=timezone.utc).strftime('%Y-%m-%d %H:%M')
                    
                    logger.info(f"Retrieved {len(batch)} entries from page {page} (dates: {first_dt} to {last_dt})")
                except:
                    logger.info(f"Retrieved {len(batch)} entries from page {page}")
            else:
                logger.info(f"Retrieved {len(batch)} entries from page {page}")
            
            all_logs.extend(batch)
            
            if 'next' not in resp.links:
                logger.info("Reached last page of audit logs")
                break
                
            page += 1
            
            # Early termination if max_pages reached
            if max_pages and page > max_pages:
                logger.info(f"Reached max pages limit ({max_pages}), stopping fetch")
                break
                
            time.sleep(1)  # Small delay between requests
            
        except RequestException as e:
            logger.error(f"Error fetching page {page}: {e}")
            raise  # Will trigger retry with exponential backoff
    
    logger.info(f"Total audit log entries retrieved: {len(all_logs)}")
    return all_logs

'''def check_member_activity(members, cutoff_days=30, severity_if_inactive="medium") -> List[Dict]:
    """
    Check member activity using cached audit logs.
    Args:
        members: List of organization members to check
        cutoff_days: Number of days to check for activity (30 for revoke, 90 for dormant)
        severity_if_inactive: Severity level for inactive users ("medium" for revoke, "high" for dormant)
    Returns:
        List of formatted results for each member
    """
    report_results = []
    cutoff_time = datetime.now(timezone.utc) - timedelta(days=cutoff_days)
    members_list = list(members)

    logger.info(f"Starting batch activity check for {len(members_list)} members")
    logger.info(f"Cutoff time set to: {cutoff_time}")
    
    try:
        # Use whatever cached logs are available (partial or full)
        logger.info("Getting available cached audit logs...")
        if hasattr(get_filtered_audit_logs, '_cached_audit_logs') and get_filtered_audit_logs._cached_audit_logs:
            all_logs = get_filtered_audit_logs._cached_audit_logs
            logger.info(f"Using {len(all_logs)} cached audit log entries (may be partial)")
        else:
            logger.info("No cached logs available, fetching fresh logs...")
            all_logs = get_filtered_audit_logs(cutoff_days)
            logger.info(f"Retrieved {len(all_logs)} total audit log entries")
        
        # Create a dictionary of user activities
        logger.info("Processing audit log entries...")
        user_activities = {}
        processed_count = 0
        
        for log in all_logs:
            processed_count += 1
            if processed_count % 1000 == 0:
                logger.info(f"Processed {processed_count}/{len(all_logs)} audit log entries")
                
            actor = log.get('actor')
            if actor:
                if actor not in user_activities:
                    user_activities[actor] = {
                        'count': 0,
                        'last_activity': None
                    }
                
                created_at = log["created_at"]
                if isinstance(created_at, str):
                    event_time = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                else:
                    # Handle integer timestamp (milliseconds)
                    event_time = datetime.fromtimestamp(created_at / 1000, tz=timezone.utc)
                user_activities[actor]['count'] += 1
                
                if not user_activities[actor]['last_activity'] or event_time > user_activities[actor]['last_activity']:
                    user_activities[actor]['last_activity'] = event_time

        logger.info(f"Found activity for {len(user_activities)} unique users")

        # Process each member using the cached activities
        logger.info("Processing member activities...")
        for index, member in enumerate(members_list, 1):
            if index % 20 == 0:
                logger.info(f"Processing member {index}/{len(members_list)}")
                if check_audit_state(logger) == 'stopped':
                    break
                
            activity = user_activities.get(member.login, {'count': 0, 'last_activity': None})
            email = getattr(member, "email", "") or ""
            
            if activity['count'] > 0 and activity['last_activity'] > cutoff_time:
                logger.info(f"✓ {member.login}: compliant - User is active with {activity['count']} actions")
                report_results.append(format_result(
                    member.login, 
                    "compliant", 
                    "info",
                    f"User is active with {activity['count']} actions in last {cutoff_days} days",
                    remediation="No action needed - user is active",
                    user_login=member.login, 
                    user_email=email
                ))
            else:
                if activity['last_activity']:
                    days_inactive = (datetime.now(timezone.utc) - activity['last_activity']).days
                    reason = f"User inactive for {days_inactive} days"
                else:
                    reason = f"No activity found in last {cutoff_days} days (may be inactive longer)"
                
                remediation = (
                    "Contact user/manager and revoke access if no longer needed" if cutoff_days <= 30
                    else "Review account status and remove if no longer required"
                )
                
                logger.warning(f"✓ {member.login}: non-compliant - {reason}")
                report_results.append(format_result(
                    member.login, 
                    "non-compliant", 
                    severity_if_inactive,
                    reason,
                    remediation=remediation,
                    user_login=member.login, 
                    user_email=email
                ))

        logger.info("Completed processing all members")

    except Exception as e:
        logger.error(f"Error in batch activity check: {e}")
        for member in members_list:
            report_results.append(format_result(
                member.login, 
                "error", 
                "info",
                f"Could not verify activity: {str(e)}",
                remediation="Retry activity check when GitHub API is available",
                user_login=member.login
            ))

    logger.info(f"Activity check completed. Generated {len(report_results)} results.")
    return report_results

def revoke_permissions() -> Dict:
    report = init_task_report("Revoke Permissions Timely")
    logger.info("Starting revoke permissions check - reviewing member activity for last 15 days")
    members = org.get_members()
    logger.info("Fetching organization members for permission review")
    report["results"] = check_member_activity(members, cutoff_days=15, severity_if_inactive="medium")
    logger.info("Revoke permissions check completed")
    report["status"] = "completed"
    return report


def monitor_dormant_accounts() -> Dict:
    report = init_task_report("Monitor Dormant Accounts")
    logger.info("Starting dormant accounts monitoring - reviewing member activity for last 30 days")
    members = org.get_members()
    logger.info("Fetching organization members for dormant account detection")
    report["results"] = check_member_activity(members, cutoff_days=30, severity_if_inactive="high")
    logger.info("Dormant accounts monitoring completed")
    report["status"] = "completed"
    return report
'''


def rotate_ssh_pats() -> Dict:
    report = init_task_report("Rotate SSH Keys and PATs")
    try:
        logger.info("Starting SSH keys and PATs rotation check")
        members = list(org.get_members())
        logger.info(f"Found {len(members)} members to check for SSH keys and PATs")
        
        if not members:
            logger.info("No members found - SSH/PAT check complete")
            report["results"].append(format_result(
                "org-level", "compliant", "info", "No members found."
            ))
            report["status"] = "completed"
            return report

        for i, member in enumerate(members):
            if i % 10 == 0 and check_audit_state(logger) == 'stopped':
                break
            logger.info(f"Checking SSH keys for member {i+1}/{len(members)}: {member.login}")
            try:
                keys = member.get_keys()
                logger.info(f"Member {member.login} has {keys.totalCount} SSH keys")
                
                if keys.totalCount == 0:
                    logger.info(f"✓ {member.login}/ssh-keys: compliant - No SSH keys found")
                    report["results"].append(format_result(
                        f"{member.login}/ssh-keys", "compliant", "info",
                        "No SSH keys found.",
                        remediation="No action needed",
                        user_login=member.login
                    ))
                else:
                    for key in keys:
                        key_age_days = (datetime.now(timezone.utc) - key.created_at).days
                        severity = "high" if key_age_days > 90 else "medium"
                        logger.warning(f"✓ {member.login}/ssh-key-{key.id}: non-compliant - SSH key is {key_age_days} days old")
                        report["results"].append(format_result(
                            f"{member.login}/ssh-key-{key.id}", "non-compliant", severity,
                            f"SSH key present (created {key_age_days} days ago). Recommend rotation every 90 days.",
                            remediation="Advise user to rotate SSH keys every 90 days.",
                            user_login=member.login
                        ))
                    # PAT review placeholder
                    logger.info(f"✓ {member.login}/pat: pending - PAT rotation requires manual review")
                    report["results"].append(format_result(
                        f"{member.login}/pat", "pending", "info",
                        "PAT rotation requires manual review.",
                        remediation="Check PAT creation/expiration via GitHub UI or audit logs.",
                        user_login=member.login
                    ))

            except GithubException as key_error:
                logger.warning(f"✓ {member.login}: error - Could not access SSH keys: {str(key_error)}")
                report["results"].append(format_result(
                    member.login, "error", "info",
                    f"Could not access SSH keys: {str(key_error)}",
                    user_login=member.login,
                    error_code="SSH_KEY_FETCH"
                ))

        logger.info("SSH keys and PATs rotation check completed")
        report["status"] = "completed"

    except GithubException as e:
        report["status"] = "error"
        report["results"].append(format_result(
            "org-level", "error", "info", str(e), error_code="SSH_PAT_ERROR"
        ))
        logger.error(f"Error fetching members: {e}")

    return report


def restrict_api_token_scopes() -> Dict:
    report = init_task_report("Restrict API Token Scopes")
    try:
        logger.info("Starting API token scope restriction check")
        logger.info("GitHub API limitation: Token scopes cannot be retrieved via API")
        logger.info("Checking organization settings for token restrictions...")
        
        # GitHub API does not allow fetching all token scopes
        logger.info("GitHub does not expose individual token scopes via API")
        logger.info("Manual review is required for comprehensive token scope audit")
        logger.warning("✓ org-level: pending - GitHub API limitation requires manual token scope review")
        
        report["results"].append(format_result(
            "org-level", "pending", "high",
            "GitHub does not expose token scopes via API. Manual review required.",
            remediation=(
                "Review personal access tokens (PATs) and OAuth apps manually:\n"
                "- Org Settings → Developer Settings → Authorized OAuth Apps\n"
                "- Require least privilege for all tokens\n"
                "- Rotate or revoke unused tokens\n"
                "- Enforce fine-grained PATs if possible"
            )
        ))
        logger.info("API token scope restriction check completed")
        report["status"] = "completed"

    except Exception as e:
        report["status"] = "error"
        logger.error(f"✓ org-level: error - Failed to check API token scopes: {str(e)}")
        report["results"].append(format_result(
            "org-level", "error", "low", str(e), error_code="TOKEN_SCOPE_ERR"
        ))
        logger.error(f"Error reviewing API token scopes: {e}")

    return report

'''def get_filtered_audit_logs(days: int = 30) -> List[Dict]:
    """
    Get audit logs filtered to specified number of days.
    Uses cached logs if available, otherwise fetches from GitHub.
    """
    global _cached_audit_logs, _cached_audit_timestamp
    
    # Initialize cache if not exists
    if not hasattr(get_filtered_audit_logs, '_cached_audit_logs'):
        get_filtered_audit_logs._cached_audit_logs = None
        get_filtered_audit_logs._cached_audit_timestamp = None
    
    current_time = datetime.now(timezone.utc)
    cache_age = (current_time - get_filtered_audit_logs._cached_audit_timestamp).total_seconds() if get_filtered_audit_logs._cached_audit_timestamp else None
    
    # Fetch new logs if cache is empty or older than 1 hour
    if (get_filtered_audit_logs._cached_audit_logs is None or 
        get_filtered_audit_logs._cached_audit_timestamp is None or 
        cache_age > 3600):  # 1 hour cache
        
        if check_audit_state(logger) == 'stopped':
            return []
        logger.info("Cache miss or expired, fetching fresh audit logs...")
        cutoff_time = current_time - timedelta(days=30)  # Always fetch 30 days
        logger.info(f"Fetching audit logs from {cutoff_time.strftime('%Y-%m-%d')} to {current_time.strftime('%Y-%m-%d')} (30 days)")
        # Fetch all logs for 30 days (no page limit)
        get_filtered_audit_logs._cached_audit_logs = fetch_audit_logs_batch(ORG_NAME, GITHUB_TOKEN, cutoff_time)
        get_filtered_audit_logs._cached_audit_timestamp = current_time
        logger.info(f"Cached {len(get_filtered_audit_logs._cached_audit_logs)} audit log entries")
    else:
        logger.info(f"Using cached audit logs (cache age: {cache_age:.0f} seconds)")
    
    # Filter logs based on requested days from the 30-day cache
    if days >= 30:
        filtered_logs = get_filtered_audit_logs._cached_audit_logs
    else:
        cutoff_time = current_time - timedelta(days=days)
        filtered_logs = [
            log for log in get_filtered_audit_logs._cached_audit_logs 
            if datetime.fromisoformat(log["created_at"].replace("Z", "+00:00")) > cutoff_time
        ]
    
    # Show date range of actual logs
    if filtered_logs:
        dates = []
        for log in filtered_logs[:10]:  # Sample first 10 logs
            created_at = log["created_at"]
            if isinstance(created_at, str):
                dates.append(datetime.fromisoformat(created_at.replace("Z", "+00:00")))
            else:
                dates.append(datetime.fromtimestamp(created_at / 1000, tz=timezone.utc))
        if dates:
            oldest = min(dates).strftime('%Y-%m-%d')
            newest = max(dates).strftime('%Y-%m-%d')
            logger.info(f"Returning {len(filtered_logs)} logs covering {oldest} to {newest} (requested: last {days} days)")
    
    return filtered_logs


def export_audit_logs(days: int = 30, filename: str = None) -> Dict:
    """Export audit logs using cached data"""
    report = init_task_report("Export Audit Logs")
    try:
        logger.info(f"Starting audit logs export for last {days} days")
        
        # Use cached logs instead of fetching again
        logger.info("Using cached audit logs...")
        audit_logs = get_filtered_audit_logs(days)
        
        filename = filename or f"audit_logs_{days}days.json"
        logger.info(f"Exporting {len(audit_logs)} audit log entries to {filename}")

        with open(filename, 'w') as f:
            json.dump(audit_logs, f, indent=2)
        
        logger.info(f"✓ org-level: compliant - Successfully exported {len(audit_logs)} audit logs to {filename}")
        report["results"].append(format_result(
            "org-level", "compliant", "info",
            f"Audit logs from last {days} days ({len(audit_logs)} entries) saved to {filename}.",
            remediation="Deliver logs to SIEM for 24/7 monitoring."
        ))
        logger.info("Audit logs export completed successfully")
        report["status"] = "completed"

    except Exception as e:
        report["status"] = "error"
        logger.error(f"✓ org-level: error - Failed to export audit logs: {str(e)}")
        report["results"].append(format_result(
            "org-level", "error", "info", str(e), error_code="EXPORT_AUDIT_LOG"
        ))

    return report

def review_audit_logs(days: int = 30) -> Dict:
    """Review audit logs using cached data"""
    report = init_task_report("Audit Log Review")

    # Map actions to severity
    severity_map = {
        # Repository actions
        "repo.delete": "critical",
        "repo.modify_permissions": "high",
        "repo.transfer": "high",
        "repo.download_zip": "medium",
        "repo.archive": "high",
        "repo.unarchive": "medium",
        
        # Organization/Member actions
        "org.remove_member": "high",
        "org.invite_member": "medium",
        "org.update_permission": "high",
        "org.update_member": "medium",
        "org.cancel_invitation": "medium",
        
        # Team actions
        "team.add_member": "medium",
        "team.remove_member": "medium",
        "team.create": "medium",
        "team.delete": "high",
        "team.change_permission": "high",
        
        # Enterprise actions
        "enterprise.add_member": "high",
        "enterprise.remove_member": "high",
        
        # Webhook/Integration actions
        "hook.create": "high",
        "hook.delete": "high",
        "integration_installation.create": "medium",
        "integration_installation.delete": "medium",
        
        # Security-related actions
        "secret_scanning.push_protection": "high",
        "dependabot_security_updates.disable": "medium",
        "two_factor_authentication.disabled": "critical",
        "oauth_application.create": "high",
        "oauth_application.delete": "medium",
        
        # Token/Key actions
        "personal_access_token.create": "medium",
        "personal_access_token.access": "low",
        "ssh_key.create": "medium",
        "ssh_key.delete": "medium",
        "deploy_key.create": "medium",
        "deploy_key.delete": "medium",
        
        # Admin actions
        "org.config.disable_collaborators_only": "high",
        "org.config.disable_members_can_create_repositories": "medium",
        "org.config.enable_saml_config_file": "high",
        "org.oauth_app_access_approved": "medium",
        "org.oauth_app_access_denied": "low",
        
        # Billing/Enterprise
        "billing.change_billing_type": "high",
        "billing.change_email": "medium",
        
        # Git operations (suspicious patterns)
        "git.clone": "low",
        "git.fetch": "low",
        "git.push": "low"
    }

    try:
        logger.info(f"Starting audit log review for last {days} days")
        logger.info(f"Monitoring for suspicious actions: {list(severity_map.keys())}")
        
        # Use cached logs instead of fetching again
        audit_logs = get_filtered_audit_logs(days)
        logger.info(f"Reviewing {len(audit_logs)} cached audit log entries for suspicious activity")
        
        found_suspicious = False
        suspicious_count = 0

        for i, log_item in enumerate(audit_logs):
            action = log_item.get("action")
            actor = log_item.get("actor", "")
            timestamp = log_item.get("created_at", "")
            severity = severity_map.get(action)
            
            if i % 100 == 0:
                logger.info(f"Progress: Reviewed {i}/{len(audit_logs)} audit log entries")
                if check_audit_state(logger) == 'stopped':
                    break

            if severity:
                found_suspicious = True
                suspicious_count += 1
                logger.warning(f"✓ audit-log-{action}: non-compliant - Suspicious action {action} by {actor} at {timestamp}")
                report["results"].append(format_result(
                    f"audit-log-{action}-{timestamp}", "non-compliant", severity,
                    f"Suspicious action: {action} by {actor} at {timestamp}",
                    remediation="Verify activity, alert security team if unauthorized.",
                    user_login=actor
                ))

        # Generate summary results
        if not audit_logs:
            logger.info(f"✓ org-level: info - No audit logs found in last {days} days")
            report["results"].append(format_result(
                "org-level", "info", "low",
                f"No audit logs found in last {days} days."
            ))
        elif not found_suspicious:
            logger.info(f"✓ org-level: compliant - No suspicious actions found in {len(audit_logs)} entries")
            report["results"].append(format_result(
                "org-level", "compliant", "info",
                f"No suspicious actions found in last {days} days ({len(audit_logs)} entries reviewed).",
                remediation="No action needed"
            ))
        else:
            logger.info(f"✓ org-level: info - Found {suspicious_count} suspicious activities in {len(audit_logs)} entries")
            report["results"].append(format_result(
                "org-level", "info", "info",
                f"Reviewed {len(audit_logs)} audit log entries from last {days} days.",
                remediation="Investigate suspicious activities identified above."
            ))

        report["status"] = "completed"

    except Exception as e:
        report["status"] = "error"
        logger.error(f"✓ org-level: error - Failed to review audit logs: {str(e)}")
        report["results"].append(format_result(
            "org-level", "error", "info", str(e), error_code="REVIEW_AUDIT_LOG"
        ))
        logger.error(f"Error reviewing audit logs: {e}")

    return report

'''

# == Main function to run all tasks ==
def run_access_control_audit() -> List[Dict]:
    tasks = [
        enforce_2fa,
        manage_external_contributors,
        review_access,
        #revoke_permissions,
        #monitor_dormant_accounts,
        rotate_ssh_pats,
        restrict_api_token_scopes
        #export_audit_logs,
        #review_audit_logs
    ]
    
    report = []
    total_tasks = len(tasks)
    
    logger.info(f"Starting Access Control audit with {total_tasks} tasks")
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
                "task-level",
                "error",
                "high",
                f"Task execution failed: {str(e)}",
                remediation="Check system resources, network connectivity, and GitHub API access",
                user_login="",
                user_email=""
            ))
            report.append(error_report)
    
    # Generate summary
    total_findings = sum(len([r for r in task_report.get('results', []) if r.get('status') == 'non-compliant']) 
                        for task_report in report)
    total_checks = sum(len(task_report.get('results', [])) for task_report in report)
    
    logger.info(f"Access Control audit completed: {len(report)} tasks executed")
    logger.info(f"Summary: {total_findings} issues found across {total_checks} total checks")
    
    return report

if __name__ == "__main__":
    report = run_access_control_audit()
    try:
        # Save to database only
        from utils.db_writer import save_audit_report_to_db
        result = save_audit_report_to_db(report, "1.access_control_audit_report", org_name=ORG_NAME)
        logger.info(result)
        logger.info("Access Control Audit completed successfully.")
    except Exception as e:
        logger.error(f"Failed to save audit report to database: {e}")
