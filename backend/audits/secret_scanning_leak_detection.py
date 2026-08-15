import os
import json
import logging
import subprocess
import requests
import tempfile
import uuid
from datetime import datetime, timezone
import configparser
from typing import Dict, List
from concurrent.futures import ThreadPoolExecutor, as_completed
from github import Github, GithubException
from utils.logging_setup import get_logger
from utils.report_writer import save_audit_report
from audit_utils import check_audit_state

logger = get_logger("4.secret_scanning_leak_detection_audit_report.log")

# --- Utility functions ---
def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

def gen_entry_id(prefix, entity):
    return f"{prefix}-{entity}-{uuid.uuid4().hex[:8]}"

SEVERITIES = {"critical", "high", "medium", "low", "info"}

def format_result(entity: str, status: str, severity: str, reason: str, remediation: str = "", user_login: str = "", user_email: str = "", error_code: str = "") -> Dict:
    return {
        "id": gen_entry_id("secscan", entity),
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

# --- Config & Logger ---
config = configparser.ConfigParser()
config_path = os.path.join(os.path.dirname(__file__), 'config.ini')
config.read(config_path)
GITHUB_TOKEN = os.getenv('GITHUB_TOKEN', config.get('GitHub', 'token', fallback=None))
ORG_NAME = config.get('GitHub', 'org_name', fallback='GitSecurityAudit')
WEBHOOK_URL = config.get('SIEM', 'endpoint', fallback='http://localhost:8000') + '/webhook'

if not GITHUB_TOKEN:
    logger.error("GitHub token not found. Set GITHUB_TOKEN environment variable or update config.ini.")
    exit(1)

try:
    gh = Github(GITHUB_TOKEN)
    org = gh.get_organization(ORG_NAME)
except GithubException as e:
    logger.error(f"Failed to initialize GitHub client: {e}")
    exit(1)

# --- TASK 1: Secret Scanning and Push Protection ---
def check_secret_scanning_enabled() -> Dict:
    """Check secret scanning and push protection with pause/resume support"""
    report = init_task_report("Secret Scanning and Push Protection Enabled")
    headers = {
        "Authorization": f"token {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json"
    }
    
    try:
        logger.info("Checking secret scanning and push protection settings")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Checking {total_repos} repositories for secret scanning settings")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 20 repos
            if i % 20 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info("Audit stopped - halting secret scanning check")
                    break
                    
                if i > 0:  # Don't log on first iteration
                    logger.info(f"Progress: Checked {i}/{total_repos} repositories")
            
            try:
                response = requests.get(
                    f"https://api.github.com/repos/{ORG_NAME}/{repo.name}",
                    headers=headers,
                    timeout=10
                )
                
                if response.status_code == 200:
                    repo_data = response.json()
                    sec = repo_data.get('security_and_analysis', {})
                    secret_scanning = sec.get('secret_scanning', {}).get('status') == 'enabled'
                    push_protection = sec.get('secret_scanning_push_protection', {}).get('status') == 'enabled'
                    
                    if secret_scanning and push_protection:
                        logger.info(f"✓ {repo.name}: Secret scanning and push protection enabled")
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="compliant",
                            severity="info",
                            reason="Secret scanning and push protection enabled",
                            remediation="No action needed",
                            user_login="",
                            user_email=""
                        ))
                    else:
                        logger.warning(f"✓ {repo.name}: Secret scanning or push protection not enabled")
                        report["results"].append(format_result(
                            entity=repo.name,
                            status="non-compliant",
                            severity="medium",
                            reason=f"Secret scanning {'enabled' if secret_scanning else 'not enabled'}; push protection {'enabled' if push_protection else 'not enabled'}",
                            remediation="Enable both secret scanning and push protection in repository 'Code security and analysis' settings",
                            user_login="",
                            user_email=""
                        ))
                else:
                    logger.error(f"✓ {repo.name}: API error HTTP {response.status_code}")
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="error",
                        severity="info",
                        reason=f"Failed to check secret scanning: HTTP {response.status_code}",
                        remediation="Verify GitHub token permissions and API access",
                        user_login="",
                        user_email="",
                        error_code=f"HTTP_{response.status_code}"
                    ))
                    
            except Exception as e:
                logger.error(f"✓ {repo.name}: Error checking settings: {str(e)}")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="info",
                    reason=f"Error checking secret scanning: {str(e)}",
                    remediation="Check repository API access and security settings",
                    user_login="",
                    user_email=""
                ))
        
        logger.info(f"Completed secret scanning settings check for {len(report['results'])} repositories")
        
    except GithubException as e:
        logger.error(f"GitHub API error: {str(e)}")
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Check GitHub API access and organization permissions",
            user_login="",
            user_email=""
        ))
    
    return report

# --- TASK 2: Pre-Commit Secret Scanning ---
def check_pre_commit_scanning() -> Dict:
    """Check pre-commit secret scanning with pause/resume support"""
    report = init_task_report("Pre-Commit Secret Scanning")
    precommit_keywords = ['trufflehog', 'gitleaks', 'git-secrets']
    
    try:
        logger.info("Checking pre-commit secret scanning configurations")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Checking {total_repos} repositories for pre-commit hooks")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 15 repos
            if i % 15 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info("Audit stopped - halting pre-commit check")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: Checked {i}/{total_repos} repositories")
            
            found = False
            found_keywords = []
            found_branch = None
            
            for branch in ['main', 'master']:
                try:
                    file = repo.get_contents(".pre-commit-config.yaml", ref=branch)
                    content = file.decoded_content.decode()
                    
                    keywords_in_content = [k for k in precommit_keywords if k in content]
                    if keywords_in_content:
                        found = True
                        found_keywords = keywords_in_content
                        found_branch = branch
                        break
                        
                except GithubException:
                    continue
            
            if found:
                logger.info(f"✓ {repo.name}: Pre-commit hooks found ({', '.join(found_keywords)}) on {found_branch}")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="compliant",
                    severity="info",
                    reason=f"Pre-commit hook ({', '.join(found_keywords)}) configured on '{found_branch}'",
                    remediation="No action needed",
                    user_login="",
                    user_email=""
                ))
            else:
                logger.warning(f"✓ {repo.name}: No pre-commit secret scanning hooks found")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="pending",
                    severity="medium",
                    reason="No supported secret-scanning pre-commit hook detected",
                    remediation="Add pre-commit hook (trufflehog, gitleaks, or git-secrets) to .pre-commit-config.yaml in active branches",
                    user_login="",
                    user_email=""
                ))
        
        logger.info(f"Completed pre-commit scanning check for {len(report['results'])} repositories")
        
    except GithubException as e:
        logger.error(f"GitHub API error: {str(e)}")
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Check GitHub API access and organization permissions",
            user_login="",
            user_email=""
        ))
    
    return report

# --- Legacy function kept for compatibility ---
def check_github_secret_scanning(repo_full_name: str) -> List[Dict]:
    """Legacy function - now handled by _batch_check_github_secret_scanning for optimization"""
    headers = {
        "Authorization": f"token {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json"
    }
    results = []
    try:
        url = f"https://api.github.com/repos/{repo_full_name}/secret-scanning/alerts"
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            alerts = response.json()
            if alerts:
                for alert in alerts:
                    secret_type = alert.get('secret_type', 'Unknown')
                    path = alert.get('location', {}).get('details', {}).get('path', 'Unknown')
                    results.append(format_result(
                        entity=f"{repo_full_name}/{path}",
                        status="non-compliant",
                        severity="high",
                        reason=f"Secret detected: {secret_type} in {path}",
                        remediation="Revoke and rotate exposed secrets, remove from history, and resolve alert in GitHub UI",
                        user_login="",
                        user_email=""
                    ))
            else:
                results.append(format_result(
                    entity=repo_full_name,
                    status="compliant",
                    severity="info",
                    reason="No secrets detected by GitHub secret scanning",
                    remediation="No action needed",
                    user_login="",
                    user_email=""
                ))
        elif response.status_code in [403, 404]:
            results.append(format_result(
                entity=repo_full_name,
                status="pending",
                severity="info",
                reason="Secret scanning not available for this repository",
                remediation="Ensure repository plan or visibility supports secret scanning and enable it if possible",
                user_login="",
                user_email="",
                error_code=f"HTTP_{response.status_code}"
            ))
        else:
            results.append(format_result(
                entity=repo_full_name,
                status="error",
                severity="info",
                reason=f"Failed to fetch secret scanning alerts: HTTP {response.status_code}",
                remediation="Verify GitHub token permissions and API access",
                user_login="",
                user_email="",
                error_code=f"HTTP_{response.status_code}"
            ))
    except Exception as e:
        results.append(format_result(
            entity=repo_full_name,
            status="error",
            severity="low",
            reason=f"Error checking GitHub secret scanning: {str(e)}",
            remediation="Check repository API access and security settings",
            user_login="",
            user_email=""
        ))
    return results

def scan_repo_with_both_tools(repo_full_name: str) -> List[Dict]:
    """Optimized: Clone once and scan with both Gitleaks and TruffleHog"""
    results = []
    logger.info(f"Starting combined scan for repository: {repo_full_name}")
    
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_path = os.path.join(tmpdir, "repo")
            repo_url = f"https://{GITHUB_TOKEN}:x-oauth-basic@github.com/{repo_full_name}.git"
            
            logger.info(f"Cloning repository {repo_full_name}...")
            subprocess.run(["git", "clone", "--depth", "1", repo_url, repo_path], 
                         check=True, capture_output=True)
            
            # Run Gitleaks scan
            logger.info(f"Running Gitleaks scan on {repo_full_name}...")
            gitleaks_results = _run_gitleaks_scan(repo_full_name, repo_path)
            results.extend(gitleaks_results)
            
            # Run TruffleHog scan on same cloned repo
            logger.info(f"Running TruffleHog scan on {repo_full_name}...")
            trufflehog_results = _run_trufflehog_scan(repo_full_name, repo_path)
            results.extend(trufflehog_results)
            
            logger.info(f"Completed combined scan for {repo_full_name}: {len(results)} findings")
            
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to clone repository {repo_full_name}: {str(e)}")
        results.append(format_result(
            entity=repo_full_name,
            status="error",
            severity="low",
            reason=f"Repository clone failed: {str(e)}",
            remediation="Check repository access and network connectivity",
            user_login="",
            user_email=""
        ))
    except Exception as e:
        logger.error(f"Unexpected error scanning {repo_full_name}: {str(e)}")
        results.append(format_result(
            entity=repo_full_name,
            status="error",
            severity="low",
            reason=f"Scan failed: {str(e)}",
            remediation="Check tool installations and repository access",
            user_login="",
            user_email=""
        ))
    
    return results

def _run_gitleaks_scan(repo_full_name: str, repo_path: str) -> List[Dict]:
    """Run Gitleaks scan on already cloned repository"""
    results = []
    try:
        result = subprocess.run(
            ["gitleaks", "detect", "--source", repo_path, "--no-banner", "--report-format", "json"],
            capture_output=True, text=True, timeout=60
        )
        
        if result.stdout.strip():
            try:
                parsed = json.loads(result.stdout)
                findings = parsed if isinstance(parsed, list) else parsed.get('findings', [])
                if findings:
                    logger.warning(f"Gitleaks found {len(findings)} secrets in {repo_full_name}")
                    for issue in findings:
                        rule = issue.get("rule", "unknown rule")
                        file = issue.get("file", "unknown file")
                        line = issue.get("line", "unknown line")
                        secret_snippet = issue.get("secret", "")[:32] + "..." if issue.get("secret", "") else ""
                        results.append(format_result(
                            entity=f"{repo_full_name}/{file}",
                            status="non-compliant",
                            severity="high",
                            reason=f"Gitleaks detected secret ({rule}) in {file} at line {line}: {secret_snippet}",
                            remediation="Remove exposed secret, rotate credentials, and update repository history",
                            user_login="",
                            user_email=""
                        ))
                else:
                    logger.info(f"Gitleaks: No secrets found in {repo_full_name}")
                    results.append(format_result(
                        entity=repo_full_name,
                        status="compliant",
                        severity="info",
                        reason="No secrets detected by Gitleaks",
                        remediation="No action needed",
                        user_login="",
                        user_email=""
                    ))
            except json.JSONDecodeError:
                logger.error(f"Failed to parse Gitleaks output for {repo_full_name}")
                results.append(format_result(
                    entity=repo_full_name,
                    status="error",
                    severity="low",
                    reason="Failed to parse Gitleaks output",
                    remediation="Verify Gitleaks installation and configuration",
                    user_login="",
                    user_email=""
                ))
        else:
            logger.info(f"Gitleaks: No output for {repo_full_name} (clean)")
            results.append(format_result(
                entity=repo_full_name,
                status="compliant",
                severity="info",
                reason="No secrets detected by Gitleaks",
                remediation="No action needed",
                user_login="",
                user_email=""
            ))
            
    except subprocess.CalledProcessError as e:
        logger.error(f"Gitleaks scan failed for {repo_full_name}: {str(e)}")
        results.append(format_result(
            entity=repo_full_name,
            status="error",
            severity="low",
            reason=f"Gitleaks scan failed: {str(e)}",
            remediation="Check Gitleaks installation and repository access",
            user_login="",
            user_email=""
        ))
    except subprocess.TimeoutExpired:
        logger.warning(f"Gitleaks scan timed out for {repo_full_name}")
        results.append(format_result(
            entity=repo_full_name,
            status="error",
            severity="low",
            reason="Gitleaks scan timed out",
            remediation="Increase timeout or optimize repository for scanning",
            user_login="",
            user_email=""
        ))
    return results

def _run_trufflehog_scan(repo_full_name: str, repo_path: str) -> List[Dict]:
    """Run TruffleHog scan on already cloned repository"""
    results = []
    try:
        cmd = ["trufflehog", "filesystem", repo_path, "--json"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        
        found_secrets = False
        secret_count = 0
        
        for line in result.stdout.splitlines():
            try:
                leak = json.loads(line)
                file_path = leak.get("SourceMetadata", {}).get("File", {}).get("path", "unknown file")
                line_number = leak.get("SourceMetadata", {}).get("File", {}).get("line", "unknown line")
                detector = leak.get("DetectorName", "unknown detector")
                raw = leak.get("Raw", "")
                secret_snippet = (raw[:32] + "...") if raw else "no preview"
                
                # Skip our own GitHub token
                if GITHUB_TOKEN and GITHUB_TOKEN in raw:
                    continue
                    
                found_secrets = True
                secret_count += 1
                results.append(format_result(
                    entity=f"{repo_full_name}/{file_path}",
                    status="non-compliant",
                    severity="high",
                    reason=f"TruffleHog detected secret ({detector}) in {file_path} at line {line_number}: {secret_snippet}",
                    remediation="Remove leaked secret, rotate credentials, and update repository history",
                    user_login="",
                    user_email=""
                ))
            except json.JSONDecodeError:
                continue
                
        if found_secrets:
            logger.warning(f"TruffleHog found {secret_count} secrets in {repo_full_name}")
        else:
            logger.info(f"TruffleHog: No secrets found in {repo_full_name}")
            results.append(format_result(
                entity=repo_full_name,
                status="compliant",
                severity="info",
                reason="No secrets detected by TruffleHog",
                remediation="No action needed",
                user_login="",
                user_email=""
            ))
            
    except subprocess.CalledProcessError as e:
        logger.error(f"TruffleHog scan failed for {repo_full_name}: {str(e)}")
        results.append(format_result(
            entity=repo_full_name,
            status="error",
            severity="low",
            reason=f"TruffleHog scan failed: {str(e)}",
            remediation="Check TruffleHog installation and repository access",
            user_login="",
            user_email=""
        ))
    except subprocess.TimeoutExpired:
        logger.warning(f"TruffleHog scan timed out for {repo_full_name}")
        results.append(format_result(
            entity=repo_full_name,
            status="error",
            severity="low",
            reason="TruffleHog scan timed out",
            remediation="Increase timeout or optimize repository for scanning",
            user_login="",
            user_email=""
        ))
    return results

def check_secrets_across_repos() -> Dict:
    """Optimized secrets scanning with batching, caching, and pause/resume support"""
    report = init_task_report("Secrets Scanning (GitHub/TruffleHog/Gitleaks)")
    
    try:
        logger.info("Starting comprehensive secrets scanning across all repositories")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Found {total_repos} repositories to scan")
        
        if total_repos == 0:
            logger.info("No repositories found to scan")
            report["results"].append(format_result(
                entity="org-level",
                status="compliant",
                severity="info",
                reason="No repositories found in organization",
                remediation="No action needed",
                user_login="",
                user_email=""
            ))
            return report
        
        # Batch GitHub API calls for secret scanning alerts
        logger.info("Fetching GitHub secret scanning alerts for all repositories...")
        github_results = _batch_check_github_secret_scanning(repos)
        report["results"].extend(github_results)
        
        # Process repositories in parallel for local scanning
        logger.info("Starting parallel local secret scanning...")
        max_workers = min(5, total_repos)  # Limit concurrent scans for 320 repos
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all scanning jobs
            future_to_repo = {
                executor.submit(scan_repo_with_both_tools, repo.full_name): repo 
                for repo in repos
            }
            
            completed = 0
            for future in as_completed(future_to_repo):
                # Check for pause/stop every 10 repos
                if completed % 10 == 0:
                    audit_state = check_audit_state(logger)
                    if audit_state == 'stopped':
                        logger.info("Audit stopped by user - cancelling remaining scans")
                        # Cancel remaining futures
                        for f in future_to_repo:
                            if not f.done():
                                f.cancel()
                        break
                
                repo = future_to_repo[future]
                try:
                    scan_results = future.result(timeout=300)  # 5 minute timeout per repo
                    report["results"].extend(scan_results)
                    completed += 1
                    
                    if completed % 20 == 0:  # Progress every 20 repos
                        logger.info(f"Progress: Completed {completed}/{total_repos} repositories")
                        
                except Exception as e:
                    logger.error(f"Error scanning repository {repo.full_name}: {str(e)}")
                    report["results"].append(format_result(
                        entity=repo.full_name,
                        status="error",
                        severity="low",
                        reason=f"Scan failed: {str(e)}",
                        remediation="Retry scan or check repository access",
                        user_login="",
                        user_email=""
                    ))
                    completed += 1
        
        logger.info(f"Completed secrets scanning: {completed}/{total_repos} repositories processed")
        
        # Add summary
        total_findings = len([r for r in report["results"] if r["status"] == "non-compliant"])
        report["results"].append(format_result(
            entity="org-level",
            status="info",
            severity="info",
            reason=f"Secrets scanning completed: {total_findings} secrets found across {completed} repositories",
            remediation="Review and remediate all identified secrets above",
            user_login="",
            user_email=""
        ))
        
    except GithubException as e:
        logger.error(f"GitHub API error: {str(e)}")
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Check GitHub API access and organization permissions",
            user_login="",
            user_email=""
        ))
    except Exception as e:
        logger.error(f"Unexpected error in secrets scanning: {str(e)}")
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Unexpected error: {str(e)}",
            remediation="Check system resources and tool installations",
            user_login="",
            user_email=""
        ))
    
    return report

def _batch_check_github_secret_scanning(repos: List) -> List[Dict]:
    """Optimized batch checking of GitHub secret scanning alerts"""
    results = []
    headers = {
        "Authorization": f"token {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json"
    }
    
    logger.info(f"Checking GitHub secret scanning alerts for {len(repos)} repositories")
    
    for i, repo in enumerate(repos):
        # Check for pause/stop every 20 API calls
        if i % 20 == 0:
            audit_state = check_audit_state(logger)
            if audit_state == 'stopped':
                logger.info("Audit stopped - halting GitHub API calls")
                break
        
        try:
            url = f"https://api.github.com/repos/{repo.full_name}/secret-scanning/alerts"
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                alerts = response.json()
                if alerts:
                    logger.warning(f"GitHub found {len(alerts)} secret alerts in {repo.full_name}")
                    for alert in alerts:
                        secret_type = alert.get('secret_type', 'Unknown')
                        path = alert.get('location', {}).get('details', {}).get('path', 'Unknown')
                        results.append(format_result(
                            entity=f"{repo.full_name}/{path}",
                            status="non-compliant",
                            severity="high",
                            reason=f"Secret detected: {secret_type} in {path}",
                            remediation="Revoke and rotate exposed secrets, remove from history, and resolve alert in GitHub UI",
                            user_login="",
                            user_email=""
                        ))
                else:
                    logger.info(f"GitHub: No secret alerts for {repo.full_name}")
                    results.append(format_result(
                        entity=repo.full_name,
                        status="compliant",
                        severity="info",
                        reason="No secrets detected by GitHub secret scanning",
                        remediation="No action needed",
                        user_login="",
                        user_email=""
                    ))
            elif response.status_code in [403, 404]:
                logger.info(f"GitHub secret scanning not available for {repo.full_name}")
                results.append(format_result(
                    entity=repo.full_name,
                    status="pending",
                    severity="info",
                    reason="Secret scanning not available for this repository",
                    remediation="Ensure repository plan or visibility supports secret scanning and enable it if possible",
                    user_login="",
                    user_email="",
                    error_code=f"HTTP_{response.status_code}"
                ))
            else:
                logger.warning(f"GitHub API error for {repo.full_name}: HTTP {response.status_code}")
                results.append(format_result(
                    entity=repo.full_name,
                    status="error",
                    severity="info",
                    reason=f"Failed to fetch secret scanning alerts: HTTP {response.status_code}",
                    remediation="Verify GitHub token permissions and API access",
                    user_login="",
                    user_email="",
                    error_code=f"HTTP_{response.status_code}"
                ))
                
        except Exception as e:
            logger.error(f"Error checking GitHub secret scanning for {repo.full_name}: {str(e)}")
            results.append(format_result(
                entity=repo.full_name,
                status="error",
                severity="low",
                reason=f"Error checking GitHub secret scanning: {str(e)}",
                remediation="Check repository API access and security settings",
                user_login="",
                user_email=""
            ))
    
    logger.info(f"Completed GitHub secret scanning check: {len(results)} results")
    return results

# --- TASK 4: Integrate with Secret Manager (Stub/Mock) ---
def integrate_secret_manager() -> Dict:
    report = init_task_report("Integrate with Secret Manager")
    report["results"].append(format_result(
        entity="org-level",
        status="pending",
        severity="info",
        reason="Integration with secret manager for auto-rotation not implemented",
        remediation="Implement secret revocation/rotation with AWS Secrets Manager, HashiCorp Vault, or similar",
        user_login="",
        user_email=""
    ))
    return report

# --- TASK 5: Integrate with Ticketing System ---
def integrate_ticketing_system() -> Dict:
    """Check ticketing system integration with pause/resume support"""
    report = init_task_report("Integrate with Ticketing System")
    
    try:
        logger.info("Checking ticketing system webhook integrations")
        repos = list(org.get_repos())
        total_repos = len(repos)
        logger.info(f"Checking {total_repos} repositories for webhook configurations")
        
        for i, repo in enumerate(repos):
            # Check for pause/stop every 25 repos
            if i % 25 == 0:
                audit_state = check_audit_state(logger)
                if audit_state == 'stopped':
                    logger.info("Audit stopped - halting webhook check")
                    break
                    
                if i > 0:
                    logger.info(f"Progress: Checked {i}/{total_repos} repositories")
            
            try:
                hooks = list(repo.get_hooks())
                webhook_configured = any(
                    hook.config.get('url') == WEBHOOK_URL and 'secret_scanning_alert' in hook.events
                    for hook in hooks
                )
                
                if webhook_configured:
                    logger.info(f"✓ {repo.name}: Webhook configured for secret scanning alerts")
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="compliant",
                        severity="info",
                        reason="Webhook for secret scanning alerts configured",
                        remediation="No action needed",
                        user_login="",
                        user_email=""
                    ))
                else:
                    logger.warning(f"✓ {repo.name}: No webhook configured for secret scanning alerts")
                    report["results"].append(format_result(
                        entity=repo.name,
                        status="pending",
                        severity="medium",
                        reason="No webhook configured for secret scanning alerts",
                        remediation=f"Configure webhook for 'secret_scanning_alert' events to {WEBHOOK_URL}",
                        user_login="",
                        user_email=""
                    ))
                    
            except GithubException as e:
                logger.error(f"✓ {repo.name}: Error checking webhooks: {str(e)}")
                report["results"].append(format_result(
                    entity=repo.name,
                    status="error",
                    severity="low",
                    reason=f"Failed to check webhooks: {str(e)}",
                    remediation="Verify repository access and webhook limits",
                    user_login="",
                    user_email=""
                ))
        
        logger.info(f"Completed webhook integration check for {len(report['results'])} repositories")
        
    except GithubException as e:
        logger.error(f"GitHub API error: {str(e)}")
        report["status"] = "error"
        report["results"].append(format_result(
            entity="org-level",
            status="error",
            severity="low",
            reason=f"Failed to access repositories: {str(e)}",
            remediation="Check GitHub API access and organization permissions",
            user_login="",
            user_email=""
        ))
    
    return report

# --- Main: Run All Tasks ---
def run_secret_scanning_audit() -> List[Dict]:
    """Run all secret scanning tasks with enhanced logging and pause/resume support"""
    tasks = [
        check_secret_scanning_enabled,
        check_pre_commit_scanning,
        check_secrets_across_repos,
        integrate_secret_manager,
        integrate_ticketing_system,
    ]
    
    report = []
    total_tasks = len(tasks)
    
    logger.info(f"Starting secret scanning audit with {total_tasks} tasks")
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
                remediation="Check system resources, network connectivity, and tool installations",
                user_login="",
                user_email=""
            ))
            report.append(error_report)
    
    # Generate summary
    total_findings = sum(len([r for r in task_report.get('results', []) if r.get('status') == 'non-compliant']) 
                        for task_report in report)
    total_checks = sum(len(task_report.get('results', [])) for task_report in report)
    
    logger.info(f"Secret scanning audit completed: {len(report)} tasks executed")
    logger.info(f"Summary: {total_findings} security issues found across {total_checks} total checks")
    
    return report

if __name__ == "__main__":
    try:
        logger.info("=== Starting Secret Scanning and Leak Detection Audit ===")
        logger.info(f"Organization: {ORG_NAME}")
        logger.info(f"GitHub Token: {'✓ Configured' if GITHUB_TOKEN else '✗ Missing'}")
        
        report = run_secret_scanning_audit()
        
        # Save to database only
        try:
            from utils.db_writer import save_audit_report_to_db
            result = save_audit_report_to_db(report, "4.secret_scanning_leak_detection_audit_report", org_name=ORG_NAME)
            logger.info(f"Database save result: {result}")
        except Exception as db_error:
            logger.error(f"Database save failed: {db_error}")
        
        logger.info("=== Secret Scanning and Leak Detection Audit Completed Successfully ===")
        
    except KeyboardInterrupt:
        logger.info("Audit interrupted by user")
    except Exception as e:
        logger.error(f"Fatal error in secret scanning audit: {str(e)}")
        raise