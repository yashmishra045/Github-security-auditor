"""
Path utilities for dynamic path resolution across the application
"""
import os
from pathlib import Path

def get_project_root():
    """Get the project root directory dynamically"""
    current_file = Path(__file__).resolve()
    # Navigate up from backend/utils/path_utils.py to project root
    return current_file.parent.parent.parent

def get_backend_dir():
    """Get backend directory path"""
    return get_project_root() / "backend"

def get_frontend_dir():
    """Get frontend directory path"""
    return get_project_root() / "frontend"

def get_audits_dir():
    """Get audits directory path"""
    return get_backend_dir() / "audits"

def get_config_path():
    """Get config.ini path"""
    return get_audits_dir() / "config.ini"

def get_logs_dir():
    """Get audit logs directory"""
    logs_dir = get_backend_dir() / "audit_logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    return logs_dir

def get_reports_dir():
    """Get audit reports directory"""
    reports_dir = get_backend_dir() / "audit_reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    return reports_dir

def get_sbom_data_dir():
    """Get SBOM data directory"""
    sbom_dir = get_backend_dir() / "sbom_data"
    sbom_dir.mkdir(parents=True, exist_ok=True)
    return sbom_dir

def get_sbom_reports_dir():
    """Get SBOM reports directory"""
    sbom_reports_dir = get_backend_dir() / "sbom_reports"
    sbom_reports_dir.mkdir(parents=True, exist_ok=True)
    return sbom_reports_dir

def get_sunshine_script_path():
    """Get sunshine.py script path with fallback"""
    primary_path = get_audits_dir() / "sunshine.py"
    if primary_path.exists():
        return primary_path
    
    # Fallback locations
    fallback_paths = [
        get_backend_dir() / "sunshine.py",
        get_project_root() / "sunshine.py"
    ]
    
    for path in fallback_paths:
        if path.exists():
            return path
    
    return primary_path  # Return primary even if not exists for error handling

def ensure_directory(path):
    """Ensure directory exists, create if not"""
    Path(path).mkdir(parents=True, exist_ok=True)
    return Path(path)