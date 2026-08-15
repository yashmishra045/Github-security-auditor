import json
import sqlite3
from pathlib import Path
from datetime import datetime

# Direct database path
DB_PATH = Path(__file__).parent.parent.parent / "frontend" / "instance" / "security_audit.db"

def save_audit_report_to_db(data, report_type, org_name=None, org_id=None):
    """
    Save audit report to database using direct SQLite connection.
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Find organization
        if org_id:
            cursor.execute("SELECT id, name FROM organization WHERE id = ?", (org_id,))
        elif org_name:
            cursor.execute("SELECT id, name FROM organization WHERE name = ?", (org_name,))
        else:
            cursor.execute("SELECT id, name FROM organization LIMIT 1")
        
        org_row = cursor.fetchone()
        if not org_row:
            raise ValueError(f"Organization not found (org_name: {org_name}, org_id: {org_id})")
        
        org_id, org_name = org_row
        
        # Convert data to JSON string (compact for large datasets)
        json_data = json.dumps(data, separators=(',', ':'), default=str)
        
        # Insert audit report
        cursor.execute(
            "INSERT INTO audit_report (org_id, report_type, timestamp, data) VALUES (?, ?, ?, ?)",
            (org_id, report_type, datetime.now(), json_data)
        )
        
        report_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return f"Audit report saved to database with ID: {report_id} for organization: {org_name}"
        
    except Exception as e:
        if 'conn' in locals():
            conn.close()
        raise Exception(f"Failed to save audit report to database: {str(e)}")

def get_audit_report_from_db(report_type, org_name=None, org_id=None):
    """
    Retrieve the latest audit report from database using direct SQLite connection.
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Find organization
        if org_id:
            cursor.execute("SELECT id FROM organization WHERE id = ?", (org_id,))
        elif org_name:
            cursor.execute("SELECT id FROM organization WHERE name = ?", (org_name,))
        else:
            cursor.execute("SELECT id FROM organization LIMIT 1")
        
        org_row = cursor.fetchone()
        if not org_row:
            conn.close()
            return None
        
        org_id = org_row[0]
        
        # Get latest report
        cursor.execute(
            "SELECT data FROM audit_report WHERE org_id = ? AND report_type = ? ORDER BY timestamp DESC LIMIT 1",
            (org_id, report_type)
        )
        
        report_row = cursor.fetchone()
        conn.close()
        
        if report_row:
            return json.loads(report_row[0])
        return None
        
    except Exception as e:
        print(f"Error retrieving audit report from database: {e}")
        if 'conn' in locals():
            conn.close()
        return None

def save_sbom_to_db(org_name, repo_name, sbom_content, json_data=None):
    """
    Save SBOM to dedicated sbom_report table.
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Find organization
        cursor.execute("SELECT id FROM organization WHERE name = ?", (org_name,))
        org_row = cursor.fetchone()
        if not org_row:
            raise ValueError(f"Organization not found: {org_name}")
        
        org_id = org_row[0]
        
        # Insert SBOM report
        cursor.execute(
            "INSERT INTO sbom_report (org_id, repo_name, timestamp, html_content, json_data) VALUES (?, ?, ?, ?, ?)",
            (org_id, repo_name, datetime.now(), sbom_content or "", json_data or "")
        )
        
        sbom_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return f"SBOM saved to database with ID: {sbom_id} for repo: {repo_name}"
        
    except Exception as e:
        if 'conn' in locals():
            conn.close()
        raise Exception(f"Failed to save SBOM to database: {str(e)}")

def get_sboms_from_db(org_name):
    """
    Retrieve SBOMs from dedicated sbom_report table first, fallback to audit_report.
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Find organization
        cursor.execute("SELECT id FROM organization WHERE name = ?", (org_name,))
        org_row = cursor.fetchone()
        if not org_row:
            conn.close()
            return []
        
        org_id = org_row[0]
        
        # First try dedicated sbom_report table
        cursor.execute(
            "SELECT repo_name, json_data, html_content FROM sbom_report WHERE org_id = ? ORDER BY timestamp DESC",
            (org_id,)
        )
        
        sbom_rows = cursor.fetchall()
        sboms = []
        
        if sbom_rows:
            for row in sbom_rows:
                repo_name, json_data, html_content = row
                sboms.append({
                    'entity': repo_name,
                    'sbom_content': json_data or html_content,
                    'sbom_size': len(json_data or html_content or "")
                })
        else:
            # Fallback to audit_report table
            cursor.execute(
                "SELECT data FROM audit_report WHERE org_id = ? AND report_type LIKE '%dependency%' ORDER BY timestamp DESC LIMIT 1",
                (org_id,)
            )
            
            report_row = cursor.fetchone()
            if report_row:
                report_data = json.loads(report_row[0])
                
                # Extract SBOMs from report results
                for task in report_data:
                    if task.get('task') == 'Generate SBOM':
                        for result in task.get('results', []):
                            if 'sbom_content' in result:
                                sboms.append({
                                    'entity': result.get('entity'),
                                    'sbom_content': result.get('sbom_content'),
                                    'sbom_size': result.get('sbom_size', 0)
                                })
        
        conn.close()
        return sboms
        
    except Exception as e:
        print(f"Error retrieving SBOMs from database: {e}")
        if 'conn' in locals():
            conn.close()
        return []

def migrate_sboms_to_dedicated_table(org_name):
    """
    Migrate existing SBOMs from audit_report to sbom_report table.
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Find organization
        cursor.execute("SELECT id FROM organization WHERE name = ?", (org_name,))
        org_row = cursor.fetchone()
        if not org_row:
            conn.close()
            return "Organization not found"
        
        org_id = org_row[0]
        
        # Get SBOM data from audit_report
        cursor.execute(
            "SELECT data FROM audit_report WHERE org_id = ? AND report_type LIKE '%dependency%' ORDER BY timestamp DESC LIMIT 1",
            (org_id,)
        )
        
        report_row = cursor.fetchone()
        if not report_row:
            conn.close()
            return "No SBOM data found in audit reports"
        
        report_data = json.loads(report_row[0])
        migrated_count = 0
        
        # Extract and migrate SBOMs
        for task in report_data:
            if task.get('task') == 'Generate SBOM':
                for result in task.get('results', []):
                    if 'sbom_content' in result:
                        repo_name = result.get('entity')
                        sbom_content = result.get('sbom_content')
                        
                        # Check if already exists
                        cursor.execute(
                            "SELECT id FROM sbom_report WHERE org_id = ? AND repo_name = ?",
                            (org_id, repo_name)
                        )
                        
                        if not cursor.fetchone():
                            cursor.execute(
                                "INSERT INTO sbom_report (org_id, repo_name, timestamp, html_content, json_data) VALUES (?, ?, ?, ?, ?)",
                                (org_id, repo_name, datetime.now(), "", sbom_content)
                            )
                            migrated_count += 1
        
        conn.commit()
        conn.close()
        
        return f"Migrated {migrated_count} SBOMs to dedicated table"
        
    except Exception as e:
        if 'conn' in locals():
            conn.close()
        return f"Migration failed: {str(e)}"