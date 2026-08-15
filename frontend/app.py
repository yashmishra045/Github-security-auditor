import os
import sys
import json
import configparser
from pathlib import Path
from datetime import datetime
import subprocess
from flask import Flask, render_template, jsonify, request, redirect, url_for, send_file, session, make_response
from flask_socketio import SocketIO, emit
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func, text

app = Flask(__name__)
app.secret_key = 'your-secret-key-here'  # Required for session
socketio = SocketIO(app, cors_allowed_origins="*")

@app.template_filter('format_datetime')
def format_datetime(value, format="%b %d, %Y %H:%M"):
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    return value.strftime(format)

BASE_DIR = Path(__file__).parent.parent

# Initialize audit controller after socketio
sys.path.append(str(BASE_DIR / "backend" / "audits"))
from audit_controller import AuditController
audit_controller = AuditController(socketio)
AUDIT_REPORTS_DIR = BASE_DIR / "backend" / "audit_reports"
AUDIT_LOGS_DIR = BASE_DIR / "backend" / "audit_logs"

# Import save_audit_report_csv from backend.utils.report_writer
sys.path.append(str(BASE_DIR / "backend"))
from utils.report_writer import save_audit_report_csv

AUDIT_REPORTS_DIR.mkdir(parents=True, exist_ok=True)
AUDIT_LOGS_DIR.mkdir(parents=True, exist_ok=True)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///security_audit.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# --- Database Models ---
class Organization(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), unique=True, nullable=False)
    github_token = db.Column(db.String(256), nullable=False)
    audit_reports = db.relationship('AuditReport', backref='organization', lazy=True, cascade="all, delete-orphan")
    score_history = db.relationship('ScoreHistory', backref='organization', lazy=True, cascade="all, delete-orphan")
    audit_logs = db.relationship('AuditLog', backref='organization', lazy=True, cascade="all, delete-orphan")
    sbom_reports = db.relationship('SBOMReport', backref='organization', lazy=True, cascade="all, delete-orphan")
    # Add more fields as needed (e.g., description)

class AuditReport(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    org_id = db.Column(db.Integer, db.ForeignKey('organization.id'), nullable=False)
    report_type = db.Column(db.String(128), nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False)
    data = db.Column(db.Text, nullable=False)  # Store JSON as text

class ScoreHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    org_id = db.Column(db.Integer, db.ForeignKey('organization.id'), nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False)
    score = db.Column(db.Float, nullable=False)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    org_id = db.Column(db.Integer, db.ForeignKey('organization.id'), nullable=False)
    audit_type = db.Column(db.String(128), nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False)
    log_content = db.Column(db.Text, nullable=False)

class SBOMReport(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    org_id = db.Column(db.Integer, db.ForeignKey('organization.id'), nullable=False)
    repo_name = db.Column(db.String(128), nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False)
    html_content = db.Column(db.Text, nullable=False)  # Store HTML content
    json_data = db.Column(db.Text, nullable=False)  # Store original JSON data

# --- Initialize DB (run once) ---
with app.app_context():
    db.create_all()

def get_log_content(log_name):
    log_path = AUDIT_LOGS_DIR / f"{log_name}.log"
    if log_path.exists():
        with open(log_path, 'r') as f:
            return f.read()
    return "No log file found"

# Health check endpoint for load balancer
@app.route('/health')
def health_check():
    try:
        # Check database connection
        db.session.execute(text('SELECT 1'))
        return jsonify({
            'status': 'healthy',
            'timestamp': datetime.now().isoformat(),
            'database': 'connected'
        }), 200
    except Exception as e:
        return jsonify({
            'status': 'unhealthy',
            'error': str(e)
        }), 503

# --- Updated dashboard route to build audit_reports from DB ---
@app.route('/')
def dashboard():
    organizations = Organization.query.all()
    org_id = request.args.get('org_id', type=int)
    selected_org = None
    if org_id:
        selected_org = Organization.query.get(org_id)
        session['selected_org_id'] = org_id
    elif organizations:
        selected_org = organizations[0]
        session['selected_org_id'] = selected_org.id
    audit_reports = []
    status = {'last_run': None, 'issues_count': 0, 'issues_history': []}
    recent_issues = []
    scoreData = {'scores': [{'value': 100, 'change': 0}], 'history': []}
    vulnerability_distribution = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0, 'info': 0}
    status_distribution = {'compliant': 0, 'non-compliant': 0, 'pending': 0, 'error': 0}
    if selected_org:
        # Get only the latest report for each audit type
        subq = db.session.query(
            AuditReport.report_type,
            func.max(AuditReport.timestamp).label('max_ts')
        ).filter_by(org_id=selected_org.id).group_by(AuditReport.report_type).subquery()
        reports = db.session.query(AuditReport).join(
            subq,
            (AuditReport.report_type == subq.c.report_type) & (AuditReport.timestamp == subq.c.max_ts)
        ).all()
        issues_history = []
        for report in sorted(reports, key=lambda r: r.timestamp):  # oldest to newest for trend
            try:
                data = json.loads(report.data)
                total_issues = 0
                for task in data:
                    for result in task.get('results', []):
                        status_val = result.get('status', '').lower()
                        if status_val in ['non-compliant', 'error', 'skipped', 'pending']:
                            total_issues += 1
                issues_history.append({'timestamp': report.timestamp.isoformat(), 'open_issues': total_issues})
            except Exception as e:
                print(f"Error loading report from DB for issues history: {e}")
        status['issues_history'] = issues_history
        # Calculate total open issues from latest reports only
        total_open_issues = 0
        for report in reports:
            try:
                data = json.loads(report.data)
                for task in data:
                    for result in task.get('results', []):
                        status_val = result.get('status', '').lower()
                        if status_val in ['non-compliant', 'error', 'skipped', 'pending']:
                            total_open_issues += 1
            except Exception as e:
                print(f"Error calculating total open issues: {e}")
        status['issues_count'] = total_open_issues
        # Build audit_reports for dashboard
        for report in reports:
            try:
                data = json.loads(report.data)
                log_name = report.report_type
                total_results_in_report = 0
                issues_in_report = []
                for task in data:
                    for result in task.get('results', []):
                        total_results_in_report += 1
                        status_val = result.get('status', '').lower()
                        if status_val in ['non-compliant', 'error', 'skipped', 'pending']:
                            issue_with_task = result.copy()
                            issue_with_task['task'] = task.get('task', 'Unknown Task')
                            issues_in_report.append(issue_with_task)
                        severity = result.get('severity', '').lower()
                        if severity in vulnerability_distribution:
                            vulnerability_distribution[severity] += 1
                        if status_val in status_distribution:
                            status_distribution[status_val] += 1
                audit_reports.append({
                    'name': log_name,
                    'date': report.timestamp.strftime('%Y-%m-%d %H:%M'),
                    'results': {
                        'total': total_results_in_report,
                        'passed': total_results_in_report - len(issues_in_report),
                        'issues': issues_in_report
                    },
                    'log_content': ''
                })
            except Exception as e:
                print(f"Error loading report from DB: {e}")
        if audit_reports:
            status['last_run'] = max(audit_reports, key=lambda r: r['date'])['date']
        recent_issues = []
        '''for report in audit_reports:
            recent_issues.extend(report['results']['issues'])
        total_compliant = status_distribution.get('compliant', 0)
        total_non_compliant = status_distribution.get('non-compliant', 0)
        total = total_compliant + total_non_compliant + total_pending + total_error
        current_score = (total_compliant / total) * 100 if total > 0 else 100
        score_history = ScoreHistory.query.filter_by(org_id=selected_org.id).order_by(ScoreHistory.timestamp).all()
        scoreData['history'] = [
            {'timestamp': sh.timestamp.isoformat(), 'score': sh.score} for sh in score_history
        ]'''
        for report in audit_reports:
            recent_issues.extend(report['results']['issues'])
        total_compliant = status_distribution.get('compliant', 0)
        total_non_compliant = status_distribution.get('non-compliant', 0)
        total_pending = status_distribution.get('pending', 0)
        total_error = status_distribution.get('error', 0)
        total = total_compliant + total_non_compliant + total_pending + total_error
        current_score = (total_compliant / total) * 100 if total > 0 else 100
        score_history = ScoreHistory.query.filter_by(org_id=selected_org.id).order_by(ScoreHistory.timestamp).all()
        scoreData['history'] = [
            {'timestamp': sh.timestamp.isoformat(), 'score': sh.score} for sh in score_history
        ]
        if total_compliant > 0 or total_non_compliant > 0:
            scoreData['scores'][0]['value'] = round(current_score, 1)
        elif score_history:
            scoreData['scores'][0]['value'] = round(score_history[-1].score, 1)
        if score_history and len(score_history) > 1:
            scoreData['scores'][0]['change'] = scoreData['scores'][0]['value'] - score_history[-2].score
        else:
            scoreData['scores'][0]['change'] = 0
    print(f"DEBUG: Selected org: {selected_org.name if selected_org else 'None'}")
    print(f"DEBUG: Total open issues: {status['issues_count']}")
    print(f"DEBUG: Status distribution: {status_distribution}")
    print(f"DEBUG: Number of reports: {len(reports) if selected_org else 0}")
    return render_template('dashboard.html',
        organizations=organizations,
        selected_org=selected_org,
                         audit_reports=audit_reports,
        status=status,
        recent_issues=recent_issues,
        scoreData=scoreData,
                         vulnerability_distribution=vulnerability_distribution,
        status_distribution=status_distribution
    )

def load_score_history():
    history_file = BASE_DIR / "backend" / "score_history.json"
    if history_file.exists():
        try:
            with open(history_file, 'r') as f:
                return json.load(f)
        except json.JSONDecodeError:
            return []
    return []

def save_score_history(score):
    history_file = BASE_DIR / "backend" / "score_history.json"
    history = []
    if history_file.exists():
        try:
            with open(history_file, 'r') as f:
                history = json.load(f)
        except json.JSONDecodeError:
            history = [] # Handle empty or malformed JSON

    history.append({"timestamp": datetime.now().isoformat(), "score": score})

    # Keep only the last 30 entries to prevent the file from growing too large
    history = history[-30:]

    with open(history_file, 'w') as f:
        json.dump(history, f, indent=4)

# --- Updated audit_detail to always fetch from DB for org_id and report_type ---
@app.route('/audit/<name>')
def audit_detail(name):
    org_id = request.args.get('org_id', type=int)
    selected_org = Organization.query.get(org_id) if org_id else None
    if not selected_org:
        return "Organization not found", 404
    # Store selected org in session for sidebar links
    session['selected_org_id'] = selected_org.id
    
    # Get all audit reports for this type (for live updates)
    audit_entries = AuditReport.query.filter_by(org_id=selected_org.id, report_type=name).order_by(AuditReport.timestamp.desc()).all()
    log_entry = AuditLog.query.filter_by(org_id=selected_org.id, audit_type=name).order_by(AuditLog.timestamp.desc()).first()
    
    # Handle empty state
    if not audit_entries:
        return render_template('audit_detail.html',
                              report_name=name.replace('_', ' ').title(),
                              original_filename=f"{name}_report",
                              report_type=name,
                              report_data=[],
                              log_data="No audit logs available yet. Run an audit to see results.",
                              audit_summary={'status_counts': {}, 'severity_counts': {}},
                              selected_org=selected_org,
                              is_empty=True)
    
    # Use latest report for display
    latest_entry = audit_entries[0]
    report_data = json.loads(latest_entry.data)
    log_data = log_entry.log_content if log_entry else "No log found"
    
    # Calculate audit summary counts
    status_counts = {'compliant': 0, 'non-compliant': 0, 'pending': 0, 'error': 0}
    severity_counts = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0, 'info': 0}
    for task in report_data:
        for result in task.get('results', []):
            status = result.get('status', '').lower()
            severity = result.get('severity', '').lower()
            if status in status_counts:
                status_counts[status] += 1
            if severity in severity_counts:
                severity_counts[severity] += 1
    
    audit_summary = {
        'status_counts': status_counts,
        'severity_counts': severity_counts
    }
    
    return render_template('audit_detail.html',
                          report_name=name.replace('_', ' ').title(),
                          original_filename=f"{name}_report",
                          report_type=name,
                          report_data=report_data,
                          log_data=log_data,
                          audit_summary=audit_summary,
                          selected_org=selected_org,
                          is_empty=False)

@app.route('/export_audit_csv/<filename>')
def export_audit_csv(filename):
    org_id = request.args.get('org_id', type=int) or session.get('selected_org_id')
    if not org_id:
        return "Organization not specified", 400
    selected_org = Organization.query.get(org_id)
    if not selected_org:
        return "Organization not found", 404
    # Fetch the latest AuditReport for this org and report_type
    audit_entry = AuditReport.query.filter_by(org_id=selected_org.id, report_type=filename).order_by(AuditReport.timestamp.desc()).first()
    if not audit_entry:
        return "No report data found", 404
    try:
        report_data = json.loads(audit_entry.data)
        if not report_data:
            return "No data to export", 404
        # Flatten the report data for CSV export
        flattened_data = []
        for task in report_data:
            task_name = task.get('task', 'N/A')
            timestamp = task.get('timestamp', 'N/A')
            for result in task.get('results', []):
                # Filter out SBOM-specific fields that shouldn't be in CSV
                filtered_result = {k: v for k, v in result.items() if k not in ['sbom_content', 'sbom_size']}
                flat_row = {
                    'task': task_name,
                    'timestamp': timestamp,
                    **filtered_result
                }
                flattened_data.append(flat_row)
        temp_csv_filename = f"{filename}.csv"
        csv_file_path = save_audit_report_csv(flattened_data, temp_csv_filename)
        return send_file(csv_file_path, as_attachment=True, download_name=temp_csv_filename)
    except Exception as e:
        print(f"Error exporting {filename} to CSV from DB: {e}")
        return "Error exporting report", 500

@app.route('/export_all_audits_csv')
def export_all_audits_csv():
    org_id = request.args.get('org_id', type=int) or session.get('selected_org_id')
    if not org_id:
        return "Organization not specified", 400
    selected_org = Organization.query.get(org_id)
    if not selected_org:
        return "Organization not found", 404
    # Get only the latest report for each audit type for this org
    subq = db.session.query(
        AuditReport.report_type,
        func.max(AuditReport.timestamp).label('max_ts')
    ).filter_by(org_id=selected_org.id).group_by(AuditReport.report_type).subquery()
    reports = db.session.query(AuditReport).join(
        subq,
        (AuditReport.report_type == subq.c.report_type) & (AuditReport.timestamp == subq.c.max_ts)
    ).all()
    all_reports_combined = []
    for report in reports:
        try:
            report_data = json.loads(report.data)
            for task in report_data:
                task_name = task.get('task', 'N/A')
                timestamp = task.get('timestamp', 'N/A')
                for result in task.get('results', []):
                    # Filter out SBOM-specific fields that shouldn't be in CSV
                    filtered_result = {k: v for k, v in result.items() if k not in ['sbom_content', 'sbom_size']}
                    flat_row = {
                        'audit_type': report.report_type,
                        'task': task_name,
                        'timestamp': timestamp,
                        **filtered_result
                    }
                    all_reports_combined.append(flat_row)
        except Exception as e:
            print(f"Error loading report {report.report_type} for combined CSV export: {e}")
    if not all_reports_combined:
        return "No data to export", 404
    combined_filename = f"all_audits_combined_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    csv_file_path = save_audit_report_csv(all_reports_combined, combined_filename)
    return send_file(csv_file_path, as_attachment=True, download_name=combined_filename)

# This route has been replaced by the enhanced version with Socket.IO at the bottom of the file
# @app.route('/run-audit', methods=['POST'])
def run_audit_legacy():
    try:
        # Read GitHub configuration
        config_path = BASE_DIR / "backend" / "audits" / "config.ini"
        if not config_path.exists():
            return jsonify({
                "status": "error",
                "message": "GitHub configuration not found. Please configure your GitHub settings first."
            })
            
        config = configparser.ConfigParser()
        config.read(config_path)
        
        if 'GitHub' not in config or not config.get('GitHub', 'token', fallback='') or not config.get('GitHub', 'org_name', fallback=''):
            return jsonify({
                "status": "error",
                "message": "GitHub token or organization name not configured. Please update your settings."
            })
        
        # Run the audit script
        audit_script = BASE_DIR / "backend" / "audits" / "run_audits.py"
        result = subprocess.run(
            ["python3", str(audit_script)],
            check=True,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "GITHUB_TOKEN": config.get('GitHub', 'token'),
                "GITHUB_ORG": config.get('GitHub', 'org_name')
            }
        )
        return jsonify({
            "status": "success",
            "stdout": result.stdout
        })
    except subprocess.CalledProcessError as e:
        return jsonify({
            "status": "error",
            "message": e.stderr or str(e),
            "returncode": e.returncode
        })

def get_last_run_time():
    try:
        latest_file = max(AUDIT_REPORTS_DIR.glob('*.json'), key=os.path.getmtime)
        return datetime.fromtimestamp(latest_file.stat().st_mtime).strftime('%Y-%m-%d %H:%M')
    except:
        return "Never"

def get_recent_issues(audit_reports):
    issues = []
    for report in audit_reports:
        # Try to get a date for the report (from 'date', or fallback to now)
        report_date = report.get('date')
        if not report_date:
            # Try to get from results if present
            if 'results' in report and isinstance(report['results'], dict):
                report_date = report['results'].get('date')
        if not report_date:
            # Fallback to now if no date is found
            report_date = datetime.now().strftime('%Y-%m-%d %H:%M')
        # Check if the report has 'results' and 'issues' or just 'issues'
        if 'results' in report and 'issues' in report['results']:
            # Original dashboard structure
            for issue in report['results']['issues']:
                issues.append({
                    'audit': report['name'].replace('_', ' ').title(),
                    'task': issue['task'],
                    'status': issue['status'],
                    'details': issue['results'][0]['reason'] if 'results' in issue and issue['results'] else 'No details available',
                    'timestamp': datetime.strptime(report_date, '%Y-%m-%d %H:%M').isoformat()
                })
        elif 'issues' in report:
            # API structure
            for issue in report['issues']:
                issues.append({
                    'audit': report['name'].replace('_', ' ').title(),
                    'task': issue['task'],
                    'status': issue['status'],
                    'details': issue['results'][0]['reason'] if 'results' in issue and issue['results'] else 'No details available',
                    'timestamp': datetime.strptime(report_date, '%Y-%m-%d %H:%M').isoformat()
                })
    return sorted(issues, key=lambda x: x['timestamp'], reverse=True)[:5]

@app.route('/settings')
def settings():
    # Read current GitHub configuration
    config_path = BASE_DIR / "backend" / "audits" / "config.ini"
    config = configparser.ConfigParser()
    
    github_token = ""
    org_name = ""
    
    if config_path.exists():
        config.read(config_path)
        github_token = config.get('GitHub', 'token', fallback='')
        org_name = config.get('GitHub', 'org_name', fallback='')
    
    return render_template('settings.html', github_token=github_token, org_name=org_name)

@app.route('/save-github-config', methods=['POST'])
def save_github_config():
    github_token = request.form.get('github_token')
    org_name = request.form.get('org_name')
    
    if not github_token or not org_name:
        return jsonify({
            "status": "error",
            "message": "GitHub token and organization name are required"
        })
    
    try:
        # Read existing config
        config_path = BASE_DIR / "backend" / "audits" / "config.ini"
        config = configparser.ConfigParser()
        
        if config_path.exists():
            config.read(config_path)
        
        # Ensure GitHub section exists
        if 'GitHub' not in config:
            config['GitHub'] = {}
        
        # Update GitHub settings
        config['GitHub']['token'] = github_token
        config['GitHub']['org_name'] = org_name
        
        # Write updated config
        with open(config_path, 'w') as f:
            config.write(f)
        
        return jsonify({
            "status": "success",
            "message": "GitHub configuration saved successfully"
        })
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Error saving configuration: {str(e)}"
        })

# API endpoint for live audit data
@app.route('/api/audit-live/<name>')
def api_audit_live(name):
    org_id = request.args.get('org_id', type=int) or session.get('selected_org_id')
    if not org_id:
        return jsonify({'status': 'error', 'message': 'No organization selected'})
    
    selected_org = Organization.query.get(org_id)
    if not selected_org:
        return jsonify({'status': 'error', 'message': 'Organization not found'})
    
    # Get latest audit report
    audit_entry = AuditReport.query.filter_by(org_id=selected_org.id, report_type=name).order_by(AuditReport.timestamp.desc()).first()
    log_entry = AuditLog.query.filter_by(org_id=selected_org.id, audit_type=name).order_by(AuditLog.timestamp.desc()).first()
    
    if not audit_entry:
        return jsonify({
            'status': 'empty',
            'report_data': [],
            'log_data': 'No audit data available yet.',
            'audit_summary': {'status_counts': {}, 'severity_counts': {}}
        })
    
    report_data = json.loads(audit_entry.data)
    log_data = log_entry.log_content if log_entry else "No log found"
    
    # Calculate summary
    status_counts = {'compliant': 0, 'non-compliant': 0, 'pending': 0, 'error': 0}
    severity_counts = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0, 'info': 0}
    for task in report_data:
        for result in task.get('results', []):
            status = result.get('status', '').lower()
            severity = result.get('severity', '').lower()
            if status in status_counts:
                status_counts[status] += 1
            if severity in severity_counts:
                severity_counts[severity] += 1
    
    return jsonify({
        'status': 'success',
        'report_data': report_data,
        'log_data': log_data,
        'audit_summary': {
            'status_counts': status_counts,
            'severity_counts': severity_counts
        },
        'timestamp': audit_entry.timestamp.isoformat()
    })

# API endpoint for paginated audit data
@app.route('/api/audit-paginated/<name>')
def api_audit_paginated(name):
    org_id = request.args.get('org_id', type=int) or session.get('selected_org_id')
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 50, type=int)
    task_filter = request.args.get('task', '')
    status_filter = request.args.get('status', '')
    severity_filter = request.args.get('severity', '')
    search = request.args.get('search', '')
    
    if not org_id:
        return jsonify({'status': 'error', 'message': 'No organization selected'})
    
    selected_org = Organization.query.get(org_id)
    if not selected_org:
        return jsonify({'status': 'error', 'message': 'Organization not found'})
    
    # Get latest audit report
    audit_entry = AuditReport.query.filter_by(org_id=selected_org.id, report_type=name).order_by(AuditReport.timestamp.desc()).first()
    
    if not audit_entry:
        return jsonify({
            'status': 'empty',
            'data': [],
            'total': 0,
            'page': page,
            'per_page': per_page,
            'total_pages': 0
        })
    
    report_data = json.loads(audit_entry.data)
    
    # Flatten data for pagination
    flattened_results = []
    for task in report_data:
        for result in task.get('results', []):
            flattened_result = {
                'task': task.get('task', ''),
                'entity': result.get('entity', ''),
                'status': result.get('status', ''),
                'severity': result.get('severity', ''),
                'reason': result.get('reason', ''),
                'remediation': result.get('remediation', '')
            }
            flattened_results.append(flattened_result)
    
    # Apply filters
    filtered_results = flattened_results
    if task_filter:
        filtered_results = [r for r in filtered_results if task_filter.lower() in r['task'].lower()]
    if status_filter:
        filtered_results = [r for r in filtered_results if r['status'].lower() == status_filter.lower()]
    if severity_filter:
        filtered_results = [r for r in filtered_results if r['severity'].lower() == severity_filter.lower()]
    if search:
        search_lower = search.lower()
        filtered_results = [r for r in filtered_results if 
                          search_lower in r['entity'].lower() or 
                          search_lower in r['reason'].lower()]
    
    # Calculate pagination
    total = len(filtered_results)
    total_pages = (total + per_page - 1) // per_page
    start = (page - 1) * per_page
    end = start + per_page
    paginated_results = filtered_results[start:end]
    
    return jsonify({
        'status': 'success',
        'data': paginated_results,
        'total': total,
        'page': page,
        'per_page': per_page,
        'total_pages': total_pages,
        'timestamp': audit_entry.timestamp.isoformat()
    })

# API endpoint for audit summary only
@app.route('/api/audit-summary/<name>')
def api_audit_summary(name):
    org_id = request.args.get('org_id', type=int) or session.get('selected_org_id')
    if not org_id:
        return jsonify({'status': 'error', 'message': 'No organization selected'})
    
    selected_org = Organization.query.get(org_id)
    if not selected_org:
        return jsonify({'status': 'error', 'message': 'Organization not found'})
    
    # Get latest audit report
    audit_entry = AuditReport.query.filter_by(org_id=selected_org.id, report_type=name).order_by(AuditReport.timestamp.desc()).first()
    
    if not audit_entry:
        return jsonify({
            'status': 'empty',
            'audit_summary': {'status_counts': {}, 'severity_counts': {}},
            'tasks': []
        })
    
    report_data = json.loads(audit_entry.data)
    
    # Calculate summary and get task list
    status_counts = {'compliant': 0, 'non-compliant': 0, 'pending': 0, 'error': 0}
    severity_counts = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0, 'info': 0}
    tasks = []
    
    for task in report_data:
        task_name = task.get('task', '')
        if task_name not in tasks:
            tasks.append(task_name)
            
        for result in task.get('results', []):
            status = result.get('status', '').lower()
            severity = result.get('severity', '').lower()
            if status in status_counts:
                status_counts[status] += 1
            if severity in severity_counts:
                severity_counts[severity] += 1
    
    return jsonify({
        'status': 'success',
        'audit_summary': {
            'status_counts': status_counts,
            'severity_counts': severity_counts
        },
        'tasks': tasks,
        'timestamp': audit_entry.timestamp.isoformat()
    })

# API endpoints for real-time updates
@app.route('/api/security-score', methods=['GET'])
def api_security_score():
    org_id = request.args.get('org_id', type=int) or session.get('selected_org_id')
    if not org_id:
        return jsonify({
            'current_score': 100,
            'total_checks': 0,
            'compliant': 0,
            'non_compliant': 0,
            'pending': 0,
            'error': 0
        })
    selected_org = Organization.query.get(org_id)
    if not selected_org:
        return jsonify({
            'current_score': 100,
            'total_checks': 0,
            'compliant': 0,
            'non_compliant': 0,
            'pending': 0,
            'error': 0
        })
    total_compliant = 0
    total_non_compliant = 0
    total_skipped = 0
    total_pending = 0
    total_error = 0
    # Use only the latest report for each audit type
    subq = db.session.query(
        AuditReport.report_type,
        func.max(AuditReport.timestamp).label('max_ts')
    ).filter_by(org_id=selected_org.id).group_by(AuditReport.report_type).subquery()
    reports = db.session.query(AuditReport).join(
        subq,
        (AuditReport.report_type == subq.c.report_type) & (AuditReport.timestamp == subq.c.max_ts)
    ).all()
    for report in reports:
        try:
            data = json.loads(report.data)
            for task in data:
                for result in task.get('results', []):
                    status = result.get('status', '').lower()
                    if status == 'compliant':
                        total_compliant += 1
                    elif status == 'non-compliant':
                        total_non_compliant += 1
                    elif status == 'skipped':
                        total_skipped += 1
                    elif status == 'pending':
                        total_pending += 1
                    elif status == 'error':
                        total_error += 1
        except Exception as e:
            print(f"Error processing report {report.report_type} for security score: {e}")
    current_score = (total_compliant / total_non_compliant) * 100 if total_non_compliant > 0 else 100
    total_checks = total_compliant + total_non_compliant + total_skipped + total_pending + total_error
    return jsonify({
        'current_score': round(current_score, 1),
        'total_checks': total_checks,
        'compliant': total_compliant,
        'non_compliant': total_non_compliant,
        'pending': total_pending,
        'error': total_error
    })

@app.route('/api/issues', methods=['GET'])
def api_issues():
    org_id = request.args.get('org_id', type=int) or session.get('selected_org_id')
    if not org_id:
        return jsonify({
            'open_issues': 0,
            'recent_issues': []
        })
    selected_org = Organization.query.get(org_id)
    if not selected_org:
        return jsonify({
            'open_issues': 0,
            'recent_issues': []
        })
    audit_reports = []
    total_open_issues = 0
    # Use only the latest report for each audit type
    subq = db.session.query(
        AuditReport.report_type,
        func.max(AuditReport.timestamp).label('max_ts')
    ).filter_by(org_id=selected_org.id).group_by(AuditReport.report_type).subquery()
    reports = db.session.query(AuditReport).join(
        subq,
        (AuditReport.report_type == subq.c.report_type) & (AuditReport.timestamp == subq.c.max_ts)
    ).all()
    for report in reports:
        try:
            data = json.loads(report.data)
            log_name = report.report_type
            issues_in_report = []
            for task in data:
                for result in task.get('results', []):
                    status = result.get('status', '').lower()
                    if status in ['non-compliant', 'error', 'skipped', 'pending']:
                        issue_with_task = result.copy()
                        issue_with_task['task'] = task.get('task', 'Unknown Task')
                        issues_in_report.append(issue_with_task)
            total_open_issues += len(issues_in_report)
            audit_reports.append({
                'name': log_name,
                'results': {
                    'issues': issues_in_report
                }
            })
        except Exception as e:
            print(f"Error processing report {report.report_type} for issues: {e}")
    recent_issues = get_recent_issues(audit_reports)
    print(f"DEBUG API: Org ID: {org_id}")
    print(f"DEBUG API: Total open issues: {total_open_issues}")
    print(f"DEBUG API: Number of reports processed: {len(reports)}")
    return jsonify({
        'open_issues': total_open_issues,
        'recent_issues': recent_issues
    })

@app.route('/api/last-audit-time', methods=['GET'])
def api_last_audit_time():
    return jsonify({
        'last_audit_time': get_last_run_time()
    })

@app.route('/api/chart-data', methods=['GET'])
def api_chart_data():
    org_id = request.args.get('org_id', type=int) or session.get('selected_org_id')
    if not org_id:
        return jsonify({
            'vulnerability_distribution': {'low': 0, 'medium': 0, 'high': 0, 'critical': 0},
            'status_distribution': {'compliant': 0, 'non-compliant': 0, 'pending': 0, 'error': 0},
            'score_history': {'dates': [], 'scores': []}
        })
    selected_org = Organization.query.get(org_id)
    if not selected_org:
        return jsonify({
            'vulnerability_distribution': {'low': 0, 'medium': 0, 'high': 0, 'critical': 0, 'info': 0},
            'status_distribution': {'compliant': 0, 'non-compliant': 0, 'pending': 0, 'error': 0},
            'score_history': {'dates': [], 'scores': []}
        })
    vulnerability_distribution = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0, 'info': 0}
    status_distribution = {'compliant': 0, 'non-compliant': 0, 'pending': 0, 'error': 0}
    # Use only the latest report for each audit type
    subq = db.session.query(
        AuditReport.report_type,
        func.max(AuditReport.timestamp).label('max_ts')
    ).filter_by(org_id=selected_org.id).group_by(AuditReport.report_type).subquery()
    reports = db.session.query(AuditReport).join(
        subq,
        (AuditReport.report_type == subq.c.report_type) & (AuditReport.timestamp == subq.c.max_ts)
    ).all()
    for report in reports:
        try:
            data = json.loads(report.data)
            for task in data:
                for result in task.get('results', []):
                    severity = result.get('severity', '').lower()
                    status = result.get('status', '').lower()
                    if severity in vulnerability_distribution:
                        vulnerability_distribution[severity] += 1
                    if status in status_distribution:
                        status_distribution[status] += 1
        except Exception as e:
            print(f"Error processing report {report.report_type} for distribution: {e}")
    score_history = ScoreHistory.query.filter_by(org_id=selected_org.id).order_by(ScoreHistory.timestamp).all()
    formatted_history = {
        'dates': [sh.timestamp.isoformat() for sh in score_history],
        'scores': [sh.score for sh in score_history]
    }
    return jsonify({
        'vulnerability_distribution': vulnerability_distribution,
        'status_distribution': status_distribution,
        'score_history': formatted_history
    })

# Import audit endpoints
exec(open(BASE_DIR / 'frontend' / 'audit_endpoints.py').read())

# Update run_audit function to emit socket events
@app.route('/run-audit', methods=['POST'])
def run_audit():
    try:
        audit_type = request.json.get('type', 'all')  # 'all' or specific module name
        org_id = request.json.get('org_id') or session.get('selected_org_id')
        
        if not org_id:
            return jsonify({"status": "error", "message": "No organization selected"})
            
        org_obj = Organization.query.get(org_id)
        if not org_obj:
            return jsonify({"status": "error", "message": "Organization not found"})
        
        # Import audit functions
        sys.path.append(str(BASE_DIR / "backend" / "audits"))
        import access_control_audit
        import configuration_visibility_audit
        import branch_pr_protection_audit
        import secret_scanning_leak_detection
        import dependency_package_vulnerability_audit
        import ci_cd_github_actions_audit
        import code_commit_review_audit
        
        audit_functions = [
            ("1.access_control_audit", access_control_audit.run_access_control_audit),
            ("2.configuration_visibility_audit", configuration_visibility_audit.run_configuration_visibility_audit),
            ("3.branch_pr_protection_audit", branch_pr_protection_audit.run_branch_pr_protection_audit),
            ("4.secret_scanning_leak_detection", secret_scanning_leak_detection.run_secret_scanning_audit),
            ("5.dependency_package_vulnerability_audit", dependency_package_vulnerability_audit.run_dependency_audit),
            ("6.ci_cd_github_actions_audit", ci_cd_github_actions_audit.run_ci_cd_audit),
            ("7.code_commit_review_audit", code_commit_review_audit.run_code_commit_review_audit)
        ]
        
        if audit_type == 'all':
            audit_id = audit_controller.start_all_audits_parallel(audit_functions, org_obj)
        else:
            # Find specific audit function
            audit_func = None
            for name, func in audit_functions:
                if name == audit_type:
                    audit_func = func
                    break
            
            if not audit_func:
                return jsonify({"status": "error", "message": "Invalid audit type"})
                
            audit_id = audit_controller.start_individual_audit(audit_type, audit_func, org_obj)
        
        return jsonify({
            "status": "success",
            "audit_id": audit_id,
            "message": f"Started {audit_type} audit"
        })
        
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        })

@app.route('/run_scan', methods=['POST'])
def run_scan():
    org_id = request.form.get('org_id', type=int)
    org = Organization.query.get(org_id) if org_id else None
    if not org:
        return redirect(url_for('dashboard'))
    # Run the audit script as a subprocess, passing the org name and token as env vars
    import subprocess
    import sys
    import os
    script_path = os.path.join(os.path.dirname(__file__), '..', 'backend', 'audits', 'run_audits.py')
    env = os.environ.copy()
    env['GITHUB_ORG'] = org.name
    env['GITHUB_TOKEN'] = org.github_token
    subprocess.run([sys.executable, script_path], env=env)
    return redirect(url_for('dashboard', org_id=org.id))

# --- Organization Management Routes ---
from sqlalchemy.exc import IntegrityError

@app.route('/organizations')
def list_organizations():
    orgs = Organization.query.all()
    return render_template('organizations.html', organizations=orgs)

@app.route('/organizations/add', methods=['GET', 'POST'])
def add_organization():
    if request.method == 'POST':
        name = request.form.get('name')
        github_token = request.form.get('github_token')
        if not name or not github_token:
            return render_template('organizations.html', organizations=Organization.query.all(), error='All fields are required.')
        org = Organization(name=name, github_token=github_token)
        db.session.add(org)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return render_template('organizations.html', organizations=Organization.query.all(), error='Organization name must be unique.')
        return redirect(url_for('list_organizations'))
    return render_template('organizations.html', organizations=Organization.query.all())

@app.route('/organizations/edit/<int:org_id>', methods=['GET', 'POST'])
def edit_organization(org_id):
    org = Organization.query.get_or_404(org_id)
    if request.method == 'POST':
        org.name = request.form.get('name')
        org.github_token = request.form.get('github_token')
        db.session.commit()
        return redirect(url_for('list_organizations'))
    return render_template('organizations.html', organizations=Organization.query.all(), edit_org=org)

@app.route('/organizations/delete/<int:org_id>', methods=['POST'])
def delete_organization(org_id):
    org = Organization.query.get_or_404(org_id)
    db.session.delete(org)
    db.session.commit()
    return redirect(url_for('list_organizations'))

@app.route('/sbom-viewer')
def sbom_viewer():
    org_id = request.args.get('org_id', type=int) or session.get('selected_org_id')
    selected_org = Organization.query.get(org_id) if org_id else None
    
    if not selected_org:
        organizations = Organization.query.all()
        if organizations:
            selected_org = organizations[0]
            session['selected_org_id'] = selected_org.id
        else:
            return "No organizations found", 404
    
    # Get SBOM reports for the selected organization
    sbom_reports = SBOMReport.query.filter_by(org_id=selected_org.id).order_by(SBOMReport.timestamp.desc()).all()
    
    return render_template('sbom_viewer.html',
                          selected_org=selected_org,
                          sbom_reports=sbom_reports)

@app.route('/api/sbom-report/<int:report_id>')
def get_sbom_report(report_id):
    try:
        report = SBOMReport.query.get_or_404(report_id)
        return jsonify({
            'success': True,
            'html_content': report.html_content,
            'repo_name': report.repo_name,
            'timestamp': report.timestamp.isoformat()
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500

@app.route('/api/sbom-report/<int:report_id>/preview')
def get_sbom_preview(report_id):
    """Get a lightweight preview of the SBOM report for faster loading"""
    try:
        report = SBOMReport.query.get_or_404(report_id)
        
        # Create a simple preview instead of full HTML
        preview_html = f"""
        <div class="text-center py-5">
            <i class="bi bi-file-earmark-text fs-1 text-primary mb-3"></i>
            <h4>SBOM Report Preview</h4>
            <p class="text-muted">Repository: {report.repo_name}</p>
            <p class="text-muted">Generated: {report.timestamp.strftime('%B %d, %Y at %I:%M %p')}</p>
            <button class="btn btn-primary" onclick="window.open('/sbom-report/{report_id}', '_blank')">
                <i class="bi bi-eye me-2"></i>View Full Report
            </button>
        </div>
        """
        
        return jsonify({
            'success': True,
            'preview_html': preview_html,
            'repo_name': report.repo_name,
            'timestamp': report.timestamp.isoformat()
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500

@app.route('/sbom-report/<int:report_id>')
def view_sbom_report(report_id):
    try:
        report = SBOMReport.query.get_or_404(report_id)
        return render_template('sbom_report_viewer.html',
                              report=report,
                              html_content=report.html_content)
    except Exception as e:
        return f"Error loading SBOM report: {str(e)}", 500

@app.route('/api/sbom-report/<int:report_id>/download')
def download_sbom_report(report_id):
    try:
        report = SBOMReport.query.get_or_404(report_id)
        
        # Create response with HTML content
        response = make_response(report.html_content)
        response.headers['Content-Type'] = 'text/html'
        response.headers['Content-Disposition'] = f'attachment; filename=sbom-{report.repo_name}.html'
        
        return response
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500

@app.route('/api/sbom-report/<int:report_id>/json')
def get_sbom_json(report_id):
    try:
        report = SBOMReport.query.get_or_404(report_id)
        return jsonify({
            'success': True,
            'json_data': report.json_data,
            'repo_name': report.repo_name,
            'timestamp': report.timestamp.isoformat()
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500

@app.route('/api/sbom-regenerate/<int:org_id>', methods=['POST'])
def regenerate_sbom_reports(org_id):
    try:
        org = Organization.query.get_or_404(org_id)
        sbom_reports = SBOMReport.query.filter_by(org_id=org_id).all()
        
        if not sbom_reports:
            return jsonify({
                'success': False,
                'message': 'No SBOM reports found for this organization'
            }), 404
        
        # Import the SBOM generation function
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).parent.parent / "backend" / "audits"))
        from sbom import generate_sbom_html
        
        # Create temporary directory for regeneration
        import tempfile
        
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_input = Path(temp_dir) / "input"
            temp_output = Path(temp_dir) / "output"
            temp_input.mkdir()
            temp_output.mkdir()
            
            # Write JSON files to temp directory
            for report in sbom_reports:
                json_file = temp_input / f"{report.repo_name}.json"
                with open(json_file, 'w', encoding='utf-8') as f:
                    f.write(report.json_data)
            
            # Generate HTML reports
            # Import path utilities
            sys.path.append(str(Path(__file__).parent.parent / "backend"))
            from utils.path_utils import get_sunshine_script_path
            sunshine_script = get_sunshine_script_path()
            generated_reports = generate_sbom_html(temp_input, temp_output, sunshine_script)
            
            # Update database with new HTML content
            updated_count = 0
            for report in generated_reports:
                try:
                    with open(report['html_file'], 'r', encoding='utf-8') as f:
                        html_content = f.read()
                    
                    # Find and update the corresponding database record
                    db_report = SBOMReport.query.filter_by(
                        org_id=org_id,
                        repo_name=report['repo_name']
                    ).first()
                    
                    if db_report:
                        db_report.html_content = html_content
                        db_report.timestamp = datetime.now()
                        updated_count += 1
                
                except Exception as e:
                    print(f"Error updating SBOM report {report['repo_name']}: {e}")
            
            db.session.commit()
            
            return jsonify({
                'success': True,
                'message': f'Successfully regenerated {updated_count} SBOM reports for {org.name}'
            })
    
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500

if __name__ == '__main__':
    socketio.run(app, debug=True)
