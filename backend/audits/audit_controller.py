import threading
import time
import json
import sys
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from flask_socketio import emit
from typing import Dict, List, Callable

# Add utils to path for database operations
sys.path.append(str(Path(__file__).parent.parent / "utils"))
from db_writer import save_audit_report_to_db

# Global state for pause/stop functionality
current_audit_state = 'running'

class AuditController:
    def __init__(self, socketio):
        self.socketio = socketio
        self.running_audits = {}
        self.audit_states = {}
        self.executor = ThreadPoolExecutor(max_workers=7)
        
    def emit_log(self, audit_id: str, message: str, level: str = "info", details: Dict = None):
        """Emit real-time log to dashboard"""
        log_data = {
            'audit_id': audit_id,
            'timestamp': datetime.now().isoformat(),
            'message': message,
            'level': level,
            'details': details or {}
        }
        self.socketio.emit('audit_log', log_data)
        
    def start_individual_audit(self, audit_name: str, audit_func: Callable, org_obj):
        """Start individual audit with pause/resume/stop capability"""
        audit_id = f"{audit_name}_{int(time.time())}"
        
        self.audit_states[audit_id] = {
            'status': 'running',
            'progress': 0,
            'current_task': None,
            'results': [],
            'start_time': datetime.now()
        }
        
        def run_audit():
            try:
                self.emit_log(audit_id, f"Starting {audit_name}", "info")
                
                # Get audit function and run with logging
                report = self._run_audit_with_logging(audit_func, audit_id, audit_name, org_obj)
                
                self.audit_states[audit_id]['status'] = 'completed'
                self.audit_states[audit_id]['results'] = report
                self.emit_log(audit_id, f"Completed {audit_name}", "success")
                
                return report
                
            except Exception as e:
                self.audit_states[audit_id]['status'] = 'error'
                self.emit_log(audit_id, f"Error in {audit_name}: {str(e)}", "error")
                return None
        
        future = self.executor.submit(run_audit)
        self.running_audits[audit_id] = future
        return audit_id
        
    def start_all_audits_parallel(self, audit_functions: List, org_obj):
        """Start all audits in parallel"""
        audit_id = f"all_audits_{int(time.time())}"
        
        self.audit_states[audit_id] = {
            'status': 'running',
            'progress': 0,
            'sub_audits': {},
            'start_time': datetime.now()
        }
        
        def run_all_parallel():
            try:
                self.emit_log(audit_id, "Starting all audits in parallel", "info")
                
                futures = {}
                for audit_name, audit_func in audit_functions:
                    sub_audit_id = f"{audit_name}_{int(time.time())}"
                    self.audit_states[audit_id]['sub_audits'][sub_audit_id] = {
                        'name': audit_name,
                        'status': 'running'
                    }
                    
                    future = self.executor.submit(
                        self._run_audit_with_logging, 
                        audit_func, 
                        sub_audit_id, 
                        audit_name,
                        org_obj
                    )
                    futures[future] = (audit_name, sub_audit_id)
                
                completed_count = 0
                total_count = len(futures)
                all_results = {}
                
                for future in as_completed(futures):
                    audit_name, sub_audit_id = futures[future]
                    try:
                        result = future.result()
                        all_results[audit_name] = result
                        self.audit_states[audit_id]['sub_audits'][sub_audit_id]['status'] = 'completed'
                        completed_count += 1
                        
                        progress = (completed_count / total_count) * 100
                        self.audit_states[audit_id]['progress'] = progress
                        
                        self.emit_log(audit_id, f"Completed {audit_name} ({completed_count}/{total_count})", "success")
                        
                    except Exception as e:
                        self.audit_states[audit_id]['sub_audits'][sub_audit_id]['status'] = 'error'
                        self.emit_log(audit_id, f"Error in {audit_name}: {str(e)}", "error")
                
                self.audit_states[audit_id]['status'] = 'completed'
                self.emit_log(audit_id, "All audits completed", "success")
                return all_results
                
            except Exception as e:
                self.audit_states[audit_id]['status'] = 'error'
                self.emit_log(audit_id, f"Error in parallel execution: {str(e)}", "error")
                return None
        
        future = self.executor.submit(run_all_parallel)
        self.running_audits[audit_id] = future
        return audit_id
    
    def _run_audit_with_logging(self, audit_func: Callable, audit_id: str, audit_name: str, org_obj=None):
        """Run audit function with detailed logging"""
        import sys
        import logging
        
        # Initialize audit state
        import audit_controller
        audit_controller.current_audit_state = 'running'
        
        self.emit_log(audit_id, f"Starting {audit_name}", "info")
        
        # Create a custom log handler to capture logs from the audit function
        class SocketLogHandler(logging.Handler):
            def __init__(self, controller, audit_id):
                super().__init__()
                self.controller = controller
                self.audit_id = audit_id
                
            def emit(self, record):
                try:
                    msg = self.format(record)
                    level = 'error' if record.levelno >= logging.ERROR else 'warning' if record.levelno >= logging.WARNING else 'info'
                    self.controller.emit_log(self.audit_id, msg, level)
                except Exception:
                    pass
        
        # Get only the specific logger for this audit
        logger_map = {
            "1.access_control_audit": "1.access_control_audit_report.log",
            "2.configuration_visibility_audit": "2.configuration_visibility_audit_report.log", 
            "3.branch_pr_protection_audit": "3.branch_pr_protection_audit_report.log",
            "4.secret_scanning_leak_detection": "4.secret_scanning_leak_detection_audit_report.log",
            "5.dependency_package_vulnerability_audit": "5.dependency_package_vulnerability_audit_report.log",
            "6.ci_cd_github_actions_audit": "6.ci_cd_github_actions_audit_report.log",
            "7.code_commit_review_audit": "7.code_commit_review_audit_report.log"
        }
        
        logger_name = logger_map.get(audit_name, "1.access_control_audit_report.log")
        audit_logger = logging.getLogger(logger_name)
        
        socket_handler = SocketLogHandler(self, audit_id)
        socket_handler.setLevel(logging.INFO)
        audit_logger.addHandler(socket_handler)
        
        # Patch format_result to capture individual checks
        original_format_result = None
        try:
            module_name = audit_func.__module__
            if module_name and module_name in sys.modules:
                module = sys.modules[module_name]
                if hasattr(module, 'format_result'):
                    original_format_result = module.format_result
                    
                    def logged_format_result(entity, status, severity, reason, **kwargs):
                        result = original_format_result(entity, status, severity, reason, **kwargs)
                        
                        # Emit detailed log for each check
                        log_level = 'success' if status == 'compliant' else 'warning' if status == 'non-compliant' else 'error' if status == 'error' else 'info'
                        self.emit_log(audit_id, f"✓ {entity}: {status} - {reason}", log_level, {
                            'entity': entity,
                            'status': status,
                            'severity': severity,
                            'reason': reason
                        })
                        return result
                    
                    module.format_result = logged_format_result
            
            # Run the actual audit function
            result = audit_func()
            
            # Save result to database
            try:
                if result and hasattr(org_obj, 'id'):
                    db_result = save_audit_report_to_db(result, audit_name, org_id=org_obj.id)
                    self.emit_log(audit_id, f"Saved to database: {db_result}", "success")
                elif result and hasattr(org_obj, 'name'):
                    db_result = save_audit_report_to_db(result, audit_name, org_name=org_obj.name)
                    self.emit_log(audit_id, f"Saved to database: {db_result}", "success")
                else:
                    self.emit_log(audit_id, "Warning: Could not save to database - no organization info", "warning")
            except Exception as db_error:
                self.emit_log(audit_id, f"Database save failed: {str(db_error)}", "error")
                # Continue execution even if database save fails
            
            self.emit_log(audit_id, f"Completed {audit_name} successfully", "success")
            return result
        except Exception as e:
            error_msg = str(e)
            if "Failed to resolve" in error_msg or "nodename nor servname" in error_msg:
                self.emit_log(audit_id, f"Network connectivity issue in {audit_name}: Check internet connection", "error")
            else:
                self.emit_log(audit_id, f"Error in {audit_name}: {error_msg}", "error")
            raise
        finally:
            # Remove our handler
            audit_logger.removeHandler(socket_handler)
            # Restore original format_result
            if original_format_result and module_name in sys.modules:
                sys.modules[module_name].format_result = original_format_result
    
    def pause_audit(self, audit_id: str):
        """Pause running audit"""
        if audit_id in self.audit_states:
            self.audit_states[audit_id]['status'] = 'paused'
            # Set global state for audit functions to check
            import sys
            import audit_controller
            audit_controller.current_audit_state = 'paused'
            self.emit_log(audit_id, "Audit paused", "warning")
            return True
        return False
    
    def resume_audit(self, audit_id: str):
        """Resume paused audit"""
        if audit_id in self.audit_states and self.audit_states[audit_id]['status'] == 'paused':
            self.audit_states[audit_id]['status'] = 'running'
            # Set global state for audit functions to check
            import sys
            import audit_controller
            audit_controller.current_audit_state = 'running'
            self.emit_log(audit_id, "Audit resumed", "info")
            return True
        return False
    
    def stop_audit(self, audit_id: str):
        """Stop running audit"""
        if audit_id in self.running_audits:
            future = self.running_audits[audit_id]
            future.cancel()
            self.audit_states[audit_id]['status'] = 'stopped'
            # Set global state for audit functions to check
            import sys
            import audit_controller
            audit_controller.current_audit_state = 'stopped'
            self.emit_log(audit_id, "Audit stopped", "warning")
            del self.running_audits[audit_id]
            return True
        return False
    
    def get_audit_status(self, audit_id: str):
        """Get current audit status"""
        return self.audit_states.get(audit_id, {})
    
    def get_all_audit_statuses(self):
        """Get all audit statuses"""
        return self.audit_states