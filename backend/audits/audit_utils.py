"""
Shared utilities for audit modules
"""
import time
import sys
from utils.logging_setup import get_logger

def check_audit_state(logger=None):
    """Check if audit should pause or stop"""
    try:
        import audit_controller
        state = getattr(audit_controller, 'current_audit_state', 'running')
        
        if state == 'stopped':
            if logger:
                logger.info("Audit stopped by user")
            return 'stopped'
        elif state == 'paused':
            if logger:
                logger.info("Audit paused, waiting...")
            while state == 'paused':
                time.sleep(1)
                state = getattr(audit_controller, 'current_audit_state', 'running')
                if state == 'stopped':
                    if logger:
                        logger.info("Audit stopped while paused")
                    return 'stopped'
            if logger:
                logger.info("Audit resumed")
    except ImportError:
        pass
    return 'running'