// Audit Control JavaScript
class AuditController {
    constructor() {
        this.socket = io();
        this.currentAuditId = null;
        this.auditLogs = [];
        this.initializeSocketListeners();
        this.initializeUI();
    }

    initializeSocketListeners() {
        this.socket.on('connect', () => {
            console.log('Connected to audit logs');
        });

        this.socket.on('audit_log', (data) => {
            this.addLogEntry(data);
        });

        this.socket.on('disconnect', () => {
            console.log('Disconnected from audit logs');
        });
    }

    initializeUI() {
        // UI elements are now in the template, just bind event listeners
        this.bindEventListeners();
    }

    bindEventListeners() {
        // Original run audit button
        const runAuditBtn = document.getElementById('runAuditBtn');
        if (runAuditBtn) {
            runAuditBtn.addEventListener('click', () => this.runAllAudits());
        }

        // Individual audit run
        document.getElementById('run-individual-audit').addEventListener('click', (e) => {
            const selectedModule = document.getElementById('audit-module-select').value;
            if (selectedModule) {
                // Show loading state
                const button = e.target;
                const originalText = button.innerHTML;
                button.innerHTML = '<i class="bi bi-hourglass-split"></i> Running...';
                button.disabled = true;
                
                if (selectedModule === 'all') {
                    this.runAllAudits();
                } else {
                    this.runIndividualAudit(selectedModule);
                }
                
                // Reset button after 3 seconds
                setTimeout(() => {
                    button.innerHTML = originalText;
                    button.disabled = false;
                }, 3000);
            } else {
                alert('Please select a module to run');
            }
        });

        // Control buttons
        document.getElementById('pause-audit').addEventListener('click', () => this.pauseAudit());
        document.getElementById('resume-audit').addEventListener('click', () => this.resumeAudit());
        document.getElementById('stop-audit').addEventListener('click', () => this.stopAudit());

        // Log controls
        document.getElementById('clear-logs').addEventListener('click', () => this.clearLogs());
        document.getElementById('export-logs').addEventListener('click', () => this.exportLogs());
    }

    runAllAudits() {
        this.clearLogs();
        
        fetch('/run-audit', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                type: 'all',
                org_id: this.getSelectedOrgId()
            })
        })
        .then(response => response.json())
        .then(data => {
            if (data.status === 'success') {
                this.currentAuditId = data.audit_id;
                this.updateStatus('running', 'Running All Audits');
                this.addLogEntry({
                    message: 'Started all audits in parallel',
                    level: 'info',
                    timestamp: new Date().toISOString()
                });
            } else {
                this.addLogEntry({
                    message: `Error: ${data.message}`,
                    level: 'error',
                    timestamp: new Date().toISOString()
                });
            }
        })
        .catch(error => {
            this.addLogEntry({
                message: `Network error: ${error.message}`,
                level: 'error',
                timestamp: new Date().toISOString()
            });
        });
    }

    runIndividualAudit(moduleName) {
        this.clearLogs();
        
        fetch('/run-audit', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                type: moduleName,
                org_id: this.getSelectedOrgId()
            })
        })
        .then(response => response.json())
        .then(data => {
            if (data.status === 'success') {
                this.currentAuditId = data.audit_id;
                this.updateStatus('running', `Running ${moduleName}`);
                
                // Force show progress bar with debugging
                const progressBar = document.getElementById('audit-progress-control');
                console.log('Progress bar element:', progressBar);
                if (progressBar) {
                    progressBar.style.display = 'block';
                    progressBar.style.visibility = 'visible';
                    progressBar.style.height = '20px';
                    progressBar.style.backgroundColor = '#e9ecef';
                    progressBar.style.borderRadius = '0.375rem';
                    progressBar.style.marginTop = '10px';
                    
                    const progressBarInner = progressBar.querySelector('.progress-bar');
                    console.log('Progress bar inner:', progressBarInner);
                    if (progressBarInner) {
                        progressBarInner.className = 'progress-bar progress-bar-striped progress-bar-animated bg-primary';
                        progressBarInner.style.width = '100%';
                        progressBarInner.style.height = '100%';
                        progressBarInner.style.backgroundColor = '#0d6efd';
                    }
                } else {
                    console.error('Progress bar element not found!');
                }
                
                this.addLogEntry({
                    message: `Started ${moduleName}`,
                    level: 'info',
                    timestamp: new Date().toISOString()
                });
            } else {
                this.addLogEntry({
                    message: `Error: ${data.message}`,
                    level: 'error',
                    timestamp: new Date().toISOString()
                });
            }
        });
    }

    pauseAudit() {
        if (!this.currentAuditId) return;
        
        fetch(`/audit-control/pause/${this.currentAuditId}`, {
            method: 'POST'
        })
        .then(response => response.json())
        .then(data => {
            if (data.status === 'success') {
                this.updateStatus('paused', 'Audit Paused');
            }
        });
    }

    resumeAudit() {
        if (!this.currentAuditId) return;
        
        fetch(`/audit-control/resume/${this.currentAuditId}`, {
            method: 'POST'
        })
        .then(response => response.json())
        .then(data => {
            if (data.status === 'success') {
                this.updateStatus('running', 'Audit Resumed');
            }
        });
    }

    stopAudit() {
        if (!this.currentAuditId) return;
        
        fetch(`/audit-control/stop/${this.currentAuditId}`, {
            method: 'POST'
        })
        .then(response => response.json())
        .then(data => {
            if (data.status === 'success') {
                this.updateStatus('stopped', 'Audit Stopped');
                this.currentAuditId = null;
            }
        });
    }

    addLogEntry(logData) {
        const logsContainer = document.getElementById('audit-logs');
        const timestamp = new Date(logData.timestamp).toLocaleTimeString();
        
        const levelClass = {
            'info': 'text-info',
            'success': 'text-success',
            'warning': 'text-warning',
            'error': 'text-danger'
        }[logData.level] || 'text-muted';

        const logEntry = document.createElement('div');
        logEntry.className = 'log-entry mb-1';
        logEntry.innerHTML = `
            <span class="text-muted">[${timestamp}]</span>
            <span class="${levelClass}">[${logData.level.toUpperCase()}]</span>
            <span>${logData.message}</span>
            ${logData.details ? `<div class="ms-4 text-muted small">${JSON.stringify(logData.details, null, 2)}</div>` : ''}
        `;

        logsContainer.appendChild(logEntry);
        logsContainer.scrollTop = logsContainer.scrollHeight;

        this.auditLogs.push(logData);
    }

    updateStatus(status, message) {
        const statusBadge = document.getElementById('audit-status-badge');
        const progressBar = document.getElementById('audit-progress-control');
        
        const statusClasses = {
            'running': 'bg-primary',
            'paused': 'bg-warning',
            'stopped': 'bg-danger',
            'completed': 'bg-success',
            'error': 'bg-danger'
        };

        statusBadge.className = `badge ${statusClasses[status] || 'bg-secondary'}`;
        statusBadge.textContent = message;

        if (status === 'running') {
            progressBar.style.display = 'block';
            progressBar.style.visibility = 'visible';
            const progressBarInner = progressBar.querySelector('.progress-bar');
            if (progressBarInner) {
                progressBarInner.className = 'progress-bar progress-bar-striped progress-bar-animated bg-primary';
                progressBarInner.style.width = '100%';
                progressBarInner.setAttribute('aria-valuenow', '100');
            }
        } else if (status === 'completed' || status === 'stopped') {
            progressBar.style.display = 'none';
        } else if (status === 'paused') {
            progressBar.style.display = 'block';
            progressBar.style.visibility = 'visible';
            const progressBarInner = progressBar.querySelector('.progress-bar');
            if (progressBarInner) {
                progressBarInner.className = 'progress-bar bg-warning';
                progressBarInner.style.width = '100%';
            }
        }
    }



    clearLogs() {
        document.getElementById('audit-logs').innerHTML = '<div class="text-muted">Audit logs will appear here...</div>';
        this.auditLogs = [];
    }

    exportLogs() {
        const logsText = this.auditLogs.map(log => 
            `[${log.timestamp}] [${log.level.toUpperCase()}] ${log.message}`
        ).join('\n');
        
        const blob = new Blob([logsText], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `audit-logs-${new Date().toISOString().split('T')[0]}.txt`;
        a.click();
        URL.revokeObjectURL(url);
    }

    getSelectedOrgId() {
        const orgSelect = document.getElementById('org_id');
        return orgSelect ? orgSelect.value : null;
    }
}

// Initialize audit controller when DOM is loaded
document.addEventListener('DOMContentLoaded', function() {
    window.auditController = new AuditController();
});