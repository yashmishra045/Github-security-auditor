document.addEventListener('DOMContentLoaded', function() {
    // Theme switcher with smooth transition
    const themeSwitch = document.getElementById('themeSwitch');
    const lightTheme = document.getElementById('light-theme');
    const darkTheme = document.getElementById('dark-theme');
    
    if (themeSwitch) {
        // Check for saved theme preference or system preference
        const prefersDarkScheme = window.matchMedia('(prefers-color-scheme: dark)');
        const savedTheme = localStorage.getItem('darkTheme');
        
        if (savedTheme === 'true' || (savedTheme === null && prefersDarkScheme.matches)) {
            themeSwitch.checked = true;
            lightTheme.disabled = true;
            darkTheme.disabled = false;
            document.body.classList.add('dark-theme');
            document.documentElement.setAttribute('data-bs-theme', 'dark');
        }
        
        themeSwitch.addEventListener('change', function() {
            // Add transition class for smooth theme change
            document.body.classList.add('theme-transition');
            
            if (this.checked) {
                lightTheme.disabled = true;
                darkTheme.disabled = false;
                document.body.classList.add('dark-theme');
                document.documentElement.setAttribute('data-bs-theme', 'dark');
                localStorage.setItem('darkTheme', 'true');
            } else {
                lightTheme.disabled = false;
                darkTheme.disabled = true;
                document.body.classList.remove('dark-theme');
                document.documentElement.setAttribute('data-bs-theme', 'light');
                localStorage.setItem('darkTheme', 'false');
            }
            
            // Remove transition class after animation completes
            setTimeout(() => {
                document.body.classList.remove('theme-transition');
            }, 500);
        });
        
        // Listen for system preference changes
        prefersDarkScheme.addEventListener('change', (e) => {
            if (localStorage.getItem('darkTheme') === null) {
                if (e.matches) {
                    themeSwitch.checked = true;
                    lightTheme.disabled = true;
                    darkTheme.disabled = false;
                    document.body.classList.add('dark-theme');
                    document.documentElement.setAttribute('data-bs-theme', 'dark');
                } else {
                    themeSwitch.checked = false;
                    lightTheme.disabled = false;
                    darkTheme.disabled = true;
                    document.body.classList.remove('dark-theme');
                    document.documentElement.setAttribute('data-bs-theme', 'light');
                }
            }
        });
    }

    // Run audit button with progress tracking
    const runAuditBtn = document.getElementById('runAuditBtn');
    if (runAuditBtn) {
        runAuditBtn.addEventListener('click', function() {
            const originalText = this.innerHTML;
            const progressContainer = document.createElement('div');
            progressContainer.id = 'auditProgressContainer';
            progressContainer.className = 'audit-progress-container mt-3 animate__animated animate__fadeIn';
            progressContainer.innerHTML = `
                <div class="progress" style="height: 10px;">
                    <div id="auditProgressBar" class="progress-bar progress-bar-striped progress-bar-animated" 
                         role="progressbar" style="width: 0%" aria-valuenow="0" aria-valuemin="0" aria-valuemax="100"></div>
                </div>
                <div id="auditStatusText" class="text-center mt-2 small">Initializing audit...</div>
            `;
            
            // Add progress container after the button (check if it doesn't already exist)
            if (!document.getElementById('auditProgressContainer')) {
                this.parentNode.appendChild(progressContainer);
            }
            
            // Update button state
            this.innerHTML = `
                <span class="spinner-border spinner-border-sm" role="status" aria-hidden="true"></span>
                <span class="ms-2">Running Audit...</span>
            `;
            this.disabled = true;
            
            // Show audit running indicator in navbar
            const auditIndicator = document.getElementById('audit-running-indicator');
            if (auditIndicator) auditIndicator.classList.remove('d-none');
            
            // Start the audit
            fetch('/run-audit', { method: 'POST' })
                .then(response => response.json())
                .then(data => {
                    if (data.status === 'success') {
                        // Update progress to 100%
                        updateAuditProgress(100, 'Audit completed successfully!');
                        
                        // Show success notification (do NOT call addNotification here, let Socket.IO handle it)
                        // Update dashboard data without full page reload
                        setTimeout(() => {
                            updateDashboardData();
                            
                            // Remove progress container with animation
                            progressContainer.classList.remove('animate__fadeIn');
                            progressContainer.classList.add('animate__fadeOut');
                            setTimeout(() => progressContainer.remove(), 500);
                        }, 1000);
                    } else {
                        updateAuditProgress(100, 'Error: ' + data.message, true);
                        showToast('Error running audit: ' + data.message, 'danger');
                    }
                })
                .catch(error => {
                    updateAuditProgress(100, 'Error: ' + error.message, true);
                    showToast('Error: ' + error.message, 'danger');
                })
                .finally(() => {
                    this.innerHTML = originalText;
                    this.disabled = false;
                    // Hide audit running indicator in navbar
                    const auditIndicator = document.getElementById('audit-running-indicator');
                    if (auditIndicator) auditIndicator.classList.add('d-none');
                });
                
            // Simulate progress updates
            simulateAuditProgress();
        });
    }
    
    /**
     * Update the audit progress bar and status text
     * @param {number} percent - Progress percentage (0-100)
     * @param {string} statusText - Status text to display
     * @param {boolean} isError - Whether this is an error status
     */
    function updateAuditProgress(percent, statusText, isError = false) {
        const progressBar = document.getElementById('auditProgressBar');
        const statusTextEl = document.getElementById('auditStatusText');
        
        if (progressBar && statusTextEl) {
            progressBar.style.width = `${percent}%`;
            progressBar.setAttribute('aria-valuenow', percent);
            
            if (isError) {
                progressBar.classList.remove('bg-primary', 'bg-success');
                progressBar.classList.add('bg-danger');
            } else if (percent === 100) {
                progressBar.classList.remove('bg-primary', 'progress-bar-animated');
                progressBar.classList.add('bg-success');
            }
            
            statusTextEl.textContent = statusText;
            if (isError) {
                statusTextEl.classList.add('text-danger');
            } else if (percent === 100) {
                statusTextEl.classList.add('text-success');
            }
        }
    }
    
    /**
     * Simulate audit progress updates
     */
    function simulateAuditProgress() {
        const stages = [
            { percent: 10, text: 'Connecting to GitHub API...' },
            { percent: 20, text: 'Fetching organization repositories...' },
            { percent: 30, text: 'Analyzing access control settings...' },
            { percent: 40, text: 'Checking branch protection rules...' },
            { percent: 50, text: 'Scanning for secrets and vulnerabilities...' },
            { percent: 60, text: 'Analyzing dependencies...' },
            { percent: 70, text: 'Checking CI/CD configurations...' },
            { percent: 80, text: 'Reviewing code security settings...' },
            { percent: 90, text: 'Generating security score...' },
            { percent: 95, text: 'Finalizing audit report...' }
        ];
        
        let currentStage = 0;
        
        const progressInterval = setInterval(() => {
            if (currentStage < stages.length) {
                const stage = stages[currentStage];
                updateAuditProgress(stage.percent, stage.text);
                currentStage++;
            } else {
                clearInterval(progressInterval);
            }
        }, 2000);
        
        // Clear interval if it's still running after 30 seconds
        setTimeout(() => clearInterval(progressInterval), 30000);
    }

    // Initialize tooltips
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
    
    // Add animation to cards
    document.querySelectorAll('.card').forEach((card, index) => {
        card.classList.add('animate__animated', 'animate__fadeIn');
        card.style.animationDelay = `${index * 0.1}s`;
    });
    
    // Add scroll reveal effect to sections
    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                entry.target.classList.add('animate__animated', 'animate__fadeInUp');
                observer.unobserve(entry.target);
            }
        });
    }, { threshold: 0.1 });
    
    document.querySelectorAll('.reveal-section').forEach(section => {
        observer.observe(section);
    });
    
    // Initialize data tables with performance optimizations for large datasets
    if (typeof $.fn.DataTable !== 'undefined') {
        $('.data-table').each(function() {
            if (!$.fn.DataTable.isDataTable(this)) {
                $(this).DataTable({
                    responsive: true,
                    pageLength: 25,
                    lengthMenu: [[25, 50, 100, -1], [25, 50, 100, "All"]],
                    deferRender: true,
                    processing: true,
                    scrollY: '400px',
                    scrollCollapse: true,
                    language: {
                        search: "<i class='bi bi-search'></i>",
                        searchPlaceholder: "Search...",
                        processing: "<div class='spinner-border spinner-border-sm' role='status'><span class='visually-hidden'>Loading...</span></div> Processing..."
                    },
                    columnDefs: [{
                        targets: '_all',
                        render: function(data, type, row) {
                            if (type === 'display' && data && data.length > 100) {
                                return '<span title="' + data + '">' + data.substr(0, 100) + '...</span>';
                            }
                            return data;
                        }
                    }]
                });
            }
        });
    }
});

/**
 * Update dashboard data without page reload (optimized for large datasets)
 */
function updateDashboardData() {
    const urlParams = new URLSearchParams(window.location.search);
    const orgId = urlParams.get('org_id');
    
    // Use Promise.allSettled for better error handling and parallel requests
    const requests = [
        fetch(`/api/security-score${orgId ? `?org_id=${orgId}` : ''}`),
        fetch(`/api/issues${orgId ? `?org_id=${orgId}` : ''}`),
        fetch('/api/last-audit-time'),
        fetch(`/api/chart-data${orgId ? `?org_id=${orgId}` : ''}`)
    ];
    
    Promise.allSettled(requests.map(req => req.then(res => res.json())))
        .then(results => {
            // Security score
            if (results[0].status === 'fulfilled') {
                const scoreElement = document.getElementById('securityScore');
                if (scoreElement) {
                    const currentScore = parseInt(scoreElement.textContent) || 0;
                    const newScore = results[0].value.current_score;
                    animateCounter(scoreElement, currentScore, newScore, 1000);
                    updateScoreColor(scoreElement, newScore);
                }
            }
            
            // Issues count
            if (results[1].status === 'fulfilled') {
                const issuesElement = document.getElementById('openIssues');
                if (issuesElement) {
                    const currentIssues = parseInt(issuesElement.textContent) || 0;
                    animateCounter(issuesElement, currentIssues, results[1].value.open_issues, 1000);
                }
            }
            
            // Last audit time
            if (results[2].status === 'fulfilled') {
                const timeElement = document.getElementById('lastAuditTime');
                if (timeElement) {
                    timeElement.textContent = results[2].value.last_audit_time;
                }
            }
            
            // Chart data (throttled updates for performance)
            if (results[3].status === 'fulfilled') {
                const data = results[3].value;
                requestAnimationFrame(() => updateChartsThrottled(data));
            }
        })
        .catch(error => console.error('Error updating dashboard:', error));
}

// Throttled chart updates to prevent UI blocking
let chartUpdateTimeout;
function updateChartsThrottled(data) {
    clearTimeout(chartUpdateTimeout);
    chartUpdateTimeout = setTimeout(() => {
        try {
            let scoreHistory = data.score_history;
            if (Array.isArray(scoreHistory)) {
                scoreHistory = {
                    dates: scoreHistory.slice(-20).map(entry => new Date(entry.timestamp).toLocaleDateString()),
                    scores: scoreHistory.slice(-20).map(entry => entry.score)
                };
            }
            
            // Update charts with animation disabled for performance
            if (window.vulnerabilityChart && data.vulnerability_distribution) {
                window.vulnerabilityChart.data.datasets[0].data = Object.values(data.vulnerability_distribution);
                window.vulnerabilityChart.update('none');
            }
            if (window.statusChart && data.status_distribution) {
                window.statusChart.data.datasets[0].data = Object.values(data.status_distribution);
                window.statusChart.update('none');
            }
            if (window.scoreHistoryChart && scoreHistory) {
                window.scoreHistoryChart.data.labels = scoreHistory.dates;
                window.scoreHistoryChart.data.datasets[0].data = scoreHistory.scores;
                window.scoreHistoryChart.update('none');
            }
            
            if (typeof updateDashboardCharts === 'function') {
                updateDashboardCharts(data.vulnerability_distribution, data.status_distribution, scoreHistory);
            }
        } catch (error) {
            console.error('Error updating charts:', error);
        }
    }, 100);
}

/**
 * Animate a counter from start to end value
 * @param {HTMLElement} element - Element to update
 * @param {number} start - Start value
 * @param {number} end - End value
 * @param {number} duration - Animation duration in milliseconds
 */
function animateCounter(element, start, end, duration) {
    let startTimestamp = null;
    const step = (timestamp) => {
        if (!startTimestamp) startTimestamp = timestamp;
        const progress = Math.min((timestamp - startTimestamp) / duration, 1);
        const value = Math.floor(progress * (end - start) + start);
        element.textContent = value;
        if (progress < 1) {
            window.requestAnimationFrame(step);
        }
    };
    window.requestAnimationFrame(step);
}

/**
 * Update the color of the security score based on its value
 * @param {HTMLElement} element - Score element
 * @param {number} score - Security score value
 */
function updateScoreColor(element, score) {
    // Remove existing color classes
    element.classList.remove('text-danger', 'text-warning', 'text-info', 'text-success');
    
    // Add appropriate color class based on score
    if (score < 50) {
        element.classList.add('text-danger');
    } else if (score < 70) {
        element.classList.add('text-warning');
    } else if (score < 90) {
        element.classList.add('text-info');
    } else {
        element.classList.add('text-success');
    }
}

/**
 * Show a toast notification (optimized)
 * @param {string} message - Notification message
 * @param {string} type - Notification type (success, warning, danger, info)
 */
function showToast(message, type = 'info') {
    // Truncate long messages for performance
    const truncatedMessage = message.length > 200 ? message.substring(0, 200) + '...' : message;
    
    const toastContainer = document.getElementById('toastContainer');
    if (!toastContainer) return;
    
    // Limit number of toasts to prevent memory issues
    const existingToasts = toastContainer.children;
    if (existingToasts.length > 5) {
        existingToasts[0].remove();
    }
    
    const toastEl = document.createElement('div');
    
    let icon = 'info-circle';
    switch (type) {
        case 'success': icon = 'check-circle'; break;
        case 'warning': icon = 'exclamation-triangle'; break;
        case 'danger': icon = 'exclamation-circle'; break;
    }
    
    toastEl.className = `toast show align-items-center text-white bg-${type} border-0`;
    toastEl.setAttribute('role', 'alert');
    toastEl.innerHTML = `
        <div class="d-flex">
            <div class="toast-body">
                <i class="bi bi-${icon} me-2"></i>${truncatedMessage}
            </div>
            <button type="button" class="btn-close btn-close-white me-2 m-auto" onclick="this.parentElement.parentElement.remove()" aria-label="Close"></button>
        </div>
    `;
    
    toastContainer.appendChild(toastEl);
    
    // Auto dismiss
    setTimeout(() => {
        if (toastEl.parentNode) {
            toastEl.remove();
        }
    }, 5000);
}