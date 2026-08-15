// Store chart instances globally so they can be updated later
let securityScoreTrendChart;
let vulnerabilityDistributionChart;
let statusDistributionChart;
let scoreSparklineChart;
let issuesSparklineChart;

function initDashboardCharts(vulnerabilityDistribution, statusDistribution, scoreHistoryData) {
    // Prepare chart data from audit reports
    const scoreData = {
        labels: scoreHistoryData.map(entry => new Date(entry.timestamp).toLocaleDateString()),
        scores: scoreHistoryData.map(entry => entry.score)
    };
    
    const issuesData = {
        labels: [],
        counts: []
    };

    // Audit Trend Chart (unchanged)
    const trendCtx = document.getElementById('auditTrendChart').getContext('2d');
    securityScoreTrendChart = new Chart(trendCtx, {
        type: 'line',
        data: {
            labels: scoreData.labels,
            datasets: [{
                label: 'Security Score %',
                data: scoreData.scores,
                borderColor: 'rgba(67, 97, 238, 1)',
                backgroundColor: 'rgba(67, 97, 238, 0.1)',
                borderWidth: 2,
                tension: 0.4,
                fill: true
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'top' },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            return context.dataset.label + ': ' + context.raw + '%';
                        }
                    }
                },
                datalabels: {
                    display: function(context) {
                        return context.dataIndex === context.dataset.data.length - 1;
                    },
                    color: '#4361ee',
                    align: 'end',
                    anchor: 'end',
                    formatter: function(value) {
                        return value + '%';
                    },
                    font: {
                        weight: 'bold'
                    }
                }
            },
            scales: {
                y: {
                    min: 0,
                    max: 100,
                    ticks: { callback: function(value) { return value + '%'; } },
                    grid: {
                        color: 'rgba(200, 200, 200, 0.2)'
                    }
                },
                x: {
                    grid: {
                        color: 'rgba(200, 200, 200, 0.2)'
                    }
                }
            },
            animation: {
                duration: 1000,
                easing: 'easeOutQuart'
            }
        }
    });
    window.scoreHistoryChart = securityScoreTrendChart;

    // Vulnerability Distribution Chart
    const vulnerabilityCounts = vulnerabilityDistribution;
    const severityColorMap = {
        'critical': '#dc3545',
        'high': '#fd7e14',
        'medium': '#ffc107',
        'low': '#28a745',
        'info': '#007bff'
    };
    
    // Use a unique variable name
    const vulnBackgroundColors = Object.keys(vulnerabilityCounts).map(severity => 
        severityColorMap[severity.toLowerCase()] || '#6c757d'
    );
    
    const vulnCtx = document.getElementById('vulnerabilityChart').getContext('2d');
    vulnerabilityDistributionChart = new Chart(vulnCtx, {
        type: 'doughnut',
        data: {
            labels: Object.keys(vulnerabilityCounts),
            datasets: [{
                data: Object.values(vulnerabilityCounts),
                backgroundColor: vulnBackgroundColors, // Use the unique variable
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '75%',
            plugins: {
                legend: {
                    position: 'right',
                    labels: {
                        boxWidth: 12,
                        padding: 20,
                        usePointStyle: true,
                        pointStyle: 'circle'
                    }
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const total = context.dataset.data.reduce((a, b) => a + b, 0);
                            const value = context.raw;
                            const percentage = Math.round((value / total) * 100);
                            return `${context.label}: ${value} (${percentage}%)`;
                        }
                    }
                },
                datalabels: {
                    color: '#fff',
                    font: {
                        weight: 'bold',
                        size: 11
                    },
                    formatter: function(value, context) {
                        const total = context.dataset.data.reduce((a, b) => a + b, 0);
                        const percentage = Math.round((value / total) * 100);
                        return percentage > 5 ? percentage + '%' : '';
                    }
                }
            },
            animation: {
                animateRotate: true,
                animateScale: true,
                duration: 1000,
                easing: 'easeOutQuart'
            }
        }
    });

    // Status Distribution Chart
    const statusCounts = statusDistribution;
    const labels = Object.keys(statusCounts).map(key => key.charAt(0).toUpperCase() + key.slice(1));
    const colorMap = {
        'Compliant': '#28a745',
        'Non-compliant': '#ffc107',
        'Error': '#dc3545',
        'Pending': '#6c757d'
    };
    
    // Use a unique variable name
    const statusBackgroundColors = labels.map(label => colorMap[label] || '#6c757d');
    
    const statusCtx = document.getElementById('statusChart').getContext('2d');
    statusDistributionChart = new Chart(statusCtx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: Object.values(statusCounts),
                backgroundColor: statusBackgroundColors, // Use the unique variable
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '75%',
            plugins: {
                legend: {
                    position: 'right',
                    labels: {
                        boxWidth: 12,
                        padding: 20,
                        usePointStyle: true,
                        pointStyle: 'circle'
                    }
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const total = context.dataset.data.reduce((a, b) => a + b, 0);
                            const value = context.raw;
                            const percentage = Math.round((value / total) * 100);
                            return `${context.label}: ${value} (${percentage}%)`;
                        }
                    }
                },
                datalabels: {
                    color: '#fff',
                    font: {
                        weight: 'bold',
                        size: 11
                    },
                    formatter: function(value, context) {
                        const total = context.dataset.data.reduce((a, b) => a + b, 0);
                        const percentage = Math.round((value / total) * 100);
                        return percentage > 5 ? percentage + '%' : '';
                    }
                }
            },
            animation: {
                animateRotate: true,
                animateScale: true,
                duration: 1000,
                easing: 'easeOutQuart'
            }
        }
    });

    // Initialize sparkline charts (unchanged)
    initSparklines(scoreData, issuesData);
}

function initAuditDetailCharts(reportData) {
    // Process report data for charts
    const statusCounts = {
        compliant: 0,
        'non-compliant': 0,
        error: 0,
        pending: 0
    };
    
    const taskTypes = {};
    const severityCounts = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0
    };
    
    reportData.forEach(task => {
        // Count statuses from results array
        task.results.forEach(result => {
            const validStatuses = ['compliant', 'non-compliant', 'error', 'pending'];
            if (validStatuses.includes(result.status.toLowerCase())) {
                statusCounts[result.status.toLowerCase()]++;
            } else {
                console.warn(`Invalid result status: ${result.status}`);
            }
            
            // Count severity levels
            if (result.severity) {
                severityCounts[result.severity.toLowerCase()]++;
            }
        });
        
        // Extract task type (first part before colon)
        const taskType = task.task.split(':')[0];
        taskTypes[taskType] = (taskTypes[taskType] || 0) + 1;
    });
    
    // Status Chart (Doughnut)
    new Chart(document.getElementById('auditStatusChart'), {
        type: 'doughnut',
        data: {
            labels: ['Compliant', 'Non-Compliant', 'Error', 'Pending'],
            datasets: [{
                data: [
                    statusCounts.compliant || 0, 
                    statusCounts['non-compliant'] || 0, 
                    statusCounts.error || 0, 
                    statusCounts.pending || 0
                ],
                backgroundColor: ['#28a745', '#ffc107', '#dc3545', '#6c757d'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '70%',
            plugins: {
                legend: { 
                    position: 'right',
                    labels: {
                        boxWidth: 12,
                        padding: 15,
                        usePointStyle: true,
                        pointStyle: 'circle'
                    }
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const total = context.dataset.data.reduce((a, b) => a + b, 0);
                            const value = context.raw;
                            const percentage = Math.round((value / total) * 100);
                            return `${context.label}: ${value} (${percentage}%)`;
                        }
                    }
                },
                datalabels: {
                    color: '#fff',
                    font: {
                        weight: 'bold',
                        size: 11
                    },
                    formatter: function(value, context) {
                        const total = context.dataset.data.reduce((a, b) => a + b, 0);
                        const percentage = Math.round((value / total) * 100);
                        return percentage > 5 ? percentage + '%' : '';
                    }
                }
            },
            animation: {
                animateRotate: true,
                animateScale: true,
                duration: 1000,
                easing: 'easeOutQuart'
            }
        }
    });
    

    
    // Severity Chart (Doughnut)
    new Chart(document.getElementById('severityChart'), {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
            datasets: [{
                data: Object.values(severityCounts),
                backgroundColor: [
                    '#dc3545',
                    '#fd7e14',
                    '#ffc107',
                    '#28a745',
                    '#007bff'
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '70%',
            plugins: {
                legend: { 
                    position: 'right',
                    labels: {
                        boxWidth: 12,
                        padding: 15,
                        usePointStyle: true,
                        pointStyle: 'circle'
                    }
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const total = context.dataset.data.reduce((a, b) => a + b, 0);
                            const value = context.raw;
                            const percentage = Math.round((value / total) * 100);
                            return `${context.label}: ${value} (${percentage}%)`;
                        }
                    }
                },
                datalabels: {
                    color: '#fff',
                    font: {
                        weight: 'bold',
                        size: 11
                    },
                    formatter: function(value, context) {
                        const total = context.dataset.data.reduce((a, b) => a + b, 0);
                        const percentage = Math.round((value / total) * 100);
                        return percentage > 5 ? percentage + '%' : '';
                    }
                }
            },
            animation: {
                animateRotate: true,
                animateScale: true,
                duration: 1000,
                easing: 'easeOutQuart'
            }
        }
    });
}

function initSparklines(scoreData, issuesData) {
    // Score trend sparkline
    scoreSparklineChart = new Chart(document.getElementById('scoreTrendChart').getContext('2d'), {
        type: 'line',
        data: {
            labels: scoreData.labels.slice(-6),
            datasets: [{
                data: scoreData.scores.slice(-6),
                borderColor: '#4361ee',
                borderWidth: 2,
                tension: 0.4,
                fill: false,
                pointRadius: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: { x: { display: false }, y: { display: false } },
            animation: {
                duration: 1000,
                easing: 'easeOutQuart'
            }
        }
    });
    
    // Issues trend sparkline
    issuesSparklineChart = new Chart(document.getElementById('issuesTrendChart').getContext('2d'), {
        type: 'line',
        data: {
            labels: issuesData.labels.slice(-6),
            datasets: [{
                data: issuesData.counts.slice(-6),
                borderColor: '#f72585',
                borderWidth: 2,
                tension: 0.4,
                fill: false,
                pointRadius: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: { x: { display: false }, y: { display: false } },
            animation: {
                duration: 1000,
                easing: 'easeOutQuart'
            }
        }
    });
}

// Function to update charts with new data
function updateDashboardCharts(vulnerabilityDistribution, statusDistribution, scoreHistoryData) {
    // Update Security Score Trend Chart
    if (securityScoreTrendChart) {
        securityScoreTrendChart.data.labels = scoreHistoryData.dates;
        securityScoreTrendChart.data.datasets[0].data = scoreHistoryData.scores;
        securityScoreTrendChart.update('none'); // Update without animation first
        securityScoreTrendChart.update({
            duration: 800,
            easing: 'easeOutQuart'
        });
    }
    
    // Update Vulnerability Distribution Chart
    if (vulnerabilityDistributionChart) {
        vulnerabilityDistributionChart.data.datasets[0].data = Object.values(vulnerabilityDistribution);
        vulnerabilityDistributionChart.update({
            duration: 800,
            easing: 'easeOutQuart'
        });
    }
    
    // Update Status Distribution Chart
    if (statusDistributionChart) {
        statusDistributionChart.data.datasets[0].data = Object.values(statusDistribution);
        statusDistributionChart.update({
            duration: 800,
            easing: 'easeOutQuart'
        });
    }
    
    // Update sparklines
    updateSparklines(scoreHistoryData);
}

// Function to update sparkline charts
function updateSparklines(scoreHistoryData) {
    if (scoreSparklineChart) {
        const labels = scoreHistoryData.dates.slice(-6);
        const scores = scoreHistoryData.scores.slice(-6);
        
        scoreSparklineChart.data.labels = labels;
        scoreSparklineChart.data.datasets[0].data = scores;
        scoreSparklineChart.update({
            duration: 800,
            easing: 'easeOutQuart'
        });
    }
    
    // Note: Issues sparkline would need separate data that we don't have in this update
}


