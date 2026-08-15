/**
 * Notifications management for GitHub Security Audit Dashboard
 */

// Store notifications in localStorage
const NOTIFICATION_STORAGE_KEY = 'github_security_audit_notifications';
const MAX_NOTIFICATIONS = 10;

/**
 * Add a new notification
 * @param {string} message - Notification message
 * @param {string} type - Notification type (success, warning, danger, info)
 * @param {string} timestamp - ISO timestamp string
 */
function addNotification(message, type = 'info', timestamp = new Date().toISOString()) {
    // Get existing notifications
    let notifications = getNotifications();
    
    // Add new notification at the beginning
    notifications.unshift({
        id: Date.now(),
        message,
        type,
        timestamp,
        read: false
    });
    
    // Limit to MAX_NOTIFICATIONS
    if (notifications.length > MAX_NOTIFICATIONS) {
        notifications = notifications.slice(0, MAX_NOTIFICATIONS);
    }
    
    // Save to localStorage
    localStorage.setItem(NOTIFICATION_STORAGE_KEY, JSON.stringify(notifications));
    
    // Update UI
    updateNotificationUI();
    
    // Show toast notification
    showToast(message, type);
}

/**
 * Get all notifications
 * @returns {Array} Array of notification objects
 */
function getNotifications() {
    const stored = localStorage.getItem(NOTIFICATION_STORAGE_KEY);
    return stored ? JSON.parse(stored) : [];
}

/**
 * Mark a notification as read
 * @param {number} id - Notification ID
 */
function markNotificationAsRead(id) {
    const notifications = getNotifications();
    const updated = notifications.map(notification => {
        if (notification.id === id) {
            return { ...notification, read: true };
        }
        return notification;
    });
    
    localStorage.setItem(NOTIFICATION_STORAGE_KEY, JSON.stringify(updated));
    updateNotificationUI();
}

/**
 * Mark all notifications as read
 */
function markAllNotificationsAsRead() {
    const notifications = getNotifications();
    const updated = notifications.map(notification => ({ ...notification, read: true }));
    
    localStorage.setItem(NOTIFICATION_STORAGE_KEY, JSON.stringify(updated));
    updateNotificationUI();
}

/**
 * Update notification UI elements
 */
function updateNotificationUI() {
    const notifications = getNotifications();
    const notificationList = document.querySelector('.notification-list');
    const badge = document.querySelector('.notification-badge');
    
    if (!notificationList) return;
    
    // Count unread notifications
    const unreadCount = notifications.filter(n => !n.read).length;
    
    // Update badge
    if (unreadCount > 0) {
        badge.textContent = unreadCount;
        badge.style.display = 'block';
    } else {
        badge.style.display = 'none';
    }
    
    // Update dropdown list
    notificationList.innerHTML = '';
    
    if (notifications.length === 0) {
        notificationList.innerHTML = '<li class="dropdown-item text-center text-muted">No new notifications</li>';
        return;
    }
    
    notifications.forEach(notification => {
        const date = new Date(notification.timestamp);
        const timeAgo = getTimeAgo(date);
        
        const item = document.createElement('li');
        item.className = `dropdown-item notification-item ${notification.read ? 'read' : 'unread'}`;
        item.dataset.id = notification.id;
        
        // Set background color based on read status
        if (!notification.read) {
            item.style.backgroundColor = 'rgba(13, 110, 253, 0.05)';
        }
        
        // Set icon based on type
        let icon = 'info-circle';
        switch (notification.type) {
            case 'success': icon = 'check-circle'; break;
            case 'warning': icon = 'exclamation-triangle'; break;
            case 'danger': icon = 'exclamation-circle'; break;
        }
        
        item.innerHTML = `
            <div class="d-flex align-items-center">
                <div class="flex-shrink-0">
                    <i class="bi bi-${icon} text-${notification.type}"></i>
                </div>
                <div class="flex-grow-1 ms-2">
                    <div class="notification-message">${notification.message}</div>
                    <small class="text-muted">${timeAgo}</small>
                </div>
            </div>
        `;
        
        // Mark as read when clicked
        item.addEventListener('click', () => {
            markNotificationAsRead(notification.id);
        });
        
        notificationList.appendChild(item);
    });
    
    // Add "Mark all as read" option if there are unread notifications
    if (unreadCount > 0) {
        const markAllItem = document.createElement('li');
        markAllItem.className = 'dropdown-item text-center text-primary';
        markAllItem.textContent = 'Mark all as read';
        markAllItem.addEventListener('click', markAllNotificationsAsRead);
        notificationList.appendChild(markAllItem);
    }
}

/**
 * Get relative time string (e.g., "2 hours ago")
 * @param {Date} date - Date object
 * @returns {string} Relative time string
 */
function getTimeAgo(date) {
    const seconds = Math.floor((new Date() - date) / 1000);
    
    let interval = Math.floor(seconds / 31536000);
    if (interval >= 1) return interval + " year" + (interval === 1 ? '' : 's') + " ago";
    
    interval = Math.floor(seconds / 2592000);
    if (interval >= 1) return interval + " month" + (interval === 1 ? '' : 's') + " ago";
    
    interval = Math.floor(seconds / 86400);
    if (interval >= 1) return interval + " day" + (interval === 1 ? '' : 's') + " ago";
    
    interval = Math.floor(seconds / 3600);
    if (interval >= 1) return interval + " hour" + (interval === 1 ? '' : 's') + " ago";
    
    interval = Math.floor(seconds / 60);
    if (interval >= 1) return interval + " minute" + (interval === 1 ? '' : 's') + " ago";
    
    return Math.floor(seconds) + " second" + (seconds === 1 ? '' : 's') + " ago";
}

// Initialize notifications on page load
document.addEventListener('DOMContentLoaded', updateNotificationUI);