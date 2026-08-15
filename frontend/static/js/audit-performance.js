/**
 * Audit Performance Optimizations
 * Handles virtual scrolling, lazy loading, and performance improvements
 */

class AuditPerformanceManager {
    constructor() {
        this.cache = new Map();
        this.observers = new Map();
        this.debounceTimers = new Map();
        this.requestQueue = [];
        this.isProcessingQueue = false;
        
        this.init();
    }
    
    init() {
        // Initialize intersection observer for lazy loading
        this.initIntersectionObserver();
        
        // Initialize request queue processor
        this.processRequestQueue();
        
        // Add performance monitoring
        this.initPerformanceMonitoring();
    }
    
    /**
     * Initialize intersection observer for lazy loading elements
     */
    initIntersectionObserver() {
        if ('IntersectionObserver' in window) {
            this.observers.set('lazy', new IntersectionObserver((entries) => {
                entries.forEach(entry => {
                    if (entry.isIntersecting) {
                        this.loadLazyElement(entry.target);
                        this.observers.get('lazy').unobserve(entry.target);
                    }
                });
            }, {
                rootMargin: '50px'
            }));
        }
    }
    
    /**
     * Load lazy element content
     */
    loadLazyElement(element) {
        const src = element.dataset.src;
        const content = element.dataset.content;
        
        if (src) {
            element.src = src;
            element.classList.remove('lazy');
        }
        
        if (content) {
            element.innerHTML = content;
            element.classList.remove('lazy');
        }
    }
    
    /**
     * Debounced function execution
     */
    debounce(key, func, delay = 300) {
        if (this.debounceTimers.has(key)) {
            clearTimeout(this.debounceTimers.get(key));
        }
        
        const timer = setTimeout(() => {
            func();
            this.debounceTimers.delete(key);
        }, delay);
        
        this.debounceTimers.set(key, timer);
    }
    
    /**
     * Throttled function execution
     */
    throttle(key, func, delay = 100) {
        if (!this.debounceTimers.has(key)) {
            func();
            this.debounceTimers.set(key, setTimeout(() => {
                this.debounceTimers.delete(key);
            }, delay));
        }
    }
    
    /**
     * Cache management
     */
    setCache(key, data, ttl = 300000) { // 5 minutes default TTL
        this.cache.set(key, {
            data,
            timestamp: Date.now(),
            ttl
        });
    }
    
    getCache(key) {
        const cached = this.cache.get(key);
        if (!cached) return null;
        
        if (Date.now() - cached.timestamp > cached.ttl) {
            this.cache.delete(key);
            return null;
        }
        
        return cached.data;
    }
    
    clearCache(pattern = null) {
        if (pattern) {
            for (const key of this.cache.keys()) {
                if (key.includes(pattern)) {
                    this.cache.delete(key);
                }
            }
        } else {
            this.cache.clear();
        }
    }
    
    /**
     * Request queue management for API calls
     */
    queueRequest(request) {
        this.requestQueue.push(request);
        if (!this.isProcessingQueue) {
            this.processRequestQueue();
        }
    }
    
    async processRequestQueue() {
        if (this.requestQueue.length === 0) {
            this.isProcessingQueue = false;
            return;
        }
        
        this.isProcessingQueue = true;
        const request = this.requestQueue.shift();
        
        try {
            await request();
        } catch (error) {
            console.error('Request queue error:', error);
        }
        
        // Process next request with small delay to prevent overwhelming
        setTimeout(() => this.processRequestQueue(), 50);
    }
    
    /**
     * Virtual scrolling implementation
     */
    initVirtualScrolling(container, itemHeight = 50, buffer = 5) {
        const virtualScroller = {
            container,
            itemHeight,
            buffer,
            visibleStart: 0,
            visibleEnd: 0,
            totalItems: 0,
            items: [],
            
            update(items) {
                this.items = items;
                this.totalItems = items.length;
                this.render();
            },
            
            render() {
                const containerHeight = this.container.clientHeight;
                const scrollTop = this.container.scrollTop;
                
                const visibleCount = Math.ceil(containerHeight / this.itemHeight);
                this.visibleStart = Math.max(0, Math.floor(scrollTop / this.itemHeight) - this.buffer);
                this.visibleEnd = Math.min(this.totalItems, this.visibleStart + visibleCount + this.buffer * 2);
                
                // Create virtual container
                const virtualContainer = this.container.querySelector('.virtual-container') || 
                    this.createVirtualContainer();
                
                // Set total height
                virtualContainer.style.height = `${this.totalItems * this.itemHeight}px`;
                
                // Render visible items
                const visibleContainer = virtualContainer.querySelector('.visible-items') ||
                    this.createVisibleContainer(virtualContainer);
                
                visibleContainer.style.transform = `translateY(${this.visibleStart * this.itemHeight}px)`;
                visibleContainer.innerHTML = '';
                
                for (let i = this.visibleStart; i < this.visibleEnd; i++) {
                    if (this.items[i]) {
                        const item = this.createItem(this.items[i], i);
                        visibleContainer.appendChild(item);
                    }
                }
            },
            
            createVirtualContainer() {
                const container = document.createElement('div');
                container.className = 'virtual-container';
                container.style.position = 'relative';
                this.container.appendChild(container);
                return container;
            },
            
            createVisibleContainer(parent) {
                const container = document.createElement('div');
                container.className = 'visible-items';
                container.style.position = 'absolute';
                container.style.top = '0';
                container.style.left = '0';
                container.style.right = '0';
                parent.appendChild(container);
                return container;
            },
            
            createItem(data, index) {
                const item = document.createElement('div');
                item.className = 'virtual-item';
                item.style.height = `${this.itemHeight}px`;
                item.innerHTML = this.renderItemContent(data, index);
                return item;
            },
            
            renderItemContent(data, index) {
                // Override this method for custom rendering
                return `<div>Item ${index}: ${JSON.stringify(data)}</div>`;
            }
        };
        
        // Add scroll listener
        container.addEventListener('scroll', () => {
            this.throttle('virtual-scroll', () => virtualScroller.render(), 16); // ~60fps
        });
        
        return virtualScroller;
    }
    
    /**
     * Performance monitoring
     */
    initPerformanceMonitoring() {
        if ('PerformanceObserver' in window) {
            // Monitor long tasks
            const longTaskObserver = new PerformanceObserver((list) => {
                list.getEntries().forEach((entry) => {
                    if (entry.duration > 50) {
                        console.warn('Long task detected:', entry.duration + 'ms');
                    }
                });
            });
            
            try {
                longTaskObserver.observe({ entryTypes: ['longtask'] });
            } catch (e) {
                // Longtask API not supported
            }
            
            // Monitor layout shifts
            const layoutShiftObserver = new PerformanceObserver((list) => {
                let cumulativeScore = 0;
                list.getEntries().forEach((entry) => {
                    if (!entry.hadRecentInput) {
                        cumulativeScore += entry.value;
                    }
                });
                
                if (cumulativeScore > 0.1) {
                    console.warn('Layout shift detected:', cumulativeScore);
                }
            });
            
            try {
                layoutShiftObserver.observe({ entryTypes: ['layout-shift'] });
            } catch (e) {
                // Layout shift API not supported
            }
        }
    }
    
    /**
     * Optimize images with lazy loading
     */
    optimizeImages() {
        const images = document.querySelectorAll('img[data-src]');
        images.forEach(img => {
            this.observers.get('lazy')?.observe(img);
        });
    }
    
    /**
     * Preload critical resources
     */
    preloadResources(resources) {
        resources.forEach(resource => {
            const link = document.createElement('link');
            link.rel = 'preload';
            link.href = resource.url;
            link.as = resource.type;
            document.head.appendChild(link);
        });
    }
    
    /**
     * Memory cleanup
     */
    cleanup() {
        // Clear all timers
        this.debounceTimers.forEach(timer => clearTimeout(timer));
        this.debounceTimers.clear();
        
        // Disconnect observers
        this.observers.forEach(observer => observer.disconnect());
        this.observers.clear();
        
        // Clear cache
        this.cache.clear();
        
        // Clear request queue
        this.requestQueue.length = 0;
    }
    
    /**
     * Get performance metrics
     */
    getPerformanceMetrics() {
        if ('performance' in window) {
            const navigation = performance.getEntriesByType('navigation')[0];
            const paint = performance.getEntriesByType('paint');
            
            return {
                domContentLoaded: navigation.domContentLoadedEventEnd - navigation.domContentLoadedEventStart,
                loadComplete: navigation.loadEventEnd - navigation.loadEventStart,
                firstPaint: paint.find(p => p.name === 'first-paint')?.startTime || 0,
                firstContentfulPaint: paint.find(p => p.name === 'first-contentful-paint')?.startTime || 0,
                cacheHitRate: this.cache.size > 0 ? (this.cache.size / (this.cache.size + this.requestQueue.length)) * 100 : 0
            };
        }
        return null;
    }
}

// Initialize performance manager
const auditPerformanceManager = new AuditPerformanceManager();

// Export for global use
window.auditPerformanceManager = auditPerformanceManager;

// Cleanup on page unload
window.addEventListener('beforeunload', () => {
    auditPerformanceManager.cleanup();
});

// Auto-optimize images when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    auditPerformanceManager.optimizeImages();
});