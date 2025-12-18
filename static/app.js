/**
 * Secure AI Gateway - Dashboard Application
 * Handles authentication, navigation, and all CRUD operations
 */

// ============================================================================
// Configuration
// ============================================================================

const API_BASE_URL = window.location.origin;
let authToken = localStorage.getItem('authToken');
let currentUser = null;
let currentPage = 'overview';
let logsCurrentPage = 1;
let logsTotalPages = 1;

// ============================================================================
// Initialization
// ============================================================================

document.addEventListener('DOMContentLoaded', () => {
    initializeApp();
    setupEventListeners();
});

function initializeApp() {
    if (authToken) {
        // Try to restore session
        fetchUserProfile()
            .then(() => showDashboard())
            .catch(() => {
                localStorage.removeItem('authToken');
                authToken = null;
                showAuth();
            });
    } else {
        showAuth();
    }
}

function setupEventListeners() {
    // Auth tabs
    document.querySelectorAll('.auth-tab').forEach(tab => {
        tab.addEventListener('click', () => switchAuthTab(tab.dataset.tab));
    });

    // Auth forms
    document.getElementById('login-form').addEventListener('submit', handleLogin);
    document.getElementById('register-form').addEventListener('submit', handleRegister);

    // Navigation
    document.querySelectorAll('.nav-item').forEach(item => {
        item.addEventListener('click', (e) => {
            e.preventDefault();
            navigateTo(item.dataset.page);
        });
    });

    // Logout
    document.getElementById('logout-btn').addEventListener('click', handleLogout);

    // Rules
    document.getElementById('add-rule-btn').addEventListener('click', () => openRuleModal());
    document.getElementById('rule-form').addEventListener('submit', handleRuleSubmit);

    // API Keys
    document.getElementById('generate-key-btn').addEventListener('click', () => openKeyModal());
    document.getElementById('key-form').addEventListener('submit', handleKeySubmit);
    document.getElementById('copy-new-key').addEventListener('click', copyNewKey);

    // Logs filters
    document.getElementById('filter-blocked-only').addEventListener('change', () => loadActivityLogs(1));
    document.getElementById('filter-threat-level').addEventListener('change', () => loadActivityLogs(1));

    // Logs pagination
    document.getElementById('logs-prev').addEventListener('click', () => loadActivityLogs(logsCurrentPage - 1));
    document.getElementById('logs-next').addEventListener('click', () => loadActivityLogs(logsCurrentPage + 1));

    // Code tabs
    document.querySelectorAll('.code-tab').forEach(tab => {
        tab.addEventListener('click', (e) => switchCodeTab(e.target));
    });

    // Modal close on overlay click
    document.getElementById('modal-overlay').addEventListener('click', (e) => {
        if (e.target.id === 'modal-overlay') closeModal();
    });
}

// ============================================================================
// Authentication
// ============================================================================

function switchAuthTab(tab) {
    document.querySelectorAll('.auth-tab').forEach(t => t.classList.remove('active'));
    document.querySelector(`[data-tab="${tab}"]`).classList.add('active');

    document.getElementById('login-form').classList.toggle('hidden', tab !== 'login');
    document.getElementById('register-form').classList.toggle('hidden', tab !== 'register');

    // Clear errors
    document.querySelectorAll('.error-message, .success-message').forEach(el => el.classList.add('hidden'));
}

async function handleLogin(e) {
    e.preventDefault();
    
    const email = document.getElementById('login-email').value;
    const password = document.getElementById('login-password').value;
    const errorEl = document.getElementById('login-error');
    const btn = e.target.querySelector('button[type="submit"]');

    setButtonLoading(btn, true);
    errorEl.classList.add('hidden');

    try {
        const response = await fetch(`${API_BASE_URL}/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || 'Login failed');
        }

        authToken = data.access_token;
        localStorage.setItem('authToken', authToken);
        
        await fetchUserProfile();
        showDashboard();
    } catch (error) {
        errorEl.textContent = error.message;
        errorEl.classList.remove('hidden');
    } finally {
        setButtonLoading(btn, false);
    }
}

async function handleRegister(e) {
    e.preventDefault();
    
    const companyName = document.getElementById('register-company').value;
    const email = document.getElementById('register-email').value;
    const password = document.getElementById('register-password').value;
    const errorEl = document.getElementById('register-error');
    const successEl = document.getElementById('register-success');
    const btn = e.target.querySelector('button[type="submit"]');

    setButtonLoading(btn, true);
    errorEl.classList.add('hidden');
    successEl.classList.add('hidden');

    try {
        const response = await fetch(`${API_BASE_URL}/auth/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                company_name: companyName,
                email, 
                password 
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || 'Registration failed');
        }

        successEl.textContent = 'Account created! You can now login.';
        successEl.classList.remove('hidden');
        
        // Clear form
        e.target.reset();
        
        // Switch to login after 1.5s
        setTimeout(() => switchAuthTab('login'), 1500);
    } catch (error) {
        errorEl.textContent = error.message;
        errorEl.classList.remove('hidden');
    } finally {
        setButtonLoading(btn, false);
    }
}

async function fetchUserProfile() {
    const response = await fetch(`${API_BASE_URL}/auth/me`, {
        headers: { 'Authorization': `Bearer ${authToken}` }
    });

    if (!response.ok) {
        throw new Error('Session expired');
    }

    currentUser = await response.json();
    document.getElementById('user-company-name').textContent = currentUser.company_name;
}

function handleLogout() {
    localStorage.removeItem('authToken');
    authToken = null;
    currentUser = null;
    showAuth();
}

// ============================================================================
// Navigation
// ============================================================================

function showAuth() {
    document.getElementById('auth-section').classList.remove('hidden');
    document.getElementById('dashboard-section').classList.add('hidden');
}

function showDashboard() {
    document.getElementById('auth-section').classList.add('hidden');
    document.getElementById('dashboard-section').classList.remove('hidden');
    navigateTo('overview');
}

function navigateTo(page) {
    currentPage = page;

    // Update nav
    document.querySelectorAll('.nav-item').forEach(item => {
        item.classList.toggle('active', item.dataset.page === page);
    });

    // Update pages
    document.querySelectorAll('.page').forEach(p => {
        p.classList.toggle('hidden', p.id !== `page-${page}`);
    });

    // Load data for page
    switch (page) {
        case 'overview':
            loadDashboardStats();
            break;
        case 'rules':
            loadRules();
            break;
        case 'logs':
            loadActivityLogs(1);
            break;
        case 'api-keys':
            loadAPIKeys();
            break;
    }
}

// ============================================================================
// Dashboard Stats
// ============================================================================

async function loadDashboardStats() {
    try {
        const response = await fetch(`${API_BASE_URL}/dashboard/stats`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });

        if (!response.ok) throw new Error('Failed to load stats');

        const stats = await response.json();

        document.getElementById('stat-total-requests').textContent = formatNumber(stats.total_requests);
        document.getElementById('stat-blocked-requests').textContent = formatNumber(stats.blocked_requests);
        document.getElementById('stat-block-rate').textContent = `${stats.block_rate}%`;
        document.getElementById('stat-active-rules').textContent = stats.active_rules;
        document.getElementById('stat-today-requests').textContent = formatNumber(stats.requests_today);
        document.getElementById('stat-today-blocked').textContent = formatNumber(stats.blocked_today);

        // Threat breakdown
        const breakdownEl = document.getElementById('threat-breakdown');
        if (Object.keys(stats.threat_breakdown).length === 0) {
            breakdownEl.innerHTML = '<p class="empty-state">No threats detected yet</p>';
        } else {
            breakdownEl.innerHTML = Object.entries(stats.threat_breakdown)
                .map(([level, count]) => `
                    <div class="threat-item">
                        <span class="threat-level-badge ${level}">${level}</span>
                        <span>${count} blocked</span>
                    </div>
                `).join('');
        }
    } catch (error) {
        console.error('Error loading stats:', error);
    }
}

// ============================================================================
// Firewall Rules
// ============================================================================

async function loadRules() {
    try {
        const response = await fetch(`${API_BASE_URL}/dashboard/rules`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });

        if (!response.ok) throw new Error('Failed to load rules');

        const rules = await response.json();
        const tbody = document.getElementById('rules-tbody');

        if (rules.length === 0) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="5" class="empty-state">
                        No custom rules yet. Click "Add Rule" to create one.
                    </td>
                </tr>
            `;
            return;
        }

        tbody.innerHTML = rules.map(rule => `
            <tr data-id="${rule.id}">
                <td>${escapeHtml(rule.description)}</td>
                <td><code>${escapeHtml(rule.pattern)}</code></td>
                <td>
                    <span class="threat-level-badge ${rule.threat_level}">${rule.threat_level}</span>
                </td>
                <td>
                    <span class="status-badge ${rule.is_enabled ? 'enabled' : 'disabled'}">
                        ${rule.is_enabled ? '✓ Enabled' : 'Disabled'}
                    </span>
                </td>
                <td>
                    <button class="btn btn-ghost btn-small" onclick="editRule(${rule.id})">Edit</button>
                    <button class="btn btn-ghost btn-small" onclick="deleteRule(${rule.id})">Delete</button>
                </td>
            </tr>
        `).join('');
    } catch (error) {
        console.error('Error loading rules:', error);
    }
}

function openRuleModal(rule = null) {
    const modal = document.getElementById('rule-modal');
    const title = document.getElementById('rule-modal-title');
    
    if (rule) {
        title.textContent = 'Edit Rule';
        document.getElementById('rule-id').value = rule.id;
        document.getElementById('rule-description').value = rule.description;
        document.getElementById('rule-pattern').value = rule.pattern;
        document.getElementById('rule-threat-level').value = rule.threat_level;
        document.getElementById('rule-enabled').value = rule.is_enabled.toString();
    } else {
        title.textContent = 'Add New Rule';
        document.getElementById('rule-form').reset();
        document.getElementById('rule-id').value = '';
    }

    document.getElementById('modal-overlay').classList.remove('hidden');
    modal.classList.remove('hidden');
}

async function editRule(ruleId) {
    try {
        const response = await fetch(`${API_BASE_URL}/dashboard/rules`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });
        const rules = await response.json();
        const rule = rules.find(r => r.id === ruleId);
        if (rule) openRuleModal(rule);
    } catch (error) {
        console.error('Error fetching rule:', error);
    }
}

async function handleRuleSubmit(e) {
    e.preventDefault();

    const ruleId = document.getElementById('rule-id').value;
    const data = {
        description: document.getElementById('rule-description').value,
        pattern: document.getElementById('rule-pattern').value,
        threat_level: document.getElementById('rule-threat-level').value,
        is_enabled: document.getElementById('rule-enabled').value === 'true'
    };

    try {
        const url = ruleId 
            ? `${API_BASE_URL}/dashboard/rules/${ruleId}`
            : `${API_BASE_URL}/dashboard/rules`;
        
        const response = await fetch(url, {
            method: ruleId ? 'PUT' : 'POST',
            headers: {
                'Authorization': `Bearer ${authToken}`,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(data)
        });

        if (!response.ok) {
            const error = await response.json();
            throw new Error(error.detail || 'Failed to save rule');
        }

        closeModal();
        loadRules();
    } catch (error) {
        alert(error.message);
    }
}

async function deleteRule(ruleId) {
    if (!confirm('Are you sure you want to delete this rule?')) return;

    try {
        const response = await fetch(`${API_BASE_URL}/dashboard/rules/${ruleId}`, {
            method: 'DELETE',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });

        if (!response.ok) throw new Error('Failed to delete rule');

        loadRules();
    } catch (error) {
        alert(error.message);
    }
}

// ============================================================================
// Activity Logs
// ============================================================================

async function loadActivityLogs(page = 1) {
    const blockedOnly = document.getElementById('filter-blocked-only').checked;
    const threatLevel = document.getElementById('filter-threat-level').value;

    try {
        const params = new URLSearchParams({
            page: page,
            per_page: 20,
            blocked_only: blockedOnly
        });
        if (threatLevel) params.append('threat_level', threatLevel);

        const response = await fetch(`${API_BASE_URL}/dashboard/logs?${params}`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });

        if (!response.ok) throw new Error('Failed to load logs');

        const data = await response.json();
        logsCurrentPage = data.page;
        logsTotalPages = data.total_pages;

        const tbody = document.getElementById('logs-tbody');

        if (data.items.length === 0) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="6" class="empty-state">No activity logs yet.</td>
                </tr>
            `;
        } else {
            tbody.innerHTML = data.items.map(log => `
                <tr>
                    <td>${formatDate(log.created_at)}</td>
                    <td>${log.prompt_preview ? escapeHtml(log.prompt_preview.substring(0, 50)) + '...' : '-'}</td>
                    <td>${log.provider || '-'}</td>
                    <td>
                        <span class="status-badge ${log.was_blocked ? 'blocked' : 'allowed'}">
                            ${log.was_blocked ? '🚫 Blocked' : '✓ Allowed'}
                        </span>
                    </td>
                    <td>
                        ${log.threat_level 
                            ? `<span class="threat-level-badge ${log.threat_level}">${log.threat_level}</span>` 
                            : '-'}
                    </td>
                    <td>${log.response_time_ms ? `${log.response_time_ms.toFixed(0)}ms` : '-'}</td>
                </tr>
            `).join('');
        }

        // Update pagination
        document.getElementById('logs-page-info').textContent = `Page ${data.page} of ${data.total_pages || 1}`;
        document.getElementById('logs-prev').disabled = data.page <= 1;
        document.getElementById('logs-next').disabled = data.page >= data.total_pages;
    } catch (error) {
        console.error('Error loading logs:', error);
    }
}

// ============================================================================
// API Keys
// ============================================================================

async function loadAPIKeys() {
    try {
        const response = await fetch(`${API_BASE_URL}/dashboard/api-keys`, {
            headers: { 'Authorization': `Bearer ${authToken}` }
        });

        if (!response.ok) throw new Error('Failed to load API keys');

        const keys = await response.json();
        const tbody = document.getElementById('keys-tbody');

        if (keys.length === 0) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="6" class="empty-state">
                        No API keys yet. Click "Generate Key" to create one.
                    </td>
                </tr>
            `;
            return;
        }

        tbody.innerHTML = keys.map(key => `
            <tr data-id="${key.id}">
                <td>${escapeHtml(key.name)}</td>
                <td><code>${key.key}</code></td>
                <td>
                    <span class="status-badge ${key.is_active ? 'active' : 'revoked'}">
                        ${key.is_active ? '✓ Active' : 'Revoked'}
                    </span>
                </td>
                <td>${formatNumber(key.usage_count)}</td>
                <td>${key.last_used_at ? formatDate(key.last_used_at) : 'Never'}</td>
                <td>
                    ${key.is_active 
                        ? `<button class="btn btn-danger btn-small" onclick="revokeKey(${key.id})">Revoke</button>`
                        : '<span style="color: var(--text-muted)">-</span>'}
                </td>
            </tr>
        `).join('');
    } catch (error) {
        console.error('Error loading API keys:', error);
    }
}

function openKeyModal() {
    document.getElementById('key-form').reset();
    document.getElementById('modal-overlay').classList.remove('hidden');
    document.getElementById('key-modal').classList.remove('hidden');
    document.getElementById('new-key-alert').classList.add('hidden');
}

async function handleKeySubmit(e) {
    e.preventDefault();

    const name = document.getElementById('key-name').value;

    try {
        const response = await fetch(`${API_BASE_URL}/dashboard/api-keys`, {
            method: 'POST',
            headers: {
                'Authorization': `Bearer ${authToken}`,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ name })
        });

        if (!response.ok) throw new Error('Failed to generate key');

        const key = await response.json();
        
        closeModal();
        
        // Show the new key alert
        document.getElementById('new-key-value').textContent = key.key;
        document.getElementById('new-key-alert').classList.remove('hidden');
        
        loadAPIKeys();
    } catch (error) {
        alert(error.message);
    }
}

async function revokeKey(keyId) {
    if (!confirm('Are you sure you want to revoke this API key? This action cannot be undone.')) return;

    try {
        const response = await fetch(`${API_BASE_URL}/dashboard/api-keys/${keyId}`, {
            method: 'DELETE',
            headers: { 'Authorization': `Bearer ${authToken}` }
        });

        if (!response.ok) throw new Error('Failed to revoke key');

        loadAPIKeys();
    } catch (error) {
        alert(error.message);
    }
}

function copyNewKey() {
    const key = document.getElementById('new-key-value').textContent;
    navigator.clipboard.writeText(key).then(() => {
        const btn = document.getElementById('copy-new-key');
        btn.textContent = '✓ Copied!';
        setTimeout(() => btn.textContent = '📋 Copy', 2000);
    });
}

// ============================================================================
// Code Tabs (API Docs)
// ============================================================================

function switchCodeTab(clickedTab) {
    const lang = clickedTab.dataset.lang;
    const section = clickedTab.closest('.docs-section');
    
    // Update tabs
    section.querySelectorAll('.code-tab').forEach(tab => {
        tab.classList.toggle('active', tab.dataset.lang === lang);
    });

    // Update code blocks
    section.querySelectorAll('.code-block').forEach(block => {
        block.classList.toggle('hidden', block.id !== lang);
    });
}

// ============================================================================
// Modal Helpers
// ============================================================================

function closeModal() {
    document.getElementById('modal-overlay').classList.add('hidden');
    document.querySelectorAll('.modal').forEach(m => m.classList.add('hidden'));
}

// ============================================================================
// Utility Functions
// ============================================================================

function setButtonLoading(btn, loading) {
    const textSpan = btn.querySelector('span:first-child');
    const loaderSpan = btn.querySelector('.btn-loader');
    
    if (loading) {
        textSpan?.classList.add('hidden');
        loaderSpan?.classList.remove('hidden');
        btn.disabled = true;
    } else {
        textSpan?.classList.remove('hidden');
        loaderSpan?.classList.add('hidden');
        btn.disabled = false;
    }
}

function formatNumber(num) {
    if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
    if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
    return num.toString();
}

function formatDate(dateStr) {
    const date = new Date(dateStr);
    return date.toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Make functions available globally for onclick handlers
window.editRule = editRule;
window.deleteRule = deleteRule;
window.revokeKey = revokeKey;
window.closeModal = closeModal;
