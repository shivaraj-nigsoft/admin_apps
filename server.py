"""
═══════════════════════════════════════════════════════════════
  Hospital RMS — Flask + HTMX + Casbin RBAC Server
═══════════════════════════════════════════════════════════════
  Endpoints:
    GET  /              → Redirect to /auth
    GET  /auth          → Login page
    POST /api/login     → Authenticate (returns HTML fragment or HX-Redirect)
    GET  /dashboard     → Dashboard shell (checks session)
    GET  /api/user-info → Returns user badge HTML fragment
    GET  /api/section/<name> → Returns section HTML if authorized
    POST /api/logout    → Clears session, HX-Redirect to /auth
"""

from flask import (
    Flask, request, session, redirect,
    send_from_directory, make_response, jsonify
)
import os

app = Flask(__name__, static_folder='.', static_url_path='/static')
app.secret_key = 'hrms-casbin-rbac-secret-2026'

# ══════════════════════════════════════════════════════════════
#  CASBIN RBAC ENGINE
# ══════════════════════════════════════════════════════════════

# ── 1. User Collections ──
USER_STORE = {
    'admin': {
        'password': 'admin123',
        'display_name': 'Administrator',
        'role': 'admin',
    },
    'manager': {
        'password': 'manager123',
        'display_name': 'Department Manager',
        'role': 'manager',
    },
    'staff': {
        'password': 'staff123',
        'display_name': 'Staff Member',
        'role': 'staff',
    },
}

# ── 2. Casbin-style Policies: [role, resource, action] ──
POLICIES = [
    # Admin collection — full access
    ('admin', 'section:alert_banner',    'read'),
    ('admin', 'section:pending_cards',   'read'),
    ('admin', 'section:clinic',          'read'),
    ('admin', 'section:pharmacy',        'read'),
    ('admin', 'section:labs_internal',   'read'),
    ('admin', 'section:labs_outsourced', 'read'),
    ('admin', 'section:footer',          'read'),

    # Manager collection — selective access
    ('manager', 'section:alert_banner',  'read'),
    ('manager', 'section:pending_cards', 'read'),
    ('manager', 'section:clinic',        'read'),
    ('manager', 'section:pharmacy',      'read'),
    # manager CANNOT see labs_internal and labs_outsourced

    # Staff collection — no policies = no access
]


def enforce(sub, obj, act):
    """Casbin enforce: returns True if (sub, obj, act) matches any policy."""
    return any(
        p[0] == sub and p[1] == obj and p[2] == act
        for p in POLICIES
    )


def has_any_permission(role):
    """Check if a role has ANY policy entries."""
    return any(p[0] == role for p in POLICIES)


def get_hidden_count(role):
    """Count how many sections are blocked for this role."""
    all_sections = [
        'section:alert_banner', 'section:pending_cards',
        'section:clinic', 'section:pharmacy',
        'section:labs_internal', 'section:labs_outsourced', 'section:footer'
    ]
    return sum(1 for s in all_sections if not enforce(role, s, 'read'))


# ══════════════════════════════════════════════════════════════
#  HTML SECTION FRAGMENTS (returned by /api/section/<name>)
# ══════════════════════════════════════════════════════════════

SECTION_FRAGMENTS = {

    'alert_banner': '''
<div class="alert-banner" id="sec-alert-banner">
  <div class="ab-left">⚠ Pending — Requires Attention</div>
  <div class="ab-right">as of 05:08 pm</div>
</div>
''',

    'pending_cards': '''
<div class="pending-grid" id="sec-pending-cards">
  <div class="pcard pc-pink">
    <div class="pcard-emoji">🔀</div>
    <div><div class="pcard-num">16</div><div class="pcard-label">IP Pending Discharge</div></div>
  </div>
  <div class="pcard pc-purple">
    <div class="pcard-emoji">🧪</div>
    <div><div class="pcard-num">18</div><div class="pcard-label">Lab Reports Pending</div></div>
  </div>
  <div class="pcard pc-green">
    <div class="pcard-emoji">💊</div>
    <div><div class="pcard-num">17</div><div class="pcard-label">Pharmacy Orders Pending</div></div>
  </div>
  <div class="pcard pc-blue">
    <div class="pcard-emoji">🩺</div>
    <div><div class="pcard-num">39</div><div class="pcard-label">OP Consultations Pending</div></div>
  </div>
</div>
''',

    'clinic': '''
<div class="section-card" id="sec-clinic">
  <div class="sc-header">
    <div class="sc-title t-clinic">🏨 Clinic</div>
    <div class="sc-filter">
      MTD · March 2026
      <select hx-get="/api/section/clinic" hx-target="#sec-clinic" hx-swap="outerHTML"
              hx-include="[name='period']" name="period">
        <option>MTD – March 2026</option><option>YTD</option><option>Last Month</option>
      </select>
    </div>
  </div>
  <div class="kpi-strip">
    <div class="kpi k-blue">
      <div class="kpi-label">IP COUNT MTD</div>
      <div class="kpi-value">94</div>
      <div class="kpi-sub">Today 31</div>
    </div>
    <div class="kpi k-blue">
      <div class="kpi-label">OP COUNT MTD</div>
      <div class="kpi-value">586</div>
      <div class="kpi-sub">Today 174</div>
    </div>
    <div class="kpi k-green">
      <div class="kpi-label">IP REVENUE MTD</div>
      <div class="kpi-value">₹10.83L</div>
      <div class="kpi-sub">Today ₹3.25L</div>
    </div>
    <div class="kpi k-green">
      <div class="kpi-label">OP REVENUE MTD</div>
      <div class="kpi-value">₹3.72L</div>
      <div class="kpi-sub">Today ₹94.1K</div>
    </div>
  </div>
  <div class="view-toggle">
    <button class="vt-btn vt-clinic"
            hx-get="/api/section/clinic?view=table" hx-target="#clinic-data" hx-swap="innerHTML">Table</button>
    <button class="vt-btn"
            hx-get="/api/section/clinic?view=bar" hx-target="#clinic-data" hx-swap="innerHTML">Bar</button>
    <button class="vt-btn"
            hx-get="/api/section/clinic?view=line" hx-target="#clinic-data" hx-swap="innerHTML">Line</button>
    <button class="vt-btn"
            hx-get="/api/section/clinic?view=donut" hx-target="#clinic-data" hx-swap="innerHTML">Donut</button>
  </div>
  <div class="dt-wrap" id="clinic-data">
    <table class="dt">
      <thead>
        <tr><th>DAY</th><th class="r">IP #</th><th class="r">OP #</th><th class="r">IP REV</th><th class="r">OP REV</th></tr>
      </thead>
      <tbody>
        <tr><td class="day">1</td><td class="num">19</td><td class="num">127</td><td class="rev">₹1.94L</td><td class="rev">₹1.06L</td></tr>
        <tr><td class="day">2</td><td class="num">24</td><td class="num">121</td><td class="rev">₹2.06L</td><td class="rev">₹69.8K</td></tr>
        <tr><td class="day">3</td><td class="num">20</td><td class="num">164</td><td class="rev">₹3.58L</td><td class="rev">₹1.02L</td></tr>
        <tr><td class="day">4</td><td class="num">31</td><td class="num">174</td><td class="rev">₹3.25L</td><td class="rev">₹94.1K</td></tr>
      </tbody>
    </table>
  </div>
</div>
''',

    'pharmacy': '''
<div class="section-card" id="sec-pharmacy">
  <div class="sc-header">
    <div class="sc-title t-pharmacy">💊 Pharmacy</div>
    <div class="sc-filter">
      MTD · March 2026
      <select hx-get="/api/section/pharmacy" hx-target="#sec-pharmacy" hx-swap="outerHTML"
              hx-include="[name='period']" name="period">
        <option>MTD – March 2026</option><option>YTD</option><option>Last Month</option>
      </select>
    </div>
  </div>
  <div class="kpi-strip">
    <div class="kpi k-blue">
      <div class="kpi-label">PURCHASES MTD</div><div class="kpi-value">226</div><div class="kpi-sub">₹5.67L</div>
    </div>
    <div class="kpi k-blue">
      <div class="kpi-label">WALK-IN BILLS MTD</div><div class="kpi-value">269</div><div class="kpi-sub">₹1.93L</div>
    </div>
    <div class="kpi k-green">
      <div class="kpi-label">OP BILLS MTD</div><div class="kpi-value">453</div><div class="kpi-sub">₹1.91L</div>
    </div>
    <div class="kpi k-green">
      <div class="kpi-label">IP BILLS MTD</div><div class="kpi-value">178</div><div class="kpi-sub">₹3.36L</div>
    </div>
    <div class="kpi k-red">
      <div class="kpi-label">RETURNS MTD</div><div class="kpi-value">26</div><div class="kpi-sub">₹35.0K</div>
    </div>
  </div>
  <div class="view-toggle">
    <button class="vt-btn vt-pharmacy"
            hx-get="/api/section/pharmacy?view=table" hx-target="#pharmacy-data" hx-swap="innerHTML">Table</button>
    <button class="vt-btn"
            hx-get="/api/section/pharmacy?view=bar" hx-target="#pharmacy-data" hx-swap="innerHTML">Bar</button>
    <button class="vt-btn"
            hx-get="/api/section/pharmacy?view=line" hx-target="#pharmacy-data" hx-swap="innerHTML">Line</button>
    <button class="vt-btn"
            hx-get="/api/section/pharmacy?view=donut" hx-target="#pharmacy-data" hx-swap="innerHTML">Donut</button>
  </div>
  <div class="dt-wrap" id="pharmacy-data">
    <table class="dt">
      <thead>
        <tr><th>DAY</th><th class="r">PUR#</th><th class="r">PUR₹</th><th class="r">WLK#</th><th class="r">WLK₹</th><th class="r">OP#</th><th class="r">OP₹</th><th class="r">IP#</th><th class="r">IP₹</th><th class="r">RET#</th><th class="r">RET₹</th></tr>
      </thead>
      <tbody>
        <tr><td class="day">1</td><td class="num">50</td><td class="rev">₹97.6K</td><td class="num">69</td><td class="rev">₹45.8K</td><td class="num">108</td><td class="rev">₹40.8K</td><td class="num">39</td><td class="rev">₹1.09L</td><td class="num">3</td><td class="rev">₹13.9K</td></tr>
        <tr><td class="day">2</td><td class="num">51</td><td class="rev">₹1.10L</td><td class="num">65</td><td class="rev">₹59.9K</td><td class="num">114</td><td class="rev">₹67.5K</td><td class="num">45</td><td class="rev">₹54.8K</td><td class="num">6</td><td class="rev">₹14.7K</td></tr>
        <tr><td class="day">3</td><td class="num">52</td><td class="rev">₹1.32L</td><td class="num">79</td><td class="rev">₹36.9K</td><td class="num">95</td><td class="rev">₹43.8K</td><td class="num">34</td><td class="rev">₹63.6K</td><td class="num">2</td><td class="rev">₹3.0K</td></tr>
      </tbody>
    </table>
  </div>
</div>
''',

    'labs_internal': '''
<div class="section-card" id="sec-labs-internal">
  <div class="sc-header">
    <div class="sc-title t-labs-int">🧪 Labs — Internal</div>
    <div class="sc-filter">
      MTD · March 2026
      <select hx-get="/api/section/labs_internal" hx-target="#sec-labs-internal" hx-swap="outerHTML"
              hx-include="[name='period']" name="period">
        <option>MTD – March 2026</option><option>YTD</option><option>Last Month</option>
      </select>
    </div>
  </div>
  <div class="kpi-strip">
    <div class="kpi k-purple">
      <div class="kpi-label">PATH TESTS MTD</div><div class="kpi-value">483</div><div class="kpi-sub">₹3.2M</div>
    </div>
    <div class="kpi k-purple">
      <div class="kpi-label">RAD TESTS MTD</div><div class="kpi-value">255</div><div class="kpi-sub">₹2.34K</div>
    </div>
    <div class="kpi k-green">
      <div class="kpi-label">TOTAL REVENUE</div><div class="kpi-value">₹6.83L</div><div class="kpi-sub">Delivered</div>
    </div>
  </div>
  <div class="view-toggle">
    <button class="vt-btn vt-labs-int"
            hx-get="/api/section/labs_internal?view=table" hx-target="#labs-int-data" hx-swap="innerHTML">Table</button>
    <button class="vt-btn"
            hx-get="/api/section/labs_internal?view=bar" hx-target="#labs-int-data" hx-swap="innerHTML">Bar</button>
    <button class="vt-btn"
            hx-get="/api/section/labs_internal?view=line" hx-target="#labs-int-data" hx-swap="innerHTML">Line</button>
    <button class="vt-btn"
            hx-get="/api/section/labs_internal?view=donut" hx-target="#labs-int-data" hx-swap="innerHTML">Donut</button>
  </div>
  <div class="dt-wrap" id="labs-int-data">
    <table class="dt">
      <thead>
        <tr><th>DAY</th><th class="r">PATH#</th><th class="r">PATH₹</th><th class="r">RAD#</th><th class="r">RAD₹</th></tr>
      </thead>
      <tbody>
        <tr><td class="day">1</td><td class="num">105</td><td class="rev">₹74.0K</td><td class="num">41</td><td class="rev">₹75.6K</td></tr>
        <tr><td class="day">2</td><td class="num">55</td><td class="rev">₹42.1K</td><td class="num">47</td><td class="rev">₹29.7K</td></tr>
        <tr><td class="day">3</td><td class="num">59</td><td class="rev">₹37.0K</td><td class="num">55</td><td class="rev">₹57.6K</td></tr>
        <tr><td class="day">4</td><td class="num">88</td><td class="rev">₹74.1K</td><td class="num">55</td><td class="rev">₹31.8K</td></tr>
        <tr><td class="day">5</td><td class="num">59</td><td class="rev">₹54.1K</td><td class="num">55</td><td class="rev">₹27.1K</td></tr>
        <tr><td class="day">6</td><td class="num">119</td><td class="rev">₹45.7K</td><td class="num">21</td><td class="rev">₹39.7K</td></tr>
      </tbody>
    </table>
  </div>
</div>
''',

    'labs_outsourced': '''
<div class="section-card" id="sec-labs-outsourced">
  <div class="sc-header">
    <div class="sc-title t-labs-out">🔖 Labs — Outsourced</div>
    <div class="sc-filter">
      MTD · March 2026
      <select hx-get="/api/section/labs_outsourced" hx-target="#sec-labs-outsourced" hx-swap="outerHTML"
              hx-include="[name='period']" name="period">
        <option>MTD – March 2026</option><option>YTD</option><option>Last Month</option>
      </select>
    </div>
  </div>
  <div class="kpi-strip">
    <div class="kpi k-amber">
      <div class="kpi-label">PATH TESTS MTD</div><div class="kpi-value">172</div><div class="kpi-sub">₹0.36K</div>
    </div>
    <div class="kpi k-amber">
      <div class="kpi-label">RAD TESTS MTD</div><div class="kpi-value">86</div><div class="kpi-sub">₹0.34K</div>
    </div>
    <div class="kpi k-green">
      <div class="kpi-label">TOTAL REVENUE</div><div class="kpi-value">₹3.11L</div><div class="kpi-sub">Outsourced</div>
    </div>
  </div>
  <div class="view-toggle">
    <button class="vt-btn vt-labs-out"
            hx-get="/api/section/labs_outsourced?view=table" hx-target="#labs-out-data" hx-swap="innerHTML">Table</button>
    <button class="vt-btn"
            hx-get="/api/section/labs_outsourced?view=bar" hx-target="#labs-out-data" hx-swap="innerHTML">Bar</button>
    <button class="vt-btn"
            hx-get="/api/section/labs_outsourced?view=line" hx-target="#labs-out-data" hx-swap="innerHTML">Line</button>
    <button class="vt-btn"
            hx-get="/api/section/labs_outsourced?view=donut" hx-target="#labs-out-data" hx-swap="innerHTML">Donut</button>
  </div>
  <div class="dt-wrap" id="labs-out-data">
    <table class="dt">
      <thead>
        <tr><th>DAY</th><th class="r">PATH#</th><th class="r">PATH₹</th><th class="r">RAD#</th><th class="r">RAD₹</th></tr>
      </thead>
      <tbody>
        <tr><td class="day">1</td><td class="num">25</td><td class="rev">₹20.4K</td><td class="num">19</td><td class="rev">₹25.5K</td></tr>
        <tr><td class="day">2</td><td class="num">30</td><td class="rev">₹21.0K</td><td class="num">14</td><td class="rev">₹40.0K</td></tr>
        <tr><td class="day">3</td><td class="num">25</td><td class="rev">₹26.9K</td><td class="num">11</td><td class="rev">₹24.5K</td></tr>
        <tr><td class="day">4</td><td class="num">28</td><td class="rev">₹31.4K</td><td class="num">20</td><td class="rev">₹25.1K</td></tr>
        <tr><td class="day">5</td><td class="num">19</td><td class="rev">₹31.5K</td><td class="num">10</td><td class="rev">₹22.4K</td></tr>
        <tr><td class="day">6</td><td class="num">40</td><td class="rev">₹18.0K</td><td class="num">12</td><td class="rev">₹14.5K</td></tr>
      </tbody>
    </table>
  </div>
</div>
''',

    'footer': '''
<footer id="sec-footer">
  <div class="footer-links">
    <span>🍪 Cookie HMAC</span>
    <a href="#">Prisinha] – [test.dev</a>
    <a href="#">Mock data – replace FAKE[] with Prisinha[] API response</a>
  </div>
  <span>© 2026 Hospital RMS</span>
</footer>
'''
}


# ══════════════════════════════════════════════════════════════
#  ROUTES
# ══════════════════════════════════════════════════════════════

@app.route('/')
def index():
    return redirect('/auth')


@app.route('/auth')
def auth_page():
    """Serve the HTMX login page and clear any existing session."""
    session.clear()
    return send_from_directory('.', 'auth.html')


@app.route('/api/login', methods=['POST'])
def api_login():
    """
    HTMX POST handler for login form.
    Returns: error fragment OR empty body with HX-Redirect header.
    """
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    role = request.form.get('role', '')

    user = USER_STORE.get(username)

    # Validate credentials
    if not user or user['password'] != password or user['role'] != role:
        return f'''
        <div class="error-toast visible" id="login-error">
          <span>⚠</span>
          <span>Invalid credentials for <strong>{role}</strong> collection</span>
        </div>
        ''', 200

    # Set session
    session['user'] = {
        'username': username,
        'display_name': user['display_name'],
        'role': role,
    }

    # Return HX-Redirect for HTMX to handle
    resp = make_response('', 200)
    resp.headers['HX-Redirect'] = '/dashboard'
    return resp


@app.route('/dashboard')
def dashboard_page():
    """Serve the HTMX dashboard shell. Redirect to /auth if no session."""
    if 'user' not in session:
        return redirect('/auth')
    return send_from_directory('.', 'dash.html')


@app.route('/api/user-info')
def api_user_info():
    """
    HTMX GET: returns user badge HTML fragment.
    Loaded on dashboard page via hx-get hx-trigger="load".
    """
    if 'user' not in session:
        resp = make_response('')
        resp.headers['HX-Redirect'] = '/auth'
        return resp

    user = session['user']
    role = user['role']
    initial = user['display_name'][0].upper()
    hidden = get_hidden_count(role)

    badge_html = f'''
    <div class="user-badge" id="user-badge">
      <div class="user-avatar">{initial}</div>
      <span>{user["display_name"]} ({role})</span>
    </div>
    <button class="logout-btn"
            hx-post="/api/logout"
            hx-swap="none">
      ⎋ Logout
    </button>
    '''
    return badge_html


@app.route('/api/auth-check')
def api_auth_check():
    """
    HTMX GET: checks if current user is fully blocked (staff).
    Returns unauthorized overlay or a restricted banner.
    """
    if 'user' not in session:
        resp = make_response('')
        resp.headers['HX-Redirect'] = '/auth'
        return resp

    user = session['user']
    role = user['role']

    # Staff — return full unauthorized overlay
    if not has_any_permission(role):
        return f'''
        <div class="unauthorized-overlay" id="auth-overlay">
          <div class="unauth-card">
            <span class="unauth-icon">🔒</span>
            <div class="role-badge">👤 Signed in as: {user["display_name"]} ({role})</div>
            <h2>You are not authorized to view this page</h2>
            <p>
              Your account belongs to the <strong>{role}</strong> collection,
              which does not have permission to access any dashboard sections.
              Please contact your administrator for access.
            </p>
            <a href="/auth" class="unauth-btn">← Back to Sign In</a>
          </div>
        </div>
        '''

    # Partial access — return restricted banner
    hidden = get_hidden_count(role)
    if hidden > 0:
        return f'''
        <div class="rbac-restricted-banner" id="rbac-banner">
          🔐 <strong>{role.capitalize()}</strong> access —
          {hidden} section(s) hidden based on your role permissions.
        </div>
        '''

    # Full access — return nothing
    return ''


@app.route('/api/section/<section_name>')
def api_section(section_name):
    """
    HTMX GET: returns section HTML fragment if authorized, else empty.
    Each section placeholder in dash.html calls this on page load.
    """
    if 'user' not in session:
        resp = make_response('')
        resp.headers['HX-Redirect'] = '/auth'
        return resp

    role = session['user']['role']
    resource = f'section:{section_name}'

    # Casbin enforce
    if not enforce(role, resource, 'read'):
        return ''  # Empty = section not rendered

    fragment = SECTION_FRAGMENTS.get(section_name, '')
    return fragment


@app.route('/api/logout', methods=['POST'])
def api_logout():
    """HTMX POST: clear session, redirect to /auth."""
    session.clear()
    resp = make_response('', 200)
    resp.headers['HX-Redirect'] = '/auth'
    return resp


# ══════════════════════════════════════════════════════════════
#  RUN
# ══════════════════════════════════════════════════════════════
if __name__ == '__main__':
    print('\n  Hospital RMS - HTMX + Casbin RBAC Server')
    print('  -----------------------------------------')
    print('  Auth:      http://localhost:5000/auth')
    print('  Dashboard: http://localhost:5000/dashboard')
    print('  -----------------------------------------\n')
    app.run(debug=True, port=5000)
