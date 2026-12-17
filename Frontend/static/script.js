document.addEventListener('DOMContentLoaded', () => {

  // ==========================================
  // 1. AUTHENTICATION (LOGIN / REGISTER) LOGIC
  // ==========================================
  const loginForm = document.getElementById('loginForm');
  if (loginForm) {
      const tabs = document.getElementById('tabs');
      const tabLogin = document.getElementById('tabLogin');
      const tabRegister = document.getElementById('tabRegister');
      const registerForm = document.getElementById('registerForm');
      const loginHint = document.getElementById('loginHint');
      const registerHint = document.getElementById('registerHint');

      function showLogin(){
        tabs.classList.remove('register');
        tabLogin.classList.add('active');
        tabRegister.classList.remove('active');
        loginForm.classList.remove('hidden');
        registerForm.classList.add('hidden');
        loginHint.classList.remove('hidden');
        registerHint.classList.add('hidden');
      }

      function showRegister(){
        tabs.classList.add('register');
        tabRegister.classList.add('active');
        tabLogin.classList.remove('active');
        registerForm.classList.remove('hidden');
        loginForm.classList.add('hidden');
        registerHint.classList.remove('hidden');
        loginHint.classList.add('hidden');
      }

      tabLogin.addEventListener('click', showLogin);
      tabRegister.addEventListener('click', showRegister);
      document.getElementById('goRegister')?.addEventListener('click', showRegister);
      document.getElementById('goLogin')?.addEventListener('click', showLogin);

      function setMsg(el, text){
        el.textContent = text;
        el.classList.add('show');
      }
      function clearMsgs(...els){
        els.forEach(el => { el.classList.remove('show'); el.textContent = ''; });
      }
      function setLoading(btn, isLoading){
        btn.disabled = isLoading;
        btn.classList.toggle('loading', isLoading);
      }

      const loginError = document.getElementById('loginError');
      const loginSuccess = document.getElementById('loginSuccess');
      const loginBtn = document.getElementById('loginBtn');

      loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        clearMsgs(loginError, loginSuccess);
        const username = document.getElementById('loginUsername').value.trim();
        const password = document.getElementById('loginPassword').value;

        setLoading(loginBtn, true);
        try {
          const res = await fetch('/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
          });
          const data = await res.json();
          if (data.success) {
            setMsg(loginSuccess, data.message || 'Login successful!');
            setTimeout(() => { window.location.href = '/dashboard'; }, 500);
          } else {
            setMsg(loginError, data.message || 'Invalid username or password.');
          }
        } catch (err) {
          setMsg(loginError, 'Could not reach the server. Please try again.');
        } finally {
          setLoading(loginBtn, false);
        }
      });

      const registerError = document.getElementById('registerError');
      const registerSuccess = document.getElementById('registerSuccess');
      const registerBtn = document.getElementById('registerBtn');

      registerForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        clearMsgs(registerError, registerSuccess);
        const username = document.getElementById('regUsername').value.trim();
        const password = document.getElementById('regPassword').value;
        const confirm = document.getElementById('regConfirm').value;

        if (password !== confirm) {
          setMsg(registerError, 'Passwords do not match.');
          return;
        }

        setLoading(registerBtn, true);
        try {
          const res = await fetch('/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
          });
          const data = await res.json();
          if (data.success) {
            setMsg(registerSuccess, data.message || 'Registration successful!');
            registerForm.reset();
            setTimeout(showLogin, 900);
          } else {
            setMsg(registerError, data.message || 'Registration failed.');
          }
        } catch (err) {
          setMsg(registerError, 'Server error.');
        } finally {
          setLoading(registerBtn, false);
        }
      });
  }

  // ==========================================
  // 2. DASHBOARD & SOCKET.IO LOGIC
  // ==========================================
  const canvasEl = document.getElementById('liveChart');
  if (canvasEl) {
      const ctx = canvasEl.getContext('2d');
      const MAX_POINTS = 30;
      const labels = Array(MAX_POINTS).fill('');
      const trafficData = Array(MAX_POINTS).fill(0);
      const threatData = Array(MAX_POINTS).fill(0);

      const gradTraffic = ctx.createLinearGradient(0, 0, 0, 230);
      gradTraffic.addColorStop(0, 'rgba(59,130,246,0.35)');
      gradTraffic.addColorStop(1, 'rgba(59,130,246,0)');

      const gradThreat = ctx.createLinearGradient(0, 0, 0, 230);
      gradThreat.addColorStop(0, 'rgba(244,63,94,0.35)');
      gradThreat.addColorStop(1, 'rgba(244,63,94,0)');

      window.chart = new Chart(ctx, {
        type: 'line',
        data: {
          labels,
          datasets: [
            { label: 'Network Traffic', data: trafficData, borderColor: '#3b82f6', backgroundColor: gradTraffic, fill: true, tension: 0.4, pointRadius: 0, borderWidth: 2 },
            { label: 'Threat Level', data: threatData, borderColor: '#f43f5e', backgroundColor: gradThreat, fill: true, tension: 0.4, pointRadius: 0, borderWidth: 2 }
          ]
        },
        options: {
          responsive: true, maintainAspectRatio: false, animation: { duration: 400 }, plugins: { legend: { display: false } },
          scales: { x: { display: false }, y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#7b8494', font: { size: 10 } } } }
        }
      });

      function pushPoint(arr, value) {
        arr.push(value);
        if (arr.length > MAX_POINTS) arr.shift();
      }

      // ==========================================
      // 3. LIVE TRAFFIC FULL SCREEN MODE (ONLY LIVE TRAFFIC)
      // ==========================================
      let currentView = 'dashboard';
      let isLiveFullscreen = false;

      function syncFullscreenUI(active) {
        isLiveFullscreen = active;
        document.body.classList.toggle('live-fullscreen', active);
        const fsText = document.getElementById('liveFullscreenText');
        if (fsText) {
          fsText.textContent = active ? 'Exit Full Screen' : 'Full Screen';
        }
        setTimeout(() => {
          if (window.chart) {
            window.chart.resize();
            window.chart.update('none');
          }
        }, 60);
      }

      function exitLiveFullscreen() {
        if (document.fullscreenElement && document.exitFullscreen) {
          document.exitFullscreen().catch(() => {});
        }
        if (isLiveFullscreen) {
          syncFullscreenUI(false);
        }
      }

      window.toggleLiveFullscreen = function() {
        if (currentView !== 'livetraffic') return;
        if (!isLiveFullscreen) {
          syncFullscreenUI(true);
          if (document.documentElement.requestFullscreen) {
            document.documentElement.requestFullscreen().catch(() => {});
          }
        } else {
          exitLiveFullscreen();
        }
      };

      document.addEventListener('fullscreenchange', () => {
        if (!document.fullscreenElement && isLiveFullscreen) {
          syncFullscreenUI(false);
        }
      });

      document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && isLiveFullscreen) {
          exitLiveFullscreen();
        }
      });

      // ==========================================
      // 4. RULES ENGINE STATUS VIEW (IN-DASHBOARD ONLY)
      // ==========================================
      let rulesPollTimer = null;

      function pickFirstNumber(obj, keys, fallback = null) {
        for (const k of keys) {
          if (obj && obj[k] !== undefined && obj[k] !== null && !Number.isNaN(Number(obj[k]))) {
            return Number(obj[k]);
          }
        }
        return fallback;
      }

      function escapeHtml(value) {
        return String(value ?? '')
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');
      }

      function formatItemset(val) {
        if (Array.isArray(val)) {
          return val.map((item) => `<span class="rule-badge">${escapeHtml(item)}</span>`).join(' ');
        }
        if (val === undefined || val === null || val === '') return '--';
        return `<span class="rule-badge">${escapeHtml(val)}</span>`;
      }

      function extractEngineMetrics(data) {
        const logged = pickFirstNumber(data, [
          'transactions_logged', 'attack_transactions', 'attack_transactions_logged',
          'logged_attack_transactions', 'logged_attacks', 'transaction_count',
          'total_attack_transactions', 'attack_count', 'logged_count', 'num_transactions'
        ], 0);

        const minRequired = pickFirstNumber(data, [
          'min_transactions', 'min_attack_transactions', 'mining_threshold',
          'min_transactions_for_mining', 'required_transactions', 'threshold'
        ], null);

        let needed = pickFirstNumber(data, [
          'transactions_needed', 'needed_for_mining', 'remaining_for_mining',
          'remaining_transactions', 'more_needed', 'remaining'
        ], null);

        if (needed === null && minRequired !== null) {
          needed = Math.max(0, minRequired - logged);
        }
        if (needed === null) {
          needed = 0;
        }

        const effectiveTarget = minRequired !== null ? minRequired : (logged + needed);

        const rulesArray = Array.isArray(data.rules)
          ? data.rules
          : Array.isArray(data.mined_rules)
            ? data.mined_rules
            : Array.isArray(data.active_rules)
              ? data.active_rules
              : Array.isArray(data.association_rules)
                ? data.association_rules
                : [];

        // Match rule.py's exact keys: rules_generated / rules_loaded
        const rulesCount = pickFirstNumber(data, [
          'rules_generated', 'rules_loaded', 'rules_count', 'total_rules',
          'active_rules_count', 'mined_rules_count', 'num_rules'
        ], rulesArray.length);

        const isReady = Boolean(
          data.mining_ready ||
          data.mining_active ||
          data.is_mined ||
          rulesCount > 0 ||
          (effectiveTarget > 0 && needed === 0)
        );

        return { logged, needed, effectiveTarget, rulesCount, rulesArray, isReady };
      }

      function flashStatCard(id) {
        const card = document.getElementById(id);
        if (!card) return;
        card.classList.remove('flash');
        void card.offsetWidth;
        card.classList.add('flash');
      }

      function renderRulesStatus(data, animateFlash = false) {
        const pill = document.getElementById('rules-mining-pill');
        const updatedEl = document.getElementById('rules-last-updated');
        const rawJsonEl = document.getElementById('rules-raw-json');

        if (updatedEl) {
          updatedEl.textContent = new Date().toLocaleTimeString();
        }
        if (rawJsonEl) {
          rawJsonEl.textContent = JSON.stringify(data, null, 2);
        }

        if (data && data.error) {
          if (pill) {
            pill.className = 'status-pill error';
            pill.textContent = 'Engine Error: ' + data.error;
          }
          return;
        }

        const m = extractEngineMetrics(data || {});

        document.getElementById('rules-tx-logged').textContent = m.logged;
        const neededEl = document.getElementById('rules-tx-needed');
        neededEl.textContent = m.needed;
        neededEl.className = 'stat-value ' + (m.needed === 0 ? 'green' : 'amber');
        document.getElementById('rules-total-count').textContent = m.rulesCount;

        const thresholdSub = document.getElementById('rules-threshold-sub');
        if (m.needed === 0 && m.effectiveTarget > 0) {
          thresholdSub.textContent = `Threshold (${m.effectiveTarget}) reached — Mining Active`;
        } else if (m.effectiveTarget > 0) {
          thresholdSub.textContent = `${m.needed} more attack logs needed (Target: ${m.effectiveTarget})`;
        } else {
          thresholdSub.textContent = 'Threshold updates automatically from engine';
        }

        if (animateFlash) {
          flashStatCard('card-attack-tx');
          flashStatCard('card-tx-needed');
          flashStatCard('card-rules-count');
        }

        if (m.isReady) {
          pill.className = 'status-pill ready';
          pill.textContent = m.rulesCount > 0 ? `● Mining Active (${m.rulesCount} rules loaded)` : '● Ready to Mine';
        } else {
          pill.className = 'status-pill waiting';
          pill.textContent = `● Collecting Data (${m.needed} left)`;
        }

        const pct = m.effectiveTarget > 0
          ? Math.min(100, Math.round((m.logged / m.effectiveTarget) * 100))
          : (m.isReady ? 100 : 0);

        const fillEl = document.getElementById('rules-progress-fill');
        fillEl.style.width = pct + '%';
        fillEl.classList.toggle('complete', pct >= 100);

        document.getElementById('rules-progress-pct').textContent = pct + '%';
        document.getElementById('rules-progress-label').textContent = pct >= 100
          ? 'Minimum attack threshold reached — FP-Growth mining active'
          : 'Collecting attack transactions before FP-Growth mining starts';
        document.getElementById('rules-progress-left').textContent = `Logged: ${m.logged}`;
        document.getElementById('rules-progress-right').textContent = m.effectiveTarget > 0
          ? `Target: ${m.effectiveTarget} (${m.needed} remaining)`
          : `Remaining: ${m.needed}`;

        const tbody = document.getElementById('rules-table-body');
        if (!m.rulesArray.length) {
          tbody.innerHTML = `
            <tr>
              <td colspan="6" class="empty-state">
                ${m.rulesCount > 0
                  ? `${m.rulesCount} rules active in engine (detailed rule list not included in status payload).`
                  : `No rules mined yet. Log ${m.needed > 0 ? m.needed + ' more' : 'more'} attack transactions to trigger FP-Growth mining.`}
              </td>
            </tr>`;
        } else {
          tbody.innerHTML = m.rulesArray.map((rule, idx) => {
            if (typeof rule === 'string') {
              return `
                <tr>
                  <td>${idx + 1}</td>
                  <td colspan="5">${formatItemset(rule)}</td>
                </tr>`;
            }
            const antecedent = rule.antecedents ?? rule.antecedent ?? rule.if ?? rule.pattern ?? rule.lhs ?? '--';
            const consequent = rule.consequents ?? rule.consequent ?? rule.then ?? rule.prediction ?? rule.rhs ?? '--';
            const support = rule.support !== undefined ? Number(rule.support).toFixed(3) : '--';
            const confidence = rule.confidence !== undefined
              ? (Number(rule.confidence) <= 1 ? (Number(rule.confidence) * 100).toFixed(1) + '%' : Number(rule.confidence).toFixed(2))
              : '--';
            const lift = rule.lift !== undefined ? Number(rule.lift).toFixed(2) : '--';
            return `
              <tr>
                <td>${idx + 1}</td>
                <td>${formatItemset(antecedent)}</td>
                <td>${formatItemset(consequent)}</td>
                <td>${escapeHtml(support)}</td>
                <td><span class="badge safe">${escapeHtml(confidence)}</span></td>
                <td>${escapeHtml(lift)}</td>
              </tr>`;
          }).join('');
        }

        const kvGrid = document.getElementById('rules-kv-grid');
        const scalarEntries = Object.entries(data || {}).filter(
          ([, v]) => v === null || ['string', 'number', 'boolean'].includes(typeof v)
        );
        kvGrid.innerHTML = scalarEntries.length
          ? scalarEntries.map(([k, v]) => `
              <div class="kv-item">
                <div class="kv-key">${escapeHtml(k.replace(/_/g, ' '))}</div>
                <div class="kv-val">${escapeHtml(v)}</div>
              </div>`).join('')
          : '<div class="empty-state">No extra scalar fields returned.</div>';
      }

      window.fetchRulesStatus = async function(animateFlash = false) {
        try {
          const res = await fetch('/debug/rules_status', {
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
          });
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const data = await res.json();
          renderRulesStatus(data, animateFlash);
        } catch (err) {
          renderRulesStatus({ error: err.message || 'Failed to fetch /debug/rules_status' });
        }
      };

      function getChartContainer(chartWrap) {
        const explicit = document.getElementById('chart-section');
        if (explicit) return explicit;
        return chartWrap ? chartWrap.closest('.panel') : null;
      }

      window.switchView = function(view) {
        const btnDashboard = document.getElementById('nav-dashboard');
        const btnLiveTraffic = document.getElementById('nav-livetraffic');
        const btnRules = document.getElementById('nav-rules');
        const statsSection = document.getElementById('stats-section');
        const tableSection = document.getElementById('table-section');
        const rulesSection = document.getElementById('rules-section');
        const chartWrap = document.getElementById('chart-wrap-container');
        const chartContainer = getChartContainer(chartWrap);
        const fsBtn = document.getElementById('liveFullscreenBtn');

        currentView = view;

        if (view !== 'livetraffic') {
          exitLiveFullscreen();
        }

        [btnDashboard, btnLiveTraffic, btnRules].forEach((btn) => {
          if (btn) btn.classList.remove('active');
        });

        if (rulesPollTimer) {
          clearInterval(rulesPollTimer);
          rulesPollTimer = null;
        }

        if (view === 'livetraffic') {
          if (btnLiveTraffic) btnLiveTraffic.classList.add('active');
          if (statsSection) statsSection.style.display = 'none';
          if (tableSection) tableSection.style.display = 'none';
          if (rulesSection) rulesSection.style.display = 'none';
          if (chartContainer) chartContainer.style.display = '';
          if (fsBtn) fsBtn.style.display = 'inline-flex';
          if (chartWrap) chartWrap.style.height = 'calc(100vh - 200px)';
          if (window.chart) {
            window.chart.options.scales.x.display = true;
            window.chart.resize();
            window.chart.update('none');
          }
        } else if (view === 'rules') {
          if (btnRules) btnRules.classList.add('active');
          if (statsSection) statsSection.style.display = 'none';
          if (tableSection) tableSection.style.display = 'none';
          if (chartContainer) chartContainer.style.display = 'none';
          if (fsBtn) fsBtn.style.display = 'none';
          if (rulesSection) rulesSection.style.display = 'block';

          window.fetchRulesStatus(true);
          rulesPollTimer = setInterval(() => window.fetchRulesStatus(false), 3000);
        } else {
          if (btnDashboard) btnDashboard.classList.add('active');
          if (statsSection) statsSection.style.display = '';
          if (tableSection) tableSection.style.display = '';
          if (rulesSection) rulesSection.style.display = 'none';
          if (chartContainer) chartContainer.style.display = '';
          if (fsBtn) fsBtn.style.display = 'none';
          if (chartWrap) chartWrap.style.height = '230px';
          if (window.chart) {
            window.chart.options.scales.x.display = false;
            window.chart.resize();
            window.chart.update('none');
          }
        }
      };

      const statBlocked = document.getElementById('statBlocked');
      const statAnomalies = document.getElementById('statAnomalies');
      const statRuleMatches = document.getElementById('statRuleMatches');
      const alertsCount = document.getElementById('alertsCount');
      const threatBody = document.getElementById('threatBody');
      const sysStatus = document.getElementById('sys-status');
      let alerts = 0;

      function flashCard(id) {
        const el = document.getElementById(id);
        if(el){ el.classList.remove('flash'); void el.offsetWidth; el.classList.add('flash'); }
      }

      function bumpAlerts() {
        if(!alertsCount) return;
        alerts += 1; alertsCount.textContent = alerts; alertsCount.classList.remove('bump');
        void alertsCount.offsetWidth; alertsCount.classList.add('bump');
        setTimeout(() => alertsCount.classList.remove('bump'), 250);
      }

      function addThreatRow({ time, ip, label, simulated, ruleMatched, dlProbability, riskScore }) {
        if(!threatBody) return;
        const tr = document.createElement('tr');
        const ruleBadge = ruleMatched
          ? `<span class="rule-badge">FP-Growth match</span>`
          : '';
        tr.innerHTML = `
          <td>${time}${simulated ? '<span class="sim-tag">TEST</span>' : ''}</td>
          <td>${ip || 'N/A'}</td>
          <td><span class="badge alert">Attack Detected</span> ${ruleBadge}</td>
          <td class="action-blocked">[Blocked]</td>
        `;
        threatBody.prepend(tr);
        if (threatBody.rows.length > 12) threatBody.deleteRow(12);
      }

      // ---------------------------------------
      // ATTACK START/STOP BUTTON
      // ---------------------------------------
      const attackToggleBtn = document.getElementById('attackToggleBtn');
      const attackToggleText = document.getElementById('attackToggleText');

      function renderAttackButton(active) {
        if (!attackToggleBtn) return;
        attackToggleBtn.classList.toggle('active', active);
        if (attackToggleText) {
          attackToggleText.textContent = active ? 'Stop Attack' : 'Start Attack';
        }
      }

      if (attackToggleBtn) {
        fetch('/attack_status')
          .then(res => res.json())
          .then(data => renderAttackButton(!!data.active))
          .catch(() => {});

        attackToggleBtn.addEventListener('click', async () => {
          attackToggleBtn.disabled = true;
          try {
            const res = await fetch('/toggle_attack', { method: 'POST' });
            const data = await res.json();
            renderAttackButton(!!data.active);
          } catch (err) {
            console.error('Attack toggle failed:', err);
          } finally {
            attackToggleBtn.disabled = false;
          }
        });
      }

      // ---------------------------------------
      // THREAT LEVEL (red line) — smooth scrolling state
      // ---------------------------------------
      let currentThreatLevel = 0;
      const THREAT_DECAY = 0.82;

      // SOCKET.IO CONNECTION
      const socket = io();

      socket.on('new_device_connected', (d) => {
        let box = document.getElementById('toastBox');
        if (!box) { box = document.createElement('div'); box.id = 'toastBox'; document.body.appendChild(box); }
        const t = document.createElement('div');
        t.className = 'toast';
        const esc = (v) => String(v).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
        t.innerHTML = '<b>📶 New device connected</b><span>' + esc(d.name || d.device_name || 'Unknown Device') +
                      '</span><small>IP: ' + esc(d.ip) + (d.mac ? ' · ' + esc(d.mac) : '') + '</small>';
        box.appendChild(t);
        setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 400); }, 7000);
      });

      socket.on('normal_traffic', (data) => {
        pushPoint(trafficData, data.chart_value);
        pushPoint(threatData, currentThreatLevel);
        currentThreatLevel *= THREAT_DECAY;
        if (currentThreatLevel < 1) currentThreatLevel = 0;

        let timeNow = new Date().toLocaleTimeString();
        labels.shift(); labels.push(timeNow);
        window.chart.update('none');

        if (sysStatus && sysStatus.innerText.includes('THREAT')) {
            sysStatus.innerHTML = '<span class="status-dot" style="background:#22c55e;"></span>System Online (Safe)';
            sysStatus.style.color = 'var(--text)';
        }
      });

      socket.on('attack_prediction', function(data) {
        currentThreatLevel = data.probability || 80;

        if(statBlocked) statBlocked.innerText = data.attacks_blocked || 0;
        if(statAnomalies) statAnomalies.innerText = data.anomalies || 0;
        if(statRuleMatches) statRuleMatches.innerText = data.rule_matches || 0;

        flashCard('cardBlocked'); flashCard('cardAnomalies');
        if (data.rule_matched) flashCard('cardRuleMatches');
        bumpAlerts();

        if (sysStatus) {
            sysStatus.innerHTML = '⚠️ THREAT DETECTED';
            sysStatus.style.color = '#FF1744';
        }

        addThreatRow({
          time: data.time || new Date().toLocaleTimeString(),
          ip: data.ip,
          label: data.label,
          simulated: data.simulated,
          ruleMatched: data.rule_matched,
          dlProbability: data.dl_probability,
          riskScore: data.probability
        });
      });
  }
});
