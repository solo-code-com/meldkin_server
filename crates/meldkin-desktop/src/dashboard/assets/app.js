(() => {
  const tokenMeta = document.querySelector('meta[name="meldkin-token"]');
  const token = tokenMeta ? tokenMeta.getAttribute('content') : '';

  async function api(path, options = {}) {
    const headers = Object.assign({}, options.headers || {}, {
      'x-dashboard-token': token,
      'content-type': 'application/json',
    });
    const res = await fetch(path, Object.assign({}, options, { headers }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = isError ? 'toast error' : 'toast';
    setTimeout(() => { el.className = 'toast hidden'; }, 3500);
  }

  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add('active');
    });
  });

  let isKilled = false;

  async function loadStatus() {
    const s = await api('/api/status');
    isKilled = Boolean(s.killed);
    const dot = document.getElementById('status-dot');
    const badge = document.getElementById('status-badge');
    dot.className = `dot ${s.connection_state}`;
    badge.textContent = s.connection_state;
    const killBtn = document.getElementById('kill-switch-btn');
    killBtn.textContent = isKilled ? 'Resume Connection' : 'Enable Kill Switch';
    killBtn.className = isKilled ? 'btn primary' : 'btn danger';
    document.getElementById('endpoint-url').textContent = s.endpoint_url;
  }

  async function loadConfig() {
    const cfg = await api('/api/config');
    document.getElementById('cfg-device-id').value = cfg.device_id;
    document.getElementById('cfg-device-name').value = cfg.device_name;
    document.getElementById('cfg-relay-url').value = cfg.relay_url;
    document.getElementById('cfg-device-token').value = '';
    document.getElementById('cfg-token-hint').textContent = cfg.has_device_token
      ? `(configured ${cfg.token_hint || ''})`
      : '(not configured)';
  }

  async function loadRoots() {
    const data = await api('/api/roots');
    const tbody = document.getElementById('roots-tbody');
    tbody.replaceChildren();
    (data.roots || []).forEach((r) => {
      const tr = document.createElement('tr');
      const tdId = document.createElement('td');
      tdId.textContent = r.id;
      const tdPath = document.createElement('td');
      tdPath.textContent = r.path;
      const tdAct = document.createElement('td');
      const del = document.createElement('button');
      del.className = 'btn danger';
      del.textContent = 'Remove';
      del.onclick = async () => {
        try {
          await api(`/api/roots/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
          await loadRoots();
          showToast(`Removed root '${r.id}'`);
        } catch (err) {
          showToast(err.message, true);
        }
      };
      tdAct.appendChild(del);
      tr.append(tdId, tdPath, tdAct);
      tbody.appendChild(tr);
    });
  }

  async function loadSkills() {
    const data = await api('/api/skills');
    const tbody = document.getElementById('skills-tbody');
    tbody.replaceChildren();
    (data.skills || []).forEach((s) => {
      const tr = document.createElement('tr');
      const tdName = document.createElement('td');
      tdName.textContent = `${s.name} (${s.id})`;
      const tdCat = document.createElement('td');
      tdCat.textContent = s.category || '-';
      const tdTier = document.createElement('td');
      tdTier.textContent = s.tier;
      const tdRefs = document.createElement('td');
      tdRefs.textContent = String(s.references_count);
      const tdEn = document.createElement('td');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = Boolean(s.enabled);
      cb.onchange = async () => {
        try {
          await api('/api/skills/toggle', {
            method: 'POST',
            body: JSON.stringify({ skill_id: s.id, enabled: cb.checked }),
          });
          showToast(`Skill '${s.id}' ${cb.checked ? 'enabled' : 'disabled'}`);
        } catch (err) {
          cb.checked = !cb.checked;
          showToast(err.message, true);
        }
      };
      tdEn.appendChild(cb);
      tr.append(tdName, tdCat, tdTier, tdRefs, tdEn);
      tbody.appendChild(tr);
    });
  }

  async function loadAudit() {
    const data = await api('/api/audit');
    const tbody = document.getElementById('audit-tbody');
    tbody.replaceChildren();
    (data.entries || []).forEach((e) => {
      const tr = document.createElement('tr');
      const ts = new Date(Number(e.ts_ms || 0)).toLocaleTimeString();
      [ts, e.tool, e.root || '-', e.status, `${e.ms}ms`, `${e.bytes}B`].forEach((val) => {
        const td = document.createElement('td');
        td.textContent = String(val);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  async function loadInbox() {
    const data = await api('/api/inbox');
    const list = document.getElementById('inbox-list');
    list.replaceChildren();
    (data.files || []).forEach((name) => {
      const li = document.createElement('li');
      li.textContent = name;
      li.onclick = async () => {
        try {
          const item = await api(`/api/inbox/${encodeURIComponent(name)}`);
          document.getElementById('inbox-preview').textContent = item.content || '';
        } catch (err) {
          showToast(err.message, true);
        }
      };
      list.appendChild(li);
    });
  }

  document.getElementById('kill-switch-btn').onclick = async () => {
    try {
      await api('/api/kill-switch', {
        method: 'POST',
        body: JSON.stringify({ killed: !isKilled }),
      });
      await loadStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  };

  document.getElementById('copy-endpoint-btn').onclick = async () => {
    const text = document.getElementById('endpoint-url').textContent;
    await navigator.clipboard.writeText(text).catch(() => {});
    showToast('Endpoint copied');
  };

  document.getElementById('config-form').onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api('/api/config', {
        method: 'POST',
        body: JSON.stringify({
          device_name: document.getElementById('cfg-device-name').value,
          relay_url: document.getElementById('cfg-relay-url').value,
          device_token: document.getElementById('cfg-device-token').value,
        }),
      });
      await loadConfig();
      await loadStatus();
      showToast('Configuration saved');
    } catch (err) {
      showToast(err.message, true);
    }
  };

  document.getElementById('clear-token-btn').onclick = async () => {
    try {
      await api('/api/config', {
        method: 'POST',
        body: JSON.stringify({ clear_token: true }),
      });
      await loadConfig();
      await loadStatus();
      showToast('Device token cleared');
    } catch (err) {
      showToast(err.message, true);
    }
  };

  document.getElementById('root-form').onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api('/api/roots', {
        method: 'POST',
        body: JSON.stringify({
          id: document.getElementById('root-id').value,
          path: document.getElementById('root-path').value,
        }),
      });
      document.getElementById('root-id').value = '';
      document.getElementById('root-path').value = '';
      await loadRoots();
      showToast('Root added');
    } catch (err) {
      showToast(err.message, true);
    }
  };

  async function loadModules() {
    const data = await api('/api/modules');
    const activeEl = document.getElementById('modules-active');
    const upcomingEl = document.getElementById('modules-upcoming');
    activeEl.replaceChildren();
    upcomingEl.replaceChildren();

    (data.modules || []).forEach((m) => {
      const card = document.createElement('div');
      card.className = 'module-card';
      const title = document.createElement('h3');
      const nameSpan = document.createElement('span');
      nameSpan.textContent = m.name;
      const pill = document.createElement('span');
      pill.className = m.status === 'active' ? 'pill active' : 'pill';
      pill.textContent = m.status === 'active' ? `${m.tier} • active` : `${m.tier} • coming soon`;
      title.append(nameSpan, pill);

      const desc = document.createElement('p');
      desc.textContent = m.description;
      card.append(title, desc);

      if (m.status === 'active') {
        activeEl.appendChild(card);
      } else {
        upcomingEl.appendChild(card);
      }
    });
  }

  document.getElementById('refresh-audit-btn').onclick = () => loadAudit().catch((e) => showToast(e.message, true));
  document.getElementById('refresh-inbox-btn').onclick = () => loadInbox().catch((e) => showToast(e.message, true));

  Promise.all([loadStatus(), loadConfig(), loadRoots(), loadSkills(), loadModules(), loadAudit(), loadInbox()])
    .catch((err) => showToast(err.message, true));
  setInterval(() => { loadStatus().catch(() => {}); }, 3000);
})();
