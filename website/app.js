(() => {
  const form = document.getElementById('waitlist-form');
  const msg = document.getElementById('waitlist-msg');
  if (!form || !msg) return;

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    msg.className = 'waitlist-msg';
    const t = (k, fb) => (window.MeldkinI18n ? window.MeldkinI18n.t(k) : fb);
    msg.textContent = t('wl_submitting', 'Submitting request...');

    const email = document.getElementById('wl-email').value.trim();
    const ai_client = document.getElementById('wl-client').value;
    const website = document.getElementById('wl-hp').value;

    try {
      const res = await fetch('/api/waitlist', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email, ai_client, website }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `Request failed (${res.status})`);
      }
      msg.textContent = data.message || t('wl_done', 'You are on the Beta waitlist.');
      form.reset();
    } catch (err) {
      msg.className = 'waitlist-msg err';
      msg.textContent = err.message;
    }
  });
})();
