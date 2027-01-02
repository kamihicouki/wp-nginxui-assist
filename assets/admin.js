document.querySelectorAll('.wpctl .wc-site').forEach(site => {
    const links = [...site.querySelectorAll('nav a')];
    if (!links.length) return;
    const aliases = {
        '#wc-local-history': '#wc-local-home',
        '#wc-local-link': '#wc-local-system',
        '#wc-local-server': '#wc-local-system',
        '#wc-local-access': '#wc-local-system'
    };
    function resolveTarget() {
        const section = new URLSearchParams(location.search).get('section');
        const raw = location.hash || (section ? '#wc-' + section : '');
        if (!raw && site.querySelector('#wc-local-security iframe.wc-sec-frame')) {
            return '#wc-local-security';
        }
        return aliases[raw] || raw;
    }
    function select(link, rawHash) {
        links.forEach(a => {
            const panel = document.getElementById(a.hash.slice(1));
            if (panel) panel.hidden = a !== link;
            if (a === link) a.setAttribute('aria-current', 'page');
            else a.removeAttribute('aria-current');
        });
        if (rawHash === '#wc-local-history') {
            const fold = document.getElementById('wc-local-history-fold');
            if (fold) fold.open = true;
        }
    }
    const sync = () => {
        const section = new URLSearchParams(location.search).get('section');
        const raw = location.hash || (section ? '#wc-' + section : '');
        const target = resolveTarget();
        select(links.find(a => a.hash === target) || links[0], raw);
    };
    sync();
    window.addEventListener('hashchange', sync);
    links.forEach(a => a.addEventListener('click', e => {
        e.preventDefault();
        history.replaceState(null, '', a.hash);
        select(a, a.hash);
    }));
});
document.querySelectorAll('.wpctl .wc-help button').forEach(button => {
    const close = () => button.setAttribute('aria-expanded', 'false');
    button.addEventListener('click', () => button.setAttribute('aria-expanded', String(button.getAttribute('aria-expanded') !== 'true')));
    button.addEventListener('blur', close);
    button.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
});
document.querySelectorAll('.wpctl .wc-rule').forEach(rule => {
    const form = rule.closest('form');
    const field = name => rule.querySelector('[name$="[' + name + ']"]');
    const refresh = () => {
        const targets = [...rule.querySelectorAll('fieldset input:checked')].map(input => input.parentElement.textContent.trim());
        if (field('targets').value.trim()) targets.push(field('targets').value.trim());
        const effect = rule.querySelector('.wc-effect');
        const action = form.elements.warm.checked ? field('action').selectedOptions[0].textContent : '削除のみ';
        effect.textContent = field('remove')?.checked ? '保存すると、このルールを削除します。' :
            !field('type').value ? '投稿タイプを選ぶとルールを追加できます。' :
            !targets.length ? '更新したいページを選んでください。' :
            (form.elements.enabled.checked ? '自動更新時' : '現在、自動更新は停止中です。有効にした場合') + ' ／ ' +
            targets.join('、') + ' → ' + action;
    };
    rule.addEventListener('input', refresh);
    form.elements.warm.addEventListener('change', refresh);
    form.elements.enabled.addEventListener('change', refresh);
    refresh();
});

(() => {
  const panel = document.getElementById('wpctl-progress');
  if (!panel) return;
  async function poll() {
    try {
      if (document.hidden || !panel.getClientRects().length) return;
      const body = new URLSearchParams({action: 'wpctl_progress', _ajax_nonce: panel.dataset.nonce});
      const response = await fetch(window.ajaxurl, {method: 'POST', body});
      const result = await response.json();
      if (!response.ok || !result.success) throw new Error('progress');
      panel.querySelectorAll('[data-counter]').forEach(el => {
        el.textContent = result.data[el.dataset.counter] ?? '―';
      });
      panel.nextElementSibling.hidden = true;
    } catch {
      panel.nextElementSibling.hidden = false;
    } finally {
      window.setTimeout(poll, 10000);
    }
  }
  window.setTimeout(poll, 10000);
})();
