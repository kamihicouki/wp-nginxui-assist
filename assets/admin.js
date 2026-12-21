document.querySelectorAll('.wpctl .wc-site').forEach(site => {
    const links = [...site.querySelectorAll('nav a')];
    if (!links.length) return;
    function select(link) {
        links.forEach(a => {
            const panel = document.getElementById(a.hash.slice(1));
            if (panel) panel.hidden = a !== link;
            if (a === link) a.setAttribute('aria-current', 'page');
            else a.removeAttribute('aria-current');
        });
    }
    const sync = () => select(links.find(a => a.hash === (location.hash || '#wc-' + new URLSearchParams(location.search).get('section'))) || links[0]);
    sync();
    window.addEventListener('hashchange', sync);
    links.forEach(a => a.addEventListener('click', e => {
        e.preventDefault();
        history.replaceState(null, '', a.hash);
        select(a);
    }));
});
