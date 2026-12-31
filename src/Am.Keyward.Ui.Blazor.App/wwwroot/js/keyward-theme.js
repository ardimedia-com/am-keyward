// Per-browser theme (dark mode + colour theme) and the collapsed sidebar: purely client-side, stored in localStorage and applied as
// a class / data attribute on <html>. The topbar controls call these functions directly (plain onclick, no
// Blazor circuit needed); the CSS reacts to html.dark / html[data-theme="..."].
window.keywardTheme = {
    themeKey: 'amkeyward-theme',
    darkKey: 'amkeyward-dark',
    setTheme: function (theme) {
        if (theme) {
            document.documentElement.setAttribute('data-theme', theme);
        } else {
            document.documentElement.removeAttribute('data-theme');
        }
        try { localStorage.setItem(this.themeKey, theme || ''); } catch (e) { /* localStorage unavailable */ }
        var menu = document.querySelector('.theme-menu');
        if (menu) { menu.removeAttribute('open'); }
    },
    toggleDark: function () {
        var dark = !document.documentElement.classList.contains('dark');
        document.documentElement.classList.toggle('dark', dark);
        try { localStorage.setItem(this.darkKey, dark ? '1' : '0'); } catch (e) { /* localStorage unavailable */ }
    },
    navKey: 'am-keyward.sidebar-collapsed',
    toggleNav: function () {
        var collapsed = !document.documentElement.hasAttribute('data-nav-collapsed');
        try { localStorage.setItem(this.navKey, collapsed ? '1' : '0'); } catch (e) { /* localStorage unavailable */ }
        this.showNav(collapsed);
    },
    showNav: function (collapsed) {
        document.documentElement.toggleAttribute('data-nav-collapsed', collapsed);
        var button = document.querySelector('[data-kw-toggle-nav]');
        if (button) {
            var label = button.getAttribute(collapsed ? 'data-label-expand' : 'data-label-collapse');
            button.setAttribute('aria-expanded', String(!collapsed));
            button.setAttribute('aria-label', label);
            button.setAttribute('title', label);
        }
    },
    apply: function () {
        try {
            this.showNav(localStorage.getItem(this.navKey) === '1');
            document.documentElement.classList.toggle('dark', localStorage.getItem(this.darkKey) === '1');
            var theme = localStorage.getItem(this.themeKey);
            if (theme) {
                document.documentElement.setAttribute('data-theme', theme);
            } else {
                document.documentElement.removeAttribute('data-theme');
            }
        } catch (e) { /* localStorage unavailable */ }
    }
};

// The topbar controls and the sidebar button carry data-kw-theme="<name>" / data-kw-toggle-dark / data-kw-toggle-nav instead of inline onclick handlers (the
// Content-Security-Policy blocks those); one delegated listener serves them, including after enhanced navigation.
document.addEventListener('click', function (e) {
    var target = e.target instanceof Element ? e.target : null;
    if (!target) { return; }
    var themeButton = target.closest('[data-kw-theme]');
    if (themeButton) {
        window.keywardTheme.setTheme(themeButton.getAttribute('data-kw-theme'));
        return;
    }
    if (target.closest('[data-kw-toggle-dark]')) {
        window.keywardTheme.toggleDark();
        return;
    }
    if (target.closest('[data-kw-toggle-nav]')) {
        window.keywardTheme.toggleNav();
    }
});

// The attributes on <html> are set before the first paint (keyward-theme-init.js); the button's label follows here.
window.keywardTheme.apply();

// Blazor enhanced navigation patches the DOM to match the server response, which carries no theme
// attributes (they are client-side only) — re-apply after every enhanced load so the theme survives.
(function registerEnhancedLoad(attempt) {
    if (window.Blazor && typeof window.Blazor.addEventListener === 'function') {
        window.Blazor.addEventListener('enhancedload', function () { window.keywardTheme.apply(); });
    } else if (attempt < 200) { // ~10 s — give up if blazor.web.js never loads
        setTimeout(function () { registerEnhancedLoad(attempt + 1); }, 50);
    }
})(0);
