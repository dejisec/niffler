'use strict';
(() => {
  let theme = null;
  try {
    theme = localStorage.getItem('niffler-theme');
  } catch (_) {
    // Storage can be blocked; fall back to the OS preference.
  }
  if (theme !== 'light' && theme !== 'dark') {
    theme = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  document.documentElement.setAttribute('data-theme', theme);
})();
