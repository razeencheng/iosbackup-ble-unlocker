/* Theme bootstrap & menu wiring (loaded as external script for strict CSP without unsafe-inline) */
(function initThemeImmediate() {
  let saved = null;
  try {
    saved = localStorage.getItem('iosbk_theme');
  } catch (_) {}
  const dark =
    saved === 'dark' ||
    (saved !== 'light' &&
      typeof matchMedia === 'function' &&
      matchMedia('(prefers-color-scheme:dark)').matches);
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.content = dark ? '#0D131B' : '#EDF2F6';
})();

export function applyTheme(mode) {
  const dark =
    mode === 'dark' ||
    (mode === 'system' &&
      typeof matchMedia === 'function' &&
      matchMedia('(prefers-color-scheme:dark)').matches);
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.content = dark ? '#0D131B' : '#EDF2F6';
  try {
    localStorage.setItem('iosbk_theme', mode);
  } catch (_) {}
  for (const id of ['thSystem', 'thLight', 'thDark']) {
    const el = document.getElementById(id);
    if (el) el.classList.remove('active');
  }
  const activeId = mode === 'system' ? 'thSystem' : mode === 'dark' ? 'thDark' : 'thLight';
  const activeEl = document.getElementById(activeId);
  if (activeEl) activeEl.classList.add('active');
}

export function wireTopbarControls(onLangChange) {
  const menuBtn = document.getElementById('menuBtn');
  const menuDropdown = document.getElementById('menuDropdown');
  if (menuBtn && menuDropdown) {
    menuBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const isOpen = menuDropdown.classList.toggle('hidden') === false;
      menuBtn.setAttribute('aria-expanded', String(isOpen));
    });
    document.addEventListener('click', (e) => {
      if (!e.target.closest('.menu-wrap')) {
        menuDropdown.classList.add('hidden');
        menuBtn.setAttribute('aria-expanded', 'false');
      }
    });
  }

  const savedTheme = (() => {
    try {
      return localStorage.getItem('iosbk_theme') || 'system';
    } catch (_) {
      return 'system';
    }
  })();
  applyTheme(savedTheme);

  document.getElementById('thSystem')?.addEventListener('click', () => applyTheme('system'));
  document.getElementById('thLight')?.addEventListener('click', () => applyTheme('light'));
  document.getElementById('thDark')?.addEventListener('click', () => applyTheme('dark'));

  document.getElementById('langEn')?.addEventListener('click', () => onLangChange('en'));
  document.getElementById('langZh')?.addEventListener('click', () => onLangChange('zh-CN'));
}

let toastTimer = null;
export function showToast(msg) {
  const box = document.getElementById('toast');
  const txt = document.getElementById('toastMsg');
  if (!box || !txt) return;
  txt.textContent = msg;
  box.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.classList.add('hidden'), 2800);
}
