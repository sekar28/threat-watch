// Set the colour theme before the page paints: the reader's choice (kept in this browser), else dark.
(() => {
  let t = null;
  try { t = localStorage.getItem('tw.theme'); } catch { /* private mode */ }
  document.documentElement.dataset.theme = t === 'light' ? 'light' : 'dark';
})();
