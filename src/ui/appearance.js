(() => {
  const system = matchMedia('(prefers-color-scheme: dark)');
  const key = 'proxyking.theme';
  let choice = localStorage.getItem(key) || 'system';
  function apply() {
    document.documentElement.dataset.theme = choice === 'system' ? (system.matches ? 'dark' : 'light') : choice;
  }
  apply();
  system.addEventListener('change', apply);
  document.addEventListener('DOMContentLoaded', () => {
    const select = document.getElementById('themeChoice');
    select.value = choice;
    select.onchange = () => {
      choice = select.value;
      localStorage.setItem(key, choice);
      apply();
    };
  });
})();
