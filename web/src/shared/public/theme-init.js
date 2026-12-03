// This blocking, same-origin script runs before the panel stylesheet and app.
(() => {
  let preference
  try {
    preference = globalThis.localStorage.getItem('lpanel.theme')
  } catch {
    // Storage can be disabled by the browser.
  }
  globalThis.document.documentElement.dataset.theme = preference === 'light' || preference === 'dark'
    ? preference
    : globalThis.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
})()
