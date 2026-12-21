// Roundcube dispatches this callback after applying AJAX response state.
const app = window.rcmail;

// A compose send or draft save posts into this hidden frame. Use the
// browser's initial empty document in place of Roundcube's no-op script URL.
const dummyIframe = app.dummy_iframe;
app.dummy_iframe = function (name, src) {
  return dummyIframe.call(this, name, src === 'javascript:false;' ? undefined : src);
};

app.addEventListener('lpanel.commands', ({ commands, redirect }) => {
  for (const [name, ...args] of commands) {
    const method = name.replace(/^parent\./, '');
    if (method === 'message_list.clear') {
      app.message_list?.clear(...args);
    } else if (Object.hasOwn(app, method) && typeof app[method] === 'function') {
      app[method](...args);
    }
  }
  if (redirect) {
    const [url, delay] = redirect;
    window.setTimeout(() => app.redirect(url, true), delay);
  }
});
