import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { expect, test, vi } from 'vitest'

const controls = readFileSync(
  new URL('../../agent/crates/agent/src/webmail/controls.js', import.meta.url),
  'utf8',
)

test('Roundcube AJAX callbacks dispatch structured commands with string arguments intact', () => {
  const addEventListener = vi.fn()
  const displayMessage = vi.fn()
  const clearList = vi.fn()
  const redirect = vi.fn()
  const inherited = vi.fn()
  const app = Object.assign(Object.create({ inherited }), {
    addEventListener, display_message: displayMessage, message_list: { clear: clearList }, redirect,
  })
  runInNewContext(controls, {
    window: { rcmail: app, setTimeout: (fn: () => void) => fn() },
    document: { addEventListener: vi.fn() },
  }, { contextCodeGeneration: { strings: false, wasm: false } })

  expect(addEventListener).toHaveBeenCalledExactlyOnceWith('lpanel.commands', expect.any(Function))
  const callback = addEventListener.mock.calls[0][1]
  const folder = 'Completed (2026)"; Inbox'
  callback({
    commands: [['parent.display_message', folder, 'confirmation'], ['message_list.clear', true], ['inherited']],
    redirect: ['./?_task=mail', 0],
  })

  expect(displayMessage).toHaveBeenCalledExactlyOnceWith(folder, 'confirmation')
  expect(clearList).toHaveBeenCalledExactlyOnceWith(true)
  expect(redirect).toHaveBeenCalledExactlyOnceWith('./?_task=mail', true)
  expect(inherited).not.toHaveBeenCalled()
})

test('compose attachment upload and removal callbacks work with string evaluation disabled', () => {
  const addEventListener = vi.fn()
  const list = new Map<string, { complete: boolean, html: string }>()
  const app = {
    addEventListener,
    add2attachment_list: (id: string, attachment: { complete: boolean, html: string }) => {
      list.set(id, attachment)
    },
    remove_from_attachment_list: (id: string) => list.delete(id),
  }
  runInNewContext(controls, { window: { rcmail: app } }, {
    contextCodeGeneration: { strings: false, wasm: false },
  })
  const callback = addEventListener.mock.calls[0][1]
  const attachment = { complete: true, html: 'Notes (2026).pdf' }
  callback({
    commands: [['add2attachment_list', 'rcmfile1', attachment]],
    redirect: null,
  })
  expect(list.get('rcmfile1')).toEqual(attachment)
  callback({ commands: [['remove_from_attachment_list', 'rcmfile1']], redirect: null })
  expect(list.size).toBe(0)
})

test('compose can create its hidden save target without a javascript URL', () => {
  const frame = {}
  const createFrame = vi.fn<(name: string, src?: string) => object>(() => frame)
  const app = { addEventListener: vi.fn(), dummy_iframe: createFrame }
  runInNewContext(controls, { window: { rcmail: app } }, {
    contextCodeGeneration: { strings: false, wasm: false },
  })

  expect(app.dummy_iframe('savetarget', 'javascript:false;')).toBe(frame)
  expect(createFrame).toHaveBeenCalledExactlyOnceWith('savetarget', undefined)
  app.dummy_iframe('preview', './?_action=get')
  expect(createFrame).toHaveBeenLastCalledWith('preview', './?_action=get')
})
