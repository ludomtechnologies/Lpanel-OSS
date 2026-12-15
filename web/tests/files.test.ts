// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'

import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import FileManager from '../src/shared/components/FileManager.vue'
import { renderer, TestNode } from './renderer'

afterEach(() => vi.restoreAllMocks())

test.each(['client', 'admin'] as const)('the %s file manager browses and performs each file operation', async (role) => {
  const id = '9007199254740993'
  const base = `/api/${role}/files`
  const requests: { action: string; [key: string]: unknown }[] = []
  const listings: { account: string; path: string | null; after: string | null }[] = []
  const uploads: string[] = []
  const revision = 'a'.repeat(64)
  let staleEdit = false

  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const url = new URL(request.url)
    const endpoint = url.pathname
    if (endpoint === '/api/auth/csrf') return Response.json({ csrf_token: 'token' })
    if (endpoint === `${base}/accounts`) return Response.json([
      { id: '1', username: 'alice' }, { id, username: 'other' },
    ])
    if (endpoint.endsWith('/entries')) {
      const account = endpoint.split('/')[4]!
      const path = url.searchParams.get('path')
      const after = url.searchParams.get('after')
      listings.push({ account, path, after })
      if (path === '') return Response.json({
        entries: [{ name: 'web', kind: 'directory', mode: 448, size: 0, can_chmod: true }], next: null,
      })
      return Response.json(after ? {
        entries: [{ name: '.more', kind: 'file', mode: 384, size: 0, can_chmod: false }], next: null,
      } : {
        entries: [{ name: 'read mé.txt', kind: 'file', mode: 416, size: 8, can_chmod: true }], next: 'read mé.txt',
      })
    }
    if (endpoint === `${base}/${id}/text`) {
      expect(url.searchParams.get('path')).toBe('web/read mé.txt')
      return Response.json({ text: 'Original text', revision })
    }
    if (endpoint === `${base}/${id}/changes`) {
      expect(request.headers.get('X-CSRF-Token')).toBe('token')
      requests.push(await request.json() as (typeof requests)[number])
      if (staleEdit) return Response.json({ detail: 'File changed since it was opened.' }, { status: 409 })
      return new Response(null, { status: 204 })
    }
    if (endpoint === `${base}/${id}/upload`) {
      expect(request.headers.get('X-CSRF-Token')).toBe('token')
      expect(request.headers.get('Content-Type')).toBe('application/octet-stream')
      expect(url.searchParams.get('path')).toBe('web/photo.bin')
      expect(url.searchParams.get('size')).toBe('4')
      uploads.push(await request.text())
      return new Response(null, { status: 204 })
    }
    throw new Error(`Unexpected request: ${request.method} ${request.url}`)
  })

  const app = renderer.createApp(FileManager)
  app.provide(panelApiKey, createPanelApi(role, 'https://panel.example.test'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('web/'))

  const account = root.findAll('select')[0]!
  setSelect(account, id)
  await vi.waitFor(() => expect(listings.at(-1)).toEqual({ account: id, path: '', after: null }))
  root.button('web/').click()
  await vi.waitFor(() => expect(root.content).toContain('read mé.txt'))
  expect(root.findAll('a').find((link) => link.content === 'Download')?.props.href)
    .toBe(`${base}/${id}/download?path=web%2Fread+m%C3%A9.txt`)
  root.button('Load more').click()
  await vi.waitFor(() => expect(root.content).toContain('.more'))
  expect(listings.at(-1)?.after).toBe('read mé.txt')
  expect(root.findAll('button').filter((button) => button.content === 'Permissions')).toHaveLength(1)

  for (const [button, value, body] of [
    ['New file', 'draft', { action: 'create', path: 'web/draft', directory: false }],
    ['New folder', 'images', { action: 'create', path: 'web/images', directory: true }],
    ['Rename', 'new name.txt', { action: 'move', path: 'web/read mé.txt', destination: 'web/new name.txt' }],
    ['Move', 'other/new.txt', { action: 'move', path: 'web/read mé.txt', destination: 'other/new.txt' }],
    ['Copy', 'web/copy.txt', { action: 'copy', path: 'web/read mé.txt', destination: 'web/copy.txt' }],
    ['Permissions', '604', { action: 'chmod', path: 'web/read mé.txt', mode: 388 }],
    ['Extract', 'web/unpacked', { action: 'extract', path: 'web/read mé.txt', destination: 'web/unpacked', format: 'zip' }],
    ['Compress', 'web/file.tar.gz', { action: 'compress', path: 'web/read mé.txt', destination: 'web/file.tar.gz', format: 'tar_gz' }],
    ['Edit text', 'New text', { action: 'write_text', path: 'web/read mé.txt', text: 'New text', revision }],
    ['Delete', '', { action: 'delete', path: 'web/read mé.txt' }],
  ] as const) {
    const previous = requests.length
    root.button(button).click()
    await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
    const form = root.findAll('form')[0]!
    if (button === 'Compress') setSelect(form.findAll('select')[0]!, 'tar_gz')
    if (button === 'Edit text') {
      const editor = form.findAll('textarea')[0]!
      expect(editor.value).toBe('Original text')
      setInput(editor, value)
    } else if (value) {
      setInput(form.findAll('input')[0]!, value)
    } else {
      expect(form.content).toContain('Confirm delete')
      expect(root.button('Confirm delete').props.disabled).toBe(true)
      setInput(form.findAll('input')[0]!, 'DELETE')
    }
    await nextTick()
    submit(form)
    await vi.waitFor(() => {
      expect(requests).toHaveLength(previous + 1)
      expect(root.content).toContain('Changes saved.')
    })
    expect(requests.at(-1)).toEqual(body)
  }

  staleEdit = true
  root.button('Edit text').click()
  await vi.waitFor(() => expect(root.findAll('textarea')).toHaveLength(1))
  const staleForm = root.findAll('form')[0]!
  setInput(staleForm.findAll('textarea')[0]!, 'Keep this draft')
  await nextTick()
  submit(staleForm)
  await vi.waitFor(() => expect(root.content).toContain('File changed since it was opened.'))
  expect(staleForm.findAll('textarea')[0]!.value).toBe('Keep this draft')
  expect(requests.at(-1)).toMatchObject({ action: 'write_text', text: 'Keep this draft', revision })

  root.button('Upload').click()
  await nextTick()
  const form = root.findAll('form')[0]!
  const input = form.findAll('input')[0]!
  const file = new globalThis.File(['data'], 'photo.bin')
  ;(input.props.onChange as (event: unknown) => void)({ target: { files: [file] } })
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('File uploaded.'))
  expect(uploads).toEqual(['data'])

  root.button('Up').click()
  await vi.waitFor(() => expect(listings.at(-1)?.path).toBe(''))
})

function setInput(node: TestNode, value: string) {
  node.value = value
  node.dispatchEvent(new Event('input'))
}

function setSelect(node: TestNode, value: string) {
  ;(node.props.onChange as (event: unknown) => void)({ target: { value } })
}

function submit(node: TestNode) {
  ;(node.props.onSubmit as (event: Event) => void)(new Event('submit'))
}
