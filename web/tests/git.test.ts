import { afterEach, expect, test, vi } from 'vitest'

import { createClientApi } from '../src/panel/api'
import { createPanelApi } from '../src/shared/api/panel'

afterEach(() => vi.restoreAllMocks())

test('repository controls use site-scoped client routes and protect deploy keys', async () => {
  const requests: Request[] = []
  const repository = 'a'.repeat(32)
  const key = 'b'.repeat(32)
  const path = '/api/client/sites/17/git'
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    if (request.url.endsWith('/api/auth/csrf')) return Response.json({ csrf_token: 'client-csrf' })
    requests.push(request)
    return request.method === 'DELETE' ? new Response(null, { status: 204 }) : Response.json({})
  })
  const api = createClientApi(createPanelApi('client', 'https://panel.example.test'))
  const { signal } = new AbortController()
  await api.gitRepositories(17, signal)
  await api.createGitRepository(17, { name: 'project' }, signal)
  await api.configureGitRepository(17, repository, { https_enabled: true }, signal)
  await api.deployGitRepository(17, repository, signal)
  await api.addGitDeployKey(17, repository, { label: 'CI', can_push: true, can_deploy: true }, signal)
  await api.revokeGitDeployKey(17, repository, key, signal)
  await api.retireGitRepository(17, repository, signal)
  expect(requests.map(({ url, method }) => [method, new URL(url).pathname])).toEqual([
    ['GET', path], ['POST', path], ['PATCH', `${path}/${repository}`],
    ['POST', `${path}/${repository}/deploy`], ['POST', `${path}/${repository}/keys`],
    ['DELETE', `${path}/${repository}/keys/${key}`], ['DELETE', `${path}/${repository}`],
  ])
  expect(requests[4].cache).toBe('no-store')
  expect(await requests[4].json()).toEqual({ label: 'CI', can_push: true, can_deploy: true })
  for (const request of requests.slice(1)) {
    expect(request.headers.get('X-CSRF-Token')).toBe('client-csrf')
  }
})
