// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'
import { createMemoryHistory } from 'vue-router'

import Landing from '../src/landing/App.vue'
import { createLandingApi, landingApiKey, type PublicPlan, type PublicSite } from '../src/landing/api'
import { createLandingRouter } from '../src/landing/routes'
import { renderer, TestNode } from './renderer'

const origin = 'https://hosting.example.test'
const site: PublicSite = {
  brand_name: 'Example Hosting',
  logo_url: '/assets/logo.png',
  panel_url: 'https://panel.example.test/',
  signups_open: true,
  csrf_token: 'signup-csrf',
}
const starter: PublicPlan = {
  slug: 'starter', name: 'Starter', description: 'Hosting for one site',
  currency: 'USD', price_cents: 500, period: 'monthly',
  disk_mb: 1024, bandwidth_gb: 20, max_sites: 1, max_databases: 1, features: ['TLS certificates'],
}
const plus: PublicPlan = {
  ...starter, slug: 'plus', name: 'Plus', price_cents: 12500, period: 'yearly', max_sites: 5,
}
const planRevision = 'a'.repeat(64)
const signup = {
  name: 'Alice Example', email: 'alice@example.test',
  primary_domain: 'ab--cd.example.test', honeypot: '',
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

async function mountLanding(
  path: string,
  respond: (request: Request) => Response | Promise<Response>,
  settings: PublicSite | (() => PublicSite) = site,
) {
  vi.stubGlobal('document', { title: '' })
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    const url = new URL(request.url)
    expect(url.origin).toBe(origin)
    expect(url.pathname).toMatch(/^\/api\/public\//)
    if (url.pathname === '/api/public/site') return Response.json(typeof settings === 'function' ? settings() : settings)
    return respond(request)
  })
  const router = createLandingRouter(createMemoryHistory())
  const app = renderer.createApp(Landing)
  app.provide(landingApiKey, createLandingApi(origin)).use(router)
  await router.push(path)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return { root, router, requests }
}

function enterDetails(form: TestNode) {
  const values = Object.values(signup)
  form.findAll('input').forEach((input, index) => {
    input.value = values[index]
    input.dispatchEvent(new Event('input'))
  })
}

function submit(form: TestNode) {
  const event = new Event('submit', { cancelable: true })
  const onSubmit = form.props.onSubmit as (event: Event) => void
  onSubmit(event)
  expect(event.defaultPrevented).toBe(true)
}

test('the home page shows the brand and ordered public plans, and links to plan details and client login', async () => {
  const { root, router } = await mountLanding('/', (request) => {
    return Response.json(new URL(request.url).pathname === '/api/public/plans' ? [plus, starter] : starter)
  })

  await vi.waitFor(() => expect(root.findAll('article')).toHaveLength(2))
  expect(root.findAll('h2').map(({ content }) => content)).toEqual(['Plus', 'Starter'])
  expect(root.content).toContain('USD 125.00 / year')
  expect(root.content).toContain('USD 5.00 / month')
  expect(root.content).toContain('Example Hosting')
  expect(document.title).toBe('Hosting plans | Example Hosting')
  expect(root.findAll('img')[0].props.src).toBe(`${origin}/assets/logo.png`)
  const login = root.findAll('a').find(({ content }) => content === 'Client login')
  expect(login?.props.href).toBe('https://panel.example.test/')
  const detail = root.findAll('a').find(({ content }) => content.trim() === 'View Starter plan')
  expect(detail?.props.href).toBe('/plans/starter')

  await router.push(String(detail?.props.href))
  await vi.waitFor(() => expect(root.findAll('h1')[0]?.content).toBe('Starter'))
  expect(root.content).toContain('1024 MB')
  expect(root.content).toContain('TLS certificates')
  const order = root.findAll('a').find(({ content }) => content.trim() === 'Sign up for Starter')
  expect(order?.props.href).toBe('/signup/starter')
})

test('signup submits the preselected plan as a single same-origin JSON request and opens the email page', async () => {
  const { root, router, requests } = await mountLanding('/signup/plus', (request) => {
    if (request.method === 'POST') return new Response(null, { status: 202 })
    expect(new URL(request.url).pathname).toBe('/api/public/plans/plus')
    return Response.json({ ...plus, signup_revision: planRevision })
  })

  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  expect(root.findAll('h2').some(({ content }) => content === 'Plus')).toBe(true)
  const [form] = root.findAll('form')
  expect(form.props.method).toBe('post')
  expect(form.findAll('input').every(({ props }) => props.type !== 'password')).toBe(true)
  expect(form.findAll('input').every(({ props }) => props.name === undefined)).toBe(true)
  enterDetails(form)
  await nextTick()
  submit(form)
  submit(form)

  await vi.waitFor(() => expect(root.findAll('h1')[0]?.content).toBe('Check your email'))
  expect(root.content).toContain('confirm your hosting order')
  expect(root.content).toContain('submit the signup again with the same email address')
  expect(root.findAll('a').find(({ content }) => content === 'Request a verification email')?.props.href)
    .toBe('https://panel.example.test/request-verification')
  expect(router.currentRoute.value.fullPath).toBe('/check-email')
  expect(root.findAll('form')).toHaveLength(0)
  expect(requests.find(({ url }) => url.endsWith('/site'))?.cache).toBe('no-store')
  const posts = requests.filter(({ method }) => method === 'POST')
  expect(posts).toHaveLength(1)
  const [post] = posts
  expect(post.url).toBe(`${origin}/api/public/signup`)
  expect(post.redirect).toBe('error')
  expect(post.mode).toBe('same-origin')
  expect(post.credentials).toBe('same-origin')
  expect(post.headers.get('Content-Type')).toBe('application/json')
  expect(post.headers.get('X-CSRF-Token')).toBe(site.csrf_token)
  expect(await post.json()).toEqual({ ...signup, plan_slug: 'plus', plan_revision: planRevision })
})

test('signup shows a rate-limit error without rendering the raw response', async () => {
  const rawError = 'Internal rate-limit details'
  const { root, router } = await mountLanding('/signup/starter', (request) => request.method === 'POST'
    ? Response.json({ detail: rawError }, { status: 429 })
    : Response.json({ ...starter, signup_revision: planRevision }))

  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  const [form] = root.findAll('form')
  enterDetails(form)
  await nextTick()
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Too many signup attempts.'))
  expect(root.content).not.toContain(rawError)
  expect(router.currentRoute.value.name).toBe('signup')
  expect(root.button('Sign up').props.disabled).toBe(false)
})

test('closed signups show the branded notice on the home page and signup deep links', async () => {
  const { root, router, requests } = await mountLanding('/', () => Response.json([starter]), {
    ...site, signups_open: false, csrf_token: null, logo_url: 'data:image/svg+xml,unsafe', panel_url: 'javascript:alert(1)',
  })
  await vi.waitFor(() => expect(root.content).toContain('Coming soon'))
  expect(root.content).toContain('Example Hosting')
  expect(document.title).toBe('Coming soon | Example Hosting')
  expect(root.findAll('article')).toHaveLength(0)
  expect(root.findAll('a').some(({ content }) => content === 'Client login')).toBe(false)
  expect(root.findAll('img')).toHaveLength(0)

  await router.push('/signup/starter')
  await vi.waitFor(() => expect(root.content).toContain('Signups are currently closed.'))
  expect(root.findAll('form')).toHaveLength(0)
  expect(requests.map((request) => new URL(request.url).pathname)).toEqual(['/api/public/site'])

  await router.push('/check-email')
  expect(root.content).toContain('Check your email')
  expect(root.content).not.toContain('submit the signup again')
})

test.each([402, 403])('signup refreshes availability after a %i response', async (status) => {
  let settings = site
  const { root, router, requests } = await mountLanding('/signup/starter', (request) => {
    if (request.method === 'POST') {
      settings = { ...site, signups_open: false, csrf_token: null }
      return new Response(null, { status })
    }
    return Response.json({ ...starter, signup_revision: planRevision })
  }, () => settings)

  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  const [form] = root.findAll('form')
  enterDetails(form)
  await nextTick()
  submit(form)

  await vi.waitFor(() => expect(root.content).toContain('Signups are currently closed.'))
  expect(root.findAll('form')).toHaveLength(0)
  expect(router.currentRoute.value.name).toBe('signup')
  expect(requests.filter(({ url }) => url.endsWith('/api/public/site'))).toHaveLength(2)
})

test('plan loading can be retried and a missing signup plan never renders a form', async () => {
  let attempts = 0
  const { root } = await mountLanding('/signup/starter', () => {
    attempts++
    return new Response(null, { status: attempts === 1 ? 503 : 404 })
  })

  await vi.waitFor(() => expect(root.content).toContain('Could not load this plan.'))
  root.button('Retry').click()
  await vi.waitFor(() => expect(root.content).toContain('This plan is no longer available.'))
  expect(root.findAll('form')).toHaveLength(0)
})
