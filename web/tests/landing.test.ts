// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'
import { createMemoryHistory } from 'vue-router'

import Landing from '../src/landing/App.vue'
import { createLandingApi, landingApiKey, type PublicPlan, type PublicSite } from '../src/landing/api'
import { createLandingRouter } from '../src/landing/routes'
import { i18n, loadLocale } from '../src/shared/i18n'
import { renderer, TestNode } from './renderer'

const origin = 'https://hosting.example.test'
const site: PublicSite = {
  brand_name: 'Example Hosting',
  logo_url: '/assets/logo.png',
  panel_url: 'https://panel.example.test/',
  signups_open: true,
  csrf_token: 'signup-csrf',
  promo_text: null,
  hero_headline: 'A better home for your website',
  hero_subheadline: 'Get your website online.',
  featured_plan_slug: 'plus',
  features: [{ icon: 'shield', title: 'Free SSL', text: 'Secure your site with HTTPS.' }],
  faq: [
    { question: 'Is SSL included?', answer: 'Yes, request a free certificate from your panel.' },
    { question: 'Can I upgrade?', answer: 'Request an eligible upgrade from your client panel.' },
  ],
  contact_email: null,
  terms_url: null,
  privacy_url: null,
}
const starter: PublicPlan = {
  slug: 'starter', name: 'Starter', description: 'Hosting for one site',
  currency: 'USD', price_cents: 500, period: 'monthly',
  disk_mb: 1024, bandwidth_gb: 20, max_sites: 1, max_databases: 1, features: ['TLS certificates'],
}
const plus: PublicPlan = {
  ...starter, slug: 'plus', name: 'Plus', price_cents: 12500, period: 'yearly', max_sites: 5,
  inode_limit: 5000, dedicated_ips: 1,
}
const planRevision = 'a'.repeat(64)
const signup = {
  name: 'Alice Example', email: 'alice@example.test',
  primary_domain: 'ab--cd.example.test', honeypot: '',
}
let unmountLanding: (() => void) | undefined

afterEach(() => {
  unmountLanding?.()
  unmountLanding = undefined
  i18n.global.locale.value = 'en'
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test('the landing default locale reaches route notices and the document title', async () => {
  await loadLocale('en-GB')
  const original = i18n.global.getLocaleMessage('en-GB')
  const english = i18n.global.getLocaleMessage('en')!
  i18n.global.setLocaleMessage('en-GB', { ...original, checkYourEmail: english.requestAVerificationEmail })
  onTestFinished(() => i18n.global.setLocaleMessage('en-GB', original))
  const { root } = await mountLanding('/check-email', () => Response.json([]), { ...site, default_locale: 'en-GB' })
  await vi.waitFor(() => expect(root.findAll('h1')[0]?.content).toBe('Request a verification email'))
  expect(document.documentElement.lang).toBe('en-GB')
  expect(document.title).toBe('Request a verification email | Example Hosting')
})

async function mountLanding(
  path: string,
  respond: (request: Request) => Response | Promise<Response>,
  settings: PublicSite | (() => PublicSite) = site,
) {
  vi.stubGlobal('location', new URL(origin))
  vi.stubGlobal('document', {
    title: '', documentElement: { dataset: {} }, querySelector: () => null,
    getElementById: () => null, createElement: () => ({ setAttribute: vi.fn() }), head: { append: vi.fn() },
  })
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
  app.provide(landingApiKey, createLandingApi(origin)).use(i18n).use(router)
  await router.push(path)
  const root = new TestNode('root')
  app.mount(root)
  unmountLanding = () => app.unmount()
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

test('the storefront shows the cheapest plan, preserves plan order, highlights the featured plan, and preselects signup', async () => {
  const { root, router } = await mountLanding('/', (request) => {
    return Response.json(new URL(request.url).pathname === '/api/public/plans' ? [plus, starter] : starter)
  })

  await vi.waitFor(() => expect(root.findAll('article')).toHaveLength(2))
  const [featured, regular] = root.findAll('article')
  expect(featured.findAll('h3')[0].content).toBe('Plus')
  expect(regular.findAll('h3')[0].content).toBe('Starter')
  expect(featured.content).toContain('Most popular')
  expect(featured.content).toMatch(/125\.00\s*\/ year/)
  expect(regular.content).not.toContain('Most popular')
  expect(root.findAll('p').find(({ props }) => props.class === 'hero-price')?.content.trim())
    .toBe('From USD 5.00 / month')
  expect(root.content).toContain('Example Hosting')
  expect(document.title).toBe('A better home for your website | Example Hosting')
  expect(root.findAll('img')[0].props.src).toBe(`${origin}/assets/logo.png`)
  const login = root.findAll('a').find(({ content }) => content === 'Log in')
  expect(login?.props.href).toBe('https://panel.example.test/')
  const order = regular.findAll('a').find(({ content }) => content.trim() === 'Choose Starter')
  expect(order?.props.href).toBe('/signup/starter')
  expect(root.findAll('td').map(({ content }) => content)).toEqual([
    '5', '1', '1', '1', '1024 MB', '1024 MB', '20 GB', '20 GB', '5000', 'Unlimited', '1', '0',
  ])

  await router.push('/plans/starter')
  await vi.waitFor(() => expect(root.findAll('h1')[0]?.content).toBe('Starter'))
  expect(root.content).toContain('1024 MB')
  expect(root.content).toContain('TLS certificates')
  expect(root.findAll('a').find(({ content }) => content.trim() === 'Sign up for Starter')?.props.href)
    .toBe('/signup/starter')
})

test('FAQ questions render as a native keyboard-operable disclosure group', async () => {
  const { root } = await mountLanding('/', () => Response.json([]))
  await vi.waitFor(() => expect(root.findAll('details')).toHaveLength(2))
  for (const [index, details] of root.findAll('details').entries()) {
    expect(details.props.name).toBe('landing-faq')
    expect(details.props.open).toBeUndefined()
    const [summary] = details.findAll('summary')
    expect(summary.content.trim()).toBe(site.faq[index].question)
    expect(summary.props.tabindex).toBeUndefined()
    expect(details.findAll('p')[0].content).toBe(site.faq[index].answer)
  }
})

test('starting prices use each currency and the cheapest plan’s actual billing period', async () => {
  const { root } = await mountLanding('/', () => Response.json([
    starter, { ...plus, price_cents: 300 }, { ...starter, slug: 'euro', currency: 'EUR', price_cents: 600 },
  ]))
  await vi.waitFor(() => expect(root.findAll('article')).toHaveLength(3))
  expect(root.findAll('p').filter(({ props }) => props.class === 'hero-price').map(({ content }) => content.trim()))
    .toEqual(['From USD 3.00 / year', 'From EUR 6.00 / month'])
})

test('editable storefront content renders as plain text and unsafe link schemes are dropped', async () => {
  const markup = '<img src=x> <script>alert(1)</script>'
  const { root } = await mountLanding('/', () => Response.json([starter]), {
    ...site, logo_url: 'https://assets.example.test/remote.png',
    promo_text: markup, hero_headline: markup, hero_subheadline: markup,
    features: [{ title: markup, text: markup, icon: 'code' }],
    faq: [{ question: markup, answer: markup }],
    contact_email: 'hello+hosting@example.test', terms_url: 'javascript:alert(1)',
    privacy_url: 'https://hosting.example.test/privacy',
  })
  await vi.waitFor(() => expect(root.findAll('h1')[0]?.content).toBe(markup))
  expect(root.findAll('img').map(({ props }) => props.src)).toEqual([
    '/brand/wordmark-light.webp', '/brand/wordmark-dark.webp',
    '/brand/wordmark-light.webp', '/brand/wordmark-dark.webp',
  ])
  expect(root.findAll('script')).toHaveLength(0)
  expect(root.findAll('summary')[0].content.trim()).toBe(markup)
  expect(root.findAll('a').find(({ content }) => content === 'Terms')).toBeUndefined()
  expect(root.findAll('a').find(({ content }) => content === 'Privacy')?.props.href)
    .toBe('https://hosting.example.test/privacy')
  expect(root.findAll('a').find(({ content }) => content === 'hello+hosting@example.test')?.props.href)
    .toBe('mailto:hello%2Bhosting@example.test')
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
  expect(document.title).toBe('A better home for your website | Example Hosting')
  expect(root.findAll('article')).toHaveLength(0)
  expect(root.findAll('a').some(({ content }) => content === 'Log in')).toBe(false)
  expect(root.findAll('img').map(({ props }) => props.src)).toEqual([
    '/brand/wordmark-light.webp', '/brand/wordmark-dark.webp',
    '/brand/wordmark-light.webp', '/brand/wordmark-dark.webp',
  ])

  await router.push('/signup/starter')
  await vi.waitFor(() => expect(root.content).toContain('Signups are currently closed.'))
  expect(document.title).toBe('Coming soon | Example Hosting')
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
