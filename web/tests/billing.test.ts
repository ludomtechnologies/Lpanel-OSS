// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import type { Component } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import AdminBilling from '../src/admin/views/BillingView.vue'
import ClientBilling from '../src/panel/views/BillingView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

const invoice = {
  id: '7', number: 'INV-00000007', customer_email: 'alice@example.test',
  description: 'Starter', currency: 'USD', total_cents: '1101',
  due_on: '2027-01-31', status: 'unpaid', test_mode: true, payable: true, order_id: '12',
  pdf_available: true, paid_needs_refund: false, closing: false,
}
const invoices = { items: [invoice], next_before_id: null, next_cursor: null }

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

async function mount(view: Component, role: 'admin' | 'client', respond: (request: Request) => Response | Promise<Response>, url = '/billing') {
  const assign = vi.fn()
  vi.stubGlobal('location', { assign })
  vi.spyOn(globalThis, 'fetch').mockImplementation(async input => respond(input as Request))
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/billing', component: view }] })
  const app = renderer.createApp(view)
  app.provide(panelApiKey, createPanelApi(role, `https://${role}.example.test`))
  app.use(createPinia()).use(router)
  await router.push(url)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return { root, assign }
}

test('client opens its invoice PDF, verifies its domain, and opens Stripe Checkout and the portal', async () => {
  let verified = false
  const proof = { record_name: '_lpanel-order.example.test', record_value: 'lpanel=sample' }
  const { root, assign } = await mount(ClientBilling, 'client', request => {
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'billing-csrf' })
    if (path === '/api/client/billing') return Response.json({
      can_manage_payment_methods: true, test_mode: true,
      invoices: { ...invoices, items: [{ ...invoice, domain_proof: { ...proof, verified } }] },
    })
    expect(request.method).toBe('POST')
    expect(request.headers.get('X-CSRF-Token')).toBe('billing-csrf')
    if (path.endsWith('/verify-domain')) {
      verified = true
      return Response.json({ ...proof, verified })
    }
    return Response.json({ url: path.endsWith('/checkout')
      ? 'https://checkout.stripe.com/c/pay'
      : 'https://billing.stripe.com/p/session',
    })
  })
  await vi.waitFor(() => expect(root.content).toContain('USD 11.01'))
  expect(root.content).toContain(proof.record_name)
  expect(root.content).toContain('Stripe test mode is active.')
  expect(root.findAll('a').find(node => node.content === 'PDF')?.props.href)
    .toBe('/api/client/billing/invoices/7/pdf')
  root.button('Verify domain').click()
  await vi.waitFor(() => expect(root.content).toContain('Domain verified.'))
  root.button('Pay now').click()
  await vi.waitFor(() => expect(assign).toHaveBeenCalledWith('https://checkout.stripe.com/c/pay'))
  await vi.waitFor(() => expect(root.button('Manage payment methods').props.disabled).toBe(false))
  root.button('Manage payment methods').click()
  await vi.waitFor(() => expect(assign).toHaveBeenCalledWith('https://billing.stripe.com/p/session'))
})

test('admin dashboard renders test revenue and saves the tax and order approval settings', async () => {
  const saved = vi.fn()
  const settings = { enabled: true, tax_basis_points: 1000, require_approval: false }
  const { root } = await mount(AdminBilling, 'admin', async request => {
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'admin-csrf' })
    if (path.endsWith('/invoices')) return Response.json(invoices)
    if (request.method === 'PUT') {
      expect(request.headers.get('X-CSRF-Token')).toBe('admin-csrf')
      saved(await request.json())
      return Response.json(settings)
    }
    return Response.json({
      settings, stripe_ready: true, test_mode: true, webhook_url: 'https://panel.example.test/api/billing/stripe/webhook',
      plan_warnings: [{ plan_name: 'Starter', message: 'The USD invoice total is outside Stripe’s payment limits.' }],
      refund_alerts: 1,
      totals: [{ currency: 'USD', test_mode: true, revenue_cents: '12345', unpaid_cents: '1101', upcoming_cents: '1101' }],
    })
  })
  await vi.waitFor(() => expect(root.content).toContain('USD 123.45'))
  expect(root.content).toContain('Due in the next 30 days')
  expect(root.content).toContain('Invoices requiring a Stripe refund: 1')
  expect(root.content).toContain('The USD invoice total is outside Stripe’s payment limits.')
  expect(root.content).toContain('alice@example.test')
  expect(root.findAll('a').find(node => node.content === 'PDF')?.props.href)
    .toBe('/api/admin/billing/invoices/7/pdf')
  const tax = root.findAll('input').find(node => node.props.type === 'number')!
  tax.value = '8.25'
  tax.dispatchEvent(new Event('input'))
  const form = root.findAll('form')[0]
  ;(form.props.onSubmit as (event: Event) => void)(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(saved).toHaveBeenCalledWith({ ...settings, tax_basis_points: 825, reminders_enabled: false, suspend_overdue: false, grace_days: 14 }))
})

test('admin corrects an unpaid invoice and sees the refreshed total', async () => {
  const saved = vi.fn()
  const original = { ...invoice, currency: 'JPY', subtotal_cents: 6001, total_cents: '6601', correctable: true }
  const { root } = await mount(AdminBilling, 'admin', async request => {
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'admin-csrf' })
    if (path.endsWith('/invoices')) return Response.json({
      ...invoices,
      items: saved.mock.calls.length ? [
        { ...original, id: '8', number: 'INV-00000008', subtotal_cents: 6000, total_cents: '6600' },
        { ...original, status: 'void', correctable: false },
      ] : [original],
    })
    if (path.endsWith('/correct')) {
      expect(path).toBe('/api/admin/billing/invoices/7/correct')
      expect(request.method).toBe('POST')
      expect(request.headers.get('X-CSRF-Token')).toBe('admin-csrf')
      saved(await request.json())
      return new Response(null, { status: 204 })
    }
    return Response.json({
      settings: { enabled: true, tax_basis_points: 1000, require_approval: true },
      stripe_ready: true, test_mode: true, webhook_url: null, totals: [], plan_warnings: [], refund_alerts: 0,
    })
  })
  await vi.waitFor(() => expect(root.content).toContain('JPY 66.01'))
  root.button('Correct invoice').click()
  await vi.waitFor(() => expect(root.content).toContain('Correct INV-00000007'))
  const form = root.findAll('form').find(node => node.content.includes('Void and reissue'))!
  const subtotal = form.findAll('input').find(node => node.props.type === 'number')!
  subtotal.value = '6000'
  subtotal.dispatchEvent(new Event('input'))
  ;(form.props.onSubmit as (event: Event) => void)(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(saved).toHaveBeenCalledWith({
    currency: 'JPY', subtotal_cents: 6000, previous_currency: 'JPY', previous_subtotal_cents: 6001,
  }))
  await vi.waitFor(() => expect(root.content).toContain('JPY 66.00'))
  expect(root.content).toContain('INV-00000008')
  expect(root.content).toContain('Void')
  expect(root.content).not.toContain('Void and reissue')
})

test('client sees manual domain review and the payment banner clears after the returned invoice is paid', async () => {
  let paid = false
  const { root } = await mount(ClientBilling, 'client', () => Response.json({
    can_manage_payment_methods: true,
    test_mode: true,
    invoices: {
      ...invoices,
      items: [
        { ...invoice, id: '8' },
        {
          ...invoice,
          status: paid ? 'paid' : 'unpaid',
          payable: !paid,
          pdf_available: false,
          manual_domain_review: true,
        },
      ],
    },
  }), '/billing?payment=submitted&invoice=7')
  await vi.waitFor(() => expect(root.content).toContain('Stripe is confirming your payment.'))
  expect(root.content).toContain('An admin will review the order after payment.')
  expect(root.content).toContain('HTML only to preserve all characters')
  paid = true
  root.button('Refresh').click()
  await vi.waitFor(() => expect(root.content).toContain('Paid'))
  expect(root.content).not.toContain('Stripe is confirming your payment.')
  expect(root.content).not.toContain('An admin will review the order after payment.')
})

test('client opens PayPal and opts into automatic renewal through authenticated actions', async () => {
  const calls = vi.fn()
  const { root, assign } = await mount(ClientBilling, 'client', request => {
    const url = new URL(request.url)
    if (url.pathname === '/api/auth/csrf') return Response.json({ csrf_token: 'billing-csrf' })
    if (url.pathname === '/api/client/billing') return Response.json({
      can_manage_payment_methods: false, bank_instructions: 'Include your invoice number.',
      invoices: { ...invoices, items: [{
        ...invoice, payable: false, can_pay_bank: true, can_pay_paypal: true, can_subscribe_paypal: true,
      }] },
    })
    expect(request.method).toBe('POST')
    expect(request.headers.get('X-CSRF-Token')).toBe('billing-csrf')
    calls(url.pathname, url.searchParams.get('recurring'))
    return Response.json({ url: 'https://www.sandbox.paypal.com/checkoutnow?token=invoice' })
  })
  await vi.waitFor(() => expect(root.content).toContain('Include your invoice number.'))
  root.button('Pay with PayPal').click()
  await vi.waitFor(() => expect(calls).toHaveBeenCalledWith('/api/client/billing/invoices/7/paypal', 'false'))
  await vi.waitFor(() => expect(root.button('Set up automatic PayPal renewals').props.disabled).toBe(false))
  root.button('Set up automatic PayPal renewals').click()
  await vi.waitFor(() => expect(calls).toHaveBeenCalledWith('/api/client/billing/invoices/7/paypal', 'true'))
  expect(assign).toHaveBeenCalledWith('https://www.sandbox.paypal.com/checkoutnow?token=invoice')
})

test('client confirms automatic renewal after returning from PayPal', async () => {
  const confirm = vi.fn()
  const { root } = await mount(ClientBilling, 'client', request => {
    const { pathname } = new URL(request.url)
    if (pathname === '/api/auth/csrf') return Response.json({ csrf_token: 'billing-csrf' })
    if (pathname === '/api/client/billing') return Response.json({
      invoices: { ...invoices, items: [{
        ...invoice, subscription_status: confirm.mock.calls.length ? 'active' : 'awaiting_approval',
      }] },
    })
    expect(request.headers.get('X-CSRF-Token')).toBe('billing-csrf')
    confirm(request.method, pathname)
    return new Response(null, { status: 204 })
  }, '/billing?payment=paypal-subscription&invoice=7')
  await vi.waitFor(() => expect(root.content).toContain('Confirm automatic PayPal renewals'))
  root.button('Confirm automatic PayPal renewals').click()
  await vi.waitFor(() => expect(root.content).toContain('Automatic PayPal renewals'))
  expect(confirm).toHaveBeenCalledExactlyOnceWith('POST', '/api/client/billing/invoices/7/paypal/capture')
})

test('admin records a bank transfer and sees the invoice payment history', async () => {
  const recorded = vi.fn()
  const { root } = await mount(AdminBilling, 'admin', async request => {
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'admin-csrf' })
    if (path.endsWith('/invoices')) return Response.json({
      ...invoices, items: [{
        ...invoice,
        can_mark_paid: recorded.mock.calls.length === 0,
        status: recorded.mock.calls.length ? 'paid' : 'unpaid',
        entries: recorded.mock.calls.length ? [{
          kind: 'payment', method: 'bank_transfer', currency: 'USD', amount_cents: '1101', reference: 'WIRE-8',
        }] : [],
      }],
    })
    if (path.endsWith('/bank-payment')) {
      expect(path).toBe('/api/admin/billing/invoices/7/bank-payment')
      expect(request.headers.get('X-CSRF-Token')).toBe('admin-csrf')
      recorded(await request.json())
      return new Response(null, { status: 204 })
    }
    return Response.json({
      settings: { enabled: true, tax_basis_points: 1000, require_approval: true },
      bank_transfer_ready: true, totals: [], plan_warnings: [],
    })
  })
  await vi.waitFor(() => expect(root.content).toContain('Record bank transfer'))
  root.button('Record bank transfer').click()
  await vi.waitFor(() => expect(root.content).toContain('Confirm that the bank received USD 11.01.'))
  const form = root.findAll('form').find(node => node.content.includes('Save entry'))!
  const reference = form.findAll('input')[0]
  reference.value = 'WIRE-8'
  reference.dispatchEvent(new Event('input'))
  ;(form.props.onSubmit as (event: Event) => void)(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(recorded).toHaveBeenCalledWith({ reference: 'WIRE-8', amount_cents: '1101', currency: 'USD' }))
  await vi.waitFor(() => expect(root.content).toContain('WIRE-8'))
  expect(root.content).toContain('Payment history')
})
