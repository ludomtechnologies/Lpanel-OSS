# Hosting billing

Billing starts disabled. An administrator can enable it in **Customers → Billing** after configuring Stripe. New paid signup and replacement orders then receive invoices when the client confirms the order. The panel uses the reviewed plan price, currency and period, and snapshots the configured tax rate. Existing orders and free plans keep their normal approval process. Plan upgrades use the existing approval process, and the next unissued renewal uses the new plan terms.

## Connect Stripe

1. Configure the Stripe Customer Portal for payment method updates in the corresponding Stripe environment. Use the default Stripe-hosted domains `checkout.stripe.com` and `billing.stripe.com`.
2. Add `LPANEL_STRIPE_SECRET_KEY` and `LPANEL_STRIPE_WEBHOOK_SECRET` to the panel's existing `/etc/lpanel/secrets.env`. Use a secret or appropriately restricted API key that can create customers and Portal sessions and create, read and list Checkout sessions. Keep the existing ownership and permissions on this file.
3. Set `LPANEL_STRIPE_TEST_MODE=1` for a dedicated test panel, or `LPANEL_STRIPE_TEST_MODE=0` for production. Test mode is the default. On a test panel, test payments can provision hosting through the same flow as live payments.
4. In Stripe, register a snapshot webhook at `https://<client-panel-domain>/api/billing/stripe/webhook` with API version `2025-02-24.acacia` and events `checkout.session.completed`, `checkout.session.async_payment_succeeded` and `checkout.session.expired`. Use the signing secret for that endpoint in step 2. Restart `lpanel-api` to load its environment.
5. Open **Customers → Billing**, set the tax rate and approval policy, and enable invoices.

[Stripe Checkout](https://docs.stripe.com/api/checkout/sessions/create) · [Customer Portal](https://docs.stripe.com/customer-management) · [Webhook endpoints](https://docs.stripe.com/events/manage-webhook-endpoints)

The client opens Checkout from **Billing → Pay now**. Stripe can save a payment method with the client's consent. The **Manage payment methods** button opens the customer's Stripe Portal. Renewal invoices require a client-initiated payment. Stripe handles payment details on its hosted pages.

## Switch between test and live mode

Set the new active mode, API key and signing secret in the usual variables. Keep the previous environment's webhook signing secret in `LPANEL_STRIPE_TEST_WEBHOOK_SECRET` or `LPANEL_STRIPE_LIVE_WEBHOOK_SECRET`, and keep a restricted key with Checkout read access in `LPANEL_STRIPE_TEST_RECONCILIATION_KEY` or `LPANEL_STRIPE_LIVE_RECONCILIATION_KEY`. Restart the API with both environments configured, and keep the previous Stripe webhook endpoint enabled until its Checkout attempts settle. Recovery uses the mode recorded on each attempt.

If the previous API key is unavailable, **Abandon Checkout** in Admin Billing releases the attempt and records who authorized it. A later signed payment for that attempt appears as **Refund required**. Keep the old webhook signing secret when a payment may still arrive.

## Orders and renewals

- With admin approval enabled, a verified payment makes the order eligible for manual approval. With automatic approval enabled, the client can publish the order's TXT record in DNS. A successful check is valid for 24 hours. If the domain leaves no room for the TXT record prefix, the client sees a manual review notice before payment. Once Stripe confirms payment and the domain is verified, the panel queues the regular provisioning job. Requiring admin approval pauses automatic queueing for paid orders that are still pending.
- The panel uses sequential invoice numbers. When the PDF fonts cannot render invoice text, the panel provides an HTML copy that preserves all characters. It shows test amounts separately from live revenue.
- Existing direct hosting accounts enter renewal billing on their next monthly or yearly anniversary after billing is first enabled. Paid new orders start a renewal schedule when provisioning succeeds. A renewal can be issued up to 30 days before it is due. Dates use UTC and retain the original day when a shorter month intervenes.
- Turning off invoice issuance pauses new invoices. Issued invoices remain payable in their original Stripe mode. Scheduled accounts resume from their existing renewal date when issuance is reenabled.
- Rejecting an order, deleting an account or correcting an invoice with an unresolved Checkout closes it to new payment attempts. Retry the admin action after Stripe confirms the outcome. An administrator can expire an open session in Stripe and retry after the panel reconciles its status.
- After cancellation succeeds, paid invoices remain available and remaining unpaid invoices are voided. Payments that arrive after closing appear as **Refund required** in Admin Billing and cannot trigger provisioning. Handle refunds in the Stripe Dashboard. The panel's revenue figures are gross confirmed payments, grouped by currency and environment.
- Plan prices use hundredths of a currency unit. Use whole units when pricing zero-decimal currencies, ISK and UGX. The panel checks the taxed total before issuing an invoice, and Stripe applies limits specific to your settlement account. A renewal with incompatible plan terms keeps its due date. Admin Billing lists affected plans and the next renewal run retries after the price is fixed. [Stripe currency rules](https://docs.stripe.com/currencies)
- **Correct invoice** voids an unpaid invoice and issues a replacement with a new number. The replacement uses the original tax rate and service dates. Both documents remain available, and the audit log links them. Update the plan separately to correct future invoices.
