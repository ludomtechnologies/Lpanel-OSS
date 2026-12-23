# Hosting billing

Billing starts disabled. An administrator can enable it in **Customers → Billing** after configuring Stripe, PayPal or bank transfer instructions. New paid signup and replacement orders then receive invoices when the client confirms the order. The panel uses the reviewed plan price, currency and period, and snapshots the configured tax rate. Existing orders and free plans keep their normal approval process. Plan upgrades use the existing approval process, and the next unissued renewal uses the new plan terms unless a PayPal subscription covers that renewal.

## Connect Stripe

1. Configure the Stripe Customer Portal for payment method updates in the corresponding Stripe environment. Use the default Stripe-hosted domains `checkout.stripe.com` and `billing.stripe.com`.
2. Add `LPANEL_STRIPE_SECRET_KEY` and `LPANEL_STRIPE_WEBHOOK_SECRET` to the panel's existing `/etc/lpanel/secrets.env`. Use a secret or appropriately restricted API key that can create customers and Portal sessions and create, read and list Checkout sessions. Keep the existing ownership and permissions on this file.
3. Set `LPANEL_STRIPE_TEST_MODE=1` for a dedicated test panel, or `LPANEL_STRIPE_TEST_MODE=0` for production. Test mode is the default. On a test panel, test payments can provision hosting through the same flow as live payments.
4. In Stripe, register a snapshot webhook at `https://<client-panel-domain>/api/billing/stripe/webhook` with API version `2025-02-24.acacia` and events `checkout.session.completed`, `checkout.session.async_payment_succeeded` and `checkout.session.expired`. Use the signing secret for that endpoint in step 2. Restart `lpanel-api` to load its environment.
5. Open **Customers → Billing**, set the tax rate and approval policy, and enable invoices.

[Stripe Checkout](https://docs.stripe.com/api/checkout/sessions/create) · [Customer Portal](https://docs.stripe.com/customer-management) · [Webhook endpoints](https://docs.stripe.com/events/manage-webhook-endpoints)

The client opens Checkout from **Billing → Pay now**. Stripe can save a payment method with the client's consent. The **Manage payment methods** button opens the customer's Stripe Portal. Stripe renewal invoices require a client-initiated payment. Stripe handles payment details on its hosted pages.

## Switch between test and live mode

Set the new active mode, API key and signing secret in the usual variables. Keep the previous environment's webhook signing secret in `LPANEL_STRIPE_TEST_WEBHOOK_SECRET` or `LPANEL_STRIPE_LIVE_WEBHOOK_SECRET`, and keep a restricted key with Checkout read access in `LPANEL_STRIPE_TEST_RECONCILIATION_KEY` or `LPANEL_STRIPE_LIVE_RECONCILIATION_KEY`. Restart the API with both environments configured, and keep the previous Stripe webhook endpoint enabled until its Checkout attempts settle. Recovery uses the mode recorded on each attempt.

If the previous API key is unavailable, **Abandon Checkout** in Admin Billing releases the attempt and records who authorized it. A later signed payment for that attempt appears as **Refund required**. Keep the old webhook signing secret when a payment may still arrive.

## Orders and renewals

- With admin approval enabled, a verified payment makes the order eligible for manual approval. With automatic approval enabled, the client can publish the order's TXT record in DNS. A successful check is valid for 24 hours. If the domain leaves no room for the TXT record prefix, the client sees a manual review notice before payment. Once the payment is confirmed and the domain is verified, the panel queues the regular provisioning job. Requiring admin approval pauses automatic queueing for paid orders that are still pending.
- The panel uses sequential invoice numbers. When the PDF fonts cannot render invoice text, the panel provides an HTML copy that preserves all characters. It shows test amounts separately from live revenue.
- Existing direct hosting accounts enter renewal billing on their next monthly or yearly anniversary after billing is first enabled. Paid new orders start a renewal schedule when provisioning succeeds. A renewal can be issued up to 30 days before it is due. Dates use UTC and retain the original day when a shorter month intervenes.
- Turning off invoice issuance pauses new invoices. Issued invoices remain payable in their original billing mode. Confirmed PayPal subscriptions continue invoicing their scheduled renewals until cancelled. Scheduled accounts resume from their existing renewal date when issuance is reenabled.
- Rejecting an order, deleting an account or correcting an invoice with an unresolved Checkout closes it to new payment attempts. Retry the admin action after the payment provider confirms the outcome. An administrator can expire an open session in Stripe and retry after the panel reconciles its status.
- After cancellation succeeds, paid invoices remain available and remaining unpaid invoices are voided. Stripe payments that arrive after closing appear as **Refund required** in Admin Billing. Unapplied PayPal payments appear in **Payment history** and in the review count. Neither triggers provisioning. Issue refunds through the original payment method. Recorded refunds of applied payments reduce revenue in their original currency and environment.
- Plan prices use hundredths of a currency unit. Use whole units when pricing zero-decimal currencies, ISK and UGX. The panel checks the taxed total before issuing an invoice, and Stripe applies limits specific to your settlement account. A renewal with incompatible plan terms keeps its due date. Admin Billing lists affected plans and the next renewal run retries after the price is fixed. [Stripe currency rules](https://docs.stripe.com/currencies)
- **Correct invoice** voids an unpaid invoice and issues a replacement with a new number. The replacement uses the original tax rate and service dates. Both documents remain available, and the audit log links them. Update the plan separately to correct future invoices.


## Connect PayPal

1. Create a PayPal REST app for your merchant account. Use a sandbox app when `LPANEL_STRIPE_TEST_MODE=1` and a live app when it is `0`. This setting selects the billing environment for both providers.
2. Add `LPANEL_PAYPAL_CLIENT_ID`, `LPANEL_PAYPAL_CLIENT_SECRET` and `LPANEL_PAYPAL_WEBHOOK_ID` to the existing panel secrets file. Register the webhook with that same app at `https://<client-panel-domain>/api/billing/paypal/webhook`.
3. Subscribe to `CHECKOUT.ORDER.APPROVED`, `PAYMENT.CAPTURE.COMPLETED`, `PAYMENT.CAPTURE.DECLINED`, `PAYMENT.CAPTURE.DENIED`, `PAYMENT.CAPTURE.REFUNDED`, `PAYMENT.SALE.COMPLETED`, `PAYMENT.SALE.REFUNDED`, and the `BILLING.SUBSCRIPTION.ACTIVATED`, `BILLING.SUBSCRIPTION.CANCELLED`, `BILLING.SUBSCRIPTION.EXPIRED` and `BILLING.SUBSCRIPTION.SUSPENDED` events. Restart the API service after saving the configuration.
4. To offer automatic renewal, create a hosting service product in the same PayPal environment and set `LPANEL_PAYPAL_PRODUCT_ID` to its Catalog Products API ID. Leave it empty to offer one-time PayPal payments only.

[PayPal Orders](https://developer.paypal.com/api/orders/v2) · [PayPal Subscriptions](https://developer.paypal.com/api/subscriptions/v1) · [PayPal webhooks](https://developer.paypal.com/api/rest/webhooks)

Clients can pay an invoice on PayPal or opt into automatic renewal from an upcoming renewal invoice. After approving the subscription on PayPal, select **Confirm automatic PayPal renewals** in Billing. Pending setup leaves other payment methods available. The activated subscription keeps the confirmed amount, tax, currency and interval until cancelled. Covered renewals use those terms even if the hosting plan changes. Clients and administrators can cancel from Billing. Cancel before deleting the hosting account, correcting a covered invoice, or taking a different payment for a covered renewal. Cancel active subscriptions and settle pending charges and refunds with the existing PayPal configuration before switching to another PayPal app or environment.

One-time checkout uses PayPal's capture confirmation. Subscriptions use completed sale notifications to settle invoices, including when PayPal sends the notification after the client closes the browser. Unmatched payments and unexpected amounts are recorded for review. Completed PayPal refunds against known payments appear in invoice history automatically.

For a pending one-time payment, an administrator can select **Check PayPal capture** on the invoice. Enable **Transaction Search** on the original PayPal app so the panel can check the merchant's transaction history when PayPal no longer returns the order. The panel waits for the capture and reporting windows to expire before using an empty report to reopen payment. A confirmed capture is reconciled against the invoice and an unresolved capture keeps payment reserved. [PayPal Transaction Search](https://developer.paypal.com/api/transaction-search/v1/search-get)

## Connect Maya Checkout

1. Generate a public and secret key for Maya Checkout in Maya Business Manager. Use Developer Sandbox Application Management for test credentials. Use your live merchant account credentials for production. [Maya Business Manager sandbox setup](https://developers.maya.ph/docs/applications-management-tool-in-maya-business-manager)
2. In **Customers → Billing → Payment providers**, choose **Sandbox** or **Live**, enter both keys, turn on **Enable Maya**, and save. Match the panel’s billing environment, which uses `LPANEL_STRIPE_TEST_MODE=1` for sandbox and `0` for live. The panel keeps credentials for both environments so it can verify outstanding checkouts after an environment switch. Leave the key fields blank to reuse saved credentials for that environment.
3. Select **Register webhooks** for each configured environment. The callback is `https://<client-panel-domain>/api/billing/maya/webhook`. Keep it reachable over HTTPS from Maya’s environment-specific webhook addresses. The panel requires Maya’s signature, delivery timestamp and source IP. [Maya webhook security and published signing keys](https://developers.maya.ph/reference/webhook-security.md)
4. Clients can select **Pay with Maya** on PHP invoices. A return from checkout shows processing while the panel verifies the payment. The billing worker checks older pending checkouts for missed notifications.
5. Issue refunds or voids in Maya Manager. In Admin Billing, use **Record refund**, select the original Maya payment, and enter the refund reference and amount. The invoice history records the adjustment and caps the total at the original payment. Late charges appear as **Refund required** and cannot provision or renew service.

For a manual sandbox check, run `scripts/maya-sandbox-smoke` with the sandbox keys in the `MAYA_PUBLIC_KEY` and `MAYA_SECRET_KEY` environment variables. The script prints one checkout URL and retrieves its payment status after you return to the terminal.

## Bank transfers, credits and overdue renewals

- Set `LPANEL_BILLING_BANK_INSTRUCTIONS` to show remittance instructions to clients with unpaid invoices. After receipt, use **Record bank transfer** and enter the bank reference. The action settles the full invoice total. Client sessions and resellers cannot record payments.
- Use **Record credit note** to record an accounting credit against a paid invoice. Use **Correct invoice** to change the amount owed on an unpaid invoice. Use **Record refund** to record completed bank, Stripe, or Maya refunds. Issue PayPal refunds in PayPal so the webhook can match the original payment. Recording a credit or refund does not send funds or change an existing account's access.
- Billing reminders and automatic suspension are separate opt-in settings under **Customers → Billing**. Reminders go out up to seven days before the due date, on the due date, and starting three days after it or when a shorter grace period ends. Automation applies to live renewal invoices for direct hosting clients. Reseller plans and the reseller's clients are excluded from the panel's billing automation, and resellers have no access to the panel's invoices.
- Suspension starts only after the configured grace period has elapsed, both from activation of the suspension setting and from the invoice due date. Dunning checks PayPal subscription transaction history for missed renewal payments and defers suspension when PayPal cannot confirm the outcome. Paying the overdue balance restores a billing-suspended account through the regular account unsuspension path. A manual suspension remains in place when a payment arrives.
