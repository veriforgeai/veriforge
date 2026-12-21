# Billing with Dodo Payments (test mode)

Status: **test mode only**. No live products or live keys are activated, no charges are taken, and the public pricing page call to action stays on the waitlist. This document describes the billing flow, the locked prices, what has been proven against Dodo's test API and locally, and the owner-only steps required before going live.

## Locked pricing

| Plan | Price | Included reviews | Notes |
| --- | --- | --- | --- |
| Free | $0 | 50 per month | Default plan for every account |
| Pro | $15 / month | 200 per month | Single seat (`quantity` is 1) |
| Team | $30 / seat / month | 500 per seat per month, pooled | Minimum 2 seats, so the pooled floor is 1,000 reviews/month |

The Team quota is read as 500 reviews per seat per month pooled across the team with a 2-seat minimum, which gives a 1,000-review pooled floor. Checkout accepts 2 to 100 Team seats per session; 100 is a sanity cap on a single checkout, not a published limit.

## Architecture

### Checkout

`POST /v1/me/billing/checkout` requires an authenticated session (anonymous requests get `401`) and the same CSRF checks as other account mutations. Body: `{"plan": "pro"|"team", "quantity"?: number, "return_path"?: string}`.

- Plan allowlist: only `pro` and `team`; anything else is `400`.
- Seats are resolved server-side before any provider call:
  - Pro: omitted or `1` only; any other quantity is `400`.
  - Team: omitted defaults to `2`; below `2` or above `100` is `400`.
- The provider request carries `product_cart: [{product_id, quantity}]` and a `return_url` on `VERIFORGE_PUBLIC_BASE_URL`.
- Response: `{session_id, checkout_url, plan, quantity, mode}`. Creating a checkout session never changes the account plan; only a signed webhook does.
- `POST /v1/me/billing/portal` creates a Dodo customer portal session for the signed-in user (also `401` when anonymous).

### Webhooks

`POST /v1/webhooks/dodo` accepts Dodo Standard Webhooks deliveries.

- Signature: `webhook-id`, `webhook-timestamp` and `webhook-signature` headers; `v1,<base64(HMAC-SHA256(secret, "<id>.<timestamp>.<raw body>"))>`. The secret is `whsec_` plus base64 key material.
- A missing or malformed header, a timestamp more than 5 minutes from the server clock, or a signature mismatch returns `401` and changes nothing.
- Idempotency: each processed `webhook-id` is recorded on the user record; a replay returns `200` and is not applied again, even if the replayed body differs.
- Event handling:
  - `subscription.active`, `subscription.renewed`: plan is resolved from the product id (Pro product to `pro`, Team product to `team`), subscription status becomes `active`, and the next billing date is stored as the current period end.
  - `subscription.on_hold`, `subscription.failed`: subscription status becomes `past_due`; the plan is kept and surfaced explicitly.
  - `subscription.cancelled`, `subscription.expired`: subscription status is recorded and the plan returns to `free` (50 reviews/month).
- `GET /v1/me/billing` returns the stored state: `plan`, `usage.reviews_used`, `usage.reviews_limit`, `subscription_status`, `checkout_enabled`, `checkout_mode` and provider metadata.

### Monthly review quota

`planSpecFor` is the single source of plan limits: Free 50, Pro 200, Team 1,000 (pooled with the 2-seat minimum). The open-review submit path enforces the quota atomically:

- On submit, the service checks `used + reserved >= limit` and reserves one slot; over the limit returns `429 monthly_quota_exceeded`.
- If the quota cannot be computed, submit fails closed with `503 quota_unavailable` instead of letting the review through.
- A reservation is released when the job is cancelled, fails, or ends non-completed, and when the submit is a duplicate or fails after the reservation. Completed reviews stay counted for the month.
- Reservations are tracked per user per calendar month (`<user id>|<YYYY-MM>`) and per job, so a job finishing releases exactly its own slot.

### Billing page

When `checkout_mode` is `test`, the dashboard billing page shows a visible note ("Dodo test mode: the checkout buttons below open a Dodo test checkout. No real charge is made.") and labels the buttons "Test checkout — Pro ($15/mo, no charge)" and "Test checkout — Team ($30/seat/mo, 2-seat min, no charge)". In live mode the labels are "Upgrade to Pro $15/mo" / "Upgrade to Team $30/seat/mo". The public pricing page call to action remains the waitlist.

## Configuration

Environment variable names only; values live in the deployment's secret store and are never committed.

| Variable | Purpose |
| --- | --- |
| `VERIFORGE_DODO_ENV` | `test` (default when empty) or `live` |
| `VERIFORGE_DODO_API_BASE_URL` | Optional override; defaults to `https://test.dodopayments.com` for test and `https://live.dodopayments.com` for live |
| `VERIFORGE_DODO_API_KEY` | Dodo API key for the selected environment |
| `VERIFORGE_DODO_PRODUCT_PRO_ID` | Product id for the Pro plan |
| `VERIFORGE_DODO_PRODUCT_TEAM_ID` | Product id for the Team plan |
| `VERIFORGE_DODO_WEBHOOK_SECRET` | Standard Webhooks signing secret (`whsec_...`) |
| `VERIFORGE_PUBLIC_BASE_URL` | Public platform origin used for checkout return URLs |
| `VERIFORGE_USERS_DIR` | Persisted account state (where plan, subscription status and processed webhook ids are stored) |
| `VERIFORGE_PLATFORM_AUTH_IDENTITIES` | Platform token identities |

## What is proven in test mode

### Dodo test API product readback (read-only)

Read on 2026-12-21 from the Dodo test API (`https://test.dodopayments.com`) with the staging test key.

| Product id | Name | Price | Currency | Interval | Expected | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `pdt_0NuIY3cqqNj5oPG6d1bVV` | Veriforge Pro | 1500 minor units = $15.00 | USD | 1 Month, recurring | $15.00 / month | Match |
| `pdt_0NuIY6cWjpzvZzcLZT5mu` | Veriforge Team | 4900 minor units = $49.00 | USD | 1 Month, recurring | $30.00 / seat / month | **Mismatch** |

The test account lists exactly these two products; there is no $30 Team product. Because the Team price does not match the locked price, the test-mode proof stopped at this gate: **no Dodo checkout sessions were created and no products were edited**.

### Local fixture proof (platform binary, loopback provider stub, local signing secret)

Run against the built platform binary with the Dodo API base pointed at a loopback stub, a locally generated webhook secret, and state in a temporary directory. Real HTTP routes and real Standard Webhooks signatures were used; 38/38 checks passed:

- Anonymous `GET /v1/me/billing`, `POST /v1/me/billing/checkout` and `POST /v1/me/billing/portal` each return `401`.
- Fixture signup gives `plan=free`, `reviews_limit=50`, `reviews_used=0`, `checkout_enabled=true`, `checkout_mode=test`.
- Team checkout with `quantity: 1`, `quantity: 101`, Pro with `quantity: 2`, and `plan: "free"` are each rejected `400` with no provider call.
- Team checkout with no quantity returns `quantity: 2`; `quantity: 5` returns `5`; Pro returns `1`. Provider requests carry the Team/Pro product id and the resolved seat quantity.
- Signed `subscription.active` for the Pro product: `GET /v1/me/billing` reads back `plan=pro`, `reviews_limit=200`, `subscription_status=active`, and the persisted account file shows `plan=pro`.
- Replaying the same `webhook-id` with a different validly signed body returns `200` and leaves the plan at `pro`.
- `subscription.on_hold`: plan stays `pro`, `subscription_status=past_due`. `subscription.renewed`: status returns to `active`.
- `subscription.cancelled`: `plan=free`, `reviews_limit=50`, `subscription_status=cancelled`; persisted account shows `plan=free`.
- `subscription.active` for the Team product: `plan=team`, pooled `reviews_limit=1000`. `subscription.expired`: back to `free` / `50`.
- A tampered signature, a 10-minute-old timestamp, and a bad-signature cancellation are each rejected `4xx`, and the plan is unchanged afterwards.

### Automated tests

- `services/platform-go`: `TestDodo*` (checkout endpoint including seat quantities, anonymous `401`, webhook signature/idempotency/cancel handling), `TestPlanSpecLockedQuotas` (Free 50, Pro $15/200, Team $30/1000) and `TestOpenReviewMonthlyQuotaReservationsReleased` (quota reservation, release on complete/cancel, `429` over limit) pass.
- `apps/dashboard`: `billing-page.test.ts` covers the test-mode note and labels, live-mode labels, loading state and restored state; the full dashboard suite and production build pass.

### Not proven yet

- Creating a real Dodo test-mode checkout session for Pro and for Team `quantity: 2` through our endpoint (blocked by the Team price mismatch).
- A real Dodo-signed webhook delivery reaching the platform (same blocker: the proof sequence stops before live provider calls).

## Owner go-live checklist

Every item below is owner-only; none of them was done in this change.

1. Fix the Dodo **test** Team product to $30.00 USD per seat per month (it is currently $49.00) and confirm per-seat quantity pricing, then re-run the test-mode proof for Pro and Team `quantity: 2` checkout sessions and a real signed webhook round trip.
2. Buy the production domain and set `VERIFORGE_PUBLIC_BASE_URL` to it.
3. Approve the final prices: Pro $15/month, Team $30/seat/month with a 2-seat minimum.
4. Create the live Dodo products for $15/month (Pro) and $30/seat/month (Team); record their product ids.
5. Store the live API key, both live product ids and the live webhook secret in the deployment secret store under the variable names in the Configuration table; set `VERIFORGE_DODO_ENV=live`.
6. Configure the live webhook endpoint at `https://<domain>/v1/webhooks/dodo` with the subscription events `subscription.active`, `subscription.renewed`, `subscription.on_hold`, `subscription.failed`, `subscription.cancelled` and `subscription.expired`.
7. Deploy, run one real checkout per plan, confirm the signed webhook updates plan and quota in `GET /v1/me/billing`, and confirm a cancellation returns the account to Free.
8. Decide when (and whether) the public pricing page moves from the waitlist call to action to live checkout; the code change is a separate release step.
