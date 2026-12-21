import {
  mountLegalDocument,
  type LegalKvRow,
  type LegalSection,
  type MountLegalOptions,
} from './legal-page'

export const REFUND_CONTACT_EMAIL = 'hello@mergevet.com'
export const REFUND_CONTACT_MAILTO = `mailto:${REFUND_CONTACT_EMAIL}`
export const REFUND_EFFECTIVE_DATE = 'December 21, 2026'
export const REFUND_PRO_RATA_EXAMPLE = {
  planPriceUsd: 30,
  periodDays: 30,
  remainingDays: 20,
  refundUsd: 20,
} as const
export const REFUND_PROCESSING_WINDOW = '5–10 business days'

export const REFUND_ELIGIBILITY_ROWS: readonly LegalKvRow[] = [
  {
    key: 'Pro ($15/month) and Team ($30/seat/month)',
    value: 'Pro-rata refund for the unused portion of the current paid period when requested within that period; full refund if the service was materially unavailable or a billing error occurred.',
  },
  {
    key: 'Duplicate or erroneous charges',
    value: 'Refunded in full, including duplicate charges and any charge made after a cancellation took effect.',
  },
  {
    key: 'Pro 14-day trial',
    value: 'The trial is free and needs no card, so there is no payment and no refund applies.',
  },
  {
    key: 'Free plan ($0)',
    value: 'The Free plan costs $0, so there is nothing to refund.',
  },
] as const

export const REFUND_SECTIONS: readonly LegalSection[] = [
  {
    id: 'when-refund',
    eyebrow: '01 / WHEN YOU GET A REFUND',
    title: 'Pro-rata for unused time, full refunds for errors or outages',
    intro:
      'Refunds are meant to be simple and fair. If you cancel during a paid period, you get back the unused portion of that period; if we failed to deliver the service or charged you incorrectly, you get a full refund.',
    blocks: [
      {
        kind: 'cards',
        cards: [
          {
            id: 'pro-rata-refund',
            kicker: 'PRO-RATA REFUND',
            title: 'Unused portion of the current paid period',
            summary:
              'If you are on a paid plan, ask for a refund within your current paid period and we refund the unused portion of that period, calculated pro rata.',
            bullets: [
              {
                lead: 'How it is calculated: ',
                body: 'Refund = price paid for the current period × (days remaining in the current paid period ÷ total days in the current paid period).',
              },
              {
                lead: 'Worked example (illustrative): ',
                body: `A ${REFUND_PRO_RATA_EXAMPLE.planPriceUsd} USD monthly plan in a ${REFUND_PRO_RATA_EXAMPLE.periodDays}-day period with ${REFUND_PRO_RATA_EXAMPLE.remainingDays} days remaining gives ${REFUND_PRO_RATA_EXAMPLE.planPriceUsd} × ${REFUND_PRO_RATA_EXAMPLE.remainingDays} ÷ ${REFUND_PRO_RATA_EXAMPLE.periodDays} = ${REFUND_PRO_RATA_EXAMPLE.refundUsd}.00 USD refunded.`,
              },
              {
                lead: 'Timing of the request: ',
                body: 'The request must be made within the current paid period. Refunds are not provided for time that has already elapsed in earlier periods.',
              },
              {
                lead: 'Team seats: ',
                body: 'For Team, the same pro-rata calculation applies to the unused portion of the seat charges paid for the current period.',
              },
            ],
          },
          {
            id: 'full-refund',
            kicker: 'FULL REFUND',
            title: 'Material unavailability or a billing error',
            summary:
              'You receive a full refund if the service was materially unavailable or a billing error occurred, and duplicate or erroneous charges are always refunded in full.',
            bullets: [
              {
                lead: 'Materially unavailable: ',
                body: 'If core review functionality was materially unavailable through our fault for a significant part of your paid period, contact us — we will make it right with a full refund of the affected paid period.',
              },
              {
                lead: 'Billing errors: ',
                body: 'If a billing error charged you the wrong amount, plan, or tax, we correct the error and refund the erroneous charge in full.',
              },
              {
                lead: 'Duplicate or erroneous charges: ',
                body: 'Duplicate charges and charges that should not have occurred are refunded in full, including any charge taken after cancellation.',
              },
            ],
          },
        ],
      },
      { kind: 'kv', rows: REFUND_ELIGIBILITY_ROWS },
    ],
  },
  {
    id: 'how-to-request',
    eyebrow: '02 / HOW TO REQUEST A REFUND',
    title: 'Email us with your account email and charge date',
    intro:
      'Refund requests go straight to a person — no hidden forms, no runaround. Send the details below and we will confirm the outcome by email.',
    blocks: [
      {
        kind: 'cards',
        cards: [
          {
            id: 'how-to-request',
            kicker: 'REQUEST A REFUND',
            title: 'Email hello@mergevet.com',
            summary:
              'Email hello@mergevet.com with your account email and charge date. We will confirm eligibility and tell you the refund amount.',
            bullets: [
              {
                lead: 'What to include: ',
                body: 'Your account email and the charge date, plus your GitHub username or organization and the plan name if you know them. Please never send full card numbers, passwords, or API keys.',
              },
              {
                lead: 'How refunds are paid: ',
                body: 'Approved refunds return to the original payment method used at checkout through Dodo Payments, our merchant and payment provider.',
              },
              {
                lead: 'Processing time: ',
                body: `Refunds are typically processed within ${REFUND_PROCESSING_WINDOW}. Actual timing depends on the payment provider and your bank, so this range is an estimate rather than a guarantee.`,
              },
              {
                lead: 'Payments and taxes: ',
                body: 'Refund amounts are based on the amount paid, including any tax calculated and added at checkout.',
              },
            ],
          },
          {
            id: 'refund-limits',
            kicker: 'FAIR LIMITS',
            title: 'Free trials, abuse, and your consumer rights',
            summary:
              'The Pro trial is free, so no refund applies to it. Abuse or fraud may void refund eligibility, and nothing here limits rights you have under mandatory consumer law.',
            bullets: [
              {
                lead: 'Free trial: ',
                body: 'The 14-day Pro trial requires no card and creates no charge, so there is nothing to refund.',
              },
              {
                lead: 'Abuse or fraud: ',
                body: 'Refund eligibility may be voided if an account violated the Terms of Service, abused quotas or trial limits, or was used fraudulently.',
              },
              {
                lead: 'Your legal rights: ',
                body: 'This policy is in addition to, and does not limit, any non-waivable refund or withdrawal rights you have under applicable consumer law.',
              },
            ],
          },
        ],
      },
    ],
  },
] as const

export type MountRefundOptions = MountLegalOptions

export function mountRefundPage(root: HTMLElement, options: MountRefundOptions = {}): () => void {
  return mountLegalDocument(root, {
    documentTitle: 'Refund Policy — MergeVet',
    activePath: '/refund',
    eyebrow: 'REFUND POLICY',
    heading: 'Fair, plain-English refunds for paid plans.',
    lead: 'How pro-rata refunds work for the unused portion of your current paid period, when you get a full refund, and how to request one from Zyva (MergeVet).',
    bannerLabel: 'THE SHORT VERSION',
    bannerText:
      'Ask for a refund within your current paid period and we refund the unused time pro rata. If the service was materially unavailable or a billing error occurred, you get a full refund. The Pro trial is free, so no refund applies.',
    metaPills: [
      ['Effective date', REFUND_EFFECTIVE_DATE],
      ['Applies to', 'Pro and Team paid plans'],
      ['Contact', REFUND_CONTACT_EMAIL],
    ],
    sections: REFUND_SECTIONS,
    crossLinks: [
      { label: 'Terms of Service', href: '/terms' },
      { label: 'Privacy Policy', href: '/privacy' },
      { label: 'Pricing & Limits', href: '/pricing' },
      { label: REFUND_CONTACT_EMAIL, href: REFUND_CONTACT_MAILTO },
    ],
    ctaEyebrow: 'NEED A REFUND OR HAVE A BILLING QUESTION?',
    ctaHeading: 'Email hello@mergevet.com with your account email and charge date',
    ctaBody:
      'We reply by email with the outcome and the refund amount. You can also read the full Terms of Service or compare plans on the pricing page.',
    ctaLinks: [
      { label: 'Email Support', href: REFUND_CONTACT_MAILTO },
      { label: 'Terms of Service', href: '/terms' },
      { label: 'Pricing & Limits', href: '/pricing' },
    ],
    options,
  })
}
