import {
  mountLegalDocument,
  type LegalKvRow,
  type LegalSection,
  type MountLegalOptions,
} from './legal-page'

export const TERMS_CONTACT_EMAIL = 'hello@mergevet.com'
export const TERMS_CONTACT_MAILTO = `mailto:${TERMS_CONTACT_EMAIL}`
export const TERMS_EFFECTIVE_DATE = 'December 21, 2026'

export const TERMS_PLAN_FACTS: readonly LegalKvRow[] = [
  {
    key: 'Free plan',
    value: '$0 — 50 reviews per month, no credit card required.',
  },
  {
    key: 'Pro plan',
    value: '$15 per month — 200 reviews per month.',
  },
  {
    key: 'Team plan',
    value: '$30 per seat per month — 2-seat minimum — 500 reviews per seat per month, pooled across the team.',
  },
  {
    key: 'Pro free trial',
    value: '14 days, no card required — 50 reviews per week and a limit of 5 reviews per hour. One trial per GitHub account, per organization, and per repository; a repository that already had a trial does not get another.',
  },
  {
    key: 'Open public pull requests',
    value: 'Reviewing an open public pull request needs no account or API key; usage is rate-limited per IP with a shared anonymous budget.',
  },
  {
    key: 'Taxes',
    value: 'Prices exclude tax. Applicable tax is calculated and added at checkout, and the final total is shown before payment.',
  },
  {
    key: 'Payments',
    value: 'Payments are processed by Dodo Payments as merchant and payment provider. Card details never touch MergeVet servers.',
  },
  {
    key: 'Cancellation',
    value: 'Cancel anytime. Access continues until the end of the paid period, and there are no further charges after cancellation.',
  },
  {
    key: 'Paid plan availability',
    value: 'Pro and Team subscriptions are opening through the waitlist while billing is being rolled out; the price and quota shown at checkout apply when you subscribe.',
  },
] as const

export const TERMS_SECTIONS: readonly LegalSection[] = [
  {
    id: 'agreement-accounts',
    eyebrow: '01 / AGREEMENT, ACCOUNTS & FAIR USE',
    title: 'Who can use MergeVet, what it does, and how to use it fairly',
    intro:
      'These Terms of Service govern your use of MergeVet, an AI code review service operated by Zyva. By creating an account, installing the GitHub App, or calling the review API, CLI, SDK, or MCP server, you agree to these terms.',
    blocks: [
      {
        kind: 'cards',
        cards: [
          {
            id: 'acceptance',
            kicker: 'ACCEPTANCE',
            title: 'Using MergeVet means accepting these terms',
            summary:
              'By creating an account, installing the GitHub App, or submitting a review through the API, CLI, SDK, or MCP server, you agree to these Terms of Service and to our Privacy Policy and Refund Policy.',
            bullets: [
              {
                lead: 'Operator: ',
                body: 'MergeVet is operated by Zyva. Questions about these terms can be sent to hello@mergevet.com.',
              },
              {
                lead: 'Authority to agree: ',
                body: 'You must be able to form a binding contract to use MergeVet. If you use MergeVet on behalf of an organization, you confirm that you have authority to bind that organization to these terms.',
              },
              {
                lead: 'Related policies: ',
                body: 'The Privacy Policy (/privacy) explains how we handle data, and the Refund Policy (/refund) explains refunds for paid plans. Both form part of these terms.',
              },
            ],
          },
          {
            id: 'accounts',
            kicker: 'ACCOUNTS & REPOSITORY ACCESS',
            title: 'GitHub sign-in and selected repositories only',
            summary:
              'You sign in with GitHub. The MergeVet GitHub App accesses only the repositories you explicitly select when you install it — never repositories you did not grant.',
            bullets: [
              {
                lead: 'GitHub sign-in: ',
                body: 'Your GitHub profile and email are used to create your isolated workspace and sign you in. Keep your GitHub account, session, and any API keys confidential and tell us promptly at hello@mergevet.com if you suspect unauthorized use.',
              },
              {
                lead: 'Selected repositories only: ',
                body: 'The GitHub App can read repository contents and post review comments only on the repositories you select during installation. You can uninstall the app at any time in GitHub installation settings to revoke access immediately.',
              },
              {
                lead: 'Accurate information: ',
                body: 'Provide accurate account information and keep your contact details current so we can reach you about billing, security, or service notices.',
              },
            ],
          },
          {
            id: 'service',
            kicker: 'THE SERVICE',
            title: 'AI code review that is advisory by design',
            summary:
              'MergeVet reviews pull requests, CLI, SDK, and MCP submissions, and codebases with sandbox-verified proof, returning findings and coverage reports to support your review. Findings are advisory: you remain responsible for merge, release, and security decisions.',
            bullets: [
              {
                lead: 'What MergeVet does: ',
                body: 'Pull request reviews through the GitHub App, review submissions through the CLI, API, SDK, and MCP server, and codebase audits with sandbox-verified proof of concept.',
              },
              {
                lead: 'Advisory findings: ',
                body: 'Every finding is a suggestion to verify before acting on it. MergeVet does not replace human code review, testing, or professional security judgment.',
              },
              {
                lead: 'No guarantee of completeness: ',
                body: 'AI review can miss defects and can report false positives. We do not guarantee that every bug, vulnerability, or issue will be found, and you remain responsible for your merge decisions.',
              },
            ],
          },
          {
            id: 'acceptable-use',
            kicker: 'ACCEPTABLE USE',
            title: 'Use MergeVet lawfully and do not attack or abuse it',
            summary:
              'Use MergeVet only for code you have the right to submit, and do not abuse quotas, evade trial limits, or attack the service.',
            bullets: [
              {
                lead: 'Rights to your code: ',
                body: 'Do not submit code, credentials, or content you have no legal right to submit or no authorization to have reviewed. You are responsible for having permission to share every repository and file you send.',
              },
              {
                lead: 'No abuse or attacks: ',
                body: 'Do not probe, scan, overload, disrupt, or attempt unauthorized access to MergeVet, its infrastructure, or other customers, and do not introduce malware or use the service to exploit others.',
              },
              {
                lead: 'No evading limits: ',
                body: 'Do not create multiple accounts, organizations, or repositories, or otherwise manipulate the service to evade quotas, rate limits, or trial limits, and do not resell or scrape the service without written permission.',
              },
              {
                lead: 'Quotas and fair use: ',
                body: 'Plan quotas and rate limits are enforced. We may throttle or suspend automated, excessive, or abusive use to keep the service reliable for everyone.',
              },
            ],
          },
        ],
      },
    ],
  },
  {
    id: 'plans-billing',
    eyebrow: '02 / PLANS, BILLING, TRIALS & REFUNDS',
    title: 'Plans, billing, the Pro trial, cancellation, and refunds',
    intro:
      'The plans below are the current published quotas. Billing terms are written to be read in plain English — no surprise charges and no dark patterns.',
    blocks: [
      { kind: 'kv', rows: TERMS_PLAN_FACTS },
      {
        kind: 'cards',
        cards: [
          {
            id: 'trial',
            kicker: 'PRO FREE TRIAL',
            title: '14 days, no card required — with clear limits',
            summary:
              'The Pro trial lasts 14 days and does not require a credit card. During the trial you get 50 reviews per week and a limit of 5 reviews per hour.',
            bullets: [
              {
                lead: 'One trial per account, organization, and repository: ',
                body: 'Each GitHub account, each organization, and each repository can use one trial. A repository that already had a trial does not get another one, even if it is moved to different ownership.',
              },
              {
                lead: 'No automatic charge: ',
                body: 'The trial is free and no card is required, so it never converts into a paid subscription or a charge on its own.',
              },
              {
                lead: 'Abuse voids eligibility: ',
                body: 'Attempts to extend or repeat a trial through extra accounts, organizations, or repositories are not allowed and may end the trial.',
              },
            ],
          },
          {
            id: 'billing',
            kicker: 'SUBSCRIPTIONS & CANCELLATION',
            title: 'Billing through Dodo Payments, cancel anytime',
            summary:
              'Paid plans are billed in advance for the period you choose through Dodo Payments. Prices exclude tax, which is calculated and added at checkout with the final total shown before payment. You can cancel at any time.',
            bullets: [
              {
                lead: 'Payment provider: ',
                body: 'Dodo Payments processes payments as merchant and payment provider. Card details are entered on the payment flow and never touch MergeVet servers.',
              },
              {
                lead: 'Cancellation: ',
                body: 'Cancel at any time from your billing settings or by emailing hello@mergevet.com. Access continues until the end of the paid period you already paid for, and no further charges are made after cancellation.',
              },
              {
                lead: 'Quotas: ',
                body: 'Plan quotas are listed in the plan facts above and apply per billing period as described on the pricing page.',
              },
            ],
          },
          {
            id: 'refunds',
            kicker: 'REFUNDS',
            title: 'Pro-rata refunds for unused time, full refunds for errors',
            summary:
              'Request a pro-rata refund for the unused portion of your current paid period within that period. The service being materially unavailable or a billing error qualifies for a full refund, and duplicate or erroneous charges are refunded in full.',
            bullets: [
              {
                lead: 'Pro-rata refunds: ',
                body: 'If you ask within your current paid period, we refund the unused portion of that period on a pro-rata basis.',
              },
              {
                lead: 'Full refunds: ',
                body: 'If the service was materially unavailable or a billing error occurred, you receive a full refund. Duplicate or erroneous charges are always refunded in full.',
              },
              {
                lead: 'How to request: ',
                body: 'Email hello@mergevet.com with your account email and charge date. Approved refunds return to the original payment method.',
              },
              {
                lead: 'Full policy: ',
                body: 'The Refund Policy at /refund explains the calculation, including a worked example and typical processing times.',
              },
            ],
          },
        ],
      },
    ],
  },
  {
    id: 'content-liability',
    eyebrow: '03 / CONTENT, LIABILITY & CHANGES',
    title: 'Who owns what, how far our liability goes, and how terms change',
    intro:
      'Your code stays yours. MergeVet keeps its platform and curated pattern banks. Below is how we handle intellectual property, AI output, availability, termination, liability, and changes to these terms.',
    blocks: [
      {
        kind: 'cards',
        cards: [
          {
            id: 'intellectual-property',
            kicker: 'INTELLECTUAL PROPERTY',
            title: 'Your code stays yours; MergeVet keeps its platform',
            summary:
              'Customer code and content remain the customer’s property. MergeVet retains its platform, software, and curated pattern banks. Code you submit does not enter the pattern banks.',
            bullets: [
              {
                lead: 'Customer content: ',
                body: 'You keep all rights to the code, repositories, and content you submit. You grant MergeVet a limited license to process that content only to provide, secure, and improve the review service for you.',
              },
              {
                lead: 'MergeVet platform: ',
                body: 'MergeVet and its licensors retain all rights in the platform, software, review methods, documentation, and curated pattern banks. Customer code is never written into the pattern banks or cross-session memory, as described in the Privacy Policy.',
              },
              {
                lead: 'Feedback: ',
                body: 'If you send suggestions or feedback, MergeVet may use it without restriction or obligation to you, while your code and confidential content remain protected as described here and in the Privacy Policy.',
              },
            ],
          },
          {
            id: 'ai-output',
            kicker: 'AI OUTPUT DISCLAIMER',
            title: 'Verify every finding before you merge',
            summary:
              'MergeVet’s output is generated by AI and automated analysis. It is advisory, may be inaccurate or incomplete, and carries no warranty of catching all defects.',
            bullets: [
              {
                lead: 'Advisory only: ',
                body: 'Findings, coverage reports, and proof-of-concept results are decision support. You are responsible for verifying each finding and for your own merge, deployment, and security decisions.',
              },
              {
                lead: 'No warranty of completeness: ',
                body: 'We do not warrant that the service will find every defect or that any finding is accurate, complete, or fit for a particular purpose.',
              },
            ],
          },
          {
            id: 'availability',
            kicker: 'AVAILABILITY & SUPPORT',
            title: 'Best-effort availability, no SLA on Free, Pro, or Team',
            summary:
              'MergeVet is provided on a best-effort basis. Free, Pro, and Team plans do not include a service-level agreement, and capabilities such as SSO/SAML or enterprise guarantees are not offered on these plans.',
            bullets: [
              {
                lead: 'Best effort: ',
                body: 'We work to keep the service available and reliable, but maintenance, updates, and outages at GitHub or other third parties can interrupt it. No uptime SLA is promised on Free, Pro, or Team plans.',
              },
              {
                lead: 'Changes to the service: ',
                body: 'We may improve, change, or retire features over time. We will give reasonable notice on the site before discontinuing a paid feature that materially affects your plan.',
              },
              {
                lead: 'Support: ',
                body: 'Support is available by email at hello@mergevet.com and through the support guide at /support.',
              },
            ],
          },
          {
            id: 'termination',
            kicker: 'TERMINATION',
            title: 'Ending your use of MergeVet',
            summary:
              'You can stop using MergeVet at any time by deleting your account and uninstalling the GitHub App. We may suspend or terminate access for breach of these terms, abuse, legal risk, or non-payment.',
            bullets: [
              {
                lead: 'Closing your account: ',
                body: 'Signed-in users can permanently delete their account and workspace data in settings, and can uninstall the GitHub App at any time to revoke repository access.',
              },
              {
                lead: 'Suspension or termination: ',
                body: 'We may suspend or terminate access if you materially breach these terms, abuse the service or trial limits, create legal or security risk, or fail to pay amounts due, where the issue is not resolved after notice.',
              },
              {
                lead: 'Effect of termination: ',
                body: 'After termination your right to use the service ends. Data is handled as described in the Privacy Policy, and sections that by their nature should survive — including intellectual property, disclaimers, and liability limits — continue to apply.',
              },
            ],
          },
          {
            id: 'liability',
            kicker: 'DISCLAIMERS & LIABILITY',
            title: 'As-is service with a clear liability cap',
            summary:
              'The service is provided “as is” and “as available”. To the maximum extent permitted by law, our total liability for any claim is limited to the amount you paid for MergeVet in the 12 months before the event that gave rise to the claim.',
            bullets: [
              {
                lead: 'Disclaimers: ',
                body: 'MergeVet disclaims implied warranties of merchantability, fitness for a particular purpose, and non-infringement to the fullest extent permitted by law.',
              },
              {
                lead: 'Liability cap: ',
                body: 'To the maximum extent permitted by law, MergeVet is not liable for indirect, incidental, special, consequential, or punitive damages, or for lost profits, data, or business, and its aggregate liability is capped at the amount you paid for the service in the 12 months before the event that gave rise to the claim.',
              },
              {
                lead: 'Non-waivable rights: ',
                body: 'Nothing in these terms limits rights or remedies that applicable law does not allow to be limited.',
              },
            ],
          },
          {
            id: 'changes',
            kicker: 'CHANGES TO THESE TERMS',
            title: 'Updates posted on the site with notice',
            summary:
              'We may update these terms from time to time. We post the updated terms on this page with a new effective date and give notice on the site before material changes take effect.',
            bullets: [
              {
                lead: 'Notice on the site: ',
                body: 'Material changes are announced on the site ahead of the effective date. Continuing to use MergeVet after the effective date means you accept the updated terms.',
              },
              {
                lead: 'If you disagree: ',
                body: 'If an update is not acceptable to you, stop using the service and cancel any paid plan before the new terms take effect.',
              },
            ],
          },
          {
            id: 'governing-law-contact',
            kicker: 'GOVERNING LAW & CONTACT',
            title: 'Applicable law and how to reach us',
            summary:
              'These terms are governed by the laws of the Republic of Indonesia, without regard to conflict-of-law rules. Questions about these terms can be sent to hello@mergevet.com.',
            bullets: [
              {
                lead: 'Governing law: ',
                body: 'The laws of the Republic of Indonesia govern these terms and any dispute arising from them, except where the law where you live requires otherwise.',
              },
              {
                lead: 'Contact: ',
                body: 'Email hello@mergevet.com for legal notices, billing questions, or any questions about these terms.',
              },
            ],
          },
        ],
      },
    ],
  },
] as const

export type MountTermsOptions = MountLegalOptions

export function mountTermsPage(root: HTMLElement, options: MountTermsOptions = {}): () => void {
  return mountLegalDocument(root, {
    documentTitle: 'Terms of Service — MergeVet',
    activePath: '/terms',
    eyebrow: 'TERMS OF SERVICE',
    heading: 'Clear terms for reviewing code with MergeVet.',
    lead: 'The agreement between you and Zyva for using MergeVet’s AI code review: accounts, acceptable use, plan quotas, the Pro trial, billing, refunds, ownership, and liability.',
    bannerLabel: 'THE SHORT VERSION',
    bannerText:
      'Your code stays yours and does not enter the pattern banks. Findings are advisory, so verify them before merging. Paid plans are billed through Dodo Payments and can be cancelled anytime; the Pro trial is free and needs no card.',
    metaPills: [
      ['Effective date', TERMS_EFFECTIVE_DATE],
      ['Operator', 'Zyva (MergeVet)'],
      ['Contact', TERMS_CONTACT_EMAIL],
    ],
    sections: TERMS_SECTIONS,
    crossLinks: [
      { label: 'Refund Policy', href: '/refund' },
      { label: 'Privacy Policy', href: '/privacy' },
      { label: 'Pricing & Limits', href: '/pricing' },
      { label: TERMS_CONTACT_EMAIL, href: TERMS_CONTACT_MAILTO },
    ],
    ctaEyebrow: 'QUESTIONS ABOUT THESE TERMS?',
    ctaHeading: 'Talk to us or read the refund and privacy policies',
    ctaBody:
      'Email hello@mergevet.com for any question about these terms, billing, or data handling, or review the Refund Policy and Privacy Policy linked above.',
    ctaLinks: [
      { label: 'Refund Policy', href: '/refund' },
      { label: 'Privacy Policy', href: '/privacy' },
      { label: 'Email Support', href: TERMS_CONTACT_MAILTO },
    ],
    options,
  })
}
