export const GITHUB_REPO_URL = 'https://github.com/mergevet/app'
export const GITHUB_ORG_URL = 'https://github.com/mergevet'
// Historical pull-request and commit evidence lives in the original repository;
// the public mirror has rewritten history, so evidence links keep the old base.
export const EVIDENCE_REPO_URL = 'https://github.com/veriforgeai/veriforge'
export const GITHUB_APP_INSTALL_URL = 'https://github.com/apps/mergevet-code-review'
export const GITHUB_APP_ACCOUNT_PICKER = `${GITHUB_APP_INSTALL_URL}/installations/new`
export const SIERA_LABS_URL = 'https://sieralabs.com'

export const SOCIAL_LINKS = [
  { id: 'x', label: 'MergeVet on X', href: 'https://x.com/mergevet' },
  { id: 'instagram', label: 'MergeVet on Instagram', href: 'https://www.instagram.com/mergevet/' },
  { id: 'threads', label: 'MergeVet on Threads', href: 'https://www.threads.com/@mergevet' },
  { id: 'linkedin', label: 'MergeVet on LinkedIn', href: 'https://www.linkedin.com/company/mergevet/' },
  { id: 'github', label: 'MergeVet on GitHub', href: GITHUB_ORG_URL },
] as const

export const NPM_PACKAGE_URLS = {
  cli: 'https://www.npmjs.com/package/@mergevet/cli',
  sdk: 'https://www.npmjs.com/package/@mergevet/sdk',
  mcp: 'https://www.npmjs.com/package/@mergevet/mcp',
} as const

export const INSTALL_COMMANDS = {
  cliNpx: 'npx -y @mergevet/cli review',
  cliGlobal: 'npm install -g @mergevet/cli',
  cliBinary: 'mergevet',
  sdk: 'npm install @mergevet/sdk',
  mcpNpx: 'npx -y @mergevet/mcp',
  mcpBinary: 'mergevet-mcp',
  apiEndpoint: 'https://mergevet.com/v1/open/reviews',
  apiSubmitCurl: [
    'curl -sS -X POST https://mergevet.com/v1/open/reviews \\',
    '  -H "Content-Type: application/json" \\',
    '  -d \'{"diff":"diff --git a/app.go b/app.go\\n--- a/app.go\\n+++ b/app.go\\n@@ -1,1 +1,1 @@\\n-old\\n+new\\n","wait":false}\'',
  ].join('\n'),
  apiPollCurl: 'curl -sS https://mergevet.com/v1/open/reviews/{job_id}',
} as const

export const PRICING_FACTS = {
  priceLabel: '$0',
  accessModel: 'First scan free — then a free account, 50 reviews/month, no credit card',
  reviewsPerHourPerIp: 30,
  githubAppReviewsPerHour: 20,
  maxFiles: 50,
  maxCharacters: 2_000_000,
  maxFileCharacters: 200_000,
  maxChunkCharacters: 400_000,
  maxChunks: 20,
  maxRequestBodyMiB: 8,
  sandboxTimeoutSeconds: 10,
  paidPlanStatus: 'Pro and Team are opening soon via waitlist; billing is not live yet.',
} as const
