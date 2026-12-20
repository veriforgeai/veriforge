const GITHUB_OWNER_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/
const GITHUB_REPO_PATTERN = /^[A-Za-z0-9._-]{1,100}$/

export function isValidGitHubOwner(value: string): boolean {
  return GITHUB_OWNER_PATTERN.test(value.trim())
}

export function isValidRepoSegment(repo: string): boolean {
  // GitHub reserves .github for organization-wide defaults.
  if (repo.toLowerCase() === '.github') return true
  return GITHUB_REPO_PATTERN.test(repo) && !repo.startsWith('.') && !repo.endsWith('.')
}

export function isValidRepoFullName(value: string): boolean {
  const parts = value.trim().split('/')
  return parts.length === 2 && GITHUB_OWNER_PATTERN.test(parts[0]) && isValidRepoSegment(parts[1])
}
