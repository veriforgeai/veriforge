import { addUserRepository, fetchMyDashboard, type AuthUser, type UserDashboardPayload } from './auth-client'
import { createBrandLogo } from './brand-mark'
import { isValidGitHubOwner } from './github-names'
import { element as el, githubAppInstallChecklist, mountOwnerPicker, onboardingPath, rememberOwner, repositoryAccessLink } from './organization-picker'
import { fetchGitHubInventory, fetchGitHubRepos } from './user-dashboard'

export function mountRepositoryOnboarding(root: HTMLElement, user: AuthUser, navigate: (path: string) => void) {
  const controller = new AbortController()
  const { signal } = controller
  const params = new URLSearchParams(window.location.search)
  const owner = params.get('owner')?.trim() || ''
  const choosingRepo = isValidGitHubOwner(owner)
  document.title = `${choosingRepo ? 'Select repository' : 'Choose organization'} — MergeVet`
  const main = el('main', '', 'vf-org-onboarding')
  const brand = el('a')
  brand.href = '/'
  brand.setAttribute('aria-label', 'MergeVet home')
  brand.append(createBrandLogo())
  const panel = el('section')
  const back = el('a', '← All organizations')
  back.href = onboardingPath
  const title = el('h1', choosingRepo ? `Repositories for ${owner}` : 'Choose an organization')
  panel.append(el('small', choosingRepo ? '02 / 02  ·  Repository' : '01 / 02  ·  Organization'))
  panel.append(title)
  const body = el('div')
  panel.append(body)
  const skip = el('a', 'View all repositories')
  skip.href = '/dashboard?section=overview'
  main.append(brand, panel, skip)
  root.replaceChildren(main)

  if (choosingRepo) {
    const intro = el('p', 'Sign-in identifies you and lists public repositories plus repositories the installed GitHub App can already access. For a private repository, install the GitHub App on that selected repository only, then connect it.')
    const search = el('input')
    search.type = 'search'
    search.placeholder = 'Search repositories...'
    search.setAttribute('aria-label', 'Search repositories')
    const list = el('div', '', 'vf-owners-list')
    const status = el('p', 'Loading repositories…', 'vf-owners-status')
    status.setAttribute('role', 'status')
    body.classList.add('vf-owners')
    const installGuide = el('div', '', 'vf-owners-install-guide')
    installGuide.append(
      el('p', 'Need private repository access? Install the GitHub App on that repository only.'),
      githubAppInstallChecklist(),
      repositoryAccessLink(),
    )
    body.append(intro, search, list, status, back, installGuide)
    let busy = false
    const display = (dashboard: UserDashboardPayload, found: Awaited<ReturnType<typeof fetchGitHubRepos>> | null,
      inventory: Awaited<ReturnType<typeof fetchGitHubInventory>> | null) => {
      if (signal.aborted || dashboard.user.id !== user.id) return
      const repos = new Map<string, { name: string; branch: string; connected: boolean }>()
      const include = (repo: { full_name: string; default_branch: string }, connected: boolean) => {
        const key = repo.full_name.toLowerCase()
        if (!key.startsWith(`${owner.toLowerCase()}/`) || repos.has(key)) return
        repos.set(key, { name: repo.full_name, branch: repo.default_branch, connected })
      }
      for (const repo of dashboard.repositories) include(repo, true)
      for (const repo of found?.repositories ?? []) include(repo, repo.already_connected)
      for (const repo of inventory?.repositories ?? []) include(repo, false)
      const filter = () => {
        list.replaceChildren()
        const q = search.value.trim().toLowerCase()
        for (const [key, repo] of repos) {
          if (!key.includes(q)) continue
          const row = el('button', repo.name)
          row.type = 'button'
          row.append(el('span', repo.connected ? 'Open →' : '+ Connect'))
          row.addEventListener('click', async () => {
            if (busy || signal.aborted) return
            busy = true
            search.disabled = true
            row.disabled = true
            try {
              if (!repo.connected) {
                status.textContent = `Connecting ${repo.name}…`
                await addUserRepository({ expected_user_id: user.id, full_name: repo.name, default_branch: repo.branch, auto_review: true }, { signal })
              }
              if (signal.aborted) return
              rememberOwner(user, owner)
              navigate(`/dashboard?repo=${encodeURIComponent(repo.name)}`)
            } catch (error) {
              if (signal.aborted) return
              busy = false
              search.disabled = row.disabled = false
              status.textContent = error instanceof Error ? error.message : 'Could not connect repository.'
            }
          })
          list.append(row)
        }
        status.textContent = !list.childElementCount && q ? 'No matching repositories.'
          : inventory && !inventory.complete ? 'The GitHub list may be incomplete. Refresh access from All organizations.'
          : !found && !inventory ? 'GitHub lookup unavailable. Only connected repositories are shown.'
          : !list.childElementCount ? 'No accessible repositories found for this account.'
          : ''
      }
      search.addEventListener('input', filter, { signal })
      filter()
    }
    void Promise.all([fetchMyDashboard({ signal }), fetchGitHubRepos({ owner, signal }).catch(() => null),
      user.github_login ? fetchGitHubInventory(user.id, { owner, signal }) : null])
      .then(([dashboard, found, inventory]) => display(dashboard, found, inventory))
      .catch(() => { if (!signal.aborted) status.textContent = 'Could not load your workspace. Try again.' })
  } else {
    const picker = el('div')
    body.append(el('p', 'Select your personal account or a GitHub organization to see its repositories.'), picker)
    mountOwnerPicker(picker, user, signal, name => navigate(`${onboardingPath}?owner=${encodeURIComponent(name)}`), navigate)
    if (!user.github_login) {
      const form = el('form', '', 'vf-owners')
      const name = el('input')
      name.required = true
      name.maxLength = 39
      name.placeholder = 'Public GitHub organization or username'
      name.setAttribute('aria-label', name.placeholder)
      name.addEventListener('input', () => name.setCustomValidity(''))
      form.append(name, el('button', 'Browse public repositories'))
      form.addEventListener('submit', event => {
        event.preventDefault()
        if (isValidGitHubOwner(name.value)) navigate(`${onboardingPath}?owner=${encodeURIComponent(name.value.trim())}`)
        else {
          name.setCustomValidity('Enter a valid GitHub owner name.')
          name.reportValidity()
        }
      })
      body.append(form)
    }
  }
  return () => controller.abort()
}
