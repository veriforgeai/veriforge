const SVG_NS = 'http://www.w3.org/2000/svg'

/** The M follows the foreground theme; the V always uses the brand gold. */
export function createBrandMark(size = 24): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, 'svg')
  svg.setAttribute('viewBox', '0 0 112 112')
  svg.setAttribute('width', String(size))
  svg.setAttribute('height', String(size))
  svg.setAttribute('fill', 'none')
  svg.setAttribute('aria-hidden', 'true')
  svg.setAttribute('class', 'vf-brand-mark')

  const m = document.createElementNS(SVG_NS, 'path')
  m.setAttribute('fill', 'currentColor')
  m.setAttribute('d', 'M4 20l16 22.4V95H4zM50 39l19-26h23v40L76 75.4V33L60 53z')
  const v = document.createElementNS(SVG_NS, 'path')
  v.setAttribute('fill', 'var(--brand-gold)')
  v.setAttribute('d', 'M4 13h20l52.5 73.5L108 42.4v28L85.4 102H67.6z')
  svg.append(m, v)
  return svg
}

export function createBrandLogo(): HTMLSpanElement {
  const logo = document.createElement('span')
  logo.className = 'vf-brand-logo'
  const word = document.createElement('span')
  word.className = 'vf-brand-word'
  word.textContent = 'MergeVet'
  logo.append(createBrandMark(), word)
  return logo
}
