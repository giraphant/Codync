/**
 * WKWebView ignores Chromium's `-webkit-app-region: drag` and strips unknown properties from
 * `getComputedStyle`. This handler mirrors every drag / no-drag rule in the official desktop CSS
 * and delegates primary-button drags and titlebar double-click zoom to Tauri's native window API.
 */

export interface DragTargetLike {
  matches(selector: string): boolean
  parentElement: DragTargetLike | null
}

export interface DragPointerInfo {
  button: number
  clientX: number
  clientY: number
  detail: number
  defaultPrevented?: boolean
}

export const NO_DRAG_SELECTOR = [
  '.no-drag',
  'button',
  'a',
  'input',
  'textarea',
  'select',
  'label',
  '[contenteditable]',
  '[role="button"]',
  '[role="menuitem"]',
  '[role="tab"]',
  '[role="textbox"]',
  '[role="slider"]',
  '[role="switch"]',
  '[role="checkbox"]',
  '.title-pill',
  '.top-chrome-row > *',
  '.panel-pane .thread-chat .top-chrome',
  '.work-where-copy',
  '.workflow-chrome-back',
  '.call',
  '.update-badge',
  '.anchored',
  '.modal-dim',
  '.dialog-dim',
  '.modal-card',
  '.modal-content',
  '.dialog',
  '.dialog-card',
].join(', ')

export const DRAG_SELECTOR = [
  '[data-tauri-drag-region]',
  '.drag',
  '.window-bar',
  '.top-chrome',
  '.workflow-hud',
].join(', ')

/** Returns true when a mousedown event at `target` should drag (or double-click-zoom) the window. */
export function shouldStartWindowDrag(
  target: DragTargetLike | null,
  event: DragPointerInfo,
  overlayOpen: boolean,
): boolean {
  if (event.button !== 0 || event.defaultPrevented || overlayOpen || !target) return false

  let cur: DragTargetLike | null = target
  while (cur) {
    if (cur.matches(NO_DRAG_SELECTOR)) return false
    if (cur.matches(DRAG_SELECTOR)) return true
    if (cur.matches('.workflow-viewport.chrome-hidden') && event.clientY >= 0 && event.clientY < 28 && event.clientX >= 78) {
      return true
    }
    cur = cur.parentElement
  }
  return false
}

export interface WindowDragController {
  startDragging(): Promise<void>
  toggleMaximize(): Promise<void>
}

export function installDragRegionHandler(win: WindowDragController): () => void {
  const onMouseDown = (event: MouseEvent) => {
    const rawTarget = event.target
    const target =
      rawTarget instanceof Element ? rawTarget : rawTarget instanceof Node ? rawTarget.parentElement : null
    const overlayOpen = document.documentElement.classList.contains('overlay-open')
    if (!shouldStartWindowDrag(target, event, overlayOpen)) return

    if (event.detail === 2) {
      event.preventDefault()
      void win.toggleMaximize().catch(() => {})
      return
    }
    if (event.detail === 1) {
      void win.startDragging().catch(() => {})
    }
  }

  document.addEventListener('mousedown', onMouseDown, { capture: false })
  return () => document.removeEventListener('mousedown', onMouseDown, { capture: false })
}
