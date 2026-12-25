// DOM helpers, modals, toasts, menus, formatting. No innerHTML of untrusted strings here.
import { icon } from './icons.js';

// Views build child lists with `cond ? node : null`. Native replaceChildren/append/prepend would turn
// null/undefined/booleans into literal "null"/"true" text, so filter them (and flatten arrays) once here.
for (const proto of [Element.prototype, DocumentFragment.prototype]) {
  for (const name of ['replaceChildren', 'append', 'prepend']) {
    const orig = proto[name];
    if (!orig || orig.__gwSafe) continue;
    const safe = function (...nodes) {
      return orig.apply(this, nodes.flat(Infinity).filter((n) => n !== null && n !== undefined && n !== false && n !== true));
    };
    safe.__gwSafe = true;
    proto[name] = safe;
  }
}

// URL-valued attributes are checked before they are set: only http(s), mailto, blob, data (on <img src>
// only) and relative / hash / same-origin URLs pass; anything else (javascript:, vbscript:, file:, …)
// is dropped with a console warning.
const URL_ATTRS = new Set(['href', 'src', 'action', 'formaction', 'xlink:href']);
const SAFE_URL_SCHEMES = new Set(['http:', 'https:', 'mailto:', 'blob:']);
export function isSafeUrlAttr(tag, attr, value) {
  let u;
  try { u = new URL(String(value), location.href); } catch { return false; }
  if (SAFE_URL_SCHEMES.has(u.protocol)) return true;
  if (u.protocol === 'data:') return String(tag).toLowerCase() === 'img' && attr === 'src';
  return u.origin === location.origin && u.origin !== 'null';
}

export function h(tag, props, ...children) {
  const el = tag === 'frag' ? document.createDocumentFragment() : document.createElement(tag);
  if (props && (typeof props !== 'object' || props instanceof Node || Array.isArray(props))) {
    children.unshift(props);
    props = null;
  }
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class' || k === 'className') el.className = Array.isArray(v) ? v.filter(Boolean).join(' ') : v;
      else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
      else if (k === 'style') el.setAttribute('style', v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k === 'text') el.textContent = v;
      else if (k === 'ref' && typeof v === 'function') v(el);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected' || k === 'indeterminate') el[k] = v;
      else if (URL_ATTRS.has(k.toLowerCase()) && !isSafeUrlAttr(tag, k.toLowerCase(), v === true ? '' : v)) console.warn('h(): dropped unsafe ' + k + ' on <' + tag + '>', String(v).slice(0, 80));
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
  }
  appendChildren(el, children);
  return el;
}

function appendChildren(el, children) {
  for (const c of children) {
    if (c === null || c === undefined || c === false || c === true) continue;
    if (Array.isArray(c)) appendChildren(el, c);
    else if (c instanceof Node) el.appendChild(c);
    else el.appendChild(document.createTextNode(String(c)));
  }
}

export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
export function mount(el, ...children) { clear(el); appendChildren(el, children); return el; }

export function btn(label, onClick, opts = {}) {
  const b = h('button', {
    type: opts.type || 'button',
    class: ['btn', opts.variant ? 'btn-' + opts.variant : '', opts.size ? 'btn-' + opts.size : '', opts.class || ''],
    title: opts.title, 'aria-label': opts.aria || opts.title || (typeof label === 'string' ? label : undefined),
    disabled: opts.disabled,
    onclick: onClick ? (e) => onClick(e) : undefined,
  }, opts.icon ? icon(opts.icon, opts.iconSize || 15) : null, label ? h('span', null, label) : null);
  if (!label) b.classList.add('btn-icon');
  return b;
}

export function iconBtn(name, title, onClick, opts = {}) {
  return btn(null, onClick, { ...opts, icon: name, title, variant: opts.variant || 'ghost' });
}

export function badge(text, kind = '') { return h('span', { class: 'badge ' + (kind ? 'badge-' + kind : '') }, text); }
export function dot(status) { return h('span', { class: 'sdot s-' + (status || 'none'), title: status || '' }); }
export function spinner(size = 14) { return h('span', { class: 'spinner', style: { width: size + 'px', height: size + 'px' } }); }
export function kbd(...keys) { return h('span', { class: 'kbds' }, keys.map((k) => h('kbd', null, k))); }

export function empty(iconName, title, text, ...actions) {
  return h('div', { class: 'empty' }, icon(iconName, 30), h('div', { class: 'empty-title' }, title), text ? h('div', { class: 'empty-text' }, text) : null, actions.length ? h('div', { class: 'empty-actions' }, actions) : null);
}

export function skeleton(rows = 4) {
  return h('div', { class: 'skel-wrap' }, Array.from({ length: rows }, (_, i) => h('div', { class: 'skel', style: { width: (60 + ((i * 37) % 40)) + '%' } })));
}

// ---------- accessible names (spec 051 SYS-1) ----------
// A name ui.js gives a control by itself (a placeholder, a toggle's own text, a checkbox's text) is a fallback: field()
// removes it again when it links a visible <label>, so a real label always wins over a guessed one. Kept in a
// WeakMap (element -> the attribute that was set), not in a data-* attribute.
const autoNamed = new WeakMap();
let uidSeq = 0;
// uid('f') -> a unique element id ("f-1k3x9"), for aria-labelledby / aria-describedby / aria-controls links
export function uid(prefix = 'gw') { return prefix + '-' + (++uidSeq).toString(36) + Math.random().toString(36).slice(2, 6); }
function textOf(v) {
  if (v === null || v === undefined || v === false || v === true) return '';
  if (typeof v === 'string' || typeof v === 'number') return String(v).replace(/\s+/g, ' ').trim();
  if (Array.isArray(v)) return v.map(textOf).filter(Boolean).join(' ');
  if (v instanceof Node) return (v.textContent || '').replace(/\s+/g, ' ').trim();
  return '';
}
// 'a b' | element | [element, 'b'] -> 'a b' (an element without an id gets one)
function idRefs(v) {
  if (!v) return undefined;
  const ids = (Array.isArray(v) ? v.flat(Infinity) : [v])
    .map((x) => (x instanceof Element ? (x.id || (x.id = uid('ref'))) : String(x || '').trim())).filter(Boolean);
  return ids.length ? ids.join(' ') : undefined;
}
function addIdRef(el, attr, id) {
  const ids = (el.getAttribute(attr) || '').split(/\s+/).filter(Boolean);
  if (!ids.includes(id)) ids.push(id);
  el.setAttribute(attr, ids.join(' '));
}
function autoName(el, attr, value) { if (value) { el.setAttribute(attr, value); autoNamed.set(el, attr); } }
// the placeholder as the name of an input that has no other: "Search chats…" -> "Search chats". Not when the caller
// names it (aria-label, aria-labelledby, a title) or gives it an id (a <label for> may point at it).
function placeholderName(props) {
  if (!props || props['aria-label'] || props['aria-labelledby'] || props.id || props.title || props.type === 'hidden') return '';
  return typeof props.placeholder === 'string' ? props.placeholder.replace(/\s*(?:\.{3}|\u2026)\s*$/, '').trim() : '';
}
const LABELABLE = 'input:not([type="hidden"]), select, textarea';

// field(label, control, hint, opts): a visible label, the control and a hint. The label names the actual form control
// even when `control` wraps it (a toggle(), a checkbox(), an input with a button next to it): <label for> points at
// the ONE input/select/textarea inside. A control with two or more of them inside becomes a group (role=group)
// named by the label. The hint gets an id and is linked with aria-describedby. opts: { inline, class }.
export function field(label, input, hint, opts = {}) {
  let target = null, many = false;
  if (input instanceof Element) {
    if (input.matches(LABELABLE)) target = input;
    else {
      const inner = input.querySelectorAll(LABELABLE);
      if (inner.length === 1) target = inner[0];
      else many = inner.length > 1;
    }
  }
  const labelId = label ? uid('fl') : undefined;
  const hintId = hint ? uid('fh') : undefined;
  let forId;
  if (target) {
    forId = target.id || (target.id = uid('f'));
    if (label && autoNamed.has(target)) { target.removeAttribute(autoNamed.get(target)); autoNamed.delete(target); }
    if (hintId) addIdRef(target, 'aria-describedby', hintId);
  } else if (many) {
    if (!input.hasAttribute('role')) input.setAttribute('role', 'group');
    if (labelId && !input.hasAttribute('aria-label') && !input.hasAttribute('aria-labelledby')) input.setAttribute('aria-labelledby', labelId);
    if (hintId) addIdRef(input, 'aria-describedby', hintId);
  } else if (input instanceof Element) {
    forId = input.id || (input.id = uid('f'));   // no form control inside (a button, a custom widget): as before
  }
  return h('div', { class: ['field', opts.inline ? 'field-inline' : '', opts.class || ''] },
    label ? h('label', { for: forId, id: labelId, class: 'field-label' }, label) : null,
    input,
    hint ? h('div', { class: 'field-hint', id: hintId }, hint) : null);
}

export function input(props = {}) { const el = h('input', { class: 'inp', type: 'text', autocomplete: 'off', spellcheck: 'false', ...props }); autoName(el, 'aria-label', placeholderName(props)); return el; }
export function textarea(props = {}) { const el = h('textarea', { class: 'inp', spellcheck: 'false', ...props }); autoName(el, 'aria-label', placeholderName(props)); return el; }
// a select is named by its field() label or by props['aria-label']; its options are not a name
export function select(options, value, props = {}) {
  const s = h('select', { class: 'inp', ...props });
  for (const o of options) {
    const opt = typeof o === 'object' ? o : { value: o, label: o };
    s.appendChild(h('option', { value: opt.value, title: opt.title }, opt.label ?? opt.value));
  }
  if (value !== undefined && value !== null) s.value = value;
  return s;
}
// toggle(checked, onChange, props) - props: { label, text, title, disabled, labelledBy, describedBy }. The switch's
// checkbox is named by props.labelledBy (ids or elements: aria-labelledby, e.g. a settings row title), else by
// props.label (aria-label), else by its visible props.text, else by props.title. props.describedBy -> aria-describedby.
export function toggle(checked, onChange, props = {}) {
  const labelledBy = idRefs(props.labelledBy);
  const inp = h('input', { type: 'checkbox', class: 'tgl-in', checked: !!checked, disabled: props.disabled, 'aria-label': props.label, 'aria-labelledby': labelledBy, 'aria-describedby': idRefs(props.describedBy), onchange: (e) => onChange && onChange(e.target.checked, e) });
  if (!props.label && !labelledBy) autoName(inp, 'aria-label', textOf(props.text) || textOf(props.title));
  return h('label', { class: ['tgl', props.disabled ? 'is-disabled' : ''], title: props.title }, inp, h('span', { class: 'tgl-track' }, h('span', { class: 'tgl-thumb' })), props.text ? h('span', { class: 'tgl-text' }, props.text) : null);
}
// checkbox(checked, label, onChange, props) - props: { disabled, describedBy }. The box is named by its label text.
export function checkbox(checked, label, onChange, props = {}) {
  const text = h('span', null, label);
  const inp = h('input', { type: 'checkbox', checked: !!checked, disabled: props.disabled, 'aria-describedby': idRefs(props.describedBy), onchange: (e) => onChange && onChange(e.target.checked) });
  if (textOf(label)) { text.id = uid('chk'); autoName(inp, 'aria-labelledby', text.id); }
  return h('label', { class: 'chk' }, inp, text);
}

export function tabs(items, active, onChange, opts = {}) {
  const bar = h('div', { class: ['tabs', opts.class || ''], role: 'tablist' });
  for (const it of items) {
    if (it.hidden) continue;
    bar.appendChild(h('button', {
      type: 'button', role: 'tab', class: ['tab', it.id === active ? 'active' : ''], 'aria-selected': it.id === active ? 'true' : 'false',
      onclick: () => onChange(it.id),
    }, it.icon ? icon(it.icon, 14) : null, h('span', null, it.label), it.count !== undefined ? h('span', { class: 'tab-count' }, String(it.count)) : null));
  }
  return bar;
}

// ---------- modal ----------
const modalStack = [];
// modal({ title, body, footer, size, onClose, closable, className, ariaLabel }): ariaLabel names the dialog (default:
// the title's text; 'Dialog' only when there is neither).
export function modal({ title, body, footer, size = 'md', onClose, closable = true, className = '', ariaLabel } = {}) {
  const prevFocus = document.activeElement;
  let closed = false;
  const close = (result) => {
    if (closed) return; closed = true;
    overlay.classList.add('closing');
    const idx = modalStack.indexOf(api); if (idx >= 0) modalStack.splice(idx, 1);
    setTimeout(() => overlay.remove(), 120);
    if (prevFocus && prevFocus.focus) try { prevFocus.focus(); } catch { /* */ }
    onClose && onClose(result);
  };
  const dialog = h('div', { class: ['modal', 'modal-' + size, className], role: 'dialog', 'aria-modal': 'true', 'aria-label': textOf(ariaLabel) || textOf(title) || 'Dialog' },
    title !== undefined ? h('div', { class: 'modal-head' }, h('div', { class: 'modal-title' }, title), closable ? iconBtn('x', 'Close', () => close(undefined)) : null) : null,
    h('div', { class: 'modal-body' }, body),
    footer ? h('div', { class: 'modal-foot' }, footer) : null);
  const overlay = h('div', { class: 'overlay', onmousedown: (e) => { if (e.target === overlay && closable) close(undefined); } }, dialog);
  document.body.appendChild(overlay);
  const api = { close, el: dialog, overlay, closable };
  modalStack.push(api);
  requestAnimationFrame(() => {
    const f = dialog.querySelector('[autofocus], .modal-body input:not([type=checkbox]):not([disabled]), .modal-body textarea, .modal-body select, .modal-foot .btn-primary');
    if (f) f.focus(); else dialog.focus();
  });
  dialog.tabIndex = -1;
  dialog.addEventListener('keydown', (e) => {
    if (e.key === 'Tab') trapFocus(e, dialog);
  });
  return api;
}
function trapFocus(e, root) {
  const f = [...root.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')].filter((x) => !x.disabled && x.offsetParent !== null);
  if (!f.length) return;
  const first = f[0], last = f[f.length - 1];
  if (e.shiftKey && document.activeElement === first) { last.focus(); e.preventDefault(); }
  else if (!e.shiftKey && document.activeElement === last) { first.focus(); e.preventDefault(); }
}
// Security round 3 (CWE-226): a sign-in that ended (app.js 'unauthorized') closes every dialog at once - also one that
// cannot be closed by the person (closable false) - so nothing of the last person stays over the sign-in screen.
export function closeAllModals() {
  while (modalStack.length) {
    const m = modalStack[modalStack.length - 1];
    try { m.close(undefined); } catch { /* */ }
    if (modalStack[modalStack.length - 1] === m) modalStack.pop();
    try { m.overlay.remove(); } catch { /* */ }
  }
}
// The sign-in of this page: `ended` once it has ended and the page is on its way to a fresh load - the page's
// beforeunload guards (unsent messages, uploads) then stand down, so nothing holds that reload (security round 3).
export const signIn = { ended: false };
export function topModal() { return modalStack[modalStack.length - 1]; }
export function closeTopModal() { const m = topModal(); if (m && m.closable) { m.close(undefined); return true; } return false; }

export function confirmDialog({ title = 'Are you sure?', message = '', confirmText = 'Confirm', danger = false, extra = null } = {}) {
  return new Promise((resolve) => {
    let m;
    const ok = btn(confirmText, () => { m.close(true); }, { variant: danger ? 'danger' : 'primary' });
    m = modal({
      title, size: 'sm',
      body: h('div', { class: 'confirm-body' }, typeof message === 'string' ? h('p', null, message) : message, extra),
      footer: [btn('Cancel', () => m.close(false)), ok],
      onClose: (r) => resolve(!!r),
    });
    setTimeout(() => ok.focus(), 30);
  });
}

export function promptDialog({ title, label, value = '', placeholder = '', confirmText = 'Save', multiline = false, hint = '', validate, type = 'text', autocomplete = 'off', extra = null, onExtra = null } = {}) {
  return new Promise((resolve) => {
    // type: 'password' for secrets (masked, D-5); autocomplete e.g. 'current-password'
    // `extra` (spec 046 C3): a node between the hint and the field for a choice that changes what the confirmation
    // does - an update's "force" switch, with the chats it would interrupt written next to it. `onExtra(open)` is
    // called when the dialog closes, so a caller can refuse afterwards without the extra cost of a second dialog.
    const inp = multiline ? textarea({ value, placeholder, rows: 8 }) : input({ value, placeholder, type, autocomplete });
    if (!label && textOf(title)) { inp.setAttribute('aria-label', textOf(title)); autoNamed.delete(inp); }   // no field label: the dialog title names it
    const err = h('div', { class: 'field-error' });
    let m, answer = null;
    const submit = () => {
      const v = inp.value;
      const e = validate ? validate(v) : null;
      if (e) { err.textContent = e; return; }
      answer = v;
      m.close({ value: v });
    };
    inp.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (!multiline || e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); } });
    m = modal({
      title, size: 'sm',
      body: h('div', null, field(label, inp, hint), extra || null, err),
      footer: [btn('Cancel', () => m.close()), btn(confirmText, submit, { variant: 'primary' })],
      onClose: (r) => { if (onExtra) { try { onExtra(!!answer); } catch { /* the caller's own problem */ } } resolve(r ? r.value : null); },
    });
  });
}

// ---------- toast ----------
let toastRoot;
// toast(message, { kind, timeout, actions, title, sticky }): TS-1 - an error toast (kind 'error', toastError) stays
// until it is closed (sticky defaults to true for errors: `timeout` is ignored) and is announced as an alert; info,
// success and warn toasts close after `timeout` ms. The container is a polite status region.
// UX feel pass: the same text again while its toast is still up (a worker that keeps failing, an action run twice) is
// counted on that toast ("x3", not announced again) and restarts its time - instead of a stack of copies over the
// page. Toasts with actions, or with a node as their text, are always shown on their own.
const toastSame = new WeakMap();   // a toast on screen -> { key, again() }
export function toast(message, { kind = 'info', timeout = 4200, actions = [], title, sticky = kind === 'error' } = {}) {
  if (!toastRoot) { toastRoot = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' }); document.body.appendChild(toastRoot); }
  const key = !actions.length && typeof message === 'string' && (title === undefined || title === null || typeof title === 'string') ? kind + '\n' + (title || '') + '\n' + message : '';
  if (key) for (const el of toastRoot.children) { const s = toastSame.get(el); if (s && s.key === key && !el.classList.contains('closing')) return s.again(); }
  const ic = { info: 'info', success: 'check', error: 'alert', warn: 'alert' }[kind] || 'info';
  let timer, count = 1;
  if (sticky) timeout = 0;
  const close = () => { clearTimeout(timer); t.classList.add('closing'); setTimeout(() => t.remove(), 160); };
  const counter = h('span', { class: 'toast-count', hidden: true, 'aria-hidden': 'true' });
  const t = h('div', { class: 'toast toast-' + kind, role: kind === 'error' ? 'alert' : null },
    icon(ic, 16),
    h('div', { class: 'toast-main' }, title ? h('div', { class: 'toast-title' }, title, counter) : null, h('div', { class: 'toast-msg' }, message, title ? null : counter),
      actions.length ? h('div', { class: 'toast-actions' }, actions.map((a) => btn(a.label, () => { a.onClick(); close(); }, { size: 'sm', variant: a.variant || '' }))) : null),
    iconBtn('x', 'Dismiss', close, { size: 'sm' }));
  const api = { close };
  if (key) toastSame.set(t, { key, again: () => {
    count++; counter.textContent = '\u00d7' + count; counter.hidden = false;
    t.classList.remove('bump'); void t.offsetWidth; t.classList.add('bump');
    if (timeout) { clearTimeout(timer); timer = setTimeout(close, timeout); }
    return api;
  } });
  toastRoot.appendChild(t);
  while (toastRoot.children.length > 5) toastRoot.firstChild.remove();
  if (timeout) { timer = setTimeout(close, timeout); t.addEventListener('mouseenter', () => clearTimeout(timer)); t.addEventListener('mouseleave', () => { timer = setTimeout(close, 2000); }); }
  return api;
}
export function toastError(e, prefix = '') {
  const msg = errMsg(e);
  toast(prefix ? prefix + ': ' + msg : msg, { kind: 'error' });   // TS-1: stays until closed
}
// Security round 1 (CWE-226): every toast - sticky error toasts too - is removed when a sign-in ends without a page
// reload (app.js teardown), so the next person on this browser never reads the last person's file names or errors.
export function clearToasts() {
  if (toastRoot) toastRoot.replaceChildren();
}
export function errMsg(e) {
  if (!e) return 'Unknown error';
  if (typeof e === 'string') return e;
  let m = e.message || e.error || String(e);
  if (e.data && typeof e.data === 'string' && !m.includes(e.data)) m += ' (' + e.data + ')';
  else if (e.data && e.data.problems) m += ': ' + e.data.problems.join(', ');
  return m;
}
// FIX chat-open-replay-overflow: why a chat could not be opened, in words (views/chat.js error card). Always ends with
// the code and any object data, so a report says exactly what Goose or the gateway answered.
export function openErrMsg(e, { cwd = '' } = {}) {
  if (!e || typeof e === 'string') return errMsg(e);
  const raw = errMsg(e);
  const code = e.code;
  let text = raw;
  if (code === -32002) text = 'This chat no longer exists';
  else if (code === -32602 && /director/i.test(raw)) text = "This chat's folder no longer exists: " + (cwd || '(unknown folder)');
  else if (code === -32003) text = raw.replace(/^forbidden:\s*/i, '');
  else if (e.disconnected || code === 'disconnected') text = 'The connection dropped while opening (attempt ' + (e.attempt || 1) + '/' + (e.attempts || 4) + ')';
  const bits = [];
  if (code !== undefined && code !== null && code !== '') bits.push('code ' + code);
  if (e.data && typeof e.data === 'object') { try { bits.push(JSON.stringify(e.data)); } catch { /* cyclic */ } }
  return bits.length ? text + ' [' + bits.join(', ') + ']' : text;
}

// ---------- popover menu ----------
let openMenu = null;
export function closeMenu() { if (openMenu) { openMenu.remove(); openMenu = null; } }
// The app's own open menu, tracked by reference: never ask the DOM for '.menu' (untrusted content could match it, D-7).
export function isMenuOpen() { return !!(openMenu && openMenu.isConnected); }
export function menu(anchor, items, { align = 'left' } = {}) {
  closeMenu();
  const m = h('div', { class: 'menu', role: 'menu' });
  for (const it of items) {
    if (!it || it.hidden) continue;
    if (it === '-' || it.sep) { m.appendChild(h('div', { class: 'menu-sep' })); continue; }
    if (it.header) { m.appendChild(h('div', { class: 'menu-head' }, it.header)); continue; }
    m.appendChild(h('button', {
      type: 'button', role: 'menuitem', class: ['menu-item', it.danger ? 'danger' : '', it.active ? 'active' : ''], disabled: it.disabled, title: it.title,
      onclick: (e) => { e.stopPropagation(); closeMenu(); it.onClick && it.onClick(); },
    }, it.icon ? icon(it.icon, 14) : h('span', { class: 'menu-noicon' }), h('span', { class: 'menu-label' }, it.label), it.hint ? h('span', { class: 'menu-hint' }, it.hint) : null, it.active ? icon('check', 13) : null));
  }
  document.body.appendChild(m);
  const r = anchor.getBoundingClientRect();
  const mw = m.offsetWidth, mh = m.offsetHeight;
  let left = align === 'right' ? r.right - mw : r.left;
  left = Math.max(6, Math.min(left, window.innerWidth - mw - 6));
  let top = r.bottom + 4;
  if (top + mh > window.innerHeight - 6) top = Math.max(6, r.top - mh - 4);
  m.style.left = left + 'px'; m.style.top = top + 'px';
  m.style.transformOrigin = (top < r.top ? 'bottom ' : 'top ') + (align === 'right' ? 'right' : 'left');   // it grows out of its button
  openMenu = m;
  const first = m.querySelector('.menu-item:not([disabled])'); if (first) first.focus();
  m.addEventListener('keydown', (e) => {
    const items = [...m.querySelectorAll('.menu-item:not([disabled])')];
    const i = items.indexOf(document.activeElement);
    if (e.key === 'ArrowDown') { items[(i + 1) % items.length].focus(); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { items[(i - 1 + items.length) % items.length].focus(); e.preventDefault(); }
    else if (e.key === 'Escape') { closeMenu(); anchor.focus && anchor.focus(); e.stopPropagation(); }
  });
  return m;
}
document.addEventListener('mousedown', (e) => { if (openMenu && !openMenu.contains(e.target)) closeMenu(); });
window.addEventListener('resize', closeMenu);
window.addEventListener('blur', closeMenu);

// ---------- scroll shadows (UX feel pass) ----------
// A page's scroller that is not at its top is marked .is-scrolled; app.css then gives the header above it a soft
// shadow. One passive listener for the page (scroll events do not bubble, so it listens in the capture phase).
const SCROLLERS = '.page-body, .settings-body, .chat-scroll, .modal-body, .side-list';
document.addEventListener('scroll', (e) => {
  const el = e.target;
  if (el instanceof Element && el.matches(SCROLLERS)) el.classList.toggle('is-scrolled', el.scrollTop > 2);
}, { capture: true, passive: true });

// ---------- formatting ----------
export function toDate(v) {
  if (v === null || v === undefined || v === '') return null;
  if (v instanceof Date) return v;
  if (typeof v === 'number') return new Date(v < 1e12 ? v * 1000 : v);
  const d = new Date(v);
  return isNaN(d) ? null : d;
}
export function relTime(v) {
  const d = toDate(v); if (!d) return '';
  const s = Math.round((Date.now() - d.getTime()) / 1000);
  const a = Math.abs(s);
  const fut = s < 0;
  let out;
  if (a < 45) out = 'just now';
  else if (a < 3600) out = Math.round(a / 60) + 'm';
  else if (a < 86400) out = Math.round(a / 3600) + 'h';
  else if (a < 86400 * 7) out = Math.round(a / 86400) + 'd';
  else return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: d.getFullYear() !== new Date().getFullYear() ? 'numeric' : undefined });
  if (out === 'just now') return out;
  return fut ? 'in ' + out : out + ' ago';
}
export function fmtDateTime(v) { const d = toDate(v); return d ? d.toLocaleString() : ''; }
export function elapsed(v) {
  const d = toDate(v); if (!d) return '';
  let s = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
  const hh = Math.floor(s / 3600); s -= hh * 3600; const mm = Math.floor(s / 60); s -= mm * 60;
  return hh ? `${hh}h ${mm}m` : mm ? `${mm}m ${s}s` : `${s}s`;
}
export function fmtNum(n) {
  if (n === null || n === undefined || isNaN(n)) return '–';
  if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + 'k';
  return String(n);
}
export function fmtCost(c, currency = 'USD') {
  if (c === null || c === undefined || isNaN(c)) return '';
  const sym = currency === 'USD' ? '$' : currency + ' ';
  if (c === 0) return sym + '0.00';
  if (c < 0.01) return sym + c.toFixed(4);
  return sym + c.toFixed(2);
}
export function fmtBytes(b) {
  if (b === null || b === undefined) return '';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; let n = b;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + ' ' + u[i];
}
export function shortPath(p, max = 42) {
  if (!p) return '';
  if (p.length <= max) return p;
  const parts = p.split(/[\\/]+/);
  let out = parts[parts.length - 1];
  for (let i = parts.length - 2; i >= 0; i--) {
    const cand = parts[i] + '/' + out;
    if (cand.length + 2 > max) break;
    out = cand;
  }
  return '…/' + out;
}
export function baseName(p) { const n = String(p || '').replace(/[\\/]+$/, ''); const parts = n.split(/[\\/]+/); return parts[parts.length - 1] || n; }

export function debounce(fn, ms = 250) {
  let t; const d = (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
  d.cancel = () => clearTimeout(t); d.flush = (...a) => { clearTimeout(t); fn(...a); };
  return d;
}
export function throttleRaf(fn) {
  let queued = false;
  return () => { if (queued) return; queued = true; requestAnimationFrame(() => { queued = false; fn(); }); };
}

export async function copyText(text, label = 'Copied') {
  try {
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(text);
    else {
      const ta = h('textarea', { style: { position: 'fixed', opacity: '0' } }); ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
    }
    toast(label, { kind: 'success', timeout: 1500 });
  } catch (e) { toastError(e, 'Copy failed'); }
}
export function copyBtn(getText, title = 'Copy') {
  return iconBtn('copy', title, async (e) => {
    e.stopPropagation();
    await copyText(typeof getText === 'function' ? getText() : getText);
  }, { size: 'sm' });
}
export function downloadBlob(data, filename, mime = 'text/plain') {
  const blob = data instanceof Blob ? data : new Blob([data], { type: mime + ';charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: filename, style: { display: 'none' } });
  document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 1000);
}
export function pickFile({ accept = '', multiple = false } = {}) {
  return new Promise((resolve) => {
    const inp = h('input', { type: 'file', accept, multiple, style: { display: 'none' } });
    inp.addEventListener('change', () => { resolve([...inp.files]); inp.remove(); });
    document.body.appendChild(inp); inp.click();
  });
}
export function readFileText(file) { return file.text(); }
export function readFileBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => { const s = String(r.result); resolve(s.slice(s.indexOf(',') + 1)); };
    r.onerror = reject; r.readAsDataURL(file);
  });
}
export function prettyJson(v) { try { return JSON.stringify(v, null, 2); } catch { return String(v); } }
export function autosize(ta, max = 320) {
  const fit = () => { ta.style.height = 'auto'; ta.style.height = Math.min(max, ta.scrollHeight + 2) + 'px'; };
  ta.addEventListener('input', fit); requestAnimationFrame(fit); return fit;
}
export function slug(s) { return String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60); }
export function card(...children) { return h('div', { class: 'card' }, ...children); }
// section(title, actions, ...children): SYS-4 - the title is an <h2 class="section-title"> under the page's h1 (it was
// an h3); the wrapper keeps .sect / .sect-head / .sect-actions.
export function section(title, actions, ...children) {
  const titled = title !== null && title !== undefined && title !== false && title !== '';
  return h('section', { class: 'sect' }, h('div', { class: 'sect-head' }, titled ? h('h2', { class: 'section-title' }, title) : null, actions ? h('div', { class: 'sect-actions' }, actions) : null), ...children);
}
// pageHeader(title, subtitle, actions, opts): the page's h1. opts.sub names the sub-page in it: "Admin · Users" (SYS-4).
export function pageHeader(title, subtitle, actions, opts = {}) {
  const sub = opts && opts.sub;
  const head = !sub ? title
    : typeof title === 'string' && typeof sub === 'string' ? title + ' \u00b7 ' + sub
      : [title, ' ', h('span', { class: 'page-title-sub' }, '\u00b7 ', sub)];
  return h('header', { class: 'page-head' }, h('div', { class: 'page-titles' }, h('h1', null, head), subtitle ? h('div', { class: 'page-sub' }, subtitle) : null), actions ? h('div', { class: 'page-actions' }, actions) : null);
}
// banner(kind, text, ...extra): TM-4 - an extra that is a button or a link (<button>, <a>, .btn, role=button) goes
// into .banner-actions after .banner-text; other extras (text, code, a badge) stay in .banner-text after `text`.
// A link that belongs inside the sentence goes into `text` (a node or an array), not into the extras.
const isBannerAction = (n) => n instanceof Element && (n.tagName === 'BUTTON' || n.tagName === 'A' || n.classList.contains('btn') || n.getAttribute('role') === 'button');
export function banner(kind, text, ...extra) {
  const more = extra.flat(Infinity).filter((n) => n !== null && n !== undefined && n !== false && n !== true);
  const acts = more.filter(isBannerAction);
  return h('div', { class: 'banner banner-' + kind }, icon(kind === 'error' ? 'alert' : kind === 'warn' ? 'alert' : 'info', 16),
    h('div', { class: 'banner-text' }, text, ...more.filter((n) => !isBannerAction(n))),
    acts.length ? h('div', { class: 'banner-actions' }, acts) : null);
}
// plural(n, word, many): "1 profile", "2 profiles", plural(2, 'match') -> "2 matches", plural(3, 'policy') ->
// "3 policies"; `many` is the plural of an irregular word: plural(2, 'person', 'people'). Never "profile(s)" (SYS-9).
export function plural(n, word, many) {
  const w = String(word);
  if (Number(n) === 1) return n + ' ' + w;
  return n + ' ' + (many || (/[^aeiou]y$/i.test(w) ? w.slice(0, -1) + 'ies' : /(?:s|x|z|ch|sh)$/i.test(w) ? w + 'es' : w + 's'));
}
// GL-2: true on a Mac (and iPad/iPhone): show the command glyph there, "Ctrl" everywhere else
export function isMac() {
  try {
    const p = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent || '';
    return /mac|iphone|ipad|ipod/i.test(p);
  } catch { return false; }
}
// srOnly(...children): text for screen readers only (visually hidden, still read), e.g. a result count
const VISUALLY_HIDDEN = { position: 'absolute', width: '1px', height: '1px', padding: '0', margin: '-1px', overflow: 'hidden', clip: 'rect(0 0 0 0)', clipPath: 'inset(50%)', whiteSpace: 'nowrap', border: '0' };
export function srOnly(...children) { return h('span', { class: 'sr-only', style: VISUALLY_HIDDEN }, ...children); }

export function table(columns, rows, { empty: emptyText = 'Nothing here yet', rowClass } = {}) {
  const t = h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, columns.map((c) => h('th', { style: c.width ? { width: c.width } : null, class: c.class }, c.label)))),
    h('tbody', null, rows.length ? rows.map((r) => h('tr', { class: rowClass ? rowClass(r) : null }, columns.map((c) => h('td', { class: c.class }, c.render ? c.render(r) : String(r[c.key] ?? '')))))
      : h('tr', null, h('td', { colspan: columns.length, class: 'tbl-empty' }, emptyText))));
  return h('div', { class: 'tbl-wrap' }, t);
}

export function busy(button, promiseFn) {
  return async (...args) => {
    if (button.disabled) return;
    const prev = button.disabled; button.disabled = true; button.classList.add('is-busy');
    try { return await promiseFn(...args); } finally { button.disabled = prev; button.classList.remove('is-busy'); }
  };
}
// action button: runs async fn with busy state + toast on error
export function actionBtn(label, fn, opts = {}) {
  const b = btn(label, null, opts);
  b.addEventListener('click', async (e) => {
    if (b.disabled) return;
    b.disabled = true; b.classList.add('is-busy');
    // fn may return false: nothing was done (a confirmation was cancelled) - then no success is said
    try { const r = await fn(e); if (opts.success && r !== false) toast(opts.success, { kind: 'success', timeout: 2000 }); }
    catch (err) { toastError(err, opts.errorPrefix || ''); }
    finally { b.disabled = !!opts.disabled; b.classList.remove('is-busy'); }
  });
  return b;
}
