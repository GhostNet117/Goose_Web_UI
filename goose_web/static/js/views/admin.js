// Admin console: users, teams (+policy, items), hints library, auth providers, settings, system, ownership, host tasks, audit, logs.
import { h, btn, iconBtn, pageHeader, toast, toastError, confirmDialog, promptDialog, modal, empty, skeleton, banner, errMsg, input, textarea, field, tabs, toggle, select, checkbox, table, section, debounce, prettyJson, relTime, fmtDateTime, copyBtn, spinner, actionBtn, menu, badge, plural, uid, srOnly } from '../ui.js';
import { icon } from '../icons.js';
import { GET, POST, PUT, PATCH, DEL, qs } from '../api.js';
import { rpc, G } from '../rpc.js';
import { store } from '../store.js';
import { setBaseTitle } from '../herd.js';
import { router } from '../router.js';
import { mdElement } from '../markdown.js';
import { groupPicker, ownGroups } from '../providergroups.js';
import { filesAndChatsSection } from './filesettings.js';
import { updatesSection } from './updates.js';   // spec 046 C: both products, one place

const TABS = [
  { id: 'users', label: 'Users', icon: 'users' },
  { id: 'teams', label: 'Teams & policy', icon: 'shield' },
  { id: 'hints', label: 'Hints library', icon: 'hint' },
  { id: 'guard', label: 'Security', icon: 'shield' },          // spec 051: Prompt Guard, adversary review, the Goose Web guard
  { id: 'adversary', label: 'Adversary rules', icon: 'scroll' },  // spec 051: the one adversary.md for everyone
  { id: 'auth', label: 'Auth providers', icon: 'key' },
  { id: 'settings', label: 'Settings', icon: 'sliders' },
  { id: 'system', label: 'System', icon: 'cpu' },
  { id: 'ownership', label: 'Ownership check', icon: 'lock' },
  { id: 'hosttasks', label: 'Host tasks', icon: 'schedule' },
  { id: 'ipblocks', label: 'Blocked addresses', icon: 'shield' },
  { id: 'audit', label: 'Audit log', icon: 'scroll' },
  { id: 'logs', label: 'Logs', icon: 'terminal' },
];

const arr = (r, k) => Array.isArray(r) ? r : (r && Array.isArray(r[k]) ? r[k] : []);

// SYS-10: an error state - what could not be loaded or shown, the reason, and the next step (Try again where it helps).
// opts.compact: less padding, for a state inside a section or a card.
function failed(title, e, retry, opts = {}) {
  const m = errMsg(e);
  const el = empty('alert', title, (/[.!?)]$/.test(m) ? m : m + '.') + (retry ? ' Try again; if it keeps failing, Admin > Logs has the details.' : ' Reload the page; if it keeps failing, Admin > Logs has the details.'),
    ...(retry ? [btn('Try again', () => retry(), { icon: 'refresh', size: 'sm' })] : []));
  if (opts.compact) el.classList.add('adm-empty-sm');
  return el;
}
// SYS-10: the empty-state pattern inside a section or a card (less padding)
function emptySm(iconName, title, text, ...actions) {
  const el = empty(iconName, title, text, ...actions);
  el.classList.add('adm-empty-sm');
  return el;
}
// SYS-1 / TM-2: a settings row - the title and the sentence under it on the left, the switch on the right. The switch is
// named by the title (aria-labelledby) and described by the sentence (aria-describedby). opts: { disabled, tip (a
// tooltip on the title, e.g. the policy key), strong, class, attrs (more attributes of the row) }.
function switchRow(title, sub, checked, onChange, opts = {}) {
  const tid = uid('swt'); const sid = sub ? uid('sws') : null;
  return h('div', { class: ['set-row', opts.class || '', opts.disabled ? 'adm-dim' : ''], ...(opts.attrs || {}) },
    h('div', { class: 'grow' }, h('div', { id: tid, class: opts.strong ? 'strong' : null, title: opts.tip }, title), sub ? h('div', { id: sid, class: 'muted small' }, sub) : null),
    toggle(checked, onChange, { labelledBy: tid, describedBy: sid, disabled: opts.disabled }));
}
// TM-3: a child row is unavailable (visibly, and to the keyboard) while its parent switch is off; its value is kept
function dimRow(row, off) {
  row.classList.toggle('adm-dim', off);
  for (const x of row.querySelectorAll('input, select, textarea, button')) x.disabled = off;
  for (const x of row.querySelectorAll('.tgl')) x.classList.toggle('is-disabled', off);
}
// SYS-4 / TM-2: a section one or two levels below the page's h2 sections (section() renders the h2): h3, or h4 under an
// h3. Its heading takes the focus when an in-page index jumps to it (tabindex -1).
function subSect(level, title, actions, ...children) {
  const id = uid('sub');
  return h('section', { class: 'sect adm-sect', 'aria-labelledby': id },
    h('div', { class: 'sect-head' }, h(level, { id, class: 'section-title adm-' + level, tabindex: '-1' }, title), actions ? h('div', { class: 'sect-actions' }, actions) : null),
    ...children);
}
// TM-1: scroll to a section and put the focus on its heading - smoothly, unless the person asked for less motion
function scrollToEl(el) {
  if (!el) return;
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (el.scrollIntoView) el.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
  const hd = el.querySelector('.section-title');
  if (hd) hd.focus({ preventScroll: true });
}

export function renderAdmin(ctx, tab) {
  const me = store.get('me');
  if (!me || !me.isAdmin) {
    return { el: h('div', { class: 'view view-page' }, h('div', { class: 'page-body' }, empty('lock', 'Administrators only', 'The admin console is for administrators. Ask one of them if something here needs to change.', btn('Go to Home', () => router.go('/'), { size: 'sm' })))) };
  }
  const cur = TABS.find((t) => t.id === tab) || TABS[0];
  setBaseTitle(cur.label + ' · Admin · Goose');
  const nav = h('nav', { class: 'settings-nav', 'aria-label': 'Admin sections' },
    ...TABS.map((t) => h('a', { href: '#/admin/' + t.id, class: ['snav-item', t.id === cur.id ? 'active' : ''] }, icon(t.icon, 15), h('span', null, t.label))));
  const body = h('div', { class: 'settings-body' });
  const mob = select(TABS.map((t) => ({ value: t.id, label: t.label })), cur.id, { class: 'inp only-mobile', 'aria-label': 'Admin section', onchange: (e) => router.go('/admin/' + e.target.value) });
  const el = h('div', { class: 'view view-page view-settings view-admin' },
    pageHeader(h('span', { class: 'row' }, iconBtn('menu', 'Toggle sidebar', () => ctx.toggleSidebar(), { class: 'only-mobile' }), 'Admin'), null, [mob], { sub: cur.label }),
    h('div', { class: 'page-body settings-layout' }, nav, body));
  const R = { users: usersTab, teams: teamsTab, hints: hintsLibTab, guard: guardTab, adversary: adversaryTab, auth: authTab, settings: settingsTab, system: systemTab, ownership: ownershipTab, hosttasks: hostTasksTab, ipblocks: ipBlocksTab, audit: auditTab, logs: logsTab };
  let inner = null;
  try { inner = R[cur.id](body) || null; } catch (e) { console.error(e); body.replaceChildren(failed('This page could not be shown', e)); }
  return { el, destroy() { if (inner && inner.destroy) inner.destroy(); } };
}

// shared caches
async function loadTeams() { return arr(await GET('/api/admin/teams'), 'teams'); }
async function loadHints() { return arr(await GET('/api/admin/hints'), 'hints'); }
async function loadUsers() { return arr(await GET('/api/admin/users'), 'users'); }

function multiPick(options, selected, { empty: emptyText = 'None available' } = {}) {
  // options [{value,label,sub}] -> checkbox list; returns {el, get()}
  const sel = new Set(selected || []);
  const el = h('div', { class: 'chk-list adm-chk' }, options.length ? options.map((o) => h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: sel.has(o.value), onchange: (e) => { if (e.target.checked) sel.add(o.value); else sel.delete(o.value); } }), h('span', null, o.label, o.sub ? h('span', { class: 'muted small' }, ' ' + o.sub) : null))) : h('div', { class: 'muted small' }, emptyText));
  return { el, get: () => [...sel] };
}
function showSecretOnce(title, label, value) {
  const m = modal({ title, size: 'md', body: h('div', { class: 'stack' }, banner('warn', 'Shown only once. Give it to its owner over a secure channel; they must change it at the next sign-in.'), h('div', { class: 'row' }, h('code', { class: 'mono token-show' }, value), copyBtn(value, 'Copy ' + label))), footer: [btn('Done', () => m.close(), { variant: 'primary' })] });
}

// ===================================================================== Users
function usersTab(body) {
  let users = [], teams = [], hints = [], q = '';
  const out = h('div', null, skeleton(6));
  const search = input({ type: 'search', placeholder: 'Search users…', class: 'inp inp-sm', 'aria-label': 'Search users' });
  search.addEventListener('input', debounce(() => { q = search.value.toLowerCase(); draw(); }, 120));
  body.replaceChildren(h('div', { class: 'adm-gap' }, h('div', { class: 'row wrap' }, search, h('span', { class: 'grow' }), btn('New user', () => userDialog(null), { icon: 'plus', variant: 'primary', size: 'sm' })), out));   // AU-2: 8px above the table
  const teamName = (id) => (teams.find((t) => t.id === id) || {}).name || id;
  const draw = () => {
    const rows = users.filter((u) => !q || (u.username + ' ' + (u.displayName || '') + ' ' + (u.email || '')).toLowerCase().includes(q));
    if (!rows.length) {      // SYS-10
      out.replaceChildren(users.length
        ? empty('search', 'No user matches "' + search.value.trim() + '"', 'Search by user name, display name or email, or clear the search.', btn('Clear the search', () => { search.value = ''; q = ''; draw(); search.focus(); }, { size: 'sm' }))
        : empty('users', 'No users yet', 'Create the first account with New user.'));
      return;
    }
    out.replaceChildren(table([
      { label: 'User', render: (u) => h('div', { class: 'row' }, h('span', { class: 'avatar' }, (u.displayName || u.username || '?').slice(0, 1).toUpperCase()), h('div', null, h('div', { class: 'strong' }, u.displayName || u.username), h('div', { class: 'muted small' }, u.username + (u.email ? ' · ' + u.email : '')))) },
      { label: 'Role', render: (u) => u.role === 'admin' ? badge('admin', 'accent') : badge('member') },
      { label: 'Team', render: (u) => u.team ? h('span', { class: 'small' }, teamName(u.team)) : u.role === 'admin' ? h('span', { class: 'muted small' }, '—') : badge('no team', 'warn') },
      { label: 'Auth', render: (u) => h('span', { class: 'row' }, badge(u.authSource || 'local'), u.totpEnabled ? badge('2FA', 'ok') : null) },
      { label: 'Profile', render: (u) => badge(u.profileMode || 'isolated') },
      { label: 'Status', render: (u) => u.disabled ? badge('disabled', 'err') : u.locked || u.lockedUntil ? badge('locked', 'warn') : u.mustChangePassword ? badge('must change password', 'warn') : badge('active', 'ok') },
      { label: 'Last sign-in', render: (u) => u.lastLogin ? h('span', { title: fmtDateTime(u.lastLogin) }, relTime(u.lastLogin)) : h('span', { class: 'muted' }, 'never') },
      { label: srOnly('Actions'), class: 'right', render: (u) => iconBtn('more', 'Actions for ' + u.username, (ev) => menu(ev.currentTarget, [   // AU-1
        { label: 'Edit…', icon: 'edit', onClick: () => userDialog(u) },
        { label: 'Reset password', icon: 'key', hidden: (u.authSource || 'local') !== 'local', onClick: async () => {
          if (!(await confirmDialog({ title: 'Reset password for ' + u.username + '?', message: 'A temporary password is generated; they must change it at the next sign-in.', confirmText: 'Reset password' }))) return;
          try { const r = await POST('/api/admin/users/' + encodeURIComponent(u.id) + '/reset-password', {}); showSecretOnce('Temporary password', 'password', r.tempPassword); load(); } catch (e) { toastError(e); }
        } },
        { label: 'Unlock', icon: 'lock', onClick: async () => { try { await POST('/api/admin/users/' + encodeURIComponent(u.id) + '/unlock', {}); toast('Unlocked', { kind: 'success' }); load(); } catch (e) { toastError(e); } } },
        { label: 'Reset two-factor', icon: 'shield', hidden: !u.totpEnabled || u.id === (store.get('me').user || {}).id, onClick: async () => {
          if (!(await confirmDialog({ title: 'Reset two-factor for ' + u.username + '?', message: 'Use this when they lost their authenticator. Two-factor is removed, the account is unlocked, all of their sessions end and their API tokens are revoked. They sign in with their password only and should enrol a new authenticator straight away.', confirmText: 'Reset two-factor', danger: true }))) return;
          try { const r = await POST('/api/admin/users/' + encodeURIComponent(u.id) + '/reset-totp', {}); toast('Two-factor removed for ' + u.username + (r.tokensRevoked ? ' (' + plural(r.tokensRevoked, 'API token') + ' revoked)' : ''), { kind: 'success' }); load(); } catch (e) { toastError(e); }
        } },
        { label: 'View effective hints', icon: 'hint', onClick: () => effectiveHints(u) },
        { label: 'Re-provision profile', icon: 'refresh', onClick: async () => {
          try { const r = await POST('/api/admin/users/' + encodeURIComponent(u.id) + '/provision', {}); modal({ title: 'Provisioned ' + u.username, body: h('div', { class: 'stack' }, (r.changes || []).length ? h('ul', { class: 'plain-list small' }, ...r.changes.map((c) => h('li', null, typeof c === 'string' ? c : prettyJson(c)))) : h('div', { class: 'muted' }, 'No changes needed.'), r.restartPending ? banner('info', 'The worker restarts when they are idle.') : null) }); } catch (e) { toastError(e); }
        } },
        { label: u.disabled ? 'Enable account' : 'Disable account', icon: u.disabled ? 'check' : 'x', onClick: async () => {
          try { await PATCH('/api/admin/users/' + encodeURIComponent(u.id), { disabled: !u.disabled }); toast(u.disabled ? 'Enabled' : 'Disabled', { kind: 'success' }); load(); } catch (e) { toastError(e); }
        } },
        { label: 'Open their Herd / chats', icon: 'external', onClick: () => window.open('/?profile=' + encodeURIComponent(u.username) + '#/herd', '_blank', 'noopener') },
        '-',
        { label: 'Delete…', icon: 'trash', danger: true, hidden: u.id === (store.get('me').user || {}).id, onClick: () => deleteUser(u) },
      ], { align: 'right' })) },
    ], rows, { empty: 'No users', rowClass: (u) => u.disabled ? 'muted-row' : '' }));
  };
  const effectiveHints = async (u) => {
    try {
      const r = await GET('/api/admin/users/' + encodeURIComponent(u.id) + '/hints');
      modal({ title: 'Effective hints: ' + u.username, size: 'lg', body: h('div', { class: 'stack' },
        h('div', { class: 'muted small' }, (r.team ? 'Team: ' + r.team + ' · ' : '') + (r.path || '')),
        r.note ? banner('info', r.note) : null,
        r.personalDropped ? banner('warn', 'They have personal hints, but their team does not allow personal hints, so Goose does not get them.') : null,
        r.effective ? h('pre', { class: 'json tall' }, r.effective) : emptySm('hint', 'No hints', 'Neither their team nor the hints library gives them any. Assign hints to their team in Teams & policy, or to them with Edit.')) });
    } catch (e) { toastError(e); }
  };
  const deleteUser = async (u) => {
    let purge = false;
    const ok = await confirmDialog({ title: 'Delete ' + u.username + '?', message: 'The account is removed and its Goose worker stopped.', confirmText: 'Delete user', danger: true,
      extra: h('div', { class: 'stack-sm' }, checkbox(false, 'Also permanently delete the profile folder (sessions, recipes, config)', (v) => { purge = v; }), h('div', { class: 'muted small' }, 'Otherwise the folder is archived to _deleted\\' + u.username + '-<timestamp>.')) });
    if (!ok) return;
    try { await DEL('/api/admin/users/' + encodeURIComponent(u.id) + (purge ? '?purgeProfile=1' : '')); toast('User deleted', { kind: 'success' }); load(); } catch (e) { toastError(e); }
  };
  const userDialog = (u) => {
    const isNew = !u;
    const username = input({ value: u ? u.username : '', disabled: !isNew, autocomplete: 'off', required: isNew });
    const dn = input({ value: (u && u.displayName) || '' });
    const em = input({ value: (u && u.email) || '', type: 'email' });
    const role = select([{ value: 'user', label: 'Member' }, { value: 'admin', label: 'Administrator' }], (u && u.role) || 'user');
    const src = select([{ value: 'local', label: 'Local password' }, { value: 'ldap', label: 'LDAP / AD' }, { value: 'oidc', label: 'OIDC / SSO' }], (u && u.authSource) || 'local');
    const mode = select([{ value: 'isolated', label: 'Isolated profile (recommended)' }, { value: 'native', label: 'Native profile (the service account’s own %APPDATA% Goose)' }], (u && u.profileMode) || 'isolated');
    const pw = input({ type: 'password', autocomplete: 'new-password' });
    const defTeam = store.get('adminDefaultTeam');
    const tp = select([{ value: '', label: 'No team (can sign in, cannot chat)' }, ...teams.map((t) => ({ value: String(t.id), label: t.name }))], u ? String(u.team || '') : String(defTeam || ''));
    const hp = multiPick(hints.map((x) => ({ value: x.id, label: x.name, sub: x.description || '' })), u ? u.hints : [], { empty: 'The hints library is empty: add documents in Admin > Hints library.' });
    const ov = textarea({ rows: 4, class: 'inp mono', value: u && u.policyOverrides && Object.keys(u.policyOverrides).length ? prettyJson(u.policyOverrides) : '', placeholder: '{ "allow_shell": false }', 'aria-label': 'Policy overrides (JSON)' });
    const err = h('div', { class: 'field-error' });
    const m = modal({ title: isNew ? 'New user' : 'Edit ' + u.username, size: 'lg',
      body: h('div', { class: 'stack' },
        h('div', { class: 'grid2' }, // AU-3: the required field is marked, and what to type is said under it, not in a placeholder
          field(isNew ? h('span', null, 'Username ', h('span', { class: 'muted' }, '(required)')) : 'Username', username, isNew ? '2 to 64 letters, digits, dots, underscores or hyphens, for example jdoe. It cannot be changed later.' : null),
          field('Display name', dn), field('Email', em), field('Role', role), field('Sign-in', src),
          field('Profile mode', mode, 'Isolated: a Goose profile of their own (recommended). Native: the service account’s own Goose profile - for one administrator at most; a member always gets an isolated profile.')),
        isNew ? field('Initial password', pw, 'Local password sign-in only. Leave it empty to generate a temporary password; either way they must change it at the first sign-in. At least 12 characters with upper- and lower-case letters, a number and a symbol.') : null,
        field('Team', tp, 'One team per user. The team decides hints, providers, models, approval modes and folders. Administrators are not restricted.'), field('Extra hints for this user', hp.el, 'Hints documents for this user only. They come before the team hints, which take precedence.'),
        !isNew && u.profileMode !== 'native' ? h('details', { class: 'user-providers', ontoggle: (e) => { const d = e.currentTarget; if (d.open && !d.querySelector('[data-user-providers]')) d.appendChild(userProviders(u)); } }, h('summary', null, 'Providers for this user only')) : null,   // spec 038: loaded when opened
        !isNew ? h('details', null, h('summary', null, 'Policy overrides (advanced)'), field(null, ov, 'JSON object merged over the team policy for this user only. The switches (true or false): ' + POLICY_FLAGS.map((f) => f[0]).join(', ') + ' - for example { "files_manage": false } keeps the Files page but not rename, move and delete.')) : null, err),
      footer: [btn('Cancel', () => m.close()), btn(isNew ? 'Create user' : 'Save', async () => {
        err.textContent = '';
        const b = { displayName: dn.value.trim() || undefined, email: em.value.trim() || undefined, role: role.value, team: tp.value ? Number(tp.value) : null, hints: hp.get(), profileMode: mode.value, authSource: src.value };
        if (!isNew && ov.value.trim()) { try { b.policyOverrides = JSON.parse(ov.value); } catch { err.textContent = 'Policy overrides must be valid JSON'; return; } } else if (!isNew) b.policyOverrides = {};
        try {
          if (isNew) {
            if (!/^[A-Za-z0-9._-]{2,64}$/.test(username.value.trim())) { err.textContent = 'Username: 2–64 letters, digits, . _ -'; return; }
            b.username = username.value.trim();
            if (pw.value && src.value === 'local') b.password = pw.value;
            const r = await POST('/api/admin/users', b, { quiet: true });
            m.close(); toast('User created', { kind: 'success' });
            if (r && r.tempPassword) showSecretOnce('Temporary password for ' + b.username, 'password', r.tempPassword);
          } else {
            await PATCH('/api/admin/users/' + encodeURIComponent(u.id), b, { quiet: true });
            m.close(); toast('Saved', { kind: 'success' });
          }
          load();
        } catch (e) { err.textContent = errMsg(e); }
      }, { variant: 'primary' })] });
  };
  async function load() {
    try { [users, teams, hints] = await Promise.all([loadUsers(), loadTeams().catch(() => []), loadHints().catch(() => [])]); draw(); }
    catch (e) { out.replaceChildren(banner('error', errMsg(e))); }
  }
  load();
}

// ===================================================================== Teams
// Spec 009: least privilege. A switch that is off, or a list that is empty, grants nothing; "Any" (*) grants all.
export const POLICY_FLAGS = [
  ['recipes_edit', 'Edit recipes'], ['skills_edit', 'Edit skills'], ['extensions_edit', 'Edit extensions'], ['providers_edit', 'Edit providers & models'],
  ['schedules', 'Manage schedules'], ['apps', 'Manage apps'], ['prompts_edit', 'Edit system prompts'], ['hints_edit', 'Members may add personal hints'],
  ['tools_permissions', 'Set tool permissions'], ['config_edit', 'Edit raw config'], ['allow_shell', 'Allow shell / stdio extensions'], ['notify_webhook', 'Notification webhooks'],
  ['require_totp', 'Require two-factor sign-in'],
  // spec 041: the Files page and its API (on for existing and new teams; administrators always have both)
  ['files', 'Files: browse, download and upload'], ['files_manage', 'Rename, move and delete files'],
];
const FLAG_LABEL = Object.fromEntries(POLICY_FLAGS);
// TM-2: what each switch does, in a sentence under it (the policy key itself is in the row's tooltip)
const FLAG_HELP = {
  recipes_edit: 'Members can create, change and delete recipes in their own profile.',
  skills_edit: 'Members can create, change and delete skills in their own profile.',
  extensions_edit: 'Members can add and remove extensions and switch them on or off themselves.',
  providers_edit: 'Members can set up providers and credentials of their own and change their default provider and model.',
  schedules: 'Members can create, run and pause scheduled recipes. Their agents get the scheduler tool only while Shell is on too.',
  apps: 'Members can import and delete apps, and their apps can call tools.',
  prompts_edit: 'Members can change Goose\'s system prompts, also for a single chat.',
  hints_edit: 'Their personal hints come before the team hints, and the team hints take precedence.',
  tools_permissions: 'Members can choose per tool whether Goose asks first, always allows it or never allows it.',
  config_edit: 'Members can read and change every Goose setting of their profile (config.yaml).',
  allow_shell: 'Members\' agents can run commands, and extensions that start a program on the server work for them.',
  notify_webhook: 'Members can have Goose Web send their notifications to a webhook address of their own.',
  require_totp: 'A member who has not set up two-factor sign-in yet can do nothing but set it up.',
  files: 'Members get the Files page for their workspace, the team folder and the team locations.',
  files_manage: 'On the Files page, in the folders members can write to. Works only while Files is on.',
};
// TM-3: a switch that only counts while another one is on (files_manage needs files: policy.files_manage_allowed)
const FLAG_PARENT = { files_manage: 'files' };
const EXPERIENCE = [
  { id: 'hints', title: 'Hints', flags: ['hints_edit'] },
  { id: 'models', title: 'Providers & models', flags: ['providers_edit'] },   // spec 033: its providers are rows with a switch, not a table of library items
  { id: 'modes', title: 'Approval modes', flags: [] },
  { id: 'folders', title: 'Folders', flags: ['files', 'files_manage'] },   // spec 041: the Files page in these folders
  { id: 'ext', title: 'Extensions & tools', flags: ['allow_shell', 'extensions_edit', 'tools_permissions', 'apps'], kinds: ['extension'] },
  { id: 'recipes', title: 'Recipes, skills & schedules', flags: ['recipes_edit', 'skills_edit', 'schedules'], kinds: ['recipe', 'skill'] },
  { id: 'other', title: 'Other', flags: ['prompts_edit', 'config_edit', 'notify_webhook', 'require_totp'] },
  { id: 'guard', title: 'Goose Web guard', flags: [] },   // UI-VOICE: the per-team guard of Goose Web chats
];
const GUARD_DEFAULT = { enabled: false, check_input: true, rulesets: [], trusted_extensions: [], on_block: 'notify', auto_approve: false, threshold: null, fail_closed: false, check_results: false };
// Spec 043 (taken from a stricter guard deployment): the two switches a team guard and the administrators' guard share.
const GUARD_FAIL_CLOSED = ['Block when Prompt Guard 2 cannot check', 'Fail closed: while the classifier is down or too slow, a message or tool call it would have scored is refused instead of allowed. Off = allowed, audited as guard.unavailable, admins see a banner.'];
const GUARD_RESULTS = ['Check tool results', 'Score what tools return (web pages, files, documents, command output). A result that looks like a prompt injection stops the turn, and the agent\'s next tool calls are refused until the person writes again. Costs classifier time on every tool result of a guarded chat.'];
const ON_BLOCK = [{ value: 'notify', label: 'Drop it and tell the user' }, { value: 'silent', label: 'Drop it silently' }];
async function loadGuardSets() { return arr(await GET('/api/admin/guard/rulesets'), 'rulesets'); }

// Spec 018: the team's Goose Web guard (policy key `guard`). Returns {el, get()}.
function teamGuardEditor(g0, sets) {
  const g = { ...GUARD_DEFAULT, ...(g0 || {}) };
  const row = (label, sub, key, then) => switchRow(label, sub, !!g[key], (v) => { g[key] = v; if (then) then(v); });
  const rs = multiPick(sets.map((s) => ({ value: s.id, label: s.name, sub: plural(s.ruleCount, 'rule') + (s.description ? ' · ' + s.description : '') })), g.rulesets, { empty: 'No rule sets yet: create them in Admin > Security.' });
  const trusted = textarea({ rows: 2, class: 'inp mono', value: (g.trusted_extensions || []).join('\n'), placeholder: 'none - every extension is guarded' });
  const ob = select(ON_BLOCK, g.on_block, { class: 'inp' });
  // closeout 2026-11-11 F3: the team's own classifier threshold (empty = the global guard.threshold)
  const thr = input({ type: 'number', min: '0.5', max: '0.99', step: '0.01', class: 'inp inp-sm', value: g.threshold != null ? String(g.threshold) : '', placeholder: 'global', 'aria-label': 'Classifier threshold', 'data-guard-threshold': '1' });
  // TM-3: what the guard does is set under its switch, and is unavailable (kept as it is) while the switch is off
  const offNote = h('div', { class: 'muted small', hidden: !!g.enabled }, 'These apply once the Goose Web guard is on.');
  const deps = h('fieldset', { class: 'adm-deps stack-sm', disabled: !g.enabled, 'aria-label': 'Goose Web guard settings' },
    row('Check what members type', 'Block a message the classifier flags as prompt injection - also when it is split over several messages of the same chat.', 'check_input'),
    row(GUARD_RESULTS[0], GUARD_RESULTS[1], 'check_results'),
    row(GUARD_FAIL_CLOSED[0], GUARD_FAIL_CLOSED[1], 'fail_closed'),
    field('Classifier threshold', thr, 'Block when the classifier scores at least this, 0.5 to 0.99 (prompts and tool-call arguments of this team). Empty = the global threshold (config.yaml guard.threshold, 0.5 by default). Raise it only for a team whose normal wording scores high (security-operations prompts can): try real prompts in Admin > Security > Test the rules first.'),
    row('Guarded auto', 'Approve tool calls that pass the guard automatically (members do not see a card for them).', 'auto_approve'),
    field('Rule sets to apply', rs.el, 'Deterministic rules on tool-call arguments (and prompts, if a rule says so). Edit them in Admin > Security.'),
    field('Trusted extensions', trusted, 'One extension name per line. Their tool calls skip the rules and the classifier; every other extension is guarded.'),
    field('When something is blocked', ob));
  const el = h('div', { class: 'stack-sm' },
    // SYS-8: what it covers and what it changes for the members; how it checks on request
    h('div', { class: 'muted small' }, 'Goose Web chats of this team only (Prompt Guard for all of Goose is switched on in Admin > Security). Members of a guarded team use Approve: Auto and Smart approve are switched off, and tools cannot be set to "always allow".'),
    h('details', { class: 'more-text' }, h('summary', null, 'What it checks'),
      h('p', { class: 'muted small' }, 'What members type, the arguments of the tool calls Goose asks permission for and, if switched on below, what tools return. Rules run first; the local Prompt Guard 2 22M classifier (Built with Llama) checks the free text.')),
    row('Goose Web guard on', 'Off by default. Applies to every member of this team.', 'enabled', (v) => { deps.disabled = !v; offNote.hidden = v; }),
    offNote, deps);
  return { el, get: () => ({ ...g, rulesets: rs.get(), trusted_extensions: trusted.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean), on_block: ob.value,
    threshold: thr.value.trim() === '' || Number.isNaN(Number(thr.value)) ? null : Math.min(0.99, Math.max(0.5, Number(thr.value))) }) };
}
// FIX chat-mode-removed-by-goose (1.28.1): no "Chat only" - Goose 1.60 removed that mode and runs it as approve.
const MODE_CHOICES = [['auto', 'Auto'], ['approve', 'Approve'], ['smart_approve', 'Smart approve']];
const WARN_KIND = { err: 'error', warn: 'warn', info: 'info' };
// TM-1: the readiness card says each item's level in words too, not by its colour and icon only
const LEVEL_WORD = { error: 'Needed', warn: 'Warning', info: 'Note' };

// An allow-list with an explicit "Any" switch (on the right, like every switch: TM-2). modes = tick boxes instead of
// free text; anyText = the switch's title.
function anyList(label, values, hint, modes, anyText = 'Any') {
  let any = (values || []).includes('*');
  const sel = new Set(any ? [] : values || []);
  const ta = textarea({ rows: 2, class: 'inp mono', value: any ? '' : (values || []).join(', '), placeholder: 'nothing allowed - add ids, or switch on Any', 'aria-label': label });
  const box = modes ? h('div', { class: 'chk-list adm-chk' }, ...modes.map(([v, l]) => h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: sel.has(v), onchange: (e) => { if (e.target.checked) sel.add(v); else sel.delete(v); } }), h('span', null, l)))) : ta;
  const sync = () => { box.hidden = any; };
  const tg = switchRow(anyText, null, any, (v) => { any = v; sync(); }, { class: 'adm-switch' });
  sync();
  return { el: field(label, h('div', { class: 'stack-sm' }, tg, box), hint), get: () => (any ? ['*'] : modes ? [...sel] : ta.value.split(/[,\n]/).map((s) => s.trim()).filter(Boolean)) };
}

// Providers and models a team may use, picked from the providers and models Goose knows (the admin's own Goose
// configuration: providers/list), instead of typing ids. "Any" keeps the old wildcard; ids that Goose does not list
// (a provider configured only in team library items, a renamed model) stay selectable and can be added by hand.
let providerCatalog = null;
async function loadProviderCatalog(force = false) {
  if (providerCatalog && !force) return providerCatalog;
  try {
    const r = await rpc.call(G('providers/list'), {});
    providerCatalog = (r.entries || []).map((e) => ({ id: e.providerId, name: e.providerName || e.providerId, configured: !!e.configured,
      defaultModel: e.defaultModel || '', models: (e.models || []).map((m) => ({ id: m.id, name: m.name || m.id, ctx: m.contextLimit || 0 })) }))
      .sort((a, b) => (b.configured - a.configured) || a.name.localeCompare(b.name));
  } catch (e) { providerCatalog = { error: errMsg(e) }; }
  return providerCatalog;
}

// Spec 038: providers of your own profile given to ONE person, not to the rest of their team (user dialog). A switch
// gives the provider - its address, its models, its key, copied into this person's profile only - or takes it back;
// the models under it are the ones this person may use WITH it, saved as you tick them. The team's lists stay as they
// are: what is given here is added to them for this person. Models come from the providers Goose knows
// (loadProviderCatalog, as on the team page).
function userProviders(u) {
  const box = h('div', { class: 'stack-sm', 'data-user-providers': String(u.id) }, spinner(14));
  const url = '/api/admin/users/' + encodeURIComponent(u.id) + '/items';
  const me = (store.get('me').user || {}).username || '';
  let mine = [], items = [], team = null, cat = [];
  const busy = new Set();
  const act = async (key, fn) => { if (busy.has(key)) return; busy.add(key); try { await fn(); } catch (e) { toastError(e); await load(); } finally { busy.delete(key); } };
  const give = (p, models) => POST(url, { kind: 'provider', fromProfile: me, ref: p.ref, models });
  const take = (it) => DEL(url + '/' + encodeURIComponent(it.id));
  const chk = (checked, onchange, label, sub) => h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked, onchange: (e) => onchange(e.target.checked) }), h('span', null, label, sub ? h('span', { class: 'muted small mono' }, ' ' + sub) : null));
  const itemOf = (p) => items.find((i) => i.source === me + ':' + p.ref) || items.find((i) => i.name === p.ref && i.fromProfile === me);
  const row = (p) => {
    const it = itemOf(p);
    const pid = (it && it.providerId) || p.ref;
    const c = cat.find((x) => x.id === pid) || cat.find((x) => x.id === p.ref);
    const viaTeam = !!team && (team.providers || []).includes(p.ref);
    const teamAny = !!team && (team.allowedModels || []).includes('*');
    const sel = new Set((it ? it.models : []).filter((m) => m !== '*'));
    let anyM = !!it && it.models.includes('*');
    let saving = false, again = false;
    const saveNow = async () => {        // a tick made while a save runs is saved right after it, never dropped
      if (saving) { again = true; return; }
      saving = true;
      try {
        const r = await give(p, anyM ? ['*'] : [...sel]);
        it.models = (r && r.models) || [];
        toast('Saved: the models ' + u.username + ' may use with ' + p.name, { kind: 'success' });
      } catch (e) { toastError(e); }
      finally { saving = false; if (again) { again = false; saveNow(); } }
    };
    const saveModels = debounce(saveNow, 700);
    const tg = toggle(!!it, (v) => act(p.ref, async () => {
      if (v) await give(p, c && c.defaultModel ? [c.defaultModel] : []);   // the provider's default model to start with
      else if (it) await take(it);
      toast((v ? 'Given to ' : 'Taken away from ') + u.username + ': ' + p.name, { kind: 'info' });
      await load();
    }), { label: 'Give ' + p.name + ' to ' + u.username });
    const models = c ? c.models : [];
    const mBox = h('div', { class: 'chk-list adm-chk' });
    const drawM = () => {
      mBox.hidden = anyM;
      const listed = new Set(models.map((m) => m.id));
      mBox.replaceChildren(...models.map((m) => chk(sel.has(m.id), (v) => { if (v) sel.add(m.id); else sel.delete(m.id); saveModels(); }, m.name, m.name !== m.id ? m.id : '')),
        ...[...sel].filter((id) => !listed.has(id)).map((id) => chk(true, (v) => { if (!v) { sel.delete(id); drawM(); saveModels(); } }, id, '(not listed for this provider)')),
        models.length ? null : h('div', { class: 'muted small' }, 'Goose lists no models for this provider here: switch on "Any model of this provider", or check its definition in your profile.'));
    };
    drawM();
    const notes = [];
    if (it && it.sourceGone) notes.push(h('div', { class: 'small warn-text' }, 'It is no longer in your profile, so its key is not delivered: put it back there, or take it away here.'));
    if (viaTeam) notes.push(h('div', { class: 'muted small' }, 'Their team (' + team.name + ') gives it too: taking it away here leaves the team\'s copy.'));
    if (it && teamAny) notes.push(h('div', { class: 'muted small' }, 'Their team allows every model, so every model of this provider can be used.'));
    return h('div', { class: 'set-row prov-row', 'data-user-provider': p.ref, 'data-state': it ? 'on' : 'off' },
      h('div', { class: 'grow stack-sm' },
        h('div', null, p.name, ' ', h('span', { class: 'muted small mono' }, pid), it ? h('span', null, ' ', badge('given', 'accent')) : null, viaTeam ? h('span', null, ' ', badge('also from the team')) : null),
        ...notes,
        it ? h('div', { class: 'stack-sm' }, switchRow('Any model of this provider', null, anyM, (v) => { anyM = v; drawM(); saveModels(); }, { class: 'adm-switch' }), mBox) : null),
      tg);
  };
  // given from another administrator's profile: shown so that it can be seen and taken away
  const otherRow = (it) => h('div', { class: 'set-row prov-row', 'data-user-provider': it.name, 'data-state': 'on' },
    h('div', { class: 'grow' }, h('div', null, it.name, ' ', h('span', { class: 'muted small mono' }, it.providerId), ' ', badge('given', 'accent')),
      h('div', { class: 'muted small' }, 'From ' + (it.fromProfile || '?') + '\'s profile; models: ' + ((it.models || []).join(', ') || 'none beyond the team\'s') + '.')),
    toggle(true, (v) => { if (!v) act('other:' + it.id, async () => { await take(it); toast('Taken away from ' + u.username + ': ' + it.name, { kind: 'info' }); await load(); }); }, { label: 'Take ' + it.name + ' away from ' + u.username }));
  const draw = () => box.replaceChildren(
    // SYS-8: the first sentence, the rest on request
    h('div', { class: 'muted small' }, 'For ' + u.username + ' only: the rest of ' + (team ? 'the team ' + team.name : 'their team') + ' gets nothing from here. Saved at once.'),
    h('details', { class: 'more-text' }, h('summary', null, 'How giving a provider works'),
      h('p', { class: 'muted small' }, 'On = the provider (address, models, credential) is copied into ' + u.username + '\'s profile and may be used with the models ticked below, in addition to what the team allows. Off = taken away again. Changes you make to the provider in your profile reach ' + u.username + ' by themselves.')),
    team ? null : banner('warn', u.username + ' is in no team, so cannot chat yet: a provider given here only counts once they are in one.'),
    ...mine.map(row),
    ...items.filter((i) => !mine.some((p) => itemOf(p) === i)).map(otherRow),
    mine.length ? null : h('div', { class: 'muted small' }, 'No provider in your own profile yet: add one in Settings > Models & Providers.'));
  async function load() {
    try {
      const [r, lib, c] = await Promise.all([GET(url), GET('/api/admin/library' + qs({ profile: me, kind: 'provider' })).then((x) => arr(x, 'items')), loadProviderCatalog()]);
      items = arr(r, 'items'); team = (r && r.team) || null; mine = lib; cat = Array.isArray(c) ? c : [];
      draw();
    } catch (e) { box.replaceChildren(failed('The providers could not be loaded', e, load, { compact: true })); }
  }
  load();
  return box;
}

// Spec 031 + 048 + 051: a team's LOCATIONS, one row each - a name members see (spec 051), the folder (a local folder,
// a mounted share on Linux, or a network share \\server\share\folder on Windows) and the access: write (allowed_roots:
// read and write), read (read_roots: read only) or deny (deny_roots: no access at all - DENY WINS over any grant, also
// for a sub-folder of a folder that is read or written). `deny` is optional (older callers pass two lists).
// opts: { labels: {folder: name}, check(path, access) -> Promise<the check result> (POST .../locations/check) }.
const ACCESS = [
  { id: 'write', label: 'Read & write', hint: 'Members and their agents can change the folder and every sub-folder.' },
  { id: 'read', label: 'Read only', hint: 'Members can open it and their agents can read it; nothing is changed in it.' },
  { id: 'deny', label: 'Denied', hint: 'No access at all, also inside a folder this team is given (deny wins).' },
];
const isShare = (p) => /^[\\/]{2}/.test(String(p || ''));
function folderList(rw, ro, deny, opts = {}) {
  const labels = opts.labels || {};
  const labelOf = (p) => labels[p] || Object.entries(labels).find(([k]) => k.toLowerCase() === String(p).toLowerCase())?.[1] || '';
  const rows = [...(rw || []).map((p) => ({ path: p, access: 'write' })), ...(ro || []).map((p) => ({ path: p, access: 'read' })),
    ...(deny || []).map((p) => ({ path: p, access: 'deny' }))].map((r) => ({ ...r, label: labelOf(r.path) }));
  const box = h('div', { class: 'loc-list folder-list' });
  const draw = () => box.replaceChildren(
    ...rows.map((r, i) => {
      const acc = r.access || 'read';
      const nameIn = input({ value: r.label || '', class: 'inp', placeholder: 'Name members see', 'aria-label': 'Name of the location ' + (r.path || (i + 1)), maxlength: '60' });
      nameIn.addEventListener('change', () => { r.label = nameIn.value.trim(); });
      const inp = input({ value: r.path, class: 'inp mono', placeholder: 'D:\\Shared\\Knowledge  or  \\\\server\\share\\folder  or  /mnt/share', 'aria-label': 'Folder of the location ' + (r.label || (i + 1)) });
      // taken when the field is left or Enter is pressed - not letter by letter: a half-typed path that happens to
      // name a folder (D:\\Data on the way to D:\\Data\\Team) must never be given to anyone
      // updated in place, not redrawn: the click on this row's buttons that ended the typing must still land
      inp.addEventListener('change', () => {
        r.path = inp.value.trim(); inp.value = r.path; r.checked = null;
        kind.hidden = !isShare(r.path);
        status.className = 'loc-status'; status.replaceChildren();
        seg.setAttribute('aria-label', 'Access of members to ' + (r.label || r.path || 'this location'));
      });
      const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Access of members to ' + (r.label || r.path || 'this location') },
        ...ACCESS.map((a) => h('button', { type: 'button', 'aria-pressed': String(acc === a.id), title: a.hint, onclick: () => { r.access = a.id; r.checked = null; draw(); } }, a.label)));
      const kind = h('div', { class: 'loc-kind muted small', hidden: !isShare(r.path) }, icon('share', 13), 'Network share: members reach it in the file browser and their agents in the sandbox (MXC); it cannot be a chat\'s working folder on Windows. Add only shares on servers your organization runs - never a member\'s own computer: the server answers every request and could send Goose Web elsewhere.');
      const status = h('div', { class: 'loc-status' + (r.checked ? (r.checked.ok ? ' ok' : ' err') : ''), role: 'status' },
        r.checked ? [icon(r.checked.ok ? 'check' : 'alert', 13), h('span', null, r.checked.ok
          ? 'Works from here' + (r.checked.network ? ' - a network share' + (r.checked.fsType ? ' (' + r.checked.fsType + ')' : '') : '') + (r.checked.access === 'write' ? ': read and write' : r.checked.access === 'read' ? ': readable' : '') + (r.checked.note ? '. ' + r.checked.note : '') + (r.checked.ms != null ? ' (' + r.checked.ms + ' ms)' : '')
          : 'Not usable: ' + (r.checked.problem || 'unknown problem'))] : null);
      const check = opts.check ? actionBtn('Check', async () => {
        if (!r.path) throw new Error('Enter the folder first.');
        r.checked = await opts.check(r.path, acc);
        draw();
      }, { size: 'sm', variant: 'secondary', title: 'Check that Goose Web can reach this folder with this access' }) : null;
      return h('div', { class: 'loc-item', 'data-access': acc },
        h('div', { class: 'loc-row folder-row', 'data-access': acc }, nameIn, inp,
          h('div', { class: 'loc-actions' }, seg, check,
            iconBtn('x', 'Remove the location ' + (r.label || r.path || (i + 1)), () => { rows.splice(i, 1); draw(); }))),
        kind,
        status);
    }),
    rows.length ? null : h('div', { class: 'muted small' }, 'No locations yet: members have their workspace and the team folder only.'),
    h('div', null, btn('Add location', () => { rows.push({ path: '', access: 'read', label: '' }); draw(); const all = box.querySelectorAll('input.inp.mono'); if (all.length) all[all.length - 1].focus(); }, { size: 'sm', icon: 'plus', variant: 'secondary' })));
  draw();
  const list = (a) => [...new Set(rows.filter((r) => (r.access || 'read') === a).map((r) => r.path.trim()).filter(Boolean))];
  const named = () => Object.fromEntries(rows.filter((r) => r.path && r.label).map((r) => [r.path.trim(), r.label]));
  return { el: box, get: () => ({ write: list('write'), read: list('read'), deny: list('deny'), labels: named() }) };
}
// Spec 033: the providers of a team in ONE list, one switch per provider.
//  - a provider of the administrator's own profile (or one the team already holds a copy of): on = the members get
//    it (address, models, key: a team library item) AND may use it; off = both are taken back (hooks.give / .take);
//  - any other provider Goose knows: on = allowed only (nothing to hand out);
//  - "Any provider" keeps the wildcard for teams whose members bring their own.
// Below it: the models allowed, the team's default, and the team's provider aliases ("show several providers as
// one"; policy.provider_groups, the members' pickers show them). hooks: { me, mine(): [{ref, name}] the
// administrator's own providers, items(): the team's library items, give(id, item), take(id, item), fromOther() }.
function providerModelPicker(pol, catalog, hooks = {}) {
  const bad = !Array.isArray(catalog);
  const cat = bad ? [] : catalog;
  let anyP = (pol.allowed_providers || []).includes('*');
  let anyM = (pol.allowed_models || []).includes('*');
  const selP = new Set(anyP ? [] : pol.allowed_providers || []);
  const selM = new Set(anyM ? [] : pol.allowed_models || []);
  let showAll = false;
  const mine = () => (hooks.mine ? hooks.mine() : []);
  const items = () => (hooks.items ? hooks.items() : []).filter((x) => x.kind === 'provider');
  const pBox = h('div', { class: 'stack-sm picker prov-list' });
  const mBox = h('div', { class: 'stack-sm picker' });
  const gBox = h('div', { class: 'stack-sm' });
  const pIntro = h('div', { class: 'muted small', id: uid('pmi') });   // TM-2: what a switch does, said once above the list
  const dProv = select([], '', { class: 'inp' });
  const dModel = select([], '', { class: 'inp' });
  const extraP = input({ placeholder: 'other provider id', class: 'inp inp-sm', 'aria-label': 'Another provider id' });
  const extraM = input({ placeholder: 'other model id', class: 'inp inp-sm', 'aria-label': 'Another model id' });
  const chk = (checked, onchange, label, sub) => h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked, onchange: (e) => onchange(e.target.checked) }), h('span', null, label, sub ? h('span', { class: 'muted small mono' }, ' ' + sub) : null));
  const provName = (id) => (cat.find((c) => c.id === id) || {}).name || (mine().find((i) => i.ref === id) || {}).name || id;
  const allowedProviders = () => (anyP ? [...new Set([...cat.filter((c) => c.configured || selP.has(c.id)).map((c) => c.id), ...items().map((x) => x.name)])] : [...selP]);
  const all = () => { drawP(); drawM(); drawDefaults(); drawG(); };
  const busy = new Set();
  const act = async (id, fn) => { if (busy.has(id)) return; busy.add(id); try { await fn(); } catch (e) { toastError(e); all(); } finally { busy.delete(id); } };

  const drawP = () => {
    pIntro.textContent = 'One switch per provider. A provider of your own profile (marked yours or given): on = the members get it - its address, its models and its credential - and may use it; off takes both back, and changes you make to it in your profile reach the team by themselves. Any other provider Goose knows: on = allowed only, nothing is copied, so a member needs a credential of their own'
      + (pol.providers_edit ? '.' : ' - and cannot add one while "' + (FLAG_LABEL.providers_edit || 'providers_edit') + '" (below) is off.');
    const my = mine(); const its = items();
    const myIds = new Set(my.map((i) => i.ref));
    const ids = [];
    const add = (id) => { if (id && id !== '*' && !ids.includes(id)) ids.push(id); };
    my.forEach((i) => add(i.ref)); its.forEach((x) => add(x.name));
    cat.filter((c) => showAll || c.configured || selP.has(c.id)).forEach((c) => add(c.id));
    [...selP].forEach(add);
    const row = (id) => {
      const item = its.find((x) => x.name === id);
      const giveable = myIds.has(id) || !!item;
      const allowed = anyP || selP.has(id);
      const c = cat.find((x) => x.id === id);
      const on = giveable ? !!item && allowed : allowed;
      const half = giveable && !on && (!!item || (allowed && !anyP));
      const from = item ? String(item.source || '').split(':')[0] : '';
      // TM-2: only what is particular to this row; what a switch does is said once above the list (pIntro)
      let note = ''; let warn = false;
      if (giveable && on) {
        note = 'Members get ' + (from && from === hooks.me ? 'your copy' : from && from !== 'manual' ? 'the copy from ' + from : 'the team\'s copy') + '.';
        if (item.sourceGone) { note += ' Its source is gone from that profile, so its credential is no longer delivered: put the provider back there, or take it away here.'; warn = true; }
      } else if (half && item) { note = 'Half done: the members have it but may not use it. Switch on to allow it.'; warn = true; }
      else if (half) { note = 'Half done: allowed, but the members do not have it. Switch on to give it to them.'; warn = true; }
      else if (!giveable && on) note = anyP ? 'Allowed by "Any provider".' : 'Allowed.';
      else if (!giveable && c && !c.configured) note = 'Not set up in your Goose.';
      const tg = toggle(on, (v) => act(id, async () => {
        if (giveable) { if (v) await hooks.give(id, item); else await hooks.take(id, item); return; }   // both reload the team
        if (v) selP.add(id); else selP.delete(id);
        all();
      }), { disabled: !giveable && anyP, label: 'Members can use ' + provName(id) });
      return h('div', { class: 'set-row prov-row', 'data-provider': id, 'data-state': on ? 'on' : half ? 'half' : 'off' },
        h('div', { class: 'grow' },
          h('div', null, provName(id), ' ', h('span', { class: 'muted small mono' }, id), giveable ? h('span', null, ' ', badge(item ? 'given' : 'yours', item ? 'accent' : '')) : null),
          note ? h('div', { class: 'small ' + (warn ? 'warn-text' : 'muted') }, note) : null),
        half ? btn('Take away', () => act(id, () => hooks.take(id, item)), { size: 'sm', variant: 'ghost' }) : null, tg);
    };
    const unknownOnly = ids.filter((id) => !cat.some((c) => c.id === id) && !myIds.has(id) && !its.some((x) => x.name === id));
    pBox.replaceChildren(
      ...ids.map(row),
      ids.length ? null : h('div', { class: 'muted small' }, 'No provider yet. Add one to your own profile (Settings > Models & Providers), or show the providers Goose knows.'),
      unknownOnly.length ? h('div', { class: 'muted small' }, 'Not listed by Goose: ' + unknownOnly.join(', ') + ' (kept; switch off to remove).') : null,
      h('div', { class: 'row wrap' },
        cat.some((c) => !c.configured) ? switchRow('Show all ' + cat.length + ' providers Goose knows', null, showAll, (v) => { showAll = v; drawP(); }, { class: 'adm-switch grow' }) : null,
        hooks.fromOther ? btn('Give a provider from another profile', () => hooks.fromOther(), { size: 'sm', variant: 'ghost', icon: 'plus' }) : null),
      h('div', { class: 'row' }, extraP, btn('Add', () => { const v = extraP.value.trim(); if (v) { selP.add(v); extraP.value = ''; all(); } }, { size: 'sm', aria: 'Add this provider id' })));
  };
  const drawM = () => {
    mBox.hidden = anyM;
    const groups = allowedProviders().map((id) => cat.find((c) => c.id === id)).filter((c) => c && c.models.length);
    const listed = new Set(groups.flatMap((g) => g.models.map((m) => m.id)));
    const unknown = [...selM].filter((id) => !listed.has(id));
    mBox.replaceChildren(
      groups.length ? null : h('div', { class: 'muted small' }, 'Switch providers on first (their models are listed here).'),
      ...groups.map((g) => {
        const count = h('span', { class: 'muted small' });
        const setCount = () => { count.textContent = ' ' + g.models.filter((m) => selM.has(m.id)).length + ' of ' + g.models.length + ' selected'; };
        setCount();
        return h('details', { class: 'pick-group', open: g.models.some((m) => selM.has(m.id)) || groups.length <= 2 },
          h('summary', null, h('span', { class: 'strong' }, g.name), count,
            h('span', { class: 'row', style: { display: 'inline-flex', marginLeft: '8px' } },
              btn('Select all', (ev) => { ev.preventDefault(); g.models.forEach((m) => selM.add(m.id)); drawM(); drawDefaults(); drawG(); }, { size: 'sm', variant: 'ghost', aria: 'Select all models of ' + g.name }),
              btn('Select none', (ev) => { ev.preventDefault(); g.models.forEach((m) => selM.delete(m.id)); drawM(); drawDefaults(); drawG(); }, { size: 'sm', variant: 'ghost', aria: 'Select none of the models of ' + g.name }))),
          h('div', { class: 'chk-list adm-chk' }, ...g.models.map((m) => chk(selM.has(m.id), (v) => { if (v) selM.add(m.id); else selM.delete(m.id); setCount(); drawDefaults(); drawG(); }, m.name, (m.name !== m.id ? m.id : '') + (m.ctx ? ' ' + Math.round(m.ctx / 1000) + 'k' : '')))));
      }),
      unknown.length ? h('div', { class: 'chk-list adm-chk' }, ...unknown.map((id) => chk(true, (v) => { if (!v) { selM.delete(id); drawM(); drawDefaults(); } }, id, '(not listed for these providers)'))) : null,
      h('div', { class: 'row' }, extraM, btn('Add', () => { const v = extraM.value.trim(); if (v) { selM.add(v); extraM.value = ''; drawM(); drawDefaults(); } }, { size: 'sm', aria: 'Add this model id' })));
  };
  const drawDefaults = () => {
    const curP = dProv.value || pol.default_provider || '';
    const provs = allowedProviders();
    dProv.replaceChildren(h('option', { value: '' }, '- none (keep each member\'s choice) -'),
      ...[...new Set([...provs, ...(curP && !provs.includes(curP) ? [curP] : [])])].map((id) => h('option', { value: id }, provName(id) + (provs.includes(id) ? '' : ' (not switched on above)'))));
    dProv.value = curP;
    const c = cat.find((x) => x.id === dProv.value);
    const curM = dModel.value || pol.default_model || '';
    const models = c ? c.models.filter((m) => anyM || selM.has(m.id)) : [];
    dModel.replaceChildren(h('option', { value: '' }, c ? 'Provider default (' + (c.defaultModel || '?') + ')' : '-'),
      ...models.map((m) => h('option', { value: m.id }, m.name)),
      ...(curM && !models.some((m) => m.id === curM) ? [h('option', { value: curM }, curM + ' (not in the list)')] : []));
    dModel.value = curM;
  };
  dProv.addEventListener('change', () => { dModel.value = ''; drawDefaults(); });

  // ----- the team's provider aliases (spec 033) -----
  const pg0 = pol.provider_groups && typeof pol.provider_groups === 'object' ? pol.provider_groups : {};
  const groups = (Array.isArray(pg0.groups) ? pg0.groups : []).map((g) => ({ id: g.id, name: g.name || '', members: (g.members || []).map((m) => ({ provider: m.provider, prefix: m.prefix || '' })) }));
  const modelNames = { ...(pg0.modelNames || {}) };
  const newAliasId = () => 'a' + Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
  const labelsOf = (g) => {
    const provs = g.members.map((m) => cat.find((c) => c.id === m.provider)).filter(Boolean)
      .map((c) => ({ id: c.id, name: c.name, defaultModel: c.defaultModel || '', models: c.models.filter((m) => anyM || selM.has(m.id)).map((m) => ({ id: m.id, name: m.name })) }));
    const entry = groupPicker(provs, { groups: [{ id: g.id, name: g.name || 'Group', members: g.members.map((m) => ({ provider: m.provider, prefix: (m.prefix || '').trim() })) }], modelNames }, {}).find((x) => x.group);
    return entry ? entry.models.map((x) => x.label) : [];
  };
  const drawG = () => {
    const taken = new Map(); groups.forEach((g) => g.members.forEach((m) => taken.set(m.provider, g)));
    const provs = [...new Set([...allowedProviders(), ...taken.keys()])];
    gBox.replaceChildren(
      ...groups.map((g, gi) => {
        const nameInp = input({ value: g.name, class: 'inp inp-sm', maxlength: '80', 'aria-label': 'Alias name', placeholder: 'the name members see, e.g. Lab AI' });
        const pv = h('div', { class: 'muted small grp-preview' });
        const setPv = () => { const l = labelsOf(g); pv.title = l.join('\n'); pv.textContent = l.length ? 'Members see "' + (g.name.trim() || 'Group') + '" with: ' + l.slice(0, 8).join(', ') + (l.length > 8 ? ', … (' + l.length + ' in all)' : '') : 'Add providers to see the model list.'; };
        nameInp.addEventListener('input', () => { g.name = nameInp.value; setPv(); });
        const free = provs.filter((id) => !taken.has(id));
        const addSel = select([{ value: '', label: free.length ? '+ add a provider to this alias' : 'every provider is in an alias already' }, ...free.map((id) => ({ value: id, label: provName(id) + ' (' + id + ')' }))], '', { class: 'inp inp-sm', 'aria-label': 'Add a provider to the alias' });
        addSel.disabled = !free.length;
        addSel.addEventListener('change', () => { if (addSel.value) { g.members.push({ provider: addSel.value, prefix: '' }); drawG(); } });
        setPv();
        return h('div', { class: 'grp-card', 'data-alias': g.id },
          h('div', { class: 'row wrap' }, field('Shown as', nameInp, null, { inline: true }), h('span', { class: 'grow' }),
            btn('Remove alias', () => { groups.splice(gi, 1); drawG(); }, { size: 'sm', icon: 'trash', variant: 'ghost', aria: 'Remove alias ' + (g.name.trim() || String(gi + 1)) })),
          ...g.members.map((m, mi) => {
            const pre = input({ value: m.prefix, class: 'inp inp-sm grp-prefix', maxlength: '40', placeholder: 'prefix, e.g. Max', 'aria-label': 'Model prefix for ' + provName(m.provider) });
            pre.dataset.provider = m.provider;
            pre.addEventListener('input', () => { m.prefix = pre.value; setPv(); });
            return h('div', { class: 'grp-member' }, h('div', { class: 'grow' }, provName(m.provider), ' ', h('span', { class: 'muted small mono' }, m.provider),
              provs.includes(m.provider) && allowedProviders().includes(m.provider) ? null : h('span', { class: 'small warn-text' }, ' (not switched on for this team)')), pre,
              iconBtn('chevronUp', 'Move ' + provName(m.provider) + ' up - models are listed in this order', () => { if (mi > 0) { g.members.splice(mi - 1, 0, g.members.splice(mi, 1)[0]); drawG(); } }, { size: 'sm' }),
              iconBtn('x', 'Take ' + provName(m.provider) + ' out of the alias', () => { g.members.splice(mi, 1); drawG(); }, { size: 'sm' }));
          }),
          addSel, pv);
      }),
      groups.length ? null : h('div', { class: 'muted small' }, 'No alias: the members see each provider under its own name.'),
      h('div', { class: 'row wrap' },
        btn('New alias', () => { groups.push({ id: newAliasId(), name: '', members: [] }); drawG(); const n = gBox.querySelectorAll('.grp-card input.inp'); if (n.length) n[n.length - 1 - 0].focus(); }, { size: 'sm', icon: 'plus' }),
        btn('Copy my own aliases', () => {
          const mineCfg = ownGroups(); const taken2 = new Set(groups.flatMap((g) => g.members.map((m) => m.provider))); let n = 0;
          for (const g of mineCfg.groups) {
            const members = g.members.filter((m) => !taken2.has(m.provider)).map((m) => ({ provider: m.provider, prefix: m.prefix || '' }));
            if (!members.length) continue;
            members.forEach((m) => taken2.add(m.provider));
            groups.push({ id: newAliasId(), name: g.name, members }); n += 1;
          }
          for (const [k, v] of Object.entries(mineCfg.modelNames || {})) if (!modelNames[k]) modelNames[k] = v;
          toast(n ? 'Copied ' + plural(n, 'alias') + ' from your own Settings' : 'Nothing to copy: you have no provider group of your own (Settings > Models & Providers), or its providers are in an alias here already', { kind: 'info' });
          drawG(); gBox.dispatchEvent(new Event('change', { bubbles: true }));
        }, { size: 'sm', variant: 'ghost' })));
  };

  // TM-2: the "Any" switches on the right, like every other switch
  const tgP = switchRow('Any provider', 'Members may use every provider they have.', anyP, (v) => { anyP = v; all(); }, { class: 'adm-switch' });
  const tgM = switchRow('Any model', 'Every model of the providers switched on above.', anyM, (v) => { anyM = v; drawM(); drawDefaults(); drawG(); }, { class: 'adm-switch' });
  all();
  const pickP = h('div', { class: 'stack-sm' }, pIntro, pBox, tgP);
  const el = h('div', { class: 'stack' },
    bad ? banner('warn', 'Could not list the providers Goose knows (' + ((catalog && catalog.error) || 'no answer') + '). Your own providers are still listed; other ids can be added by hand.') : null,
    field('Providers this team can use', pickP),
    field('Models', h('div', { class: 'stack-sm' }, tgM, mBox), 'Grouped by the providers switched on above.'),
    h('div', { class: 'grid2' }, field('Default provider', dProv, 'New chats start here.'), field('Default model', dModel, 'Members\' profile default follows this.')),
    field('Show several providers as one (aliases)', gBox,
      'For providers that serve the same models - for example one per effort level. The members see ONE provider under the name you give, and every model as "<prefix> - <model>", in the order of the providers here. Only the pickers change: a chat still runs on the real provider and model, and the lists above still decide what is allowed.'));
  pickP.setAttribute('aria-describedby', pIntro.id);
  return {
    el,
    refresh: all,
    get: () => ({ providers: anyP ? ['*'] : [...selP], models: anyM ? ['*'] : [...selM], defaultProvider: dProv.value, defaultModel: dModel.value,
      groups: { groups: groups.filter((g) => g.members.length).map((g) => ({ id: g.id, name: g.name.trim() || 'Group', members: g.members.map((m) => ({ provider: m.provider, prefix: (m.prefix || '').trim() })) })), modelNames } }),
  };
}

let paneGen = 0;
let pendingSaid = '';
function teamsTab(body) {
  let teams = [], users = [], hints = [], guardSets = [], selId = null;
  let flush = null;   // saves what is still pending on the open team (before another one is opened)
  const listEl = h('div', { class: 'split-list' }, skeleton(4));
  const detail = h('div', { class: 'split-detail' });
  // TM-6: the intro and its button side by side when there is room, the button under the text on a narrow screen
  body.replaceChildren(h('div', { class: 'row adm-intro' },
    h('div', { class: 'grow' }, h('p', { class: 'muted' }, 'Each member belongs to one team, and the team decides their experience: hints, providers and models, approval modes, folders, extensions, recipes and skills. Everything you change is saved at once.'),
      h('details', { class: 'more-text' }, h('summary', null, 'What a team needs before its members can chat'),
        h('p', { class: 'muted small' }, 'Least privilege: nothing is allowed until you allow it. Before its members can chat a team needs: a provider switched on (Providers & models - that gives members the provider and its credential), a default model, an approval mode, and members.'))),
    btn('New team', () => newTeam(), { icon: 'plus', variant: 'primary', size: 'sm' })), h('div', { class: 'split' }, listEl, detail));
  const teamName = (id) => (teams.find((t) => t.id === id) || {}).name || '';
  const drawList = () => listEl.replaceChildren(...(teams.length ? teams.map((t) => {
    const sub = plural((t.members || []).length, 'member') + (t.description ? ' · ' + t.description : '');   // TM-5
    return h('button', { type: 'button', class: ['litem', t.id === selId ? 'active' : ''], 'aria-current': t.id === selId ? 'true' : null, onclick: () => { if (flush) flush(); selId = t.id; drawList(); drawDetail(); } },
      icon('users', 14), h('div', { class: 'litem-main' }, h('div', { class: 'litem-title', title: t.name }, t.name, (t.warnings || []).some((w) => w.level === 'err') ? h('span', { class: 'muted small' }, ' · cannot chat') : null), h('div', { class: 'litem-sub', title: sub }, sub)));
  }) : [empty('users', 'No teams yet', 'Create the first one with New team.')]));
  const newTeam = async () => {
    const n = input({ placeholder: 'InfoSec Ops', required: true }); const d = input({});
    const m = modal({ title: 'New team', size: 'sm', body: h('div', { class: 'stack' }, field(h('span', null, 'Name ', h('span', { class: 'muted' }, '(required)')), n), field('Description', d, 'Optional.'), h('div', { class: 'muted small' }, 'A new team starts with nothing allowed and every switch off except "Members may add personal hints" (your team hints still come last and take precedence) and the two Files switches (Folders). Then choose its providers, models, approval modes and hints.')), footer: [btn('Cancel', () => m.close()), btn('Create', async () => {
      if (!n.value.trim()) return;
      try { const r = await POST('/api/admin/teams', { name: n.value.trim(), description: d.value.trim(), policy: {} }); m.close(); selId = (r && (r.id || (r.team && r.team.id))) || null; load(); } catch (e) { toastError(e); }
    }, { variant: 'primary' })] });
  };
  const drawDetail = () => {
    const t = teams.find((x) => x.id === selId);
    if (!t) { detail.replaceChildren(teams.length ? empty('shield', 'Select a team', 'Choose a team in the list to see and change what its members get.') : empty('shield', 'No team yet', 'Create one with New team; it starts with nothing allowed.')); return; }
    const pol = { ...(t.policy || {}) };
    const name = input({ value: t.name }); const desc = input({ value: t.description || '' });
    // TM-2: a sentence under each switch, the policy key in the title's tooltip; TM-3: a switch whose parent is off is
    // unavailable (its value is kept and saved as it is)
    const flagRows = {};
    const flagRow = (k) => {
      const parent = FLAG_PARENT[k];
      const row = switchRow(FLAG_LABEL[k], FLAG_HELP[k] || null, !!pol[k], (v) => {
        pol[k] = v;
        for (const [child, p] of Object.entries(FLAG_PARENT)) if (p === k && flagRows[child]) dimRow(flagRows[child], !v);
      }, { tip: 'Policy key: ' + k, disabled: !!parent && !pol[parent], attrs: { 'data-flag': k } });
      flagRows[k] = row;
      return row;
    };
    let teamItems = [];      // the team's library items, and the administrator's own providers: both are read
    let myProviders = [];    // by the provider list when it is drawn, so they are declared before it
    const pm = providerModelPicker(pol, providerCatalog, { me: (store.get('me').user || {}).username || '', mine: () => myProviders, items: () => teamItems,
      give: (id, item) => giveProvider(id, item), take: (id, item) => takeProvider(id, item), fromOther: () => libraryPicker(t, loadItems, 'provider', () => teamItems) });
    const modes = anyList('Allowed approval modes', pol.allowed_modes, 'Approve = ask before every tool call (the only mode the Goose Web guard can see); Auto and Smart approve run tools without asking.', MODE_CHOICES, 'Any approval mode');
    const share = input({ value: pol.share_folder || '', placeholder: t.teamFolder || '', title: t.teamFolder ? 'Default: ' + t.teamFolder : null });   // TM-5: the long default path in a tooltip too
    // spec 051: named locations, network shares included, each checked from this computer on request
    const folders = folderList(pol.allowed_roots, pol.read_roots, pol.deny_roots, { labels: pol.root_labels || {},
      check: (path, access) => POST('/api/admin/teams/' + encodeURIComponent(t.id) + '/locations/check', { path, access }) });
    // spec 048: the team's own MXC network mode (empty = Goose Web's sandbox.network)
    const netSel = select([
      { value: '', label: 'Goose Web default (sandbox.network)' },
      { value: 'none', label: 'No network - only relayed services (allowed models, host tools)' },
      { value: 'internet', label: 'Internet only (no private / LAN addresses)' },
      { value: 'internet+lan', label: 'Internet + private (LAN) addresses' },
    ], pol.network || '', { class: 'inp' });
    const maxRuns = input({ type: 'number', min: '0', value: pol.max_concurrent_runs ?? '', placeholder: '3', class: 'inp inp-sm' });
    const members = multiPick(users.filter((u) => u.role !== 'admin' || (t.members || []).includes(u.id)).map((u) => ({ value: u.id, label: u.displayName || u.username, sub: u.username + (u.team && u.team !== t.id ? ' · now in ' + teamName(u.team) + ' (moves here)' : '') })), t.members || [], { empty: 'No member accounts yet: create them in Admin > Users.' });
    const hp = multiPick(hints.map((x) => ({ value: x.id, label: x.name, sub: x.description || '' })), t.hints || [], { empty: 'The hints library is empty: add documents in Admin > Hints library.' });
    const ge = teamGuardEditor(pol.guard, guardSets);
    const itemBoxes = {};
    const hostBox = h('div', null, spinner(14));   // spec 035: host tools, one switch each
    const secEls = {};
    const meName = (store.get('me').user || {}).username || '';
    const itemsUrl = '/api/admin/teams/' + encodeURIComponent(t.id) + '/items';
    const drawHostTools = (defs, reach) => {
      const rows = defs.map((d) => {
        const have = teamItems.find((i) => i.kind === 'hosttool' && i.name === d.name);
        const lent = (d.serverTools || []).filter((x) => x.lent);
        const risky = lent.filter((x) => (x.risky || []).length);
        return { d, have, risky, lentText: d.tools.join(', ') };
      });
      hostBox.replaceChildren(h('div', { class: 'stack-sm' },
        h('div', { class: 'muted small' }, 'Servers Goose Web runs outside the members\' sandbox, as its own account, lending only the tools listed for them in config.yaml (host_tools). Members need no Shell for them; nothing secret is put into their profiles.'),
        reach ? null : banner('warn', 'Host tools reach members only in the MXC sandbox; here the sandbox is off or uses the AppContainer backend.'),
        rows.length ? table([
          { label: 'Host tool', render: (r) => h('div', null, h('div', { class: 'strong' }, r.d.name), h('div', { class: 'muted small' }, r.d.description || '')) },
          { label: 'Tools lent to members', render: (r) => h('div', null, h('div', { class: 'small mono' }, r.lentText),
            ...r.d.problems.map((p) => h('div', { class: 'small danger-text' }, 'Not available: ' + p)),   // CD-1: classes, not colour variables
            ...r.risky.map((x) => h('div', { class: 'small warn-text' }, x.name + ' takes ' + x.risky.join(', ') + ': it would act on this machine for the member. Lend it only if that is safe.'))) },
          { label: 'In ' + t.name, class: 'right', render: (r) => toggle(!!r.have, async (v) => {
            try {
              if (v) await POST(itemsUrl, { kind: 'hosttool', name: r.d.name });
              else if (r.have) await DEL(itemsUrl + '/' + encodeURIComponent(r.have.id));
              toast((v ? 'Lent to ' : 'Taken away from ') + t.name + ': ' + r.d.name, { kind: 'info' });
            } catch (e) { toastError(e); }
            loadItems();
          }, { disabled: !!r.d.problems.length && !r.have, label: 'Lend ' + r.d.name + ' to ' + t.name }) },
        ], rows) : emptySm('cpu', 'No host tools defined', 'Whoever administers this computer defines them in config.yaml (host_tools.servers).')));
    };
    // What the page holds, as the server takes it. Saved whenever it differs from what was saved last.
    const collect = () => {
      const sel = pm.get(); const fl = folders.get();
      return { name: name.value.trim(), description: desc.value.trim(),
        policy: { ...pol, allowed_providers: sel.providers, allowed_models: sel.models, allowed_modes: modes.get(),
          allowed_roots: fl.write, read_roots: fl.read, deny_roots: fl.deny, root_labels: fl.labels, provider_groups: sel.groups,
          default_provider: sel.defaultProvider, default_model: sel.defaultModel, share_folder: share.value.trim(),
          network: netSel.value || '',
          max_concurrent_runs: maxRuns.value === '' ? null : Number(maxRuns.value), guard: ge.get() },
        members: members.get(), hints: hp.get() };
    };
    const state = h('span', { class: 'muted small', title: 'Every change on this page is saved by itself' }, 'Saved');
    let saved = null, saving = false, again = false;
    const gen = ++paneGen;      // R-10: once the page has been drawn again, this pane's pending save is dropped
    const save = async () => {
      if (gen !== paneGen) return;
      const body = collect(); const cur = JSON.stringify(body);
      if (cur === saved) { if (/^not saved/i.test(state.textContent)) state.textContent = 'Saved - the page is as it was stored'; return; }
      if (!body.name) { state.textContent = 'Not saved: the team needs a name'; return; }
      if (saving) { again = true; return; }
      saving = true; state.textContent = 'Saving ...';
      try {
        const r = await PATCH('/api/admin/teams/' + encodeURIComponent(t.id), body);
        saved = cur; state.textContent = 'Saved ' + new Date().toLocaleTimeString();
        if (r && (r.moved || []).length) { toast('Moved to ' + t.name + ': ' + r.moved.join(', '), { kind: 'info', timeout: 8000 }); saving = false; await load(); return; }
        if (r && r.team) { Object.assign(t, r.team); drawList(); drawNeeds(); }
        // a running agent keeps the folders and network it started with until its run has finished (it restarts then)
        const rp = ((r && r.restartPending) || []).join(', ');
        if (rp && rp !== pendingSaid) toast('Still running with the earlier settings until the current run has finished: ' + rp + '. To apply the change now, restart their agent under Admin > System > Workers.', { kind: 'info', timeout: 10000 });
        pendingSaid = rp;
      } catch (e) { state.textContent = 'NOT saved: ' + errMsg(e); }
      finally { saving = false; if (again) { again = false; save(); } }
    };
    const later = debounce(save, 700);
    flush = save;
    // The team's own copy of a provider of yours: with it the members have the provider and its key. One switch
    // gives it and allows it (and makes it the default when the team has none); switching off takes both away.
    const policyNow = () => ({ ...collect().policy });
    const patchPolicy = async (p) => { await PATCH('/api/admin/teams/' + encodeURIComponent(t.id), { policy: p }); };
    const giveProvider = async (id, item) => {
      await save();      // what was typed just before the switch is stored first (the page is drawn again below)
      if (!item) await POST(itemsUrl, { kind: 'provider', fromProfile: meName, ref: id });   // the team already holds a copy otherwise
      const p = policyNow(); let changed = false;
      if (!(p.allowed_providers || []).includes('*') && !(p.allowed_providers || []).includes(id)) { p.allowed_providers = [...(p.allowed_providers || []), id]; changed = true; }
      if (!p.default_provider) {
        const c = (Array.isArray(providerCatalog) ? providerCatalog : []).find((x) => x.id === id) || {};
        p.default_provider = id; p.default_model = p.default_model || c.defaultModel || ((c.models || [])[0] || {}).id || ''; changed = true;
      }
      if (changed) await patchPolicy(p);
      await load();
    };
    const takeProvider = async (id, item) => {
      await save();
      if (item) await DEL(itemsUrl + '/' + encodeURIComponent(item.id));
      const p = policyNow(); let changed = false;
      if ((p.allowed_providers || []).includes(id)) { p.allowed_providers = p.allowed_providers.filter((x) => x !== id); changed = true; }
      if (p.default_provider === id) { p.default_provider = ''; p.default_model = ''; changed = true; }
      if (changed) await patchPolicy(p);
      await load();
    };
    // TM-1: what is missing before the members can chat - ONE card, the errors first, each with the way to put it right
    // (the same messages and the same actions as the banners it replaces; the notes are folded under "N notes")
    const readyId = uid('ready');
    const needs = h('section', { class: 'card stack-sm adm-ready', 'aria-labelledby': readyId });
    const goTo = (id) => scrollToEl(secEls[id]);
    const drawNeeds = () => {
      const all = t.warnings || [];
      const errs = all.filter((w) => w.level === 'err'), warns = all.filter((w) => w.level === 'warn'), notes = all.filter((w) => w.level !== 'err' && w.level !== 'warn');
      const fix = (w) => {
        const m = /^Members do not have the provider '([^']+)'/.exec(w.text);
        if (m) return actionBtn('Give it to this team', () => giveProvider(m[1]), { size: 'sm', variant: 'secondary', success: 'The members now get ' + m[1] });
        if (/default model|providers allowed|models allowed/.test(w.text)) return btn('Choose', () => goTo('models'), { size: 'sm', aria: 'Choose in Providers & models' });
        if (/approval modes allowed/.test(w.text)) return btn('Choose', () => goTo('modes'), { size: 'sm', aria: 'Choose in Approval modes' });
        return null;
      };
      const item = (w, withFix) => {
        const kind = WARN_KIND[w.level] || 'info';
        return h('li', { class: 'adm-ready-item is-' + kind }, icon(kind === 'info' ? 'info' : 'alert', 14),
          h('span', { class: 'grow' }, srOnly(LEVEL_WORD[kind] + ': '), w.text), withFix ? fix(w) : null);
      };
      const noMembers = !(t.members || []).length;
      needs.replaceChildren(
        h('h3', { id: readyId, class: 'adm-h4' }, 'What this team still needs'),
        errs.length ? h('div', { class: 'strong danger-text' }, 'Not ready yet - the members of this team cannot chat:')
          : h('div', { class: 'row adm-ready-ok' }, icon('check', 14), h('span', null, noMembers ? 'Ready: providers, models and modes are set. Add members below.' : 'Ready: the members of this team can chat.')),
        errs.length || warns.length ? h('ul', { class: 'adm-ready-list' }, ...errs.map((w) => item(w, true)), ...warns.map((w) => item(w, false))) : null,
        notes.length ? h('details', { class: 'more-text' }, h('summary', null, plural(notes.length, 'note')),
          h('ul', { class: 'adm-ready-list' }, ...notes.map((w) => item(w, false)))) : null);
    };
    const groupBody = (g) => {
      const parts = g.flags.map(flagRow);
      if (g.id === 'guard') parts.push(ge.el);
      if (g.id === 'hints') parts.unshift(field('Team hints', hp.el, 'Team hints come last in every member\'s hints and take precedence over personal hints.'));
      if (g.id === 'models') parts.unshift(pm.el);
      if (g.id === 'modes') parts.push(modes.el);
      if (g.id === 'folders') parts.push(h('div', { class: 'stack-sm' }, h('div', { class: 'muted small' }, 'Members can always reach their own workspace and the team folder. Nothing else unless listed here.'), field('Team folder', share, 'Shared by all members. Leave empty for the default: ' + (t.teamFolder || '')), field('Team locations', folders.el, 'Folders the whole team shares, each with a name members see and the access you give: a local folder, a mounted share on Linux (its mount point), or a network share on Windows (\\\\server\\share\\folder). Use Check to test a location from this computer.'), h('details', { class: 'more-text' }, h('summary', null, 'How access works'), h('p', { class: 'muted small' }, 'Read & write: the members and their agents can change the folder and every sub-folder, including ones made later. Read only: they can open it, start a chat there (a local folder) and let the agent read it; nothing is created or changed in it, and files cannot be attached to a chat that works there. Denied: no access at all - deny wins over any read or write grant, also for a sub-folder of a location (use it to take one sub-folder away while the rest stays shared); in the MXC sandbox MXC itself enforces it (Windows and Linux). A read-only location cannot lie inside one this team can write.'), h('p', { class: 'muted small' }, 'Network shares: Goose Web uses them as its own account - on Windows the account Goose Web runs as must be able to open the share (its saved credentials or the domain); on Linux mount the share so the goose account can read (and write) it, for example with CIFS or NFS in /etc/fstab, and add the mount point. A share of this computer and administrative shares (C$, ADMIN$) are refused; a network share is never a chat\'s working folder on Windows, and the AppContainer sandbox backend cannot grant one.')), field('Sandbox network (this team)', netSel, 'MXC sandbox members only. Empty = Goose Web\'s own sandbox.network setting. None = no internet at all, only the local services Goose Web relays (the model gateway, host tools, sandbox.relays). Internet = public addresses only. Internet + LAN = also private addresses (use it only if the team really needs a LAN service). Every destination still goes through the member\'s egress proxy and is audited (sandbox.egress).'), field('Max concurrent runs', maxRuns, 'Per member. Empty = the default (3). 0 = unlimited.')));
      if (g.id === 'ext') parts.push(field('Host tools', hostBox));
      if (g.kinds) {
        itemBoxes[g.id] = h('div', null, spinner(14));
        parts.push(h('div', { class: 'row wrap' }, h('span', { class: 'muted small grow' }, 'Library items: ' + g.kinds.map((k) => k + 's').join(' and ') + ' copied into members\' profiles.'), btn('Add from library', () => libraryPicker(t, loadItems, g.kinds[0], () => teamItems), { icon: 'plus', size: 'sm' })), itemBoxes[g.id]);
      }
      return parts;
    };
    // TM-1: an index of the editor's sections at the top; TM-2: the sections are h3 (Members, Experience) > h4 (its groups)
    const index = h('nav', { class: 'adm-index', 'aria-label': 'Sections of ' + t.name },
      h('span', { class: 'muted small' }, 'Go to'),
      ...[['members', 'Members'], ...EXPERIENCE.map((g) => [g.id, g.title])].map(([id, label]) => btn(label, () => goTo(id), { size: 'sm', variant: 'ghost' })));
    members.el.setAttribute('role', 'group'); members.el.setAttribute('aria-label', 'Members of ' + t.name);
    const pane = h('div', { style: 'display:contents' },
      h('div', { class: 'detail-head' }, h('h2', null, t.name), h('div', { class: 'row' },
        state, btn('Save now', () => save(), { size: 'sm' }),
        iconBtn('trash', 'Delete team ' + t.name, async () => {
          if (!(await confirmDialog({ title: 'Delete team ' + t.name + '?', message: 'Members are left without a team and cannot chat until you move them to another team. The team folder is kept on disk.', confirmText: 'Delete team', danger: true }))) return;
          try { await DEL('/api/admin/teams/' + encodeURIComponent(t.id)); selId = null; load(); } catch (e) { toastError(e); }
        }, { variant: 'danger-soft' }))),
      index,
      h('div', { class: 'grid2' }, field('Name', name), field('Description', desc)),
      needs,
      (secEls.members = subSect('h3', 'Members', null, members.el, h('div', { class: 'muted small' }, 'One team per member: ticking someone from another team moves them here.'))),
      h('h3', { class: 'exp-title' }, 'Experience'),
      ...EXPERIENCE.map((g) => (secEls[g.id] = subSect('h4', g.title, null, ...groupBody(g)))));
    detail.replaceChildren(pane);
    saved = JSON.stringify(collect());
    drawNeeds();
    for (const ev of ['change', 'input', 'click']) pane.addEventListener(ev, later);
    const loadItems = async () => {
      try {
        const [items, mine, hostDefs] = await Promise.all([GET(itemsUrl).then((r) => arr(r, 'items')),
          GET('/api/admin/library' + qs({ profile: meName, kind: 'provider' })).then((r) => arr(r, 'items')).catch(() => []),
          GET('/api/admin/host-tools').catch(() => ({ items: [], reachesMembers: true }))]);
        teamItems = items; myProviders = mine; pm.refresh();
        drawHostTools(arr(hostDefs, 'items'), hostDefs.reachesMembers !== false);
        for (const g of EXPERIENCE.filter((x) => x.kinds)) {
          const mine = items.filter((i) => g.kinds.includes(i.kind));
          itemBoxes[g.id].replaceChildren(mine.length ? table([
            { label: 'Kind', render: (i) => badge(i.kind) }, { label: 'Name', render: (i) => h('span', null, h('span', { class: 'strong' }, i.name), i.sourceGone ? h('span', { title: 'It is no longer in the profile it was taken from. The team keeps its copy until you remove it here.' }, ' ', badge('source removed', 'warn')) : null) },
            { label: 'Source', render: (i) => h('span', { class: 'muted small' }, i.fromProfile || i.source || '') },
            { label: srOnly('Remove'), class: 'right', render: (i) => iconBtn('trash', 'Remove ' + i.name + ' from ' + t.name, async () => { try { await DEL('/api/admin/teams/' + encodeURIComponent(t.id) + '/items/' + encodeURIComponent(i.id)); loadItems(); } catch (e) { toastError(e); } }, { variant: 'danger-soft' }) },
          ], mine) : emptySm('list', 'No library items yet', 'Add ' + g.kinds.map((k) => k + 's').join(' or ') + ' with Add from library.'));
        }
      } catch (e) { for (const b of [...Object.values(itemBoxes), hostBox]) b.replaceChildren(failed('The team\'s library items could not be loaded', e, loadItems, { compact: true })); }
    };
    loadItems();
  };
  const libraryPicker = (t, onDone, startKind = 'recipe', current = () => []) => {
    let kind = startKind; let profile = (store.get('me').user || {}).username || '';
    const pSel = select(users.map((u) => ({ value: u.username, label: (u.displayName || u.username) + (u.role === 'admin' ? ' (admin)' : '') })), profile, { class: 'inp' });
    const res = h('div', { class: 'lib-res' });
    const kinds = h('div');
    const load2 = async () => {
      kinds.replaceChildren(tabs([{ id: 'recipe', label: 'Recipes' }, { id: 'skill', label: 'Skills' }, { id: 'extension', label: 'Extensions' }, { id: 'provider', label: 'Providers' }], kind, (v) => { kind = v; load2(); }));
      res.replaceChildren(spinner(14));
      try {
        const items = arr(await GET('/api/admin/library' + qs({ profile: pSel.value, kind })), 'items');
        res.replaceChildren(items.length ? table([
          { label: 'Name', render: (i) => h('div', null, h('div', { class: 'strong' }, i.name), h('div', { class: 'muted small' }, i.description || '')) },
          { label: 'Source', render: (i) => h('span', { class: 'muted small mono' }, i.source || '') },
          { label: 'In ' + t.name, class: 'right', render: (i) => {
            // a switch, not a button: on = the team has it, off = it is taken away from every member again
            const have = current().find((x) => x.kind === (i.kind || kind) && x.source === pSel.value + ':' + i.ref);
            return toggle(!!have, async (v) => {
              try {
                if (v) await POST('/api/admin/teams/' + encodeURIComponent(t.id) + '/items', { kind: i.kind || kind, fromProfile: pSel.value, ref: i.ref });
                else if (have) await DEL('/api/admin/teams/' + encodeURIComponent(t.id) + '/items/' + encodeURIComponent(have.id));
                toast((v ? 'Given to ' : 'Taken away from ') + t.name + ': ' + i.name, { kind: 'info' });
              } catch (e) { toastError(e); }
              await onDone(); load2();
            }, { label: 'Give ' + i.name + ' to ' + t.name });
          } },
        ], items) : empty('list', 'Nothing of this kind in this profile', 'Choose another kind above, or another profile.'));
      } catch (e) { res.replaceChildren(failed('This library could not be loaded', e, load2)); }
    };
    pSel.addEventListener('change', load2);
    const m = modal({ title: 'Add to ' + t.name + ' from a profile library', size: 'lg', body: h('div', { class: 'stack' }, field('Profile', pSel, 'Copy an item that exists in this user’s Goose profile.'), kinds, res), footer: [btn('Done', () => m.close(), { variant: 'primary' })] });
    load2();
  };
  async function load() {
    try {
      [teams, users, hints, , guardSets] = await Promise.all([loadTeams(), loadUsers().catch(() => []), loadHints().catch(() => []), loadProviderCatalog(), loadGuardSets().catch(() => [])]);
      if (!selId && teams.length) selId = teams[0].id;
      drawList(); drawDetail();
    } catch (e) { listEl.replaceChildren(failed('The teams could not be loaded', e, load)); }
  }
  load();
}

// ===================================================================== Hints library
function hintsLibTab(body) {
  let docs = [], sel = null;
  const listEl = h('div', { class: 'split-list' }, skeleton(4));
  const detail = h('div', { class: 'split-detail' });
  // TM-6 (same intro pattern as Teams); SYS-13: Save document is this view's one primary button
  body.replaceChildren(h('div', { class: 'row adm-intro' }, h('p', { class: 'muted grow' }, 'Shared .goosehints documents. Assign them to teams or individual users; they are merged into each profile’s hints.'), btn('New document', () => { sel = { id: null, name: '', description: '', content: '# Hints\n' }; drawDetail(); }, { icon: 'plus', variant: 'secondary', size: 'sm' })), h('div', { class: 'split' }, listEl, detail));
  const drawList = () => listEl.replaceChildren(...(docs.length ? docs.map((d) => h('button', { type: 'button', class: ['litem', sel && sel.id === d.id ? 'active' : ''], onclick: async () => { try { sel = await GET('/api/admin/hints/' + encodeURIComponent(d.id)); if (sel && sel.hint) sel = sel.hint; drawList(); drawDetail(); } catch (e) { toastError(e); } } },
    icon('hint', 14), h('div', { class: 'litem-main' }, h('div', { class: 'litem-title', title: d.name }, d.name), h('div', { class: 'litem-sub', title: d.description || null }, d.description || '')))) : [empty('hint', 'No documents yet', 'Create one with New document.')]));
  const drawDetail = () => {
    if (!sel) { detail.replaceChildren(empty('hint', 'Select a document', 'Choose one in the list, or create one with New document.')); return; }   // HL-1
    const d = sel;
    const n = input({ value: d.name || '' }); const ds = input({ value: d.description || '' });
    const ta = textarea({ value: d.content || '', rows: 22, class: 'inp mono', 'aria-label': 'Content of the document (Markdown)' });
    let t = 'edit'; const pane = h('div');
    const drawPane = () => pane.replaceChildren(tabs([{ id: 'edit', label: 'Write' }, { id: 'preview', label: 'Preview' }], t, (v) => { t = v; drawPane(); }), t === 'edit' ? ta : h('div', { class: 'md-preview' }, mdElement(ta.value || '*empty*')));
    drawPane();
    detail.replaceChildren(h('div', { class: 'detail-head' }, h('h2', null, d.id ? d.name : 'New document'), h('div', { class: 'row' },
      actionBtn('Save document', async () => {
        const b = { name: n.value.trim(), description: ds.value.trim(), content: ta.value };
        if (!b.name) throw new Error('Name is required');
        const r = d.id ? await PUT('/api/admin/hints/' + encodeURIComponent(d.id), b) : await POST('/api/admin/hints', b);
        sel = { ...d, ...b, id: d.id || (r && (r.id || (r.hint && r.hint.id))) };
        await load();
      }, { variant: 'primary', size: 'sm', success: 'Saved' }),
      d.id ? iconBtn('trash', 'Delete ' + d.name, async () => {
        if (!(await confirmDialog({ title: 'Delete ' + d.name + '?', message: 'It is removed from every team and user it is assigned to.', confirmText: 'Delete document', danger: true }))) return;
        try { await DEL('/api/admin/hints/' + encodeURIComponent(d.id)); sel = null; load(); } catch (e) { toastError(e); }
      }, { variant: 'danger-soft' }) : null)),
    h('div', { class: 'grid2' }, field('Name', n), field('Description', ds)), pane);
  };
  async function load() { try { docs = await loadHints(); drawList(); drawDetail(); } catch (e) { listEl.replaceChildren(failed('The documents could not be loaded', e, load)); } }
  load(); drawDetail();
}

// ===================================================================== Goose Web guard (spec 018: the per-team guard of Goose Web chats)
const GUARD_STATE = { ok: ['ok', 'Healthy'], idle: ['accent', 'Installed, not loaded yet'], loading: ['accent', 'Loading'], not_installed: ['warn', 'Model not installed'], error: ['err', 'Unavailable'] };
const RULE_KINDS = [{ value: 'pipeline', label: 'Pipeline commands (SPL: | command)' }, { value: 'regex', label: 'Regular expression' }, { value: 'words', label: 'Words / phrases' }];
const RULE_APPLIES = [{ value: 'tool', label: 'Tool-call arguments' }, { value: 'prompt', label: 'What people type (prompts)' }, { value: 'both', label: 'Both' }];

function guardTab(body) {
  let data = null, sel = null;
  const statusEl = h('div', null, skeleton(3));
  const adminEl = h('div');
  const listEl = h('div', { class: 'split-list' }, skeleton(3));
  const detail = h('div', { class: 'split-detail' });
  const testEl = h('div');
  const nativeSecEl = h('div', null, skeleton(3));
  body.replaceChildren(
    // Spec 043: the card that switches Prompt Guard on or off for ALL of Goose comes first
    nativeSecEl,
    h('h2', { class: 'exp-title', 'data-guard-gateway-title': '1' }, 'Goose Web guard (Goose Web chats only, per team)'),
    // SYS-8: what it is and what it does not cover; what it checks on request
    h('p', { class: 'muted' }, 'An extra layer for chats that pass through Goose Web, turned on per team in Teams & policy > Experience > Goose Web guard. It does not cover Goose Desktop, the goose CLI or scheduled recipes: Prompt Guard and adversary review above do.'),
    h('details', { class: 'more-text' }, h('summary', null, 'What it checks'),
      h('p', { class: 'muted small' }, 'It checks what guarded members type, the arguments of the tool calls Goose asks permission for and - where a guard says so - what tools return. Rule sets run first; the Prompt Guard 2 model on this computer checks the free text.')),
    // SYS-4: h3 sections under the h2 above; PG-5: "Rule sets" is this heading only (the fields say what they pick);
    // SYS-13: no primary button here (Turn on both above is the page's one)
    subSect('h3', 'Classifier', null, statusEl),
    subSect('h3', 'Administrators', null, adminEl),
    subSect('h3', 'Rule sets', [
      btn('New rule set', () => { sel = { id: null, name: '', description: '', rules: [] }; drawList(); drawDetail(); }, { icon: 'plus', variant: 'secondary', size: 'sm' }),
      actionBtn('Restore defaults', async () => { const r = await POST('/api/admin/guard/rulesets/restore-defaults', {}); toast(r.restored && r.restored.length ? 'Restored: ' + r.restored.join(', ') : 'The default rule sets are all there', { kind: 'info' }); await load(); }, { size: 'sm' })],
      h('div', { class: 'split' }, listEl, detail)),
    subSect('h3', 'Test the rules', null, testEl));

  const drawStatus = () => {
    const g = data.health || {}; const m = data.model || {}; const [kind, label] = GUARD_STATE[g.state] || ['info', g.state || '?'];
    const out = h('div', { class: 'stack-sm' });
    const res = h('div');
    const failsOpen = 'Until it is healthy the Goose Web guard fails open: prompts and tool calls are allowed (rules still apply) and guard.unavailable is audited.';
    // PG-5: a missing model is said once - by the badge, and the install line below gives the next step. Any other reason
    // (also "the guard runtime is not installed" while the model is in place) is shown as it is.
    const showReason = g.reason && g.state !== 'ok' && !(g.state === 'not_installed' && !m.installed);
    out.append(
      h('div', { class: 'row wrap' }, badge(label, kind), h('span', { class: 'muted small grow' }, g.inUse ? 'In use: a team or the administrators have the Goose Web guard on.' : 'Not in use: no team has the Goose Web guard on, so nothing is loaded.'),
        actionBtn('Check now', async () => {
          const r = await POST('/api/admin/guard/check', {});
          res.replaceChildren(h('div', { class: 'muted small' }, 'Benign sample: ' + fmtScore(r.benign) + ' · injection sample: ' + fmtScore(r.injection)));
          data.health = r.health; drawStatus(); store.set('guardHealth', r.health.inUse ? r.health : null);
        }, { size: 'sm', icon: 'activity' })),
      showReason ? banner(g.state === 'not_installed' ? 'warn' : 'error', g.reason + (g.inUse ? ' ' + failsOpen : ''))
        : g.state === 'not_installed' && g.inUse ? banner('warn', failsOpen) : null,
      m.installed ? h('div', { class: 'muted small mono' }, (m.model || '') + ' @ ' + String(m.revision || '').slice(0, 12) + ' · ' + (m.quantization || '') + (m.proxy ? ' · TEST MODEL, not Prompt Guard 2' : '') + ' · ' + m.dir)
        : h('div', { class: 'stack-sm' }, h('div', { class: 'muted small' }, 'Install the model with ', h('code', { class: 'mono' }, 'goose-web guard install-model'), m.pin && m.pin.published ? ' - it downloads ' + m.pin.url + ' and checks its SHA-256. Without internet access: copy that file to the server and add --file <zip> (docs/ADMINISTRATION.md, section 9.10).' : ' - no package source yet: set guard.model_url and guard.model_sha256 together in config.yaml, or install a local zip with --file (docs/ADMINISTRATION.md, section 9.10).')),
      m.installed && m.pin && m.pin.published ? h('div', { class: 'muted small' }, 'Package source (' + (m.pin.source || 'pinned') + '): ' + m.pin.url + (m.package_sha256 && m.package_sha256 !== m.pin.sha256 ? ' - the installed package is a different one (goose-web guard install-model --force replaces it).' : '')) : null,
      h('div', { class: 'muted small' }, 'Threshold ' + data.settings.threshold + ' · windows of ' + (data.settings.window_tokens || 128) + ' tokens, at most ' + data.settings.max_windows + ' · text under ' + data.settings.min_chars + ' characters is not classified · timeout ' + data.settings.timeout_ms + ' ms' + (g.lastLatencyMs != null ? ' · last check ' + g.lastLatencyMs + ' ms' : '') + ' (config.yaml, section guard)'),
      res,
      h('div', { class: 'muted small' }, h('strong', null, 'Built with Llama. '), 'Llama Prompt Guard 2 is licensed under the Llama 4 Community License, Copyright © Meta Platforms, Inc. All Rights Reserved. The licence and the Acceptable Use Policy are installed with the model (LICENSE, USE_POLICY.md).'));
    statusEl.replaceChildren(out);
  };
  const fmtScore = (x) => x ? (x.score == null ? x.status : x.score + (x.latencyMs != null ? ' (' + x.latencyMs + ' ms)' : '')) : '-';

  const drawAdmin = () => {
    const a = { enabled: false, check_input: true, rulesets: [], on_block: 'notify', fail_closed: false, check_results: false, ...(data.admin || {}) };
    const row = (label, sub, key, then) => switchRow(label, sub, !!a[key], (v) => { a[key] = v; if (then) then(v); });
    const rs = multiPick(data.rulesets.map((s) => ({ value: s.id, label: s.name, sub: plural(s.ruleCount, 'rule') })), a.rulesets, { empty: 'No rule sets yet: create one under Rule sets below.' });
    const ob = select(ON_BLOCK, a.on_block, { class: 'inp' });
    // TM-3: unavailable (and kept as they are) while the administrators' guard is off
    const offNote = h('div', { class: 'muted small', hidden: !!a.enabled }, 'These apply once the Goose Web guard for administrators is on.');
    const deps = h('fieldset', { class: 'adm-deps stack-sm', disabled: !a.enabled, 'aria-label': 'Goose Web guard settings for administrators' },
      row('Check what administrators type', 'Block a message the classifier flags as prompt injection (not in Auto mode).', 'check_input'),
      row(GUARD_RESULTS[0], GUARD_RESULTS[1] + ' Not in Auto mode.', 'check_results'),
      row(GUARD_FAIL_CLOSED[0], GUARD_FAIL_CLOSED[1], 'fail_closed'),
      field('Rule sets to apply', rs.el), field('When something is blocked', ob));
    adminEl.replaceChildren(h('div', { class: 'stack-sm' },
      h('div', { class: 'muted small' }, 'Administrators are not in a team. In Auto mode they bypass the Goose Web guard (Goose does not ask before tool calls); in Approve they get the same controls as a guarded team; a Smart approve chat is refused while this is on. Tools an administrator set to "always allow" earlier are not asked about, so the guard does not see them.'),
      row('Goose Web guard for administrators', 'Off by default.', 'enabled', (v) => { deps.disabled = !v; offNote.hidden = v; }),
      offNote, deps,
      // PG-5: the Save names what it saves; SYS-13: secondary (Turn on both is the page's one primary)
      h('div', { class: 'row' }, actionBtn('Save administrators\' guard settings', async () => { const r = await PUT('/api/admin/guard', { admin: { ...a, rulesets: rs.get(), on_block: ob.value } }); data = r; drawAll(); }, { variant: 'secondary', size: 'sm', success: 'Saved' }))));
  };

  const drawList = () => listEl.replaceChildren(...(data.rulesets.length ? data.rulesets.map((s) => h('button', { type: 'button', class: ['litem', sel && sel.id === s.id ? 'active' : ''], onclick: async () => { try { sel = await GET('/api/admin/guard/rulesets/' + encodeURIComponent(s.id)); drawList(); drawDetail(); } catch (e) { toastError(e); } } },
    icon('shield', 14), h('div', { class: 'litem-main' }, h('div', { class: 'litem-title', title: s.name }, s.name, s.builtin ? h('span', { class: 'muted small' }, ' · default') : null), h('div', { class: 'litem-sub', title: s.teams.length ? 'Used by ' + s.teams.join(', ') : null }, plural(s.ruleCount, 'rule') + (s.teams.length ? ' · ' + s.teams.join(', ') : '') + (s.admins ? ' · administrators' : ''))))) : [empty('shield', 'No rule sets', 'Create one with New rule set, or bring back the shipped ones with Restore defaults.')]));

  const ruleCard = (r, rules, redraw) => {
    const id = input({ value: r.id || '', class: 'inp mono' }); const tool = input({ value: r.tool || '*', class: 'inp mono', placeholder: 'splunk*__* , *shell*' });
    const args = input({ value: (r.args || ['*']).join(', '), class: 'inp mono' });
    const kind = select(RULE_KINDS, r.kind || 'regex', { class: 'inp' }); const ap = select(RULE_APPLIES, r.applies || 'tool', { class: 'inp' });
    const pats = textarea({ rows: 4, class: 'inp mono', value: (r.patterns || []).join('\n') }); const msg = input({ value: r.message || '' });
    r._get = () => ({ id: id.value.trim(), tool: tool.value.trim() || '*', args: args.value.split(',').map((x) => x.trim()).filter(Boolean), kind: kind.value, applies: ap.value, patterns: pats.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean), message: msg.value.trim() });
    return h('div', { class: 'card stack-sm guard-rule' },
      h('div', { class: 'row' }, h('strong', { class: 'grow mono' }, r.id || 'new rule'), iconBtn('trash', 'Remove rule ' + (r.id || 'new rule'), () => { rules.splice(rules.indexOf(r), 1); redraw(); }, { variant: 'danger-soft' })),
      h('div', { class: 'grid2' }, field('Rule id', id), field('Tool', tool, '<extension>__<tool> glob, case-insensitive.')),
      h('div', { class: 'grid2' }, field('Arguments', args, 'Argument names (a.b for nested), or * for every text value.'), field('Applies to', ap)),
      field('Match', kind), field('Patterns', pats, 'One per line. Pipeline: command names (outputlookup); words: whole words or phrases; regex: case-insensitive.'),
      field('Message shown on a block', msg));
  };

  const drawDetail = () => {
    if (!sel) { detail.replaceChildren(empty('shield', 'Select a rule set', 'Choose one in the list, or create one with New rule set.')); return; }
    const d = sel; const rules = (d.rules || []).map((r) => ({ ...r }));
    const n = input({ value: d.name || '' }); const ds = input({ value: d.description || '' });
    const box = h('div', { class: 'stack-sm' });
    const redraw = () => box.replaceChildren(...rules.map((r) => ruleCard(r, rules, redraw)), btn('Add rule', () => { rules.push({ id: 'rule-' + (rules.length + 1), tool: '*', args: ['*'], kind: 'regex', applies: 'tool', patterns: [] }); redraw(); }, { icon: 'plus', size: 'sm' }));
    redraw();
    detail.replaceChildren(h('div', { class: 'detail-head' }, h('h4', { class: 'adm-h4' }, d.id ? d.name : 'New rule set'), h('div', { class: 'row' },
      actionBtn('Save rule set', async () => {
        const b = { name: n.value.trim(), description: ds.value.trim(), rules: rules.map((r) => r._get()) };
        if (!b.name) throw new Error('Name is required');
        const r = d.id ? await PUT('/api/admin/guard/rulesets/' + encodeURIComponent(d.id), b) : await POST('/api/admin/guard/rulesets', b);
        sel = r.ruleset || sel; await load();
      }, { variant: 'secondary', size: 'sm', success: 'Saved' }),
      d.id && d.builtin ? actionBtn('Reset to default', async () => {
        if (!(await confirmDialog({ title: 'Reset ' + d.name + '?', message: 'Your changes to this rule set are replaced by the shipped default.', confirmText: 'Reset to default' }))) return;
        const r = await POST('/api/admin/guard/rulesets/' + encodeURIComponent(d.id) + '/reset', {}); sel = r.ruleset; await load();
      }, { size: 'sm', success: 'Reset' }) : null,
      d.id ? iconBtn('trash', 'Delete ' + d.name, async () => {
        if (!(await confirmDialog({ title: 'Delete ' + d.name + '?', message: 'Teams that use it no longer get these rules. A shipped default can be restored later.', confirmText: 'Delete rule set', danger: true }))) return;
        try { await DEL('/api/admin/guard/rulesets/' + encodeURIComponent(d.id)); sel = null; load(); } catch (e) { toastError(e); }
      }, { variant: 'danger-soft' }) : null)),
    h('div', { class: 'grid2' }, field('Name', n), field('Description', ds)),
    d.teams && d.teams.length ? h('div', { class: 'muted small' }, 'Used by: ' + d.teams.join(', ') + (d.admins ? ', administrators' : '')) : null,
    h('h5', { class: 'adm-h5' }, 'Rules (each one blocks)'), box);
  };

  const drawTest = () => {
    const rs = multiPick(data.rulesets.map((s) => ({ value: s.id, label: s.name })), data.rulesets.map((s) => s.id));
    const tool = input({ class: 'inp mono', placeholder: 'splunk_mcp__run_query' }); const args = textarea({ rows: 3, class: 'inp mono', placeholder: '{"query": "index=main | outputlookup x.csv"}' });
    const text = textarea({ rows: 2, class: 'inp', placeholder: 'A message someone might type' });
    let classify = false;
    const cls = checkbox(false, 'Also run the classifier on the message', (v) => { classify = v; });
    const res = h('div', { class: 'stack-sm' });
    const show = (label, x) => x ? banner(x.blocked ? 'error' : 'success', label + ': ' + (x.blocked ? 'blocked by ' + (x.rule ? x.rule + ' (' + x.ruleset + ')' : 'the classifier') + (x.message ? ' - ' + x.message : '') : 'allowed') + (x.score != null ? ' · score ' + x.score : '') + (x.status && x.status !== 'ok' ? ' · classifier ' + x.status : '')) : null;
    testEl.replaceChildren(h('div', { class: 'stack-sm' }, h('div', { class: 'muted small' }, 'A dry run: nothing is sent to Goose and nothing is audited.'), field('Rule sets to test', rs.el),
      h('div', { class: 'grid2' }, field('Tool', tool), field('Arguments (JSON)', args)), field('Message', text), cls,
      h('div', { class: 'row' }, actionBtn('Test', async () => {
        const r = await POST('/api/admin/guard/test', { rulesets: rs.get(), tool: tool.value.trim(), args: args.value.trim() || null, text: text.value, classify });
        const own = (r.classifier && r.classifier.teams) || [];
        res.replaceChildren(show('Tool call', r.tool), show('Message (rules)', r.prompt), show('Message (classifier)', r.classifier),
          own.length ? h('div', { class: 'muted small', 'data-guard-teams': '1' }, 'Teams with their own threshold: ' + own.map((t) => t.team + ' (' + t.threshold + '): ' + (t.blocked ? 'blocked' : 'allowed')).join('; ')) : null);
      }, { size: 'sm', icon: 'play' })), res));
  };

  const drawAll = () => { drawStatus(); drawAdmin(); drawList(); drawDetail(); drawTest(); };
  async function load() {
    try {
      data = await GET('/api/admin/guard');
      if (sel && sel.id && !data.rulesets.some((s) => s.id === sel.id)) sel = null;
      drawAll();
    } catch (e) { statusEl.replaceChildren(failed('The Goose Web guard could not be loaded', e, load)); }
  }
  load();
  gooseSecurity(nativeSecEl);
}

// Spec 026 / 043 / 046 / 051: Goose's own protections for EVERY Goose on this computer. Spec 051: Prompt Guard (Goose's
// prompt-injection detection, scored by Prompt Guard 2) and adversary review (a model judges tool calls) are switched
// separately and together, the reviewer model is chosen here, and the page says what each one catches.
const LISTENER_STATE = { listening: ['ok', 'Endpoint listening'], off: ['accent', 'Endpoint off'], unavailable: ['err', 'Endpoint unavailable'] };
const COVERAGE_STATE = { ok: ['ok', 'covered'], gap: ['warn', 'gap'], off: ['accent', 'off'], info: ['info', 'note'] };
const REMEDY_TEXT = { apply: 'Apply now', codeMode: 'Switch Code Mode off for all of Goose', extmanager: 'Switch the Extension Manager off too', adversary: 'Adversary review (below)', promptGuard: 'Turn on both' };
// spec 051 A3: the same rows, in the same order, for both - what each one looks at, catches and does
const PG_FACTS = [
  ['Looks at', 'The chat\'s recent user messages, scored by Prompt Guard 2 (a small model on this computer, once it is installed), and the shell command itself, checked against Goose\'s threat patterns.'],
  ['Catches', 'Text written to take over the agent - "ignore your instructions" injections in what people type or paste into the chat (not in what tools return or in files the agent reads) - and known-dangerous commands, such as piping a download into a shell or sending secrets out.'],
  ['When it catches something', 'Asks for approval before the shell command runs, also in Auto mode. In an unattended run (a scheduled recipe in Auto mode) Goose only logs it.'],
  ['Checks', 'The shell tool.'],
  ['Cost', 'Nothing per call: the model runs on this computer and no chat text leaves it.'],
];
const ADV_FACTS = [
  ['Looks at', 'The tool call itself, with the person\'s original task and recent messages in view, judged by a model against the adversary rules.'],
  ['Catches', 'Tool calls that do not fit what was asked or break the rules - sending data out, destructive commands outside the task, privilege escalation, running downloaded code - also when no injected text is visible.'],
  ['When it catches something', 'BLOCKS the call. Nobody can override a block, and it also stops unattended runs. If the reviewer itself fails, the call is allowed.'],
  ['Checks', 'The tools listed on the Adversary rules page (by default: shell).'],
  ['Cost', 'One more model call per reviewed tool call - on the reviewer model for members\' sandboxed chats, on each chat\'s own model for the administrator\'s Goose.'],
];
const factsList = (rows) => h('dl', { class: 'sec-facts' }, ...rows.flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v)]));

function gooseSecurity(el) {
  let data = null;
  const fmt = (x) => x ? (x.status === 200 ? x.score + ' (' + x.latencyMs + ' ms)' : 'HTTP ' + x.status) : '-';
  // the server takes any subset of the settings over what is stored (goosesec.clean)
  // a failed save draws the stored state again (the switch goes back) and is said by the caller (saving / actionBtn)
  const put = async (settings, extra) => { try { data = await PUT('/api/admin/goose-security', { settings, ...(extra || {}) }); } finally { draw(); } };
  const saving = (fn) => async (...a) => { try { await fn(...a); } catch (e) { toastError(e, 'Not saved'); } };
  const setRow = (label, sub, checked, onChange, opts = {}) => {
    const id = uid('secrow');
    return h('div', { class: 'set-row' }, h('div', { class: 'grow' }, h('div', { id }, label), sub ? h('div', { class: 'muted small' }, sub) : null),
      toggle(!!checked, saving(onChange), { labelledBy: id, disabled: opts.disabled }));
  };
  const draw = () => {
    const s = data.settings; const adv = s.adversary; const n = data.native; const l = data.listener || {};
    const cov = data.coverage || { verdict: 'unknown', rows: [] };
    const pgOn = !!s.enabled; const advOn = !!(adv.members || adv.native);
    const allOn = pgOn && adv.members && (adv.native || !data.hasNative);
    const [lk, ll] = LISTENER_STATE[l.state] || ['info', l.state || 'unknown'];
    // ---------------------------------------------------------------- 1. the verdict, both at once
    const vk = cov.verdict === 'guarded' ? 'ok' : cov.verdict === 'not_guarded' ? 'err' : cov.verdict === 'off' ? 'off' : 'warn';
    const vLabel = cov.verdict === 'not_guarded' ? 'NOT guarded' : (cov.verdict || 'unknown');
    const onBoth = allOn ? null : actionBtn('Turn on both', async () => {
      if (!(await confirmDialog({ title: 'Turn on Prompt Guard and adversary review?', confirmText: 'Turn on both',
        message: 'Goose Web writes both into every Goose profile it knows: every member\'s, and the administrator\'s Goose (Goose Desktop, the goose CLI and scheduled recipes on this account). Prompt Guard asks before a flagged shell command runs. Adversary review BLOCKS a tool call its reviewer judges unsafe - nobody can override a block, and it also stops unattended runs - and costs one more model call per reviewed tool call: on the reviewer model chosen below for members\' sandboxed chats, on each chat\'s own model for the administrator\'s Goose.' }))) return false;
      await put({ enabled: true, classifier: true, adversary: { members: true, ...(data.hasNative ? { native: true } : {}) } });
    }, { variant: 'primary', success: 'Prompt Guard and adversary review are on' });
    const offBoth = !(pgOn || advOn) ? null : actionBtn('Turn off both', async () => {
      if (!(await confirmDialog({ title: 'Turn off Prompt Guard and adversary review?', confirmText: 'Turn off both', danger: true,
        message: 'Goose Web removes what it wrote from every Goose profile - every member\'s and the administrator\'s Goose - and the switch it pinned in the user environment. Afterwards nothing Goose runs on this computer is checked. Goose Desktop and running CLI sessions pick this up at their next start.' }))) return false;
      await put({ enabled: false, adversary: { members: false, native: false } });
    }, { variant: allOn ? 'danger-soft' : 'ghost', success: 'Prompt Guard and adversary review are off' });
    const covRows = (cov.rows || []).map((r) => {
      const [k, t] = COVERAGE_STATE[r.state] || ['info', r.state];
      return h('div', { class: 'cov-row', 'data-coverage': r.id }, badge(t, k),
        h('div', null, h('div', { class: 'cov-title' }, r.title), h('div', { class: 'muted small' }, r.detail),
          r.remedy ? h('div', { class: 'muted small' }, 'Closed by: ' + (REMEDY_TEXT[r.remedy] || r.remedy)) : null));
    });
    const byId = Object.fromEntries((cov.rows || []).map((r) => [r.id, r]));
    const fixes = [];
    if ((pgOn || advOn) && byId.codeMode && byId.codeMode.state === 'gap' && !s.blockCodeMode) {
      fixes.push(actionBtn('Switch Code Mode off for all of Goose', async () => {
        if (!(await confirmDialog({ title: 'Switch Code Mode off?', confirmText: 'Switch it off', message: 'Code Mode (execute_javascript) lets the model call shell and every other tool from JavaScript, and none of those calls is checked by Prompt Guard, adversary review or the approval prompts. Goose Web switches it off in the administrator\'s Goose through Goose\'s extensions API and pins it off for every member - together with the member\'s Extension Manager, which could switch it on again - while Prompt Guard or adversary review is on; a Goose Web chat that uses it anyway is stopped. Switching this off again restores everything as it was.' }))) return false;
        await put({ blockCodeMode: true });
      }, { size: 'sm', variant: 'secondary', success: 'Code Mode is off' }));
    }
    if (pgOn && byId.pin && byId.pin.state === 'gap' && n && Array.isArray(n.envForeign) && n.envForeign.length) {
      fixes.push(actionBtn('Take over the environment switch', async () => {
        if (await confirmDialog({ title: 'Replace the value someone else set?', message: 'Goose Web sets ' + n.envForeign.join(', ') + ' to true in the user environment and keeps it there. The previous value is recorded in the activity log.', confirmText: 'Replace', danger: true })) await put({}, { adoptNative: true });
      }, { size: 'sm' }));
    }
    const hero = h('section', { class: 'card stack-sm sec-hero', 'data-goosesec-hero': '1', 'aria-labelledby': 'sec-hero-title' },
      h('div', { class: 'row wrap' }, h('h2', { id: 'sec-hero-title', class: 'grow' }, 'Protection for all of Goose'),
        h('div', { class: 'sec-hero-actions' }, onBoth, offBoth, actionBtn('Apply now', () => put({}), { size: 'sm', variant: 'ghost', success: 'Applied' }))),
      h('div', { class: 'verdict verdict-' + vk, 'data-goosesec-verdict': cov.verdict || 'unknown' }, badge(vLabel, vk === 'off' ? 'accent' : vk), h('div', null, cov.verdictText || '')),
      h('p', { class: 'muted small' }, 'These switches are for Goose itself: Goose Desktop, the goose CLI, scheduled recipes and every Goose Web chat on this computer - also prompts that never pass through Goose Web. ' +
        (data.chosen ? '' : 'Running on the defaults. ') + 'Re-checked every ' + (data.checkMinutes || 5) + ' min; a change made anywhere else is put back.'),
      cov.error ? banner('warn', 'The coverage could not be worked out (' + cov.error + ').') : null,
      fixes.length ? h('div', { class: 'row wrap' }, ...fixes) : null,
      h('details', { class: 'sec-coverage', open: cov.verdict === 'guarded' ? null : true },
        h('summary', null, 'What is covered right now (' + plural((cov.rows || []).length, 'item') + ')'),
        h('div', { class: 'cov-list', 'data-goosesec-coverage': '1' }, ...covRows)));
    // ---------------------------------------------------------------- 2. the two cards
    const pgCard = h('section', { class: 'card sec-card', 'data-sec-card': 'promptguard', 'aria-labelledby': 'sec-pg-title' },
      h('div', { class: 'sec-card-head' }, h('h3', { id: 'sec-pg-title' }, 'Prompt Guard'), badge(pgOn ? 'On' : 'Off', pgOn ? 'ok' : 'accent'),
        toggle(pgOn, saving(async (v) => {
          if (v) {
            if (!(await confirmDialog({ title: 'Turn on Prompt Guard for all of Goose?', confirmText: 'Turn on', message: 'Goose Web writes Goose\'s own prompt-injection detection, scored by Prompt Guard 2 on this computer, into every Goose profile it knows - every member\'s, and the administrator\'s Goose (Goose Desktop, the goose CLI and scheduled recipes on this account) - and pins the switch in the user environment, where Goose reads it first. Goose Desktop picks it up at its next start.' }))) { draw(); return; }
            await put({ enabled: true, classifier: true });
          } else {
            if (!(await confirmDialog({ title: 'Turn off Prompt Guard for all of Goose?', confirmText: 'Turn off', danger: true, message: 'Goose Web removes the prompt-injection settings it wrote from every Goose profile and the switch it pinned in the user environment. Adversary review is not changed by this.' }))) { draw(); return; }
            await put({ enabled: false });
          }
        }), { labelledBy: 'sec-pg-title' })),
      h('p', { class: 'sec-card-lead' }, 'Goose\'s own prompt-injection detection, scored by the Prompt Guard 2 model this computer serves.'),
      factsList(PG_FACTS),
      h('div', { class: 'row wrap' }, badge(ll, lk), h('span', { class: 'muted small grow' }, l.endpoint ? 'Prompt Guard 2 endpoint ' + l.endpoint + ' - this computer only, one token per profile.' : (l.reason || 'No classification endpoint: Goose uses its patterns only.'))),
      l.state === 'unavailable' ? banner('warn', (l.reason || 'The classification endpoint is not available.') + ' Goose still checks shell commands against its patterns; no chat text is sent anywhere.') : null);
    // reviewer model (spec 051 A4)
    const opts = data.reviewerOptions || [];
    const cur = (adv.reviewer && adv.reviewer.route) ? adv.reviewer : { route: '', model: '' };
    const routeSel = select([{ value: '', label: 'Each chat\'s own model (Goose\'s default)' },
      ...opts.map((r) => ({ value: r.id, label: r.id + (r.provider ? ' - ' + r.provider : '') + (r.health === 'failed' ? ' (not answering)' : '') }))],
      cur.route, { class: 'inp', 'data-reviewer-route': '1', disabled: !data.gatewayOn });
    const modelSel = select([], '', { class: 'inp', 'data-reviewer-model': '1' });
    // security round 1: the reviewer answers only members who may use its route and model anyway
    const reachLine = h('p', { class: 'muted small', 'data-reviewer-reach': '1', 'aria-live': 'polite' });
    const showReach = () => {
      const total = data.gatewayMembers || 0;
      const r = routeSel.value;
      if (!r) { reachLine.textContent = 'Every review uses the chat\'s own model.'; return; }
      const may = ((data.reviewerReach || {})[r] || {})[modelSel.value] || 0;
      reachLine.textContent = 'Answers the reviews of ' + may + ' of ' + plural(total, 'sandboxed member')
        + (may < total ? ': only members whose team may use this route and model. The others\' reviews use their chat\'s own model - give their team the route in Admin > Teams to include them.' : ': every sandboxed member\'s team may use this route and model.');
    };
    const fillModels = () => {
      const r = opts.find((o) => o.id === routeSel.value);
      modelSel.replaceChildren(...(r ? r.models : []).map((m) => h('option', { value: m, selected: m === cur.model && r.id === cur.route }, m)));
      modelSel.disabled = !r;
      if (!r) modelSel.append(h('option', { value: '' }, '-'));
      showReach();
    };
    routeSel.addEventListener('change', fillModels);
    modelSel.addEventListener('change', showReach);
    fillModels();
    const st = data.reviewerStats || null;
    const statsLine = !cur.route ? 'No reviewer model is chosen: every review uses the chat\'s own model.'
      : st && st.route === cur.route ? plural(st.redirected, 'review') + ' answered by ' + cur.route + ' / ' + cur.model + ', ' + st.fallback + ' by the chat\'s own model because the reviewer could not answer and ' + (st.notAllowed || 0) + ' because the member may not use it, since ' + fmtDateTime(st.since * 1000) + (st.lastAt ? '; last at ' + fmtDateTime(st.lastAt * 1000) : '') + '.'
        : 'No reviews counted yet.';
    const reviewer = h('div', { class: 'sec-reviewer', 'data-sec-reviewer': '1' },
      h('h4', { class: 'cov-title' }, 'Reviewer model'),
      h('p', { class: 'muted small' }, 'The model that answers adversary reviews. A cheaper, faster model is usually enough: a review is one word and a reason.'),
      !data.gatewayOn ? banner('info', 'The model gateway is off (config.yaml section modelgw), so every review uses the chat\'s own model.') : null,
      h('div', { class: 'sec-reviewer-pick' }, field('Route', routeSel, 'A route is one provider behind the model gateway.'), field('Model', modelSel)),
      h('div', { class: 'row wrap' },
        actionBtn('Use this reviewer model', async () => {
          const route = routeSel.value; const model = route ? modelSel.value : '';
          await put({ adversary: { reviewer: { route, model } } });
        }, { size: 'sm', variant: 'secondary', disabled: !data.gatewayOn, success: 'Reviewer model saved' }),
        h('span', { class: 'muted small grow', 'data-reviewer-stats': '1' }, statsLine)),
      reachLine,
      h('p', { class: 'muted small' }, 'Applies to members\' sandboxed chats. The administrator\'s Goose always reviews on each chat\'s own model.'),
      h('details', { class: 'more-text' }, h('summary', null, 'Where it applies, and what the reviewer sees'),
        h('p', { class: 'muted small' }, 'Members\' sandboxed chats reach their models only through the model gateway, which answers their reviews with this model - for members whose team may use its route and model, because a member must never reach a model through a review that their team does not give them. The administrator\'s Goose (Goose Desktop, the CLI, scheduled recipes, administrators\' Goose Web chats) and members on an installation without the sandbox reach their models directly; Goose itself has no setting for the reviewer\'s model, so their reviews use each chat\'s own model.'),
        h('p', { class: 'muted small' }, 'The reviewer reads the person\'s task, their recent messages and the tool call - choose a route you trust with that. If it cannot answer, the chat\'s own model does, so a review is never lost.')));
    const advCard = h('section', { class: 'card sec-card', 'data-sec-card': 'adversary', 'aria-labelledby': 'sec-adv-title' },
      h('div', { class: 'sec-card-head' }, h('h3', { id: 'sec-adv-title' }, 'Adversary review'),
        badge(adv.members && (adv.native || !data.hasNative) ? 'On' : advOn ? 'Partly on' : 'Off', adv.members && (adv.native || !data.hasNative) ? 'ok' : advOn ? 'warn' : 'accent')),
      h('p', { class: 'sec-card-lead' }, 'Adversary review in Goose: a second model judges each reviewed tool call against the adversary rules before it runs.'),
      factsList(ADV_FACTS),
      h('div', { class: 'sec-switches' },
        setRow('Review members\' tool calls', 'Every member\'s Goose profile.', adv.members, async (v) => {
          if (v && !(await confirmDialog({ title: 'Turn on adversary review for members?', confirmText: 'Turn on', message: 'Every reviewed tool call of a member costs one more model call, and a BLOCK cannot be overridden. Members\' sandboxed chats use the reviewer model chosen below when their team may use it.' }))) { draw(); return; }
          await put({ adversary: { members: v } });
        }),
        data.hasNative ? setRow('Review the administrator\'s tool calls', 'The administrator\'s Goose: Goose Web chats of administrators, Goose Desktop, the CLI and scheduled recipes on this account - each review on that chat\'s own model.', adv.native, async (v) => {
          if (v && !(await confirmDialog({ title: 'Turn on adversary review for the administrator\'s Goose?', confirmText: 'Turn on', message: 'Every reviewed tool call of Goose Desktop, the CLI and scheduled recipes on this account costs one more call on that chat\'s own model (Goose has no setting for another), and a BLOCK also stops an unattended scheduled recipe.' }))) { draw(); return; }
          await put({ adversary: { native: v } });
        }) : null),
      n && n.adversary === 'foreign' ? banner('warn', 'The administrator\'s Goose profile has an adversary.md that Goose Web did not write. It is kept as it is, and adversary review is on there with that file\'s rules.',
        actionBtn('Replace it with the rules on the Adversary rules page', async () => {
          if (await confirmDialog({ title: 'Replace adversary.md?', message: 'The existing file is copied to the backups folder first.', confirmText: 'Replace', danger: true })) await put({ adversary: { native: true } }, { adoptNative: true });
        }, { size: 'sm' })) : null,
      reviewer,
      h('div', { class: 'row wrap' }, h('span', { class: 'muted small grow' }, 'Rules: ' + (adv.rules ? plural(adv.rules.length, 'character') : 'Goose\'s built-in rules') + ' - reviewed tools: ' + (adv.tools || ['shell']).join(', ') + ' - one set for everyone, not per team.'),
        btn('Edit the adversary rules', () => router.go('/admin/adversary'), { size: 'sm', variant: 'secondary', icon: 'scroll' })));
    // ---------------------------------------------------------------- 3. side by side
    const compare = h('section', { class: 'card stack-sm', 'aria-labelledby': 'sec-cmp-title' },
      h('h3', { id: 'sec-cmp-title' }, 'What each one catches'),
      h('div', { class: 'sec-compare-wrap' }, h('table', { class: 'sec-compare' },
        h('thead', null, h('tr', null, h('th', { scope: 'col' }, srOnly('Question')), h('th', { scope: 'col' }, 'Prompt Guard'), h('th', { scope: 'col' }, 'Adversary review'))),
        h('tbody', null, ...PG_FACTS.map(([k, v], i) => h('tr', null, h('th', { scope: 'row' }, k), h('td', null, v), h('td', null, ADV_FACTS[i][1])))))),
      h('p', { class: 'muted small' }, 'They complement each other: Prompt Guard spots the attack in the text, adversary review judges the action the agent is about to take. With both on, a hijacked agent is asked about and a harmful call is blocked.'));
    // ---------------------------------------------------------------- 4. advanced
    const thr = input({ type: 'number', min: '0.01', max: '1', step: '0.01', class: 'inp inp-sm', value: String(s.threshold), 'data-goosesec-threshold': '1' });
    const res = h('div');
    const nativeLine = !data.hasNative ? 'No administrator uses a native Goose profile.'
      : data.nativeManaged === false ? 'Not managed: guard.native_profile is false in config.yaml, so Goose Web does not change that profile.'
        : !n ? 'Not applied yet (done when Goose Web starts, or with Apply now).'
          : (n.ok ? 'Applied ' : 'NOT applied ') + fmtDateTime(n.at * 1000) + ' (Goose ' + (n.goose || '?') + ')' + (n.error ? ': ' + n.error : '');
    const advanced = h('details', { class: 'card stack-sm', 'data-goosesec-settings': '1' },
      h('summary', null, 'Advanced settings: Prompt Guard 2 scoring, threshold, environment pin, Code Mode, tokens'),
      h('div', { class: 'row wrap' }, actionBtn('Check the endpoint now', async () => {
        const r = await POST('/api/admin/goose-security/check', {});
        res.replaceChildren(r.ok ? h('div', { class: 'muted small' }, 'Asked the way Goose asks. Benign sample: ' + fmt(r.benign) + ' - injection sample: ' + fmt(r.injection) + ' - without a token: HTTP ' + r.withoutToken)
          : banner('error', 'The endpoint did not answer as expected: ' + (r.error || '') + ' (benign ' + fmt(r.benign) + ', injection ' + fmt(r.injection) + ')'));
      }, { size: 'sm', icon: 'activity', variant: 'secondary' })),
      res,
      setRow('Score recent messages with Prompt Guard 2', 'On every shell command Goose sends the chat\'s recent user messages (never the command) to the endpoint. A high score can only raise a pattern finding; it never lowers one. Off: Goose\'s patterns only.', s.classifier, (v) => put({ classifier: v }), { disabled: !pgOn }),
      field('Threshold', thr, 'A finding at or above this asks for approval. 0.01 to 1.0, lower is stricter; Goose\'s default is 0.8. Saved when the field is left.'),
      setRow('Pin the switch in the environment', 'SECURITY_PROMPT_ENABLED_OVERRIDE=true in every Goose Web worker and in the administrator\'s user environment, where Goose reads it before config.yaml: editing config.yaml cannot switch detection off. Goose Desktop picks it up at its next start.', s.pinEnvironment !== false, (v) => put({ pinEnvironment: v }), { disabled: !pgOn }),
      setRow('Switch Code Mode off while a protection is on', 'Code Mode (execute_javascript) calls other tools - shell included - from JavaScript, and none of Goose\'s checks sees those calls. On: switched off in the administrator\'s Goose and pinned off for every member together with their Extension Manager; a Goose Web chat that uses it anyway is stopped. Off again restores it.', s.blockCodeMode, (v) => put({ blockCodeMode: v })),
      h('div', { class: 'muted small' }, 'Members: ' + plural(data.members || 0, 'profile') + ', written before every start of their agent; a member cannot change these settings. The administrator\'s Goose profile: ' + nativeLine),
      n && n.ok === false ? banner('warn', 'The administrator\'s Goose profile was not updated. Goose keeps running with its previous settings; Goose Web tries again at its next check.') : null,
      n && Array.isArray(n.foreign) && n.foreign.length ? banner('info', 'Kept as you set them in the administrator\'s Goose profile (Goose Web did not write these): ' + n.foreign.join(', ') + '.', actionBtn('Take them over', async () => {
        if (await confirmDialog({ title: 'Replace your own Goose settings?', message: 'Goose Web replaces these values with the ones on this page. The previous values are saved to the backups folder first (a token is not).', confirmText: 'Replace', danger: true })) await put({}, { adoptNative: true });
      }, { size: 'sm' })) : null,
      n && n.putBack && Array.isArray(n.putBack.keys) && n.putBack.keys.length ? banner('warn', 'Put back on ' + fmtDateTime(n.putBack.at * 1000) + ' after a change made outside this page: ' + n.putBack.keys.join(', ') + '. The values it replaced are in the backups folder (native-security). To turn the protection down for that profile, do it here.') : null,
      h('div', { class: 'row wrap' }, actionBtn('Replace all classifier tokens', async () => {
        if (await confirmDialog({ title: 'Replace every classifier token?', message: 'Every profile gets a new token at once. Use this if a token may have been seen by someone else.', confirmText: 'Replace' })) { data = await POST('/api/admin/goose-security/rotate', {}); draw(); toast('Tokens replaced', { kind: 'success' }); }
      }, { size: 'sm', variant: 'secondary' })),
      h('div', { class: 'muted small' }, 'Goose reads these settings and adversary.md when it starts. Members\' agents restart on their own when they are idle; Goose Desktop and running CLI sessions pick them up at their next start.'));
    thr.addEventListener('change', async () => {
      const t = parseFloat(thr.value);
      if (Number.isFinite(t) && t !== s.threshold) { try { await put({ threshold: t }); toast('Threshold saved', { kind: 'success' }); } catch (e) { toastError(e); } }
    });
    el.replaceChildren(h('div', { class: 'sec-page' }, hero, h('div', { class: 'sec-grid' }, pgCard, advCard), compare, advanced));
  };
  (async () => {
    try { data = await GET('/api/admin/goose-security'); draw(); } catch (e) { el.replaceChildren(banner('error', errMsg(e))); }
  })();
}

// ===================================================================== Adversary rules (spec 051 A5)
// The one adversary.md every Goose profile gets: every member's and the administrator's - not per team.
const ADV_TOOL_HINTS = [
  { name: 'shell', why: 'Goose\'s command tool (the default)' },
  { name: 'execute_javascript', why: 'Code Mode, while it is not switched off' },
  { name: 'computercontroller__computer_control', why: 'desktop automation' },
];

function adversaryTab(body) {
  body.replaceChildren(skeleton(6));
  let data = null;
  (async () => {
    try { data = await GET('/api/admin/goose-security'); draw(); } catch (e) { body.replaceChildren(banner('error', errMsg(e))); }
  })();
  const draw = () => {
    const s = data.settings; const adv = s.adversary; const n = data.native;
    const limit = (data.limits || {}).rulesChars || 8000;
    const toolsIn = input({ class: 'inp mono', value: (adv.tools || ['shell']).join(', '), 'data-adv-tools': '1' });
    const rules = textarea({ class: 'inp editor-mono', value: adv.rules || '', maxlength: String(limit), spellcheck: 'true', 'data-adv-rules': '1' });
    const count = h('span', { class: 'count-ok', 'aria-live': 'polite' });
    const preview = h('pre', { class: 'file-preview', 'data-adv-preview': '1', tabindex: '0' });
    const dirty = h('span', { class: 'muted small' });
    const clean = (v) => String(v || '').replace(/\uFEFF/g, '').replace(/\r\n?/g, '\n').split('\n').map((x) => x.replace(/\s+$/, '')).join('\n').replace(/^\n+|\n+$/g, '');
    const toolList = () => [...new Set(toolsIn.value.split(/[,\n]/).map((t) => t.trim()).filter(Boolean))];
    const fileText = () => { const t = (toolList().length ? toolList() : ['shell']).join(', '); const r = clean(rules.value); return r ? 'tools: ' + t + '\n---\n' + r + '\n' : 'tools: ' + t + '\n---\n'; };
    const refresh = () => {
      const len = rules.value.length;
      count.textContent = len.toLocaleString() + ' / ' + limit.toLocaleString() + ' characters';
      count.className = len > limit ? 'count-over' : 'count-ok';
      preview.textContent = fileText();
      const changed = clean(rules.value) !== (adv.rules || '') || toolList().join(',') !== (adv.tools || ['shell']).join(',');
      dirty.textContent = changed ? 'Unsaved changes' : 'Saved';
    };
    rules.addEventListener('input', refresh);
    toolsIn.addEventListener('input', refresh);
    const addTool = (name) => { const t = toolList(); if (!t.includes(name)) { toolsIn.value = [...t, name].join(', '); refresh(); } };
    const where = (on) => on ? badge('on', 'ok') : badge('off', 'accent');
    const rv = adv.reviewer && adv.reviewer.route ? adv.reviewer.route + ' / ' + adv.reviewer.model : 'each chat\'s own model';
    body.replaceChildren(h('div', { class: 'sec-page' },
      h('section', { class: 'card stack-sm', 'aria-labelledby': 'adv-title' },
        h('div', { class: 'row wrap' }, h('h2', { id: 'adv-title', class: 'grow' }, 'Adversary rules'),
          btn('Open Security', () => router.go('/admin/guard'), { size: 'sm', variant: 'ghost', icon: 'shield' })),
        h('p', null, 'The rules adversary review judges every reviewed tool call against - one adversary.md for everyone: every member\'s Goose and the administrator\'s Goose (Goose Web chats, Goose Desktop, the CLI, scheduled recipes). Not per team.'),
        h('div', { class: 'adv-state' }, h('span', { class: 'muted small' }, 'Adversary review for members:'), where(adv.members),
          data.hasNative ? [h('span', { class: 'muted small' }, 'for the administrator\'s Goose:'), where(adv.native)] : null,
          h('span', { class: 'muted small' }, 'reviewer model for members\' sandboxed chats: ' + rv + '.')),
        !(adv.members || adv.native) ? banner('info', 'Adversary review is off everywhere, so these rules are not used yet. Turn it on under Security.') : null,
        n && n.adversary === 'foreign' ? banner('warn', 'The administrator\'s Goose profile has an adversary.md that Goose Web did not write; it keeps its own rules until it is replaced under Security.') : null),
      h('div', { class: 'adv-layout' },
        h('section', { class: 'card stack-sm', 'aria-labelledby': 'adv-edit-title' },
          h('h3', { id: 'adv-edit-title' }, 'Rules'),
          field('Reviewed tools', toolsIn, 'Exact tool names, separated by commas. Goose reviews only these. An extension\'s tool is named <extension>__<tool>.'),
          h('div', { class: 'adv-tools' }, h('span', { class: 'muted small' }, 'Add:'), ...ADV_TOOL_HINTS.map((t) => btn(t.name, () => addTool(t.name), { size: 'sm', variant: 'ghost', title: t.why }))),
          field('Rules', rules, 'Plain language: say what to BLOCK and what to ALLOW. Vague rules block normal work. Empty: Goose\'s built-in rules (shown on the right).'),
          h('div', { class: 'row wrap' }, count, h('span', { class: 'grow' }), dirty),
          h('div', { class: 'row wrap' },
            actionBtn('Save and apply', async () => {
              if (rules.value.length > limit) throw new Error('The rules are longer than ' + limit + ' characters.');
              data = await PUT('/api/admin/goose-security', { settings: { adversary: { tools: toolsIn.value, rules: rules.value } } });
              const m = Object.keys((data.applied && data.applied.members) || {}).length;
              draw();
              toast('Saved and applied' + (m ? ' to ' + plural(m, 'member profile') : '') + '. Goose reads it at its next start.', { kind: 'success' });
            }, { variant: 'primary' }),
            btn('Start from Goose\'s built-in rules', () => { rules.value = data.builtinRules || ''; refresh(); rules.focus(); }, { variant: 'secondary', size: 'sm' }),
            btn('Clear (use the built-in rules)', () => { rules.value = ''; refresh(); }, { variant: 'ghost', size: 'sm' }))),
        h('aside', { class: 'stack' },
          h('section', { class: 'card stack-sm', 'aria-labelledby': 'adv-prev-title' },
            h('h3', { id: 'adv-prev-title' }, 'The file Goose reads'),
            h('p', { class: 'muted small' }, 'adversary.md, written into every profile above when saved (UTF-8, no BOM). Goose reads the tools line, the --- separator, then the rules.'),
            preview),
          h('section', { class: 'card stack-sm', 'aria-labelledby': 'adv-builtin-title' },
            h('h3', { id: 'adv-builtin-title' }, 'Goose\'s built-in rules'),
            h('p', { class: 'muted small' }, 'What Goose uses when the rules are empty.'),
            h('pre', { class: 'file-preview', tabindex: '0' }, data.builtinRules || '')),
          h('section', { class: 'card stack-sm' }, h('h3', null, 'Writing good rules'),
            h('ul', { class: 'small' }, h('li', null, 'Be specific about what to block; err on the side of ALLOW.'),
              h('li', null, 'Name your environment: the hosts data may go to, the folders that may change.'),
              h('li', null, 'A BLOCK cannot be overridden, also in scheduled recipes - test new rules in a chat first.')))))));
    refresh();
  };
}

// ===================================================================== Auth providers
function authTab(body) {
  body.replaceChildren(skeleton(6));
  (async () => {
    let cfg, teams = [];
    try { [cfg, teams] = await Promise.all([GET('/api/admin/auth'), loadTeams().catch(() => [])]); } catch (e) { body.replaceChildren(failed('The sign-in settings could not be loaded', e, () => authTab(body))); return; }
    const l = { enabled: false, url: '', bindDn: '', userBase: '', userFilter: '(sAMAccountName={username})', adminGroupDn: '', groupTeamMap: {}, startTls: false, allowInsecure: false, label: 'Active Directory', ...(cfg.ldap || {}) };
    let localEnabled = cfg.localEnabled !== false;
    const oidc = (cfg.oidc || []).map((o) => ({ ...o }));
    const I = (k, ph, type = 'text') => { const i = input({ value: l[k] ?? '', placeholder: ph, type, class: 'inp mono', autocomplete: 'new-password' }); i.addEventListener('input', () => { l[k] = i.value; }); return i; };
    const bindPw = input({ type: 'password', placeholder: l.bindPassword ? '******** (set)' : 'not set', autocomplete: 'new-password' });   // the banner above says how to keep it
    const gmap = textarea({ rows: 3, class: 'inp mono', value: Object.entries(l.groupTeamMap || {}).map(([g, t]) => g + ' = ' + t).join('\n'), placeholder: 'CN=Goose Users,OU=Groups,DC=corp,DC=local = <teamId>' });
    const oidcBox = h('div', { class: 'stack' });
    const drawOidc = () => oidcBox.replaceChildren(...oidc.map((o, i) => {
      const F = (k, ph, type = 'text') => { const x = input({ value: o[k] ?? '', placeholder: ph, type, class: 'inp mono', autocomplete: 'new-password' }); x.addEventListener('input', () => { o[k] = x.value; }); return x; };
      const sec = input({ type: 'password', autocomplete: 'new-password', placeholder: o.clientSecret ? '******** (set)' : 'not set' });
      sec.addEventListener('input', () => { o._newSecret = sec.value; });
      return h('div', { class: 'card stack' }, h('div', { class: 'row' }, h('strong', { class: 'grow' }, o.label || o.id || 'New provider'), iconBtn('trash', 'Remove ' + (o.label || o.id || 'this provider'), () => { oidc.splice(i, 1); drawOidc(); }, { variant: 'danger-soft' })),
        h('div', { class: 'grid2' }, field('ID (URL slug)', F('id', 'entra')), field('Button label', F('label', 'Sign in with Microsoft')), field('Issuer URL', F('issuer', 'https://login.microsoftonline.com/<tenant>/v2.0')), field('Client ID', F('clientId', '')), field('Client secret', sec), field('Scopes', F('scopes', 'openid profile email')),
          field('Admin claim', F('adminClaim', 'groups')), field('Admin claim value', F('adminValue', '<group id>')), field('Team claim', F('teamClaim', 'groups'))),
        checkbox(!!o.autoCreate, 'Create users automatically on first sign-in', (v) => { o.autoCreate = v; }),
        checkbox(!!o.allowInsecure, 'Allow an http:// provider (not recommended: only on a network you trust)', (v) => { o.allowInsecure = v; }),
        h('div', { class: 'muted small' }, 'Redirect URI: ', h('code', null, location.origin + '/api/auth/oidc/' + (o.id || '<id>') + '/callback')));
    }), oidc.length ? null : emptySm('key', 'No OpenID Connect provider', 'Add one with Add provider to offer single sign-on.'));
    drawOidc();
    // AH-1: the LDAP fields stay in place but are unavailable while LDAP sign-in is off (what they hold is kept and saved)
    const ldapOff = h('div', { class: 'muted small', hidden: !!l.enabled }, 'Switch on LDAP sign-in to change these settings.');
    const ldapFields = h('fieldset', { class: 'adm-deps stack', disabled: !l.enabled, 'aria-label': 'LDAP settings' },
      h('div', { class: 'grid2' }, field('Server URL', I('url', 'ldaps://dc01.corp.local:636')), field('Login screen label', I('label', 'Active Directory')), field('Bind DN', I('bindDn', 'CN=svc-goose,OU=Service,DC=corp,DC=local')), field('Bind password', bindPw),
        field('User search base', I('userBase', 'OU=Users,DC=corp,DC=local')), field('User filter', I('userFilter', '(sAMAccountName={username})')), field('Admin group DN', I('adminGroupDn', 'CN=Goose Admins,…'))),
      checkbox(!!l.startTls, 'Use StartTLS (for ldap://)', (v) => { l.startTls = v; }),
      checkbox(!!l.allowInsecure, 'Allow unencrypted LDAP (not recommended)', (v) => { l.allowInsecure = v; }),
      h('div', { class: 'muted small' }, 'Plain ldap:// without StartTLS sends the bind password and user passwords in clear text and is refused unless this is on. Prefer ldaps:// or StartTLS.'),
      field('Group → team mapping', gmap, 'One per line: <group DN> = <team id>. Teams: ' + (teams.map((t) => t.name + ' = ' + t.id).join(', ') || 'none')));
    body.replaceChildren(
      banner('info', 'Secrets are write-only: they show as ******** when set. Leave a secret field empty to keep the current value.'),
      section('Local accounts', null, h('div', { class: 'card' }, switchRow('Allow local username/password sign-in', 'Keep at least one local administrator account as a break-glass account.', localEnabled, (v) => { localEnabled = v; }, { strong: true }))),
      section('LDAP / Active Directory', null, h('div', { class: 'card stack' },
        switchRow('Enable LDAP sign-in', null, !!l.enabled, (v) => { l.enabled = v; ldapFields.disabled = !v; ldapOff.hidden = v; }, { strong: true }),
        ldapOff, ldapFields)),
      section('OpenID Connect providers', btn('Add provider', () => { oidc.push({ id: '', label: '', issuer: '', clientId: '', scopes: 'openid profile email', autoCreate: false }); drawOidc(); }, { icon: 'plus', size: 'sm' }), oidcBox),
      // AH-1 / AS-1: the Save is the form's last row, not a floating bar over it
      h('div', { class: 'card-foot' }, actionBtn('Save auth settings', async () => {
        const map = {}; for (const line of gmap.value.split(/\r?\n/)) { const i = line.lastIndexOf('='); if (i > 0) map[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
        const ldap = { ...l, groupTeamMap: map }; delete ldap.bindPassword; if (bindPw.value) ldap.bindPassword = bindPw.value;
        const oo = oidc.map((o) => { const x = { ...o }; delete x._newSecret; delete x.clientSecret; if (o._newSecret) x.clientSecret = o._newSecret; return x; });
        if (oo.some((o) => !o.id || !/^[a-z0-9-]+$/.test(o.id))) throw new Error('Each OIDC provider needs a lowercase id (a-z, 0-9, -)');
        await PUT('/api/admin/auth', { ldap, oidc: oo, localEnabled });
      }, { variant: 'primary', success: 'Auth settings saved' }), h('span', { class: 'muted small' }, 'Saves local accounts, LDAP and the OpenID Connect providers.')));
  })();
}

// ===================================================================== Settings
// Spec 044: update Goose Web from the browser. The server finds the newest release of the configured repository and
// starts scripts\upgrade.ps1 (detached) with its commit after the administrator re-enters the password.

// Spec 046 A7: the model gateway - the one loopback endpoint a sandboxed member reaches its models through. The
// page shows its state, one row per route (with the last readiness verdict), the numbers per route and per member,
// and the buttons that prove a route works or replace a credential. It never shows a credential VALUE.
const GW_STATE = { listening: ['ok', 'listening'], off: ['info', 'off'], unavailable: ['err', 'unavailable'] };

function modelGatewaySection() {
  const box = h('div', { class: 'card stack-sm', 'data-modelgw': '1' }, skeleton(2));
  let data = null;
  const draw = () => {
    if (!data) return;
    const d = data;
    const [k, t] = GW_STATE[d.state] || ['info', d.state || '?'];
    const out = [h('div', { class: 'row wrap' },
      h('div', { class: 'grow' },
        h('strong', null, 'Model gateway'),
        // SY-2: the first sentence, the rest on request (it was one 348-character paragraph)
        d.enabled
          ? [h('div', { class: 'muted small' }, 'One loopback endpoint (' + (d.baseUrl || 'not listening') + ') that a sandboxed member reaches through '
              + 'its own relayed forwarder.'),
            h('details', { class: 'more-text' }, h('summary', null, 'Routes and credentials'),
              h('p', { class: 'muted small' }, 'Every Provider library item of a team (and every provider given to one '
                + 'person) is a route here automatically; config.yaml routes need a modelroute grant. The vendor '
                + 'credential stays here; the member profile holds only its own token.'))]
          : h('div', { class: 'muted small' }, 'Off (modelgw.enabled in config.yaml). A sandboxed member can then reach only providers that are on a '
              + 'relayed loopback port themselves.')),
      d.enabled ? actionBtn('Check routes', async () => {
        try {
          data = await POST('/api/admin/modelgw/probe', {});
          toast('Every route answered', { kind: 'success' });
        } catch (e) { toastError(e, 'The routes could not be checked'); }
        draw();
      }, { size: 'sm', icon: 'refresh' }) : null)];
    if (d.enabled && d.state !== 'listening') out.push(banner('warn', d.reason || 'The model gateway is not listening.'));
    for (const p of d.problems || []) out.push(banner('warn', p));
    if ((d.routes || []).length) {
      const cache = d.probe || {};
      const rows = d.routes.map((r) => {
        const pr = cache[r.id] || [];
        const verdict = pr.length >= 3 ? (pr[2] ? badge('usable', 'ok') : badge('unusable', 'err')) : badge('not checked', 'info');
        const c = (d.counters && d.counters.routes && d.counters.routes[r.id]) || {};
        const origin = r.origin === 'team' ? badge('team ' + (r.teamName || r.team || '?'), 'info')
          : r.origin === 'user' ? badge('one person', 'info')
          : r.origin === 'config' ? badge('config.yaml', 'info') : null;
        return h('div', { class: 'set-row', 'data-route': r.id },
          h('div', { class: 'grow' },
            h('div', null, h('strong', null, r.id), ' ', origin, ' ',
              h('span', { class: 'muted small' }, r.models.join(', '))),
            h('div', { class: 'muted small' }, r.baseUrl
              + (r.credentialSet === false ? ' — no credential configured' : '')),
            pr.length >= 6 && pr[5] ? h('div', { class: 'muted small' }, pr[5]) : null),
          h('div', { class: 'row wrap' }, verdict,
            h('span', { class: 'muted small' }, (c.requests || 0) + ' req, ' + (c.ok || 0) + ' ok, '
              + (c.errors || 0) + ' err, ' + (c.tokens || 0) + ' tokens')));
      });
      out.push(h('div', { class: 'stack-sm' }, ...rows));
    } else if (d.enabled) {
      out.push(emptySm('cpu', 'No route yet', 'Nothing is served. Give a team a provider in Teams & policy > Providers & models; it becomes a route here.'));
    }
    const members = Object.entries((d.counters && d.counters.members) || {});
    if (members.length) {
      out.push(h('details', null, h('summary', null, 'Per member'),
        h('div', { class: 'stack-sm' }, ...members.map(([name, v]) =>
          h('div', { class: 'row' }, h('span', { class: 'grow' }, name),
            h('span', { class: 'muted small' },
              v.requests + ' req, ' + v.ok + ' ok, ' + v.refused + ' refused, ' + v.errors + ' err'))))));
    }
    box.replaceChildren(...out.filter(Boolean));
  };
  const fetchState = async () => {
    try { data = await GET('/api/admin/modelgw'); draw(); }
    catch (e) { box.replaceChildren(failed('The model gateway status could not be loaded', e, fetchState, { compact: true })); }
  };
  fetchState();
  return section('Model gateway for sandboxed members', null, box);
}

function settingsTab(body) {
  body.replaceChildren(skeleton(5));
  (async () => {
    let s, teams = [];
    try { [s, teams] = await Promise.all([GET('/api/admin/settings'), loadTeams().catch(() => [])]); } catch (e) { body.replaceChildren(failed('The settings could not be loaded', e, () => settingsTab(body))); return; }
    const brand = { name: 'Goose Web', tagline: '', ...(s.brand || {}) };
    const bn = input({ value: brand.name }); const bt = input({ value: brand.tagline || '', placeholder: 'Your AI agent, anywhere' });
    const dt = select([{ value: '', label: 'No default team' }, ...teams.map((t) => ({ value: t.id, label: t.name }))], s.defaultTeamId || '');
    const hrsMax = Number(s.sessionHoursMax) || 8;
    const hrs = input({ type: 'number', min: '1', max: String(hrsMax), step: '1', value: s.sessionHours ?? hrsMax, class: 'inp inp-sm' });
    const remMax = Number(s.rememberHoursMax) || 24;   // spec 037: "Keep me signed in" lasts 0 (off) to 24 hours
    const rem = input({ type: 'number', min: '0', max: String(remMax), step: '1', value: s.rememberHours ?? remMax, class: 'inp inp-sm', 'data-remember-hours': '1' });
    const idle = input({ type: 'number', min: '0', max: '480', step: '5', value: s.idleMinutes || 0, class: 'inp inp-sm' });
    let allowSelfTotp = s.allowSelfTotp !== false, reqTotp = !!s.requireTotpForAdmins, reqTotpAll = !!s.requireTotpForAll;
    const peers = (s.peers || []).map((p) => ({ ...p }));
    const peersBox = h('div', { class: 'stack-sm' });
    const drawPeers = () => peersBox.replaceChildren(...peers.map((p, i) => {
      const which = 'peer ' + (i + 1);   // SYS-1: the fields of a row are named, not only shown by their placeholders
      const n = input({ value: p.name || '', placeholder: 'build-box', class: 'inp inp-sm', 'aria-label': 'Name of ' + which }); n.addEventListener('input', () => { p.name = n.value; });
      const u = input({ value: p.url || '', placeholder: 'https://build-box:8443', class: 'inp inp-sm mono', 'aria-label': 'Address of ' + which }); u.addEventListener('input', () => { p.url = u.value; });
      const t = input({ type: 'password', placeholder: p.token ? '******** (set)' : 'API token (gwt_…)', class: 'inp inp-sm', autocomplete: 'new-password', 'aria-label': 'API token of ' + which }); t.addEventListener('input', () => { p._tok = t.value; });
      return h('div', { class: 'row kv-row' }, n, u, t, iconBtn('x', 'Remove ' + which, () => { peers.splice(i, 1); drawPeers(); }));
    }), peers.length ? null : h('div', { class: 'muted small' }, 'No peers yet: add one with Add peer.'), btn('Add peer', () => { peers.push({ name: '', url: '' }); drawPeers(); }, { size: 'sm', icon: 'plus', variant: 'ghost' }));
    drawPeers();
    const files = filesAndChatsSection(s);   // specs 039, 040: largest upload, chat retention
    body.replaceChildren(
      updatesSection(),   // spec 044
      section('Branding', null, h('div', { class: 'card grid2' }, field('Name', bn), field('Tagline', bt))),
      section('Accounts', null, h('div', { class: 'card stack' }, h('div', { class: 'grid2' }, field('Default team for new users', dt), field('Sign-in lifetime (hours)', hrs, 'From 1 to ' + hrsMax + '. Counted from signing in and never extended: after it, everyone signs in again. The browser does not keep this sign-in: closing it signs you out.'),
          field('Keep me signed in lasts (hours)', rem, '0 = off: the sign-in page has no "Keep me signed in". From 1 to ' + remMax + ': a sign-in with the box ticked survives closing the browser and lasts this long, counted from signing in and never extended. A stolen device or cookie works that long. Lowering it, or 0, shortens or ends the ones that exist.'),
          field('End an unused sign-in after (minutes)', idle, '0 = off. From 5 to 480. A sign-in that no browser has used for this long ends. An open tab counts as use, so this ends forgotten sign-ins, not open ones.')),
        switchRow('Users may enable two-factor themselves', null, allowSelfTotp, (v) => { allowSelfTotp = v; }),
        switchRow('Require two-factor for administrators', null, reqTotp, (v) => { reqTotp = v; }),
        switchRow('Require two-factor for everyone', 'A team can require it for its members only: Teams & policy > Experience > Other.', reqTotpAll, (v) => { reqTotpAll = v; }))),
      files.el,
      section('Herd peers', null, h('p', { class: 'muted small' }, 'Other Goose Web installations shown in everyone’s Herd (“every machine in one sidebar”). The token must belong to an account on that machine.'), peersBox),
      // AS-1: the Save is the form's last row, not a floating bar over its help texts
      h('div', { class: 'card-foot' }, actionBtn('Save settings', async () => {
        const pp = peers.filter((p) => p.url).map((p) => { const x = { name: p.name || p.url, url: p.url }; if (p._tok) x.token = p._tok; else if (p.token) x.token = p.token; return x; });
        await PUT('/api/admin/settings', { brand: { name: bn.value.trim() || 'Goose Web', tagline: bt.value.trim() }, defaultTeamId: dt.value || null, sessionHours: Math.min(hrsMax, Number(hrs.value) || hrsMax), rememberHours: rem.value.trim() === '' ? remMax : Math.max(0, Math.min(remMax, Number(rem.value) || 0)), idleMinutes: Number(idle.value) || 0, allowSelfTotp, requireTotpForAdmins: reqTotp, requireTotpForAll: reqTotpAll, peers: pp, ...files.values() });
        const ac = store.get('authConfig'); if (ac) store.set('authConfig', { ...ac, brand: { name: bn.value.trim(), tagline: bt.value.trim() } });
      }, { variant: 'primary', success: 'Settings saved' }), h('span', { class: 'muted small' }, 'Saves Branding, Accounts, Files and chats, and Herd peers. Updates has its own buttons.')));
  })();
}

// ===================================================================== System
function systemTab(body) {
  let timer = null;
  let httpsEl = null;   // kept between the 10 s refreshes so a half-made HTTPS choice is not reset
  const reloadTls = () => { httpsEl = null; load(); };
  const load = async () => {
    try {
      const [s, t] = await Promise.all([GET('/api/admin/system'), httpsEl ? null : GET('/api/admin/tls').catch((e) => ({ error: errMsg(e) }))]);
      if (!httpsEl) httpsEl = httpsSection(t, reloadTls);
      const kv = (k, v) => h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, k), h('div', { class: 'mono small' }, v ?? '—'));
      body.replaceChildren(
        s.integrity && String(s.integrity).toLowerCase() !== 'medium' ? banner('warn', 'Goose Web runs at ' + s.integrity + ' integrity' + (s.elevated ? ' (elevated)' : '') + '. Files it creates may be owned by Administrators and lock out the normal Windows account. Run it un-elevated at medium integrity.') : null,
        s.desktopRunning ? banner('info', 'Goose Desktop is running on this machine' + (s.scheduler && s.scheduler.owner ? '; scheduler owner: ' + s.scheduler.owner : '') + '. Only one process should own the scheduler for a profile.') : null,
        // SY-1: the rows are whole key/value lines (.kv-row2), so the card stacks them (a key/value grid around them made
        // a grid of grids that scrolled sideways)
        section('Versions', iconBtn('refresh', 'Refresh', () => load()), h('div', { class: 'card stack-sm' },
          kv('Goose Web', s.version), kv('Goose', s.gooseVersion), kv('Goose binary', s.gooseBinary), kv('Runs as', s.user), kv('Integrity', (s.integrity || '') + (s.elevated ? ' · elevated' : '')),
          kv('Profiles root', s.profilesRoot), kv('Native root', s.nativeRoot), kv('Desktop running', s.desktopRunning ? 'yes' : 'no'), kv('Scheduler owner', s.scheduler && s.scheduler.owner))),
        sandboxSection(s.sandbox, kv),
        modelGatewaySection(),   // spec 046 A7
        section('Workers', null, !(s.workers || []).length ? emptySm('cpu', 'No worker is running', 'A worker starts when someone opens Goose Web with its profile.') : table([
          { label: 'Profile', render: (w) => h('div', null, h('div', { class: 'strong' }, w.username || w.key), h('div', { class: 'muted small mono' }, w.key)) },
          { label: 'State', render: (w) => h('span', { class: 'row' }, h('span', { class: 'sdot s-' + (w.state === 'ready' ? 'done' : w.state === 'starting' ? 'working' : w.state === 'error' || w.state === 'down' ? 'error' : 'idle') }), w.state) },
          { label: 'PID / port', render: (w) => h('span', { class: 'mono small' }, (w.pid || '—') + ' / ' + (w.port || '—')) },
          { label: 'Up', render: (w) => w.startedAt ? relTime(w.startedAt) : '—' },
          { label: 'Clients', key: 'clients' }, { label: 'Runs', key: 'activeRuns' },
          // FIX idle-sessions-keep-mcp-servers: chats whose agent, with all its MCP servers, this worker holds
          { label: 'Loaded chats', render: (w) => h('span', { title: w.unloading ? 'Chats whose agent and extensions run in this worker. Idle ones are unloaded after ' + w.unloadMinutes + ' min' + (w.maxLoadedSessions ? '; above ' + w.maxLoadedSessions + ' the least recently used go first' : '') + ' (' + (w.unloadedSessions || 0) + ' so far).' : 'Chats whose agent and extensions run in this worker. Not unloaded: ' + (w.unloadOff || 'goose.session_unload_minutes is 0') + '.' }, String(w.loadedSessions || 0), w.unloading || !w.loadedSessions ? null : h('span', { class: 'muted small' }, ' (kept)')) },
          { label: 'Scheduler', render: (w) => w.scheduler ? badge('owner', 'accent') : '' },
          { label: 'Sandbox', render: (w) => w.sandboxed ? (w.sandboxBackend === 'mxc'
            ? h('span', { title: 'MXC process container - talks to Goose Web over stdio; network only through its egress proxy' + (w.proxyPort ? ' (127.0.0.1:' + w.proxyPort + ')' : ' (none)') }, badge('MXC', 'ok'))
            : h('span', { title: 'AppContainer ' + (w.sandboxSid || '') + ' - talks to Goose Web over stdio, no network port' }, badge('AppContainer', w.sandboxBackend === 'appcontainer' ? 'ok' : ''))) : (w.native ? badge('native', '') : '') },
          { label: 'Restarts', render: (w) => h('span', { title: w.lastError || '' }, String(w.restarts || 0), w.lastError ? h('span', { class: 'badge badge-err' }, 'error') : null) },
          { label: srOnly('Actions'), class: 'right', render: (w) => h('span', { class: 'row' },
            btn('Restart', async () => { if (w.activeRuns && !(await confirmDialog({ title: 'Restart ' + (w.username || w.key) + '?', message: plural(w.activeRuns, 'run') + (w.activeRuns === 1 ? ' is' : ' are') + ' active and will be interrupted.', confirmText: 'Restart', danger: true }))) return; try { await POST('/api/admin/system/workers/' + encodeURIComponent(w.key) + '/restart', {}); toast('Restarting', { kind: 'success' }); setTimeout(load, 1500); } catch (e) { toastError(e); } }, { size: 'sm', aria: 'Restart the worker of ' + (w.username || w.key) }),
            btn('Stop', async () => { if (!(await confirmDialog({ title: 'Stop worker ' + (w.username || w.key) + '?', message: 'It starts again the next time its profile is used.', confirmText: 'Stop', danger: true }))) return; try { await POST('/api/admin/system/workers/' + encodeURIComponent(w.key) + '/stop', {}); toast('Stopped', { kind: 'success' }); setTimeout(load, 800); } catch (e) { toastError(e); } }, { size: 'sm', variant: 'danger-soft', aria: 'Stop the worker of ' + (w.username || w.key) })) },
        ], s.workers || [], { empty: 'No workers running' })),
        httpsEl,
        logsSection(s.logs));
    } catch (e) { body.replaceChildren(failed('The system status could not be loaded', e, load)); }
  };
  body.replaceChildren(skeleton(6));
  load();
  timer = setInterval(() => { if (document.visibilityState === 'visible') load(); }, 10000);
  return { destroy() { clearInterval(timer); } };
}

// Sandbox (spec 025): backend, MXC availability (probe, pinned executor) and the members' egress proxies.
function sandboxSection(sb, kv) {
  if (!sb) return null;
  const m = sb.mxc || null;
  const probe = (m && m.probe) || {};
  const proxies = Object.entries(sb.proxies || {});
  return section('Sandbox', null,
    !sb.membersCanStart ? banner('error', 'Sandboxed members\u2019 agents cannot start (fail closed): ' + (sb.reason || 'unknown reason') + '. See goose-web sandbox status and docs/TROUBLESHOOTING.md.')
      : (sb.reason ? banner('warn', sb.reason) : null),
    h('div', { class: 'card stack-sm' },
      kv('Enabled', sb.enabled ? 'yes (isolated non-admin members)' : 'no'),
      kv('Backend', sb.backend + (sb.backend !== sb.configuredBackend ? ' (configured: ' + sb.configuredBackend + ')' : '')),
      kv('Fallback', sb.fallback),
      kv('Network', sb.network + ((sb.relays || []).length ? '; relays ' + sb.relays.join(', ') : '')),
      m ? kv('MXC', (m.available ? 'available' : 'UNAVAILABLE') + ' - wxc-exec ' + m.version + ', contract ' + m.contract + ', Windows ' + m.build) : null,
      m ? kv('MXC probe', probe.tier ? probe.tier : '-') : null,
      m ? kv('MXC executor', m.exe) : null,
      m && m.signature && m.signature.status ? kv('Signature', m.signature.status + (m.signature.subject ? ' - ' + m.signature.subject : '')) : null,
      kv('Egress proxies', proxies.length ? proxies.map(([k, p]) => k + ' :' + p.port + ' (' + p.network + ', ' + p.connections + ' open, ' + p.allowed + ' allowed, ' + p.refused + ' refused)').join('; ') : 'none running')));
}

// HTTPS (spec 015): built-in self-signed certificate (local CA, renewed automatically), own files, or off (proxy).
const TLS_MODES = [
  { value: 'config', label: 'As in config.yaml' },
  { value: 'auto', label: 'Automatic (built-in unless a public URL is set)' },
  { value: 'self-signed', label: 'Built-in certificate (self-signed, renewed automatically)' },
  { value: 'files', label: 'Certificate files (for example from a company CA)' },
  { value: 'off', label: 'Off - plain HTTP behind a reverse proxy (Caddy, nginx, IIS)' },
];
function httpsSection(t, reload) {
  if (!t || t.error) return section('HTTPS', null, failed('The HTTPS status could not be loaded', (t && t.error) || 'No answer', reload, { compact: true }));
  const fmt = (c) => c && !c.error ? h('div', { class: 'small' }, h('div', null, c.subject), h('div', { class: 'muted' }, 'Valid until ' + String(c.notAfter).slice(0, 10) + ' (' + c.daysLeft + ' days)'), (c.dns || []).length || (c.ips || []).length ? h('div', { class: 'muted mono' }, [...(c.dns || []), ...(c.ips || [])].join(', ')) : null, h('div', { class: 'muted mono small', title: 'SHA-256 fingerprint' }, c.sha256)) : (c && c.error ? h('span', { class: 'err' }, c.error) : '-');
  const modeSel = select(TLS_MODES, t.source === 'admin' ? t.mode : 'config', { class: 'inp inp-sm' });
  const cert = input({ value: t.source === 'admin' ? t.certFile || '' : '', placeholder: 'C:\\certs\\goose.pem', class: 'inp inp-sm' });
  const key = input({ value: t.source === 'admin' ? t.keyFile || '' : '', placeholder: 'C:\\certs\\goose.key', class: 'inp inp-sm' });
  const files = h('div', { class: 'row wrap', hidden: modeSel.value !== 'files' }, field('Certificate (PEM)', cert), field('Key (PEM)', key));
  modeSel.addEventListener('change', () => { files.hidden = modeSel.value !== 'files'; });
  const kv = (k, v) => h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, k), h('div', null, v ?? '-'));
  return section('HTTPS', null,
    t.restartRequired ? banner('warn', 'The saved HTTPS setting (' + t.effective + ') differs from what Goose Web uses now (' + (t.active ? t.activeMode : 'off') + '). It takes effect when Goose Web restarts.') : null,
    h('div', { class: 'card stack-sm' },
      kv('In use now', h('span', null, badge(t.active ? 'HTTPS (' + t.activeMode + ')' : 'HTTP', t.active ? 'ok' : ''), t.active ? null : h('span', { class: 'muted small' }, ' - TLS is expected to be terminated by a reverse proxy'))),
      kv('Setting', t.mode + (t.mode === 'auto' ? ' -> ' + t.effective : '') + ' (from ' + (t.source === 'admin' ? 'this page' : 'config.yaml') + ')'),
      t.cert ? kv('Server certificate', fmt(t.cert)) : null,
      t.ca ? kv('Local CA', h('div', null, fmt(t.ca), h('a', { href: t.caUrl, download: 'goose-web-ca.crt', class: 'small' }, 'Download the CA certificate'), h('div', { class: 'muted small' }, 'Import it as a trusted root on the computers that use Goose Web (Windows: double-click > Install > Local Machine or Current User > Trusted Root Certification Authorities; on the Goose Web computer: goose-web tls trust).'))) : null,
      kv('Names covered when created', h('span', { class: 'mono small' }, (t.wantedNames || []).join(', ')))),
    h('div', { class: 'row wrap adm-end' }, field('Mode', modeSel), files,
      btn('Save HTTPS setting', async () => {
        try { const r = await PUT('/api/admin/tls', { mode: modeSel.value, certFile: cert.value.trim(), keyFile: key.value.trim() }); toast(r.restartRequired ? 'Saved - restart Goose Web to apply it' : 'Saved', { kind: 'success' }); reload(); } catch (e) { toastError(e, 'HTTPS'); }
      }, { variant: 'primary', size: 'sm' }),
      t.effective === 'self-signed' ? btn('Renew certificate now', async () => { try { await POST('/api/admin/tls', {}); toast('Certificate renewed', { kind: 'success' }); reload(); } catch (e) { toastError(e, 'Renew'); } }, { size: 'sm', icon: 'refresh' }) : null));
}

function logsSection(l) {
  if (!l) return null;
  const mb = (b) => (b / 1048576).toFixed(b < 10485760 ? 1 : 0) + ' MB';
  const pct = l.budget ? Math.min(100, Math.round((l.bytes / l.budget) * 100)) : 0;
  const last = l.lastCheck;
  return section('Logs & activity', null, h('div', { class: 'card stack-sm' },
    h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, 'Disk budget'), h('div', null, mb(l.bytes) + ' of ' + mb(l.budget) + ' (' + pct + '%) - ' + l.percent + '% of the disk, ' + plural(l.files, 'file'))),
    h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, 'Last cleanup'), h('div', { class: 'small' }, last ? relTime(last.at * 1000) + ': deleted ' + plural(last.deleted, 'file') + ', ' + mb(last.freed || 0) + ' freed' + (last.truncated ? ', ' + last.truncated + ' truncated' : '') : 'not yet')),
    h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, 'User activity log'), h('div', { class: 'mono small' }, l.activity || 'off (logs.activity)')),
    h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, 'Covered folders'), h('div', { class: 'mono small' }, (l.roots || []).join('\n') || '-'))),
    h('p', { class: 'muted small' }, 'Sign-ins, admin changes, agent calls and everyday chat activity (open, new, prompt - length only, never the text - stop, fork) are recorded per user with the client address; see Audit log. The oldest unused logs are deleted when the total passes the budget.'));
}

// ===================================================================== Ownership
function ownershipTab(body) {
  const out = h('div', { class: 'adm-gap' }, emptySm('lock', 'No scan yet', 'Choose a profile and select Scan to list the files the account Goose Web runs as does not own.'));
  const pSel = select([], '', { class: 'inp' });
  body.replaceChildren(
    banner('warn', h('span', null, h('strong', null, 'Why this matters: '), 'files created by an elevated process (Run as administrator, a SYSTEM scheduled task, or an installer) are owned by Administrators or SYSTEM. The normal Windows account that runs Goose Web – and Goose Desktop – may then be unable to read or change them, which silently breaks sessions, recipes or config. Fix ownership with ', h('code', null, 'icacls <path> /setowner <user> /T'), ' from an elevated prompt, then avoid running Goose elevated.')),
    h('div', { class: 'row wrap adm-end' }, field('Profile', pSel), actionBtn('Scan', async () => {   // OW-1: on the field's line
      out.replaceChildren(spinner(16));
      const r = await GET('/api/admin/ownership' + qs({ profile: pSel.value }));
      out.replaceChildren(
        h('div', { class: 'muted small' }, 'Scanned ' + (r.scanned != null ? plural(r.scanned, 'item') : '? items') + ' under ', h('code', null, r.root || ''), r.truncated ? ' (truncated)' : ''),
        (r.foreign || []).length ? banner('error', plural(r.foreign.length, 'item') + (r.foreign.length === 1 ? ' is' : ' are') + ' not owned by the account Goose Web runs as.') : banner('info', 'All scanned files are owned by the account Goose Web runs as.'),
        (r.foreign || []).length ? table([{ label: 'Path', render: (f) => h('span', { class: 'mono small' }, f.path) }, { label: 'Owner', render: (f) => h('span', { class: 'badge badge-warn' }, f.owner) }, { label: srOnly('Copy'), class: 'right', render: (f) => copyBtn(f.path, 'Copy path') }], r.foreign) : null);
    }, { variant: 'primary', icon: 'search' })), out);
  loadUsers().then((us) => { pSel.replaceChildren(h('option', { value: '' }, 'Goose Web / native profile'), ...us.map((u) => h('option', { value: u.username }, u.displayName ? u.displayName + ' (' + u.username + ')' : u.username))); }).catch(() => {});
}

// ===================================================================== Host tasks
function hostTasksTab(body) {
  const out = h('div', null, skeleton(5));
  const q = input({ type: 'search', placeholder: 'Filter tasks…', class: 'inp inp-sm', 'aria-label': 'Filter tasks' });
  let tasks = [];
  // HT-1: "Ownership check" is a link to that page
  body.replaceChildren(h('p', { class: 'muted' }, 'Windows scheduled tasks on this host. Tasks that run elevated (highest privileges or as SYSTEM) can create files owned by Administrators – see ', h('a', { href: '#/admin/ownership' }, 'Ownership check'), '.'),
    h('div', { class: 'adm-gap' }, h('div', { class: 'row' }, q, iconBtn('refresh', 'Refresh', () => load())), out));
  const act = async (t, action) => {
    const danger = action === 'end' || action === 'disable';
    if (!(await confirmDialog({ title: action[0].toUpperCase() + action.slice(1) + ' task “' + t.name + '”?', message: t.path + (t.elevated ? '\n\nThis task runs elevated.' : ''), confirmText: action[0].toUpperCase() + action.slice(1), danger }))) return;
    try { await POST('/api/admin/hosttasks/action', { path: t.path, action }); toast('Done', { kind: 'success' }); setTimeout(load, 800); } catch (e) { toastError(e); }
  };
  const draw = () => {
    const f = q.value.toLowerCase();
    const shown = tasks.filter((t) => !f || (t.name + ' ' + t.path + ' ' + (t.runAs || '')).toLowerCase().includes(f));
    if (!shown.length) {      // SYS-10
      out.replaceChildren(tasks.length
        ? empty('search', 'No task matches "' + q.value.trim() + '"', 'Search by name, path or account, or clear the filter.', btn('Clear the filter', () => { q.value = ''; draw(); q.focus(); }, { size: 'sm' }))
        : empty('schedule', 'No scheduled tasks found', 'Select Refresh to look again.'));
      return;
    }
    out.replaceChildren(table([
      { label: 'Task', render: (t) => h('div', null, h('div', { class: 'strong' }, t.name, t.elevated ? h('span', { class: 'badge badge-warn', title: 'Runs with highest privileges or as SYSTEM' }, icon('alert', 10), ' elevated') : null), h('div', { class: 'muted small mono' }, t.path), t.actions ? h('div', { class: 'muted small mono clamp2', title: String(t.actions) }, String(t.actions)) : null) },
      { label: 'State', render: (t) => badge(t.state || '?', /running/i.test(t.state) ? 'accent' : /disabled/i.test(t.state) ? 'err' : /ready/i.test(t.state) ? 'ok' : '') },
      { label: 'Run as', render: (t) => h('div', { class: 'small' }, t.runAs || '', h('div', { class: 'muted small' }, [t.runLevel, t.logonType].filter(Boolean).join(' · '))) },
      { label: 'Last run', render: (t) => h('div', { class: 'small' }, t.lastRun ? relTime(t.lastRun) : '—', t.lastResult !== undefined && t.lastResult !== null ? h('div', { class: 'muted small mono' }, 'result ' + t.lastResult) : null) },
      { label: 'Next run', render: (t) => t.nextRun ? h('span', { class: 'small', title: fmtDateTime(t.nextRun) }, relTime(t.nextRun)) : '—' },
      { label: srOnly('Actions'), class: 'right', render: (t) => iconBtn('more', 'Actions for ' + t.name, (ev) => menu(ev.currentTarget, [
        { label: 'Run now', icon: 'play', onClick: () => act(t, 'run') }, { label: 'End', icon: 'stop', onClick: () => act(t, 'end') },
        /disabled/i.test(t.state) ? { label: 'Enable', icon: 'check', onClick: () => act(t, 'enable') } : { label: 'Disable', icon: 'pause', danger: true, onClick: () => act(t, 'disable') },
      ], { align: 'right' })) },
    ], shown, { empty: 'No tasks', rowClass: (t) => t.elevated ? 'warn-row' : '' }));
  };
  q.addEventListener('input', debounce(draw, 120));
  async function load() { try { tasks = arr(await GET('/api/admin/hosttasks'), 'tasks'); draw(); } catch (e) { out.replaceChildren(failed('The scheduled tasks could not be loaded', e, load)); } }
  load();
}

// ===================================================================== Audit
// ===================================================================== Blocked addresses (spec 007)
function ipBlocksTab(body) {
  const out = h('div', { class: 'adm-gap' }, skeleton(4));   // BA-1: 8px between the rule, the toolbar and the table
  const unblock = async (b, label) => {
    try { await POST('/api/admin/ip-blocks/unblock', b); toast(label, { kind: 'success' }); load(); } catch (e) { toastError(e); }
  };
  const days = (d) => (Math.round(d * 100) / 100) + (d === 1 ? ' day' : ' days');
  async function load() {
    let r;
    try { r = await GET('/api/admin/ip-blocks'); } catch (e) { out.replaceChildren(failed('The blocked addresses could not be loaded', e, load)); return; }
    const items = r.items || [];
    const rule = r.threshold > 0
      ? 'An address is blocked after ' + r.threshold + ' failed sign-ins in a row within ' + days(r.windowDays) + ' (a successful sign-in resets the count). Blocks last ' + (r.blockDays > 0 ? days(r.blockDays) : 'until unblocked here') + '. IPv6 addresses are grouped by /64. Trusted proxies' + ((r.exempt || []).length ? ' and ' + r.exempt.join(', ') : '') + ' are never blocked.'
      : 'Address blocking is turned off (auth.ip_block_threshold is 0).';
    out.replaceChildren(
      banner('info', rule),
      h('div', { class: 'row' }, h('span', { class: 'grow muted small' }, items.filter((x) => x.blocked).length + ' blocked, ' + items.filter((x) => !x.blocked).length + ' counting'),
        btn('Refresh', () => load(), { icon: 'refresh', size: 'sm' }),
        items.length ? btn('Unblock all', async () => {
          if (!(await confirmDialog({ title: 'Unblock every address?', message: 'All blocks end and every failure count is cleared.', confirmText: 'Unblock all', danger: true }))) return;
          unblock({ all: true }, 'All addresses unblocked');
        }, { icon: 'check', size: 'sm' }) : null),
      items.length ? table([
        { label: 'Address', render: (x) => h('code', null, x.ip) },
        { label: 'Status', render: (x) => x.blocked ? badge('blocked', 'err') : badge('counting', 'warn') },
        { label: 'Failures', render: (x) => String(x.failures) },
        { label: 'Last user name tried', render: (x) => x.lastUsername ? h('span', { class: 'mono small' }, x.lastUsername) : h('span', { class: 'muted' }, '—') },
        { label: 'Last failure', render: (x) => x.lastFailureAt ? h('span', { title: fmtDateTime(x.lastFailureAt * 1000) }, relTime(x.lastFailureAt * 1000)) : h('span', { class: 'muted' }, '—') },
        { label: 'Blocked until', render: (x) => !x.blocked ? h('span', { class: 'muted' }, '—') : x.blockedUntil ? h('span', { title: fmtDateTime(x.blockedUntil * 1000) }, fmtDateTime(x.blockedUntil * 1000)) : 'until unblocked' },
        { label: srOnly('Actions'), class: 'right', render: (x) => btn(x.blocked ? 'Unblock' : 'Clear', () => unblock({ ip: x.ip }, (x.blocked ? 'Unblocked ' : 'Cleared ') + x.ip), { size: 'sm', aria: (x.blocked ? 'Unblock ' : 'Clear ') + x.ip }) },
      ], items, { empty: 'No blocked addresses and no failed sign-ins being counted.' })
        : emptySm('shield', 'No blocked addresses', 'No address is blocked and no failed sign-in is being counted. Nothing to do here.'));
  }
  body.replaceChildren(out);
  load();
}

function auditTab(body) {
  let rows = [], loading = false, done = false;
  // AL-1: the filters are labelled fields; a time stays on one line; the detail is shown whole and wrapped, as key: value
  // lines, instead of clipped JSON
  const user = input({ class: 'inp inp-sm' });
  const action = input({ placeholder: 'for example login or rpc', class: 'inp inp-sm' });
  const tbody = h('tbody');
  const sentinel = h('div', { class: 'side-sentinel' });
  const status = h('div', { class: 'muted center pad' });
  const t = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl adm-audit' }, h('thead', null, h('tr', null, ...['Time', 'User', 'IP', 'Action', 'Target', 'Detail'].map((x) => h('th', null, x)), h('th', null, srOnly('Result')))), tbody));
  body.replaceChildren(h('div', { class: 'adm-gap' }, h('div', { class: 'row wrap adm-end' }, field('User', user), field('Action', action), btn('Apply filters', () => reset(), { size: 'sm' }), iconBtn('refresh', 'Refresh', () => reset())), t, status), sentinel);
  // Security rounds 1-2 (CWE-117): a detail a member controls (a refused mode name, an upload's file name) must not
  // read as more fields. Every value is shown with its control and line-break characters escaped (a line break as
  // \n; U+0085, U+2028 and U+2029 as \uXXXX - in string values and in the JSON of arrays and objects alike) and its
  // runs of white space collapsed; each field is its own block whose wrapped lines are indented (.adm-kv), so only
  // the page's own field lines start flush with the keys.
  const LINE_BREAKS = /[\u0085\u2028\u2029]/g;
  const shown = (s) => String(s).replace(LINE_BREAKS, (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0')).replace(/\s+/g, ' ');
  const esc = (s) => shown(JSON.stringify(String(s)).slice(1, -1));
  const val = (v) => typeof v === 'string' ? esc(v) : shown(JSON.stringify(v));
  const detailEl = (d) => d === null || d === undefined ? ''
    : typeof d !== 'object' || Array.isArray(d) ? h('div', { class: 'adm-kv' }, val(d))
      : Object.entries(d).map(([k, v]) => h('div', { class: 'adm-kv' }, h('span', { class: 'adm-k' }, esc(k) + ':'), ' ', val(v)));
  const rowEl = (r) => h('tr', { class: r.ok === false ? 'err-row' : '' },
    h('td', { class: 'nowrap' }, h('span', { class: 'small' }, fmtDateTime(r.ts))), h('td', null, r.username || '—'), h('td', { class: 'mono small' }, r.ip || ''),
    h('td', null, badge(r.action || '', r.ok === false ? 'err' : '')), h('td', { class: 'mono small' }, r.target || ''),
    h('td', { class: 'small' }, h('div', { class: 'adm-detail' }, detailEl(r.detail))),
    h('td', null, r.ok === false ? [icon('x', 12), srOnly('Failed')] : [icon('check', 12), srOnly('OK')]));
  const more = async () => {
    if (loading || done) return;
    loading = true; status.replaceChildren(h('span', { class: 'small' }, 'Loading…'));
    try {
      const last = rows[rows.length - 1];
      const r = arr(await GET('/api/admin/audit' + qs({ limit: 100, before: last ? (last.id ?? last.ts) : '', user: user.value.trim(), action: action.value.trim() })), 'entries');
      rows.push(...r); tbody.append(...r.map(rowEl));
      if (r.length < 100) done = true;
      t.hidden = done && !rows.length;      // SYS-10: no empty table; the empty state says what to do
      status.replaceChildren(!done ? '' : rows.length ? h('span', { class: 'small' }, plural(rows.length, 'entry'))
        : empty('scroll', 'No entries', user.value.trim() || action.value.trim() ? 'Nothing matches these filters: change or clear them, then select Apply filters.' : 'Nothing has been recorded yet.'));
    } catch (e) { t.hidden = !rows.length; status.replaceChildren(failed('The audit log could not be loaded', e, reset)); done = true; }
    loading = false;
  };
  const reset = () => { rows = []; done = false; t.hidden = false; tbody.replaceChildren(); more(); };
  [user, action].forEach((i) => i.addEventListener('keydown', (e) => { if (e.key === 'Enter') reset(); }));
  const io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) more(); });
  io.observe(sentinel);
  reset();
  return { destroy() { io.disconnect(); } };
}

// ===================================================================== Logs
function logsTab(body) {
  let auto = true; let timer = null;
  const wSel = select([{ value: '', label: 'Goose Web' }], '', { class: 'inp inp-sm' });
  const lines = select(['200', '500', '1000', '2000'], '500', { class: 'inp inp-sm' });
  const q = input({ type: 'search', class: 'inp inp-sm' });
  const pre = h('pre', { class: 'term logs', tabindex: '0', 'aria-label': 'Log lines' });   // a scroll area the keyboard reaches
  const note = h('div');      // SYS-10: the empty and error states, in place of the lines
  let data = [];
  // LG-1: the filters are labelled fields (not bold inline labels); the buttons sit on the fields' line
  body.replaceChildren(h('div', { class: 'adm-gap' }, h('div', { class: 'row wrap adm-end' }, field('Source', wSel), field('Lines', lines), field('Filter', q), toggle(auto, (v) => { auto = v; }, { text: 'Auto-refresh' }), iconBtn('refresh', 'Refresh', () => load()), copyBtn(() => data.join('\n'), 'Copy log')), note, pre));
  const draw = () => {
    const f = q.value.toLowerCase();
    const shown = f ? data.filter((l) => l.toLowerCase().includes(f)) : data;
    if (!shown.length) {
      pre.hidden = true;
      note.replaceChildren(data.length
        ? emptySm('search', 'No line matches "' + q.value.trim() + '"', 'Change or clear the filter to see the lines again.')
        : emptySm('terminal', 'This log has no lines yet', 'New lines appear here as they are written' + (auto ? ' (auto-refresh is on).' : ': select Refresh to look again.')));
      return;
    }
    note.replaceChildren(); pre.hidden = false;
    const stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
    pre.textContent = shown.join('\n');
    if (stick) pre.scrollTop = pre.scrollHeight;
  };
  q.addEventListener('input', debounce(draw, 120));
  async function load() {
    try { const r = await GET('/api/admin/logs' + qs({ worker: wSel.value, lines: lines.value })); data = arr(r, 'lines').map(String); draw(); }
    catch (e) { pre.hidden = true; note.replaceChildren(failed('The log could not be loaded', e, load, { compact: true })); }
  }
  wSel.addEventListener('change', load); lines.addEventListener('change', load);
  GET('/api/admin/system').then((s) => { for (const w of s.workers || []) wSel.appendChild(h('option', { value: w.key }, 'Worker · ' + (w.username || w.key))); }).catch(() => {});
  load();
  timer = setInterval(() => { if (auto && document.visibilityState === 'visible') load(); }, 3000);
  return { destroy() { clearInterval(timer); } };
}
