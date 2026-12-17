// Admin console: users, teams (+policy, items), hints library, auth providers, settings, system, ownership, host tasks, audit, logs.
import { h, btn, iconBtn, pageHeader, toast, toastError, confirmDialog, promptDialog, modal, empty, skeleton, banner, errMsg, input, textarea, field, tabs, toggle, select, checkbox, table, section, debounce, prettyJson, relTime, fmtDateTime, copyBtn, spinner, actionBtn, menu, badge } from '../ui.js';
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
  { id: 'guard', label: 'Prompt guard', icon: 'shield' },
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

export function renderAdmin(ctx, tab) {
  const me = store.get('me');
  if (!me || !me.isAdmin) {
    return { el: h('div', { class: 'view view-page' }, h('div', { class: 'page-body' }, empty('lock', 'Administrators only', 'You do not have access to the admin console.'))) };
  }
  const cur = TABS.find((t) => t.id === tab) || TABS[0];
  setBaseTitle(cur.label + ' · Admin · Goose');
  const nav = h('nav', { class: 'settings-nav', 'aria-label': 'Admin sections' },
    ...TABS.map((t) => h('a', { href: '#/admin/' + t.id, class: ['snav-item', t.id === cur.id ? 'active' : ''] }, icon(t.icon, 15), h('span', null, t.label))));
  const body = h('div', { class: 'settings-body' });
  const mob = select(TABS.map((t) => ({ value: t.id, label: t.label })), cur.id, { class: 'inp only-mobile', 'aria-label': 'Admin section', onchange: (e) => router.go('/admin/' + e.target.value) });
  const el = h('div', { class: 'view view-page view-settings' },
    pageHeader(h('span', { class: 'row' }, iconBtn('menu', 'Toggle sidebar', () => ctx.toggleSidebar(), { class: 'only-mobile' }), 'Admin'), null, [mob]),
    h('div', { class: 'page-body settings-layout' }, nav, body));
  const R = { users: usersTab, teams: teamsTab, hints: hintsLibTab, guard: guardTab, auth: authTab, settings: settingsTab, system: systemTab, ownership: ownershipTab, hosttasks: hostTasksTab, ipblocks: ipBlocksTab, audit: auditTab, logs: logsTab };
  let inner = null;
  try { inner = R[cur.id](body) || null; } catch (e) { console.error(e); body.replaceChildren(banner('error', errMsg(e))); }
  return { el, destroy() { if (inner && inner.destroy) inner.destroy(); } };
}

// shared caches
async function loadTeams() { return arr(await GET('/api/admin/teams'), 'teams'); }
async function loadHints() { return arr(await GET('/api/admin/hints'), 'hints'); }
async function loadUsers() { return arr(await GET('/api/admin/users'), 'users'); }

function multiPick(options, selected, { empty: emptyText = 'None available' } = {}) {
  // options [{value,label,sub}] -> checkbox list; returns {el, get()}
  const sel = new Set(selected || []);
  const el = h('div', { class: 'chk-list' }, options.length ? options.map((o) => h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: sel.has(o.value), onchange: (e) => { if (e.target.checked) sel.add(o.value); else sel.delete(o.value); } }), h('span', null, o.label, o.sub ? h('span', { class: 'muted small' }, ' ' + o.sub) : null))) : h('div', { class: 'muted small' }, emptyText));
  return { el, get: () => [...sel] };
}
function showSecretOnce(title, label, value) {
  const m = modal({ title, size: 'md', body: h('div', { class: 'stack' }, banner('warn', 'Shown only once. Give it to the user over a secure channel; they must change it at next sign-in.'), h('div', { class: 'row' }, h('code', { class: 'mono token-show' }, value), copyBtn(value, 'Copy ' + label))), footer: [btn('Done', () => m.close(), { variant: 'primary' })] });
}

// ===================================================================== Users
function usersTab(body) {
  let users = [], teams = [], hints = [], q = '';
  const out = h('div', null, skeleton(6));
  const search = input({ type: 'search', placeholder: 'Search users…', class: 'inp inp-sm' });
  search.addEventListener('input', debounce(() => { q = search.value.toLowerCase(); draw(); }, 120));
  body.replaceChildren(h('div', { class: 'row' }, search, h('span', { class: 'grow' }), btn('New user', () => userDialog(null), { icon: 'plus', variant: 'primary', size: 'sm' })), out);
  const teamName = (id) => (teams.find((t) => t.id === id) || {}).name || id;
  const draw = () => {
    const rows = users.filter((u) => !q || (u.username + ' ' + (u.displayName || '') + ' ' + (u.email || '')).toLowerCase().includes(q));
    out.replaceChildren(table([
      { label: 'User', render: (u) => h('div', { class: 'row' }, h('span', { class: 'avatar' }, (u.displayName || u.username || '?').slice(0, 1).toUpperCase()), h('div', null, h('div', { class: 'strong' }, u.displayName || u.username), h('div', { class: 'muted small' }, u.username + (u.email ? ' · ' + u.email : '')))) },
      { label: 'Role', render: (u) => u.role === 'admin' ? badge('admin', 'accent') : badge('user') },
      { label: 'Team', render: (u) => u.team ? h('span', { class: 'small' }, teamName(u.team)) : u.role === 'admin' ? h('span', { class: 'muted small' }, '—') : badge('no team', 'warn') },
      { label: 'Auth', render: (u) => h('span', { class: 'row' }, badge(u.authSource || 'local'), u.totpEnabled ? badge('2FA', 'ok') : null) },
      { label: 'Profile', render: (u) => badge(u.profileMode || 'isolated') },
      { label: 'Status', render: (u) => u.disabled ? badge('disabled', 'err') : u.locked || u.lockedUntil ? badge('locked', 'warn') : u.mustChangePassword ? badge('must change pw', 'warn') : badge('active', 'ok') },
      { label: 'Last sign-in', render: (u) => u.lastLogin ? h('span', { title: fmtDateTime(u.lastLogin) }, relTime(u.lastLogin)) : h('span', { class: 'muted' }, 'never') },
      { label: '', class: 'right', render: (u) => iconBtn('more', 'Actions', (ev) => menu(ev.currentTarget, [
        { label: 'Edit…', icon: 'edit', onClick: () => userDialog(u) },
        { label: 'Reset password', icon: 'key', hidden: (u.authSource || 'local') !== 'local', onClick: async () => {
          if (!(await confirmDialog({ title: 'Reset password for ' + u.username + '?', message: 'A temporary password is generated; the user must change it at next sign-in.', confirmText: 'Reset' }))) return;
          try { const r = await POST('/api/admin/users/' + encodeURIComponent(u.id) + '/reset-password', {}); showSecretOnce('Temporary password', 'password', r.tempPassword); load(); } catch (e) { toastError(e); }
        } },
        { label: 'Unlock', icon: 'lock', onClick: async () => { try { await POST('/api/admin/users/' + encodeURIComponent(u.id) + '/unlock', {}); toast('Unlocked', { kind: 'success' }); load(); } catch (e) { toastError(e); } } },
        { label: 'Reset two-factor', icon: 'shield', hidden: !u.totpEnabled || u.id === (store.get('me').user || {}).id, onClick: async () => {
          if (!(await confirmDialog({ title: 'Reset two-factor for ' + u.username + '?', message: 'Use this when the user lost their authenticator. Two-factor is removed, the account is unlocked, all of their sessions end and their API tokens are revoked. They sign in with their password only and should enrol a new authenticator straight away.', confirmText: 'Reset two-factor', danger: true }))) return;
          try { const r = await POST('/api/admin/users/' + encodeURIComponent(u.id) + '/reset-totp', {}); toast('Two-factor removed for ' + u.username + (r.tokensRevoked ? ' (' + r.tokensRevoked + ' API token(s) revoked)' : ''), { kind: 'success' }); load(); } catch (e) { toastError(e); }
        } },
        { label: 'View effective hints', icon: 'hint', onClick: () => effectiveHints(u) },
        { label: 'Re-provision profile', icon: 'refresh', onClick: async () => {
          try { const r = await POST('/api/admin/users/' + encodeURIComponent(u.id) + '/provision', {}); modal({ title: 'Provisioned ' + u.username, body: h('div', { class: 'stack' }, (r.changes || []).length ? h('ul', { class: 'plain-list small' }, ...r.changes.map((c) => h('li', null, typeof c === 'string' ? c : prettyJson(c)))) : h('div', { class: 'muted' }, 'No changes needed.'), r.restartPending ? banner('info', 'The worker restarts when the user is idle.') : null) }); } catch (e) { toastError(e); }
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
        r.personalDropped ? banner('warn', 'This user has personal hints, but their team does not allow personal hints, so Goose does not get them.') : null,
        h('pre', { class: 'json tall' }, r.effective || '(empty)')) });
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
    const username = input({ value: u ? u.username : '', placeholder: 'jdoe', disabled: !isNew, autocomplete: 'off' });
    const dn = input({ value: (u && u.displayName) || '' });
    const em = input({ value: (u && u.email) || '', type: 'email' });
    const role = select([{ value: 'user', label: 'User' }, { value: 'admin', label: 'Administrator' }], (u && u.role) || 'user');
    const src = select([{ value: 'local', label: 'Local password' }, { value: 'ldap', label: 'LDAP / AD' }, { value: 'oidc', label: 'OIDC / SSO' }], (u && u.authSource) || 'local');
    const mode = select([{ value: 'isolated', label: 'Isolated profile (recommended)' }, { value: 'native', label: 'Native profile (the service account’s own %APPDATA% Goose)' }], (u && u.profileMode) || 'isolated');
    const pw = input({ type: 'password', autocomplete: 'new-password', placeholder: 'leave blank to generate a temporary password' });
    const defTeam = store.get('adminDefaultTeam');
    const tp = select([{ value: '', label: 'No team (can sign in, cannot chat)' }, ...teams.map((t) => ({ value: String(t.id), label: t.name }))], u ? String(u.team || '') : String(defTeam || ''));
    const hp = multiPick(hints.map((x) => ({ value: x.id, label: x.name, sub: x.description || '' })), u ? u.hints : [], { empty: 'Hints library is empty' });
    const ov = textarea({ rows: 4, class: 'inp mono', value: u && u.policyOverrides && Object.keys(u.policyOverrides).length ? prettyJson(u.policyOverrides) : '', placeholder: '{ "allow_shell": false }' });
    const err = h('div', { class: 'field-error' });
    const m = modal({ title: isNew ? 'New user' : 'Edit ' + u.username, size: 'lg',
      body: h('div', { class: 'stack' },
        h('div', { class: 'grid2' }, field('Username', username), field('Display name', dn), field('Email', em), field('Role', role), field('Sign-in', src), field('Profile mode', mode, 'Native maps to the Windows user’s real Goose profile – use for one admin at most.')),
        isNew ? field('Initial password', pw, 'The user must change it at the first sign-in. At least 12 characters with upper- and lower-case letters, a number and a symbol.') : null,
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
  ['require_totp', 'Require two-factor sign-in (a member without it can only set it up)'],
  // spec 041: the Files page and its API (on for existing and new teams; administrators always have both)
  ['files', 'Files: browse, download and upload'], ['files_manage', 'Rename, move and delete files'],
];
const FLAG_LABEL = Object.fromEntries(POLICY_FLAGS);
const EXPERIENCE = [
  { id: 'hints', title: 'Hints', flags: ['hints_edit'] },
  { id: 'models', title: 'Providers & models', flags: ['providers_edit'] },   // spec 033: its providers are rows with a switch, not a table of library items
  { id: 'modes', title: 'Approval modes', flags: [] },
  { id: 'folders', title: 'Folders', flags: ['files', 'files_manage'] },   // spec 041: the Files page in these folders
  { id: 'ext', title: 'Extensions & tools', flags: ['allow_shell', 'extensions_edit', 'tools_permissions', 'apps'], kinds: ['extension'] },
  { id: 'recipes', title: 'Recipes, skills & schedules', flags: ['recipes_edit', 'skills_edit', 'schedules'], kinds: ['recipe', 'skill'] },
  { id: 'other', title: 'Other', flags: ['prompts_edit', 'config_edit', 'notify_webhook', 'require_totp'] },
  { id: 'guard', title: 'Prompt guard', flags: [] },
];
const GUARD_DEFAULT = { enabled: false, check_input: true, rulesets: [], trusted_extensions: [], on_block: 'notify', auto_approve: false, threshold: null, fail_closed: false, check_results: false };
// Spec 043 (taken from a stricter guard deployment): the two switches a team guard and the administrators' guard share.
const GUARD_FAIL_CLOSED = ['Block when Prompt Guard 2 cannot check', 'Fail closed: while the classifier is down or too slow, a message or tool call it would have scored is refused instead of allowed. Off = allowed, audited as guard.unavailable, admins see a banner.'];
const GUARD_RESULTS = ['Check tool results', 'Score what tools return (web pages, files, documents, command output). A result that looks like a prompt injection stops the turn, and the agent\'s next tool calls are refused until the person writes again. Costs classifier time on every tool result of a guarded chat.'];
const ON_BLOCK = [{ value: 'notify', label: 'Drop it and tell the user' }, { value: 'silent', label: 'Drop it silently' }];
async function loadGuardSets() { return arr(await GET('/api/admin/guard/rulesets'), 'rulesets'); }

// Spec 018: the team's prompt guard (policy key `guard`). Returns {el, get()}.
function teamGuardEditor(g0, sets) {
  const g = { ...GUARD_DEFAULT, ...(g0 || {}) };
  const row = (label, sub, key) => h('div', { class: 'set-row' }, h('div', { class: 'grow' }, h('div', null, label), h('div', { class: 'muted small' }, sub)), toggle(!!g[key], (v) => { g[key] = v; }));
  const rs = multiPick(sets.map((s) => ({ value: s.id, label: s.name, sub: s.ruleCount + ' rules' + (s.description ? ' · ' + s.description : '') })), g.rulesets, { empty: 'No rule sets (Admin > Prompt guard)' });
  const trusted = textarea({ rows: 2, class: 'inp mono', value: (g.trusted_extensions || []).join('\n'), placeholder: 'none - every extension is guarded' });
  const ob = select(ON_BLOCK, g.on_block, { class: 'inp' });
  // closeout 2026-11-11 F3: the team's own classifier threshold (empty = the global guard.threshold)
  const thr = input({ type: 'number', min: '0.5', max: '0.99', step: '0.01', class: 'inp inp-sm', value: g.threshold != null ? String(g.threshold) : '', placeholder: 'global', 'aria-label': 'Classifier threshold', 'data-guard-threshold': '1' });
  const el = h('div', { class: 'stack-sm' },
    h('div', { class: 'muted small' }, 'Goose Web chats of this team only (Goose\'s own detection for all of Goose is switched on in Admin > Prompt guard). Checks what members type, the arguments of the tool calls Goose asks permission for and, if switched on below, what tools return. Rules run first; the local Prompt Guard 2 22M classifier (Built with Llama) checks the free text. Members of a guarded team use Approve: Auto and Smart approve are switched off, and tools cannot be set to "always allow".'),
    row('Prompt guard on', 'Off by default. Applies to every member of this team.', 'enabled'),
    row('Check what members type', 'Block a message the classifier flags as prompt injection - also when it is split over several messages of the same chat.', 'check_input'),
    row(GUARD_RESULTS[0], GUARD_RESULTS[1], 'check_results'),
    row(GUARD_FAIL_CLOSED[0], GUARD_FAIL_CLOSED[1], 'fail_closed'),
    field('Classifier threshold', thr, 'Block when the classifier scores at least this, 0.5 to 0.99 (prompts and tool-call arguments of this team). Empty = the global threshold (config.yaml guard.threshold, 0.5 by default). Raise it only for a team whose normal wording scores high (security-operations prompts can): try real prompts in Admin > Prompt guard > Test first.'),
    row('Guarded auto', 'Approve tool calls that pass the guard automatically (members do not see a card for them).', 'auto_approve'),
    field('Rule sets', rs.el, 'Deterministic rules on tool-call arguments (and prompts, if a rule says so). Edit them in Admin > Prompt guard.'),
    field('Trusted extensions', trusted, 'One extension name per line. Their tool calls skip the rules and the classifier; every other extension is guarded.'),
    field('When something is blocked', ob));
  return { el, get: () => ({ ...g, rulesets: rs.get(), trusted_extensions: trusted.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean), on_block: ob.value,
    threshold: thr.value.trim() === '' || Number.isNaN(Number(thr.value)) ? null : Math.min(0.99, Math.max(0.5, Number(thr.value))) }) };
}
// FIX chat-mode-removed-by-goose (1.28.1): no "Chat only" - Goose 1.60 removed that mode and runs it as approve.
const MODE_CHOICES = [['auto', 'Auto'], ['approve', 'Approve'], ['smart_approve', 'Smart approve']];
const WARN_KIND = { err: 'error', warn: 'warn', info: 'info' };

// An allow-list with an explicit "Any" switch. modes = tick boxes instead of free text.
function anyList(label, values, hint, modes) {
  let any = (values || []).includes('*');
  const sel = new Set(any ? [] : values || []);
  const ta = textarea({ rows: 2, class: 'inp mono', value: any ? '' : (values || []).join(', '), placeholder: 'nothing allowed - add ids, or switch on Any' });
  const box = modes ? h('div', { class: 'chk-list' }, ...modes.map(([v, l]) => h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: sel.has(v), onchange: (e) => { if (e.target.checked) sel.add(v); else sel.delete(v); } }), h('span', null, l)))) : ta;
  const sync = () => { box.hidden = any; };
  const tg = toggle(any, (v) => { any = v; sync(); }, { text: 'Any' });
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
    const mBox = h('div', { class: 'chk-list' });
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
        it ? h('div', { class: 'stack-sm' }, toggle(anyM, (v) => { anyM = v; drawM(); saveModels(); }, { text: 'Any model of this provider' }), mBox) : null),
      tg);
  };
  // given from another administrator's profile: shown so that it can be seen and taken away
  const otherRow = (it) => h('div', { class: 'set-row prov-row', 'data-user-provider': it.name, 'data-state': 'on' },
    h('div', { class: 'grow' }, h('div', null, it.name, ' ', h('span', { class: 'muted small mono' }, it.providerId), ' ', badge('given', 'accent')),
      h('div', { class: 'muted small' }, 'From ' + (it.fromProfile || '?') + '\'s profile; models: ' + ((it.models || []).join(', ') || 'none beyond the team\'s') + '.')),
    toggle(true, (v) => { if (!v) act('other:' + it.id, async () => { await take(it); toast('Taken away from ' + u.username + ': ' + it.name, { kind: 'info' }); await load(); }); }, { label: 'Take ' + it.name + ' away from ' + u.username }));
  const draw = () => box.replaceChildren(
    h('div', { class: 'muted small' }, 'For ' + u.username + ' only: the rest of ' + (team ? 'the team ' + team.name : 'their team') + ' gets nothing from here. On = the provider (address, models, key) is copied into ' + u.username + '\'s profile and may be used with the models ticked below, in addition to what the team allows. Off = taken away again. Saved at once. Changes you make to the provider in your profile reach ' + u.username + ' by themselves.'),
    team ? null : banner('warn', u.username + ' is in no team, so cannot chat yet: a provider given here only counts once they are in one.'),
    ...mine.map(row),
    ...items.filter((i) => !mine.some((p) => itemOf(p) === i)).map(otherRow),
    mine.length ? null : h('div', { class: 'muted small' }, 'No provider in your own profile yet (Settings > Models & Providers).'));
  async function load() {
    try {
      const [r, lib, c] = await Promise.all([GET(url), GET('/api/admin/library' + qs({ profile: me, kind: 'provider' })).then((x) => arr(x, 'items')), loadProviderCatalog()]);
      items = arr(r, 'items'); team = (r && r.team) || null; mine = lib; cat = Array.isArray(c) ? c : [];
      draw();
    } catch (e) { box.replaceChildren(banner('error', errMsg(e))); }
  }
  load();
  return box;
}

// Spec 031 + spec 048: a team's extra folders, one row each. Three accesses: write (allowed_roots: read and
// write), read (read_roots: read only) and deny (deny_roots: no access at all - DENY WINS over any grant, also for a
// sub-folder of a folder that is read or written). `deny` is optional (older callers pass two lists).
function folderList(rw, ro, deny) {
  const rows = [...(rw || []).map((p) => ({ path: p, access: 'write' })), ...(ro || []).map((p) => ({ path: p, access: 'read' })),
    ...(deny || []).map((p) => ({ path: p, access: 'deny' }))];
  const box = h('div', { class: 'stack-sm folder-list' });
  const NEXT = { write: 'read', read: 'deny', deny: 'write' };
  const LABEL = { write: 'Members may write here', read: 'Read only', deny: 'Denied (no access)' };
  const draw = () => box.replaceChildren(
    ...rows.map((r, i) => {
      const inp = input({ value: r.path, class: 'inp mono', placeholder: 'D:\\Shared\\Knowledge', 'aria-label': 'Folder path' });
      // taken when the field is left or Enter is pressed - not letter by letter: a half-typed path that happens to
      // name a folder (D:\\Data on the way to D:\\Data\\Team) must never be given to anyone
      inp.addEventListener('change', () => { r.path = inp.value.trim(); inp.value = r.path; });
      const acc = r.access || 'read';
      return h('div', { class: 'row folder-row', 'data-access': acc }, h('div', { class: 'grow' }, inp),
        toggle(acc, (v) => { r.access = v ? 'write' : 'read'; draw(); }, { text: LABEL[acc] || LABEL.read, label: 'Access of members to ' + (r.path || 'this folder') }),
        btn(acc === 'deny' ? 'Denied' : acc === 'write' ? 'Write' : 'Read', () => { r.access = NEXT[acc] || 'read'; draw(); },
          { size: 'sm', variant: acc === 'deny' ? 'danger-soft' : 'ghost', title: 'Switch access: write (read and write) -> read only -> denied (no access at all, also inside a granted folder)' }),
        iconBtn('x', 'Remove this folder', () => { rows.splice(i, 1); draw(); }));
    }),
    rows.length ? null : h('div', { class: 'muted small' }, 'No extra folders.'),
    h('div', null, btn('Add folder', () => { rows.push({ path: '', access: 'read' }); draw(); const all = box.querySelectorAll('input.inp'); if (all.length) all[all.length - 1].focus(); }, { size: 'sm', icon: 'plus', variant: 'ghost' })));
  draw();
  const list = (a) => [...new Set(rows.filter((r) => (r.access || 'read') === a).map((r) => r.path.trim()).filter(Boolean))];
  return { el: box, get: () => ({ write: list('write'), read: list('read'), deny: list('deny') }) };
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
  const dProv = select([], '', { class: 'inp' });
  const dModel = select([], '', { class: 'inp' });
  const extraP = input({ placeholder: 'other provider id', class: 'inp inp-sm' });
  const extraM = input({ placeholder: 'other model id', class: 'inp inp-sm' });
  const chk = (checked, onchange, label, sub) => h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked, onchange: (e) => onchange(e.target.checked) }), h('span', null, label, sub ? h('span', { class: 'muted small mono' }, ' ' + sub) : null));
  const provName = (id) => (cat.find((c) => c.id === id) || {}).name || (mine().find((i) => i.ref === id) || {}).name || id;
  const allowedProviders = () => (anyP ? [...new Set([...cat.filter((c) => c.configured || selP.has(c.id)).map((c) => c.id), ...items().map((x) => x.name)])] : [...selP]);
  const all = () => { drawP(); drawM(); drawDefaults(); drawG(); };
  const busy = new Set();
  const act = async (id, fn) => { if (busy.has(id)) return; busy.add(id); try { await fn(); } catch (e) { toastError(e); all(); } finally { busy.delete(id); } };

  const drawP = () => {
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
      let note; let warn = false;
      if (giveable && on) {
        note = 'Members get ' + (from && from === hooks.me ? 'your copy' : from && from !== 'manual' ? 'the copy from ' + from : 'the team\'s copy') + ': its address, its models and its key.';
        if (item.sourceGone) { note += ' Its source is gone from that profile, so its key is no longer delivered: put the provider back there, or take it away here.'; warn = true; }
      } else if (half && item) { note = 'Half done: the members have it but may not use it. Switch on to allow it.'; warn = true; }
      else if (half) { note = 'Half done: allowed, but the members do not have it. Switch on to give it to them.'; warn = true; }
      else if (giveable) note = 'A provider of your own profile. On = the members get it (address, models, key) and may use it.';
      else if (on) note = (anyP ? 'Allowed by "Any provider". ' : 'Allowed. ') + 'Nothing is copied: a member needs a key of their own' + (pol.providers_edit ? '.' : ' - and cannot add one while "' + (FLAG_LABEL.providers_edit || 'providers_edit') + '" is off.');
      else note = (c && !c.configured ? 'Not set up in your Goose. ' : '') + 'A provider Goose knows. On = allowed only; no key is handed out.';
      const tg = toggle(on, (v) => act(id, async () => {
        if (giveable) { if (v) await hooks.give(id, item); else await hooks.take(id, item); return; }   // both reload the team
        if (v) selP.add(id); else selP.delete(id);
        all();
      }), { disabled: !giveable && anyP, label: 'Members can use ' + provName(id) });
      return h('div', { class: 'set-row prov-row', 'data-provider': id, 'data-state': on ? 'on' : half ? 'half' : 'off' },
        h('div', { class: 'grow' },
          h('div', null, provName(id), ' ', h('span', { class: 'muted small mono' }, id), giveable ? h('span', null, ' ', badge(item ? 'given' : 'yours', item ? 'accent' : '')) : null),
          h('div', { class: 'small ' + (warn ? 'warn-text' : 'muted') }, note)),
        half ? btn('Take away', () => act(id, () => hooks.take(id, item)), { size: 'sm', variant: 'ghost' }) : null, tg);
    };
    const unknownOnly = ids.filter((id) => !cat.some((c) => c.id === id) && !myIds.has(id) && !its.some((x) => x.name === id));
    pBox.replaceChildren(
      ...ids.map(row),
      ids.length ? null : h('div', { class: 'muted small' }, 'No provider yet. Add one to your own profile (Settings > Models & Providers), or show the providers Goose knows.'),
      unknownOnly.length ? h('div', { class: 'muted small' }, 'Not listed by Goose: ' + unknownOnly.join(', ') + ' (kept; switch off to remove).') : null,
      h('div', { class: 'row wrap' },
        cat.some((c) => !c.configured) ? toggle(showAll, (v) => { showAll = v; drawP(); }, { text: 'Show all ' + cat.length + ' providers Goose knows' }) : null,
        hooks.fromOther ? btn('Give a provider from another profile', () => hooks.fromOther(), { size: 'sm', variant: 'ghost', icon: 'plus' }) : null),
      h('div', { class: 'row' }, extraP, btn('Add', () => { const v = extraP.value.trim(); if (v) { selP.add(v); extraP.value = ''; all(); } }, { size: 'sm' })));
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
              btn('All', (ev) => { ev.preventDefault(); g.models.forEach((m) => selM.add(m.id)); drawM(); drawDefaults(); drawG(); }, { size: 'sm', variant: 'ghost' }),
              btn('None', (ev) => { ev.preventDefault(); g.models.forEach((m) => selM.delete(m.id)); drawM(); drawDefaults(); drawG(); }, { size: 'sm', variant: 'ghost' }))),
          h('div', { class: 'chk-list' }, ...g.models.map((m) => chk(selM.has(m.id), (v) => { if (v) selM.add(m.id); else selM.delete(m.id); setCount(); drawDefaults(); drawG(); }, m.name, (m.name !== m.id ? m.id : '') + (m.ctx ? ' ' + Math.round(m.ctx / 1000) + 'k' : '')))));
      }),
      unknown.length ? h('div', { class: 'chk-list' }, ...unknown.map((id) => chk(true, (v) => { if (!v) { selM.delete(id); drawM(); drawDefaults(); } }, id, '(not listed for these providers)'))) : null,
      h('div', { class: 'row' }, extraM, btn('Add', () => { const v = extraM.value.trim(); if (v) { selM.add(v); extraM.value = ''; drawM(); drawDefaults(); } }, { size: 'sm' })));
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
            btn('Remove alias', () => { groups.splice(gi, 1); drawG(); }, { size: 'sm', icon: 'trash', variant: 'ghost' })),
          ...g.members.map((m, mi) => {
            const pre = input({ value: m.prefix, class: 'inp inp-sm grp-prefix', maxlength: '40', placeholder: 'prefix, e.g. Max', 'aria-label': 'Model prefix for ' + provName(m.provider) });
            pre.dataset.provider = m.provider;
            pre.addEventListener('input', () => { m.prefix = pre.value; setPv(); });
            return h('div', { class: 'grp-member' }, h('div', { class: 'grow' }, provName(m.provider), ' ', h('span', { class: 'muted small mono' }, m.provider),
              provs.includes(m.provider) && allowedProviders().includes(m.provider) ? null : h('span', { class: 'small warn-text' }, ' (not switched on for this team)')), pre,
              iconBtn('chevronUp', 'Move up - models are listed in this order', () => { if (mi > 0) { g.members.splice(mi - 1, 0, g.members.splice(mi, 1)[0]); drawG(); } }, { size: 'sm' }),
              iconBtn('x', 'Take out of the alias', () => { g.members.splice(mi, 1); drawG(); }, { size: 'sm' }));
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
          toast(n ? 'Copied ' + n + ' alias' + (n > 1 ? 'es' : '') + ' from your own Settings' : 'Nothing to copy: you have no provider group of your own (Settings > Models & Providers), or its providers are in an alias here already', { kind: 'info' });
          drawG(); gBox.dispatchEvent(new Event('change', { bubbles: true }));
        }, { size: 'sm', variant: 'ghost' })));
  };

  const tgP = toggle(anyP, (v) => { anyP = v; all(); }, { text: 'Any provider - members may use every provider they have' });
  const tgM = toggle(anyM, (v) => { anyM = v; drawM(); drawDefaults(); drawG(); }, { text: 'Any model' });
  all();
  const el = h('div', { class: 'stack' },
    bad ? banner('warn', 'Could not list the providers Goose knows (' + ((catalog && catalog.error) || 'no answer') + '). Your own providers are still listed; other ids can be added by hand.') : null,
    field('Providers this team can use', h('div', { class: 'stack-sm' }, pBox, tgP),
      'One switch per provider. For a provider of your own profile the switch also hands it to the members - its address, its models and its key - and takes it back when switched off. Changes you make to it in your profile reach the team by themselves.'),
    field('Models', h('div', { class: 'stack-sm' }, tgM, mBox), 'Grouped by the providers switched on above.'),
    h('div', { class: 'grid2' }, field('Default provider', dProv, 'New chats start here.'), field('Default model', dModel, 'Members\' profile default follows this.')),
    field('Show several providers as one (aliases)', gBox,
      'For providers that serve the same models - for example one per effort level. The members see ONE provider under the name you give, and every model as "<prefix> - <model>", in the order of the providers here. Only the pickers change: a chat still runs on the real provider and model, and the lists above still decide what is allowed.'));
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
  body.replaceChildren(h('div', { class: 'row' }, h('p', { class: 'muted grow' }, 'Each user belongs to one team. The team decides their experience: hints, providers and models, approval modes, folders, extensions, recipes and skills. Least privilege: nothing is allowed until you allow it. Before its members can chat a team needs: a provider switched on (Providers & models - that gives members the provider and its key), a default model, an approval mode, and members. Everything you change is saved at once.'), btn('New team', () => newTeam(), { icon: 'plus', variant: 'primary', size: 'sm' })), h('div', { class: 'split' }, listEl, detail));
  const teamName = (id) => (teams.find((t) => t.id === id) || {}).name || '';
  const drawList = () => listEl.replaceChildren(...(teams.length ? teams.map((t) => h('button', { type: 'button', class: ['litem', t.id === selId ? 'active' : ''], onclick: () => { if (flush) flush(); selId = t.id; drawList(); drawDetail(); } },
    icon('users', 14), h('div', { class: 'litem-main' }, h('div', { class: 'litem-title' }, t.name, (t.warnings || []).some((w) => w.level === 'err') ? h('span', { class: 'muted small' }, ' · cannot chat') : null), h('div', { class: 'litem-sub' }, ((t.members || []).length) + ' members' + (t.description ? ' · ' + t.description : ''))))) : [empty('users', 'No teams')]));
  const newTeam = async () => {
    const n = input({ placeholder: 'InfoSec Ops' }); const d = input({ placeholder: 'optional' });
    const m = modal({ title: 'New team', size: 'sm', body: h('div', { class: 'stack' }, field('Name', n), field('Description', d), h('div', { class: 'muted small' }, 'A new team starts with nothing allowed and every switch off except "Members may add personal hints" (your team hints still come last and take precedence) and the two Files switches (Folders). Then choose its providers, models, approval modes and hints.')), footer: [btn('Cancel', () => m.close()), btn('Create', async () => {
      if (!n.value.trim()) return;
      try { const r = await POST('/api/admin/teams', { name: n.value.trim(), description: d.value.trim(), policy: {} }); m.close(); selId = (r && (r.id || (r.team && r.team.id))) || null; load(); } catch (e) { toastError(e); }
    }, { variant: 'primary' })] });
  };
  const drawDetail = () => {
    const t = teams.find((x) => x.id === selId);
    if (!t) { detail.replaceChildren(empty('shield', 'Select a team')); return; }
    const pol = { ...(t.policy || {}) };
    const name = input({ value: t.name }); const desc = input({ value: t.description || '' });
    const flagRow = (k) => h('div', { class: 'set-row' }, h('div', { class: 'grow' }, h('div', null, FLAG_LABEL[k]), h('div', { class: 'muted small mono' }, k)), toggle(!!pol[k], (v) => { pol[k] = v; }));
    let teamItems = [];      // the team's library items, and the administrator's own providers: both are read
    let myProviders = [];    // by the provider list when it is drawn, so they are declared before it
    const pm = providerModelPicker(pol, providerCatalog, { me: (store.get('me').user || {}).username || '', mine: () => myProviders, items: () => teamItems,
      give: (id, item) => giveProvider(id, item), take: (id, item) => takeProvider(id, item), fromOther: () => libraryPicker(t, loadItems, 'provider', () => teamItems) });
    const modes = anyList('Allowed approval modes', pol.allowed_modes, 'Approve = ask before every tool call (the only mode the prompt guard can see); Auto and Smart approve run tools without asking.', MODE_CHOICES);
    const share = input({ value: pol.share_folder || '', placeholder: t.teamFolder || '' });
    const folders = folderList(pol.allowed_roots, pol.read_roots, pol.deny_roots);
    // spec 048: the team's own MXC network mode (empty = the gateway's sandbox.network)
    const netSel = select([
      { value: '', label: 'Gateway default (sandbox.network)' },
      { value: 'none', label: 'No network - only relayed services (allowed models, host tools)' },
      { value: 'internet', label: 'Internet only (no private / LAN addresses)' },
      { value: 'internet+lan', label: 'Internet + private (LAN) addresses' },
    ], pol.network || '', { class: 'inp' });
    const maxRuns = input({ type: 'number', min: '0', value: pol.max_concurrent_runs ?? '', placeholder: '3', class: 'inp inp-sm' });
    const members = multiPick(users.filter((u) => u.role !== 'admin' || (t.members || []).includes(u.id)).map((u) => ({ value: u.id, label: u.displayName || u.username, sub: u.username + (u.team && u.team !== t.id ? ' · now in ' + teamName(u.team) + ' (moves here)' : '') })), t.members || [], { empty: 'No users' });
    const hp = multiPick(hints.map((x) => ({ value: x.id, label: x.name, sub: x.description || '' })), t.hints || [], { empty: 'Hints library is empty' });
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
        h('div', { class: 'muted small' }, 'Servers this gateway runs outside the members\' sandbox, as its own account, lending only the tools listed for them in config.yaml (host_tools). Members need no Shell for them; nothing secret is put into their profiles.'),
        reach ? null : banner('warn', 'Host tools reach members only in the MXC sandbox; on this gateway the sandbox is off or uses the AppContainer backend.'),
        rows.length ? table([
          { label: 'Host tool', render: (r) => h('div', null, h('div', { class: 'strong' }, r.d.name), h('div', { class: 'muted small' }, r.d.description || '')) },
          { label: 'Tools lent to members', render: (r) => h('div', null, h('div', { class: 'small mono' }, r.lentText),
            ...r.d.problems.map((p) => h('div', { class: 'small', style: 'color:var(--danger)' }, 'Not available: ' + p)),
            ...r.risky.map((x) => h('div', { class: 'small', style: 'color:var(--warn)' }, x.name + ' takes ' + x.risky.join(', ') + ': it would act on this machine for the member. Lend it only if that is safe.'))) },
          { label: 'In ' + t.name, class: 'right', render: (r) => toggle(!!r.have, async (v) => {
            try {
              if (v) await POST(itemsUrl, { kind: 'hosttool', name: r.d.name });
              else if (r.have) await DEL(itemsUrl + '/' + encodeURIComponent(r.have.id));
              toast((v ? 'Lent to ' : 'Taken away from ') + t.name + ': ' + r.d.name, { kind: 'info' });
            } catch (e) { toastError(e); }
            loadItems();
          }, { disabled: !!r.d.problems.length && !r.have }) },
        ], rows) : h('div', { class: 'muted small' }, 'None defined. Whoever administers this machine defines host tools in config.yaml (host_tools.servers).')));
    };
    // What the page holds, as the server takes it. Saved whenever it differs from what was saved last.
    const collect = () => {
      const sel = pm.get(); const fl = folders.get();
      return { name: name.value.trim(), description: desc.value.trim(),
        policy: { ...pol, allowed_providers: sel.providers, allowed_models: sel.models, allowed_modes: modes.get(),
          allowed_roots: fl.write, read_roots: fl.read, deny_roots: fl.deny, provider_groups: sel.groups,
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
    // What is missing before the members can chat, each with the way to put it right
    const needs = h('div', { class: 'stack-sm' });
    const goTo = (id) => { const el = secEls[id]; if (el && el.scrollIntoView) el.scrollIntoView({ behavior: 'smooth', block: 'start' }); };
    const drawNeeds = () => {
      const all = t.warnings || [];
      const errs = all.filter((w) => w.level === 'err'), rest = all.filter((w) => w.level !== 'err');
      const fix = (w) => {
        const m = /^Members do not have the provider '([^']+)'/.exec(w.text);
        if (m) return actionBtn('Give it to this team', () => giveProvider(m[1]), { size: 'sm', variant: 'primary', success: 'The members now get ' + m[1] });
        if (/default model|providers allowed|models allowed/.test(w.text)) return btn('Choose', () => goTo('models'), { size: 'sm' });
        if (/approval modes allowed/.test(w.text)) return btn('Choose', () => goTo('modes'), { size: 'sm' });
        return null;
      };
      const noMembers = !(t.members || []).length;
      needs.replaceChildren(
        errs.length ? h('div', { class: 'strong' }, 'Not ready yet - the members of this team cannot chat:')
          : banner('success', noMembers ? 'Ready: providers, models and modes are set. Add members below.' : 'Ready: the members of this team can chat.'),
        ...errs.map((w) => banner('error', w.text, fix(w))),
        ...rest.map((w) => banner(WARN_KIND[w.level] || 'info', w.text)));
    };
    const groupBody = (g) => {
      const parts = g.flags.map(flagRow);
      if (g.id === 'guard') parts.push(ge.el);
      if (g.id === 'hints') parts.unshift(field('Team hints', hp.el, 'Team hints come last in every member\'s hints and take precedence over personal hints.'));
      if (g.id === 'models') parts.unshift(pm.el);
      if (g.id === 'modes') parts.push(modes.el);
      if (g.id === 'folders') parts.push(h('div', { class: 'stack-sm' }, h('div', { class: 'muted small' }, 'Members can always reach their own workspace and the team folder. Nothing else unless listed here.'), field('Team folder', share, 'Shared by all members. Leave empty for the default: ' + (t.teamFolder || '')), field('Extra folders', folders.el, 'Absolute paths. Write: the members and their agents can change the folder (and every sub-folder, including ones made later). Read: they can open it, start a chat there and let the agent read it; nothing is created or changed in it, and files cannot be attached to a chat that works there. Denied: no access at all - DENY WINS over any read or write grant, also for a sub-folder of a folder this team is given (use it to take one sub-folder away while the rest stays shared). In the MXC sandbox the deny is enforced by MXC itself (deniedPaths, Windows and Linux); a read-only folder cannot lie inside a folder this team can write.'), field('Sandbox network (this team)', netSel, 'MXC sandbox members only. Empty = the gateway\'s sandbox.network. None = no internet at all, only the gateway\'s relayed local services (the model gateway, host tools, sandbox.relays). Internet = public addresses only. Internet + LAN = also private addresses (use it only if the team really needs a LAN service). Every destination still goes through the member\'s egress proxy and is audited (sandbox.egress).'), field('Max concurrent runs', maxRuns, 'Per user. Empty = the default (3). 0 = unlimited.')));
      if (g.id === 'ext') parts.push(field('Host tools', hostBox));
      if (g.kinds) {
        itemBoxes[g.id] = h('div', null, spinner(14));
        parts.push(h('div', { class: 'row' }, h('span', { class: 'muted small grow' }, 'Library items: ' + g.kinds.join(', ') + 's copied into members\' profiles.'), btn('Add from library', () => libraryPicker(t, loadItems, g.kinds[0], () => teamItems), { icon: 'plus', size: 'sm' })), itemBoxes[g.id]);
      }
      return parts;
    };
    const pane = h('div', { style: 'display:contents' },
      h('div', { class: 'detail-head' }, h('h2', null, t.name), h('div', { class: 'row' },
        state, btn('Save now', () => save(), { size: 'sm' }),
        iconBtn('trash', 'Delete team', async () => {
          if (!(await confirmDialog({ title: 'Delete team ' + t.name + '?', message: 'Members are left without a team and cannot chat until you move them to another team. The team folder is kept on disk.', confirmText: 'Delete', danger: true }))) return;
          try { await DEL('/api/admin/teams/' + encodeURIComponent(t.id)); selId = null; load(); } catch (e) { toastError(e); }
        }, { variant: 'danger-soft' }))),
      h('div', { class: 'grid2' }, field('Name', name), field('Description', desc)),
      needs,
      section('Members', null, members.el, h('div', { class: 'muted small' }, 'One team per user: ticking someone from another team moves them here.')),
      h('h3', { class: 'exp-title' }, 'Experience'),
      ...EXPERIENCE.map((g) => (secEls[g.id] = section(g.title, null, ...groupBody(g)))));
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
            { label: '', class: 'right', render: (i) => iconBtn('trash', 'Remove', async () => { try { await DEL('/api/admin/teams/' + encodeURIComponent(t.id) + '/items/' + encodeURIComponent(i.id)); loadItems(); } catch (e) { toastError(e); } }, { variant: 'danger-soft' }) },
          ], mine) : h('div', { class: 'muted small' }, 'None.'));
        }
      } catch (e) { for (const b of Object.values(itemBoxes)) b.replaceChildren(banner('error', errMsg(e))); }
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
            });
          } },
        ], items) : empty('list', 'Nothing in this profile'));
      } catch (e) { res.replaceChildren(banner('error', errMsg(e))); }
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
    } catch (e) { listEl.replaceChildren(banner('error', errMsg(e))); }
  }
  load();
}

// ===================================================================== Hints library
function hintsLibTab(body) {
  let docs = [], sel = null;
  const listEl = h('div', { class: 'split-list' }, skeleton(4));
  const detail = h('div', { class: 'split-detail' });
  body.replaceChildren(h('div', { class: 'row' }, h('p', { class: 'muted grow' }, 'Shared .goosehints documents. Assign them to teams or individual users; they are merged into each profile’s hints.'), btn('New document', () => { sel = { id: null, name: '', description: '', content: '# Hints\n' }; drawDetail(); }, { icon: 'plus', variant: 'primary', size: 'sm' })), h('div', { class: 'split' }, listEl, detail));
  const drawList = () => listEl.replaceChildren(...(docs.length ? docs.map((d) => h('button', { type: 'button', class: ['litem', sel && sel.id === d.id ? 'active' : ''], onclick: async () => { try { sel = await GET('/api/admin/hints/' + encodeURIComponent(d.id)); if (sel && sel.hint) sel = sel.hint; drawList(); drawDetail(); } catch (e) { toastError(e); } } },
    icon('hint', 14), h('div', { class: 'litem-main' }, h('div', { class: 'litem-title' }, d.name), h('div', { class: 'litem-sub' }, d.description || '')))) : [empty('hint', 'No documents')]));
  const drawDetail = () => {
    if (!sel) { detail.replaceChildren(empty('hint', 'Select a document')); return; }
    const d = sel;
    const n = input({ value: d.name || '' }); const ds = input({ value: d.description || '' });
    const ta = textarea({ value: d.content || '', rows: 22, class: 'inp mono' });
    let t = 'edit'; const pane = h('div');
    const drawPane = () => pane.replaceChildren(tabs([{ id: 'edit', label: 'Write' }, { id: 'preview', label: 'Preview' }], t, (v) => { t = v; drawPane(); }), t === 'edit' ? ta : h('div', { class: 'md-preview' }, mdElement(ta.value || '*empty*')));
    drawPane();
    detail.replaceChildren(h('div', { class: 'detail-head' }, h('h2', null, d.id ? d.name : 'New document'), h('div', { class: 'row' },
      actionBtn('Save', async () => {
        const b = { name: n.value.trim(), description: ds.value.trim(), content: ta.value };
        if (!b.name) throw new Error('Name is required');
        const r = d.id ? await PUT('/api/admin/hints/' + encodeURIComponent(d.id), b) : await POST('/api/admin/hints', b);
        sel = { ...d, ...b, id: d.id || (r && (r.id || (r.hint && r.hint.id))) };
        await load();
      }, { variant: 'primary', size: 'sm', success: 'Saved' }),
      d.id ? iconBtn('trash', 'Delete', async () => {
        if (!(await confirmDialog({ title: 'Delete ' + d.name + '?', message: 'It is removed from every team and user it is assigned to.', confirmText: 'Delete', danger: true }))) return;
        try { await DEL('/api/admin/hints/' + encodeURIComponent(d.id)); sel = null; load(); } catch (e) { toastError(e); }
      }, { variant: 'danger-soft' }) : null)),
    h('div', { class: 'grid2' }, field('Name', n), field('Description', ds)), pane);
  };
  async function load() { try { docs = await loadHints(); drawList(); drawDetail(); } catch (e) { listEl.replaceChildren(banner('error', errMsg(e))); } }
  load(); drawDetail();
}

// ===================================================================== Prompt guard (spec 018)
const GUARD_STATE = { ok: ['ok', 'Healthy'], idle: ['accent', 'Installed, not loaded yet'], loading: ['accent', 'Loading'], not_installed: ['warn', 'Model not installed'], error: ['err', 'Unavailable'] };
const RULE_KINDS = [{ value: 'pipeline', label: 'Pipeline commands (SPL: | command)' }, { value: 'regex', label: 'Regular expression' }, { value: 'words', label: 'Words / phrases' }];
const RULE_APPLIES = [{ value: 'tool', label: 'Tool-call arguments' }, { value: 'prompt', label: 'What the user types' }, { value: 'both', label: 'Both' }];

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
    h('h2', { class: 'exp-title', 'data-guard-gateway-title': '1' }, 'Goose Web chats only: the gateway guard (per team)'),
    h('div', { class: 'row' }, h('p', { class: 'muted grow' }, 'An extra layer for chats that pass through Goose Web: it checks what guarded users type, the arguments of the tool calls Goose asks permission for and - where a guard says so - what tools return. Deterministic rule sets run first; the local Prompt Guard 2 22M classifier checks the free text. Turn it on per team in Teams & policy > Experience > Prompt guard. It does not cover Goose Desktop, the goose CLI or scheduled recipes: the card above does.')),
    section('Classifier', null, statusEl),
    section('Administrators', null, adminEl),
    h('div', { class: 'row' }, h('h3', { class: 'exp-title grow' }, 'Rule sets'),
      btn('New rule set', () => { sel = { id: null, name: '', description: '', rules: [] }; drawList(); drawDetail(); }, { icon: 'plus', variant: 'primary', size: 'sm' }),
      actionBtn('Restore defaults', async () => { const r = await POST('/api/admin/guard/rulesets/restore-defaults', {}); toast(r.restored && r.restored.length ? 'Restored: ' + r.restored.join(', ') : 'The default rule sets are all there', { kind: 'info' }); await load(); }, { size: 'sm' })),
    h('div', { class: 'split' }, listEl, detail),
    section('Test the rules', null, testEl));

  const drawStatus = () => {
    const g = data.health || {}; const m = data.model || {}; const [kind, label] = GUARD_STATE[g.state] || ['info', g.state || '?'];
    const out = h('div', { class: 'stack-sm' });
    const res = h('div');
    out.append(
      h('div', { class: 'row' }, badge(label, kind), h('span', { class: 'muted small grow' }, g.inUse ? 'In use (a team or the administrators have the guard on).' : 'Not in use: no team has the guard on, nothing is loaded.'),
        actionBtn('Check now', async () => {
          const r = await POST('/api/admin/guard/check', {});
          res.replaceChildren(h('div', { class: 'muted small' }, 'Benign sample: ' + fmtScore(r.benign) + ' · injection sample: ' + fmtScore(r.injection)));
          data.health = r.health; drawStatus(); store.set('guardHealth', r.health.inUse ? r.health : null);
        }, { size: 'sm', icon: 'activity' })),
      g.reason && g.state !== 'ok' ? banner(g.state === 'not_installed' ? 'warn' : 'error', g.reason + (g.inUse ? ' Until it is healthy the guard fails open: prompts and tool calls are allowed (rules still apply) and guard.unavailable is audited.' : '')) : null,
      m.installed ? h('div', { class: 'muted small mono' }, (m.model || '') + ' @ ' + String(m.revision || '').slice(0, 12) + ' · ' + (m.quantization || '') + (m.proxy ? ' · TEST MODEL, not Prompt Guard' : '') + ' · ' + m.dir)
        : h('div', { class: 'stack-sm' }, h('div', { class: 'muted small' }, 'Install with: ', h('code', { class: 'mono' }, 'goose-web guard install-model'), m.pin && m.pin.published ? ' - it downloads ' + m.pin.url + ' and checks its SHA-256. Without internet access: copy that file to the server and add --file <zip> (docs/ADMINISTRATION.md, Prompt guard).' : ' - no package source: set guard.model_url and guard.model_sha256 together in config.yaml, or install a local zip with --file (docs/ADMINISTRATION.md, Prompt guard).')),
      m.installed && m.pin && m.pin.published ? h('div', { class: 'muted small' }, 'Package source (' + (m.pin.source || 'pinned') + '): ' + m.pin.url + (m.package_sha256 && m.package_sha256 !== m.pin.sha256 ? ' - the installed package is a different one (goose-web guard install-model --force replaces it).' : '')) : null,
      h('div', { class: 'muted small' }, 'Threshold ' + data.settings.threshold + ' · windows of ' + (data.settings.window_tokens || 128) + ' tokens, at most ' + data.settings.max_windows + ' · text under ' + data.settings.min_chars + ' characters is not classified · timeout ' + data.settings.timeout_ms + ' ms' + (g.lastLatencyMs != null ? ' · last check ' + g.lastLatencyMs + ' ms' : '') + ' (config.yaml, section guard)'),
      res,
      h('div', { class: 'muted small' }, h('strong', null, 'Built with Llama. '), 'Llama Prompt Guard 2 is licensed under the Llama 4 Community License, Copyright © Meta Platforms, Inc. All Rights Reserved. The licence and the Acceptable Use Policy are installed with the model (LICENSE, USE_POLICY.md).'));
    statusEl.replaceChildren(out);
  };
  const fmtScore = (x) => x ? (x.score == null ? x.status : x.score + (x.latencyMs != null ? ' (' + x.latencyMs + ' ms)' : '')) : '-';

  const drawAdmin = () => {
    const a = { enabled: false, check_input: true, rulesets: [], on_block: 'notify', fail_closed: false, check_results: false, ...(data.admin || {}) };
    const row = (label, sub, key) => h('div', { class: 'set-row' }, h('div', { class: 'grow' }, h('div', null, label), h('div', { class: 'muted small' }, sub)), toggle(!!a[key], (v) => { a[key] = v; }));
    const rs = multiPick(data.rulesets.map((s) => ({ value: s.id, label: s.name, sub: s.ruleCount + ' rules' })), a.rulesets, { empty: 'No rule sets' });
    const ob = select(ON_BLOCK, a.on_block, { class: 'inp' });
    adminEl.replaceChildren(h('div', { class: 'stack-sm' },
      h('div', { class: 'muted small' }, 'Administrators are not in a team. In Auto mode they bypass the guard (Goose does not ask before tool calls); in Approve they get the same controls as a guarded team; a Smart approve chat is refused while this is on. Tools an administrator set to "always allow" earlier are not asked about, so the guard does not see them.'),
      row('Prompt guard for administrators', 'Off by default.', 'enabled'),
      row('Check what administrators type', 'Block a message the classifier flags as prompt injection (not in Auto mode).', 'check_input'),
      row(GUARD_RESULTS[0], GUARD_RESULTS[1] + ' Not in Auto mode.', 'check_results'),
      row(GUARD_FAIL_CLOSED[0], GUARD_FAIL_CLOSED[1], 'fail_closed'),
      field('Rule sets', rs.el), field('When something is blocked', ob),
      h('div', { class: 'row' }, actionBtn('Save', async () => { const r = await PUT('/api/admin/guard', { admin: { ...a, rulesets: rs.get(), on_block: ob.value } }); data = r; drawAll(); }, { variant: 'primary', size: 'sm', success: 'Saved' }))));
  };

  const drawList = () => listEl.replaceChildren(...(data.rulesets.length ? data.rulesets.map((s) => h('button', { type: 'button', class: ['litem', sel && sel.id === s.id ? 'active' : ''], onclick: async () => { try { sel = await GET('/api/admin/guard/rulesets/' + encodeURIComponent(s.id)); drawList(); drawDetail(); } catch (e) { toastError(e); } } },
    icon('shield', 14), h('div', { class: 'litem-main' }, h('div', { class: 'litem-title' }, s.name, s.builtin ? h('span', { class: 'muted small' }, ' · default') : null), h('div', { class: 'litem-sub' }, s.ruleCount + ' rules' + (s.teams.length ? ' · ' + s.teams.join(', ') : '') + (s.admins ? ' · administrators' : ''))))) : [empty('shield', 'No rule sets')]));

  const ruleCard = (r, rules, redraw) => {
    const id = input({ value: r.id || '', class: 'inp mono' }); const tool = input({ value: r.tool || '*', class: 'inp mono', placeholder: 'splunk*__* , *shell*' });
    const args = input({ value: (r.args || ['*']).join(', '), class: 'inp mono' });
    const kind = select(RULE_KINDS, r.kind || 'regex', { class: 'inp' }); const ap = select(RULE_APPLIES, r.applies || 'tool', { class: 'inp' });
    const pats = textarea({ rows: 4, class: 'inp mono', value: (r.patterns || []).join('\n') }); const msg = input({ value: r.message || '' });
    r._get = () => ({ id: id.value.trim(), tool: tool.value.trim() || '*', args: args.value.split(',').map((x) => x.trim()).filter(Boolean), kind: kind.value, applies: ap.value, patterns: pats.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean), message: msg.value.trim() });
    return h('div', { class: 'card stack-sm guard-rule' },
      h('div', { class: 'row' }, h('strong', { class: 'grow mono' }, r.id || 'new rule'), iconBtn('trash', 'Remove rule', () => { rules.splice(rules.indexOf(r), 1); redraw(); }, { variant: 'danger-soft' })),
      h('div', { class: 'grid2' }, field('Rule id', id), field('Tool', tool, '<extension>__<tool> glob, case-insensitive.')),
      h('div', { class: 'grid2' }, field('Arguments', args, 'Argument names (a.b for nested), or * for every text value.'), field('Applies to', ap)),
      field('Match', kind), field('Patterns', pats, 'One per line. Pipeline: command names (outputlookup); words: whole words or phrases; regex: case-insensitive.'),
      field('Message shown on a block', msg));
  };

  const drawDetail = () => {
    if (!sel) { detail.replaceChildren(empty('shield', 'Select a rule set')); return; }
    const d = sel; const rules = (d.rules || []).map((r) => ({ ...r }));
    const n = input({ value: d.name || '' }); const ds = input({ value: d.description || '' });
    const box = h('div', { class: 'stack-sm' });
    const redraw = () => box.replaceChildren(...rules.map((r) => ruleCard(r, rules, redraw)), btn('Add rule', () => { rules.push({ id: 'rule-' + (rules.length + 1), tool: '*', args: ['*'], kind: 'regex', applies: 'tool', patterns: [] }); redraw(); }, { icon: 'plus', size: 'sm' }));
    redraw();
    detail.replaceChildren(h('div', { class: 'detail-head' }, h('h2', null, d.id ? d.name : 'New rule set'), h('div', { class: 'row' },
      actionBtn('Save', async () => {
        const b = { name: n.value.trim(), description: ds.value.trim(), rules: rules.map((r) => r._get()) };
        if (!b.name) throw new Error('Name is required');
        const r = d.id ? await PUT('/api/admin/guard/rulesets/' + encodeURIComponent(d.id), b) : await POST('/api/admin/guard/rulesets', b);
        sel = r.ruleset || sel; await load();
      }, { variant: 'primary', size: 'sm', success: 'Saved' }),
      d.id && d.builtin ? actionBtn('Reset to default', async () => {
        if (!(await confirmDialog({ title: 'Reset ' + d.name + '?', message: 'Your changes to this rule set are replaced by the shipped default.', confirmText: 'Reset' }))) return;
        const r = await POST('/api/admin/guard/rulesets/' + encodeURIComponent(d.id) + '/reset', {}); sel = r.ruleset; await load();
      }, { size: 'sm', success: 'Reset' }) : null,
      d.id ? iconBtn('trash', 'Delete', async () => {
        if (!(await confirmDialog({ title: 'Delete ' + d.name + '?', message: 'Teams that use it no longer get these rules. A shipped default can be restored later.', confirmText: 'Delete', danger: true }))) return;
        try { await DEL('/api/admin/guard/rulesets/' + encodeURIComponent(d.id)); sel = null; load(); } catch (e) { toastError(e); }
      }, { variant: 'danger-soft' }) : null)),
    h('div', { class: 'grid2' }, field('Name', n), field('Description', ds)),
    d.teams && d.teams.length ? h('div', { class: 'muted small' }, 'Used by: ' + d.teams.join(', ') + (d.admins ? ', administrators' : '')) : null,
    h('h3', { class: 'exp-title' }, 'Rules (each one blocks)'), box);
  };

  const drawTest = () => {
    const rs = multiPick(data.rulesets.map((s) => ({ value: s.id, label: s.name })), data.rulesets.map((s) => s.id));
    const tool = input({ class: 'inp mono', placeholder: 'splunk_mcp__run_query' }); const args = textarea({ rows: 3, class: 'inp mono', placeholder: '{"query": "index=main | outputlookup x.csv"}' });
    const text = textarea({ rows: 2, class: 'inp', placeholder: 'A message a user might type' });
    let classify = false;
    const cls = checkbox(false, 'Also run the classifier on the message', (v) => { classify = v; });
    const res = h('div', { class: 'stack-sm' });
    const show = (label, x) => x ? banner(x.blocked ? 'error' : 'success', label + ': ' + (x.blocked ? 'blocked by ' + (x.rule ? x.rule + ' (' + x.ruleset + ')' : 'the classifier') + (x.message ? ' - ' + x.message : '') : 'allowed') + (x.score != null ? ' · score ' + x.score : '') + (x.status && x.status !== 'ok' ? ' · classifier ' + x.status : '')) : null;
    testEl.replaceChildren(h('div', { class: 'stack-sm' }, h('div', { class: 'muted small' }, 'A dry run: nothing is sent to Goose and nothing is audited.'), field('Rule sets', rs.el),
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
    } catch (e) { statusEl.replaceChildren(banner('error', errMsg(e))); }
  }
  load();
  gooseSecurity(nativeSecEl);
}

// ===================================================================== Auth providers
// Goose-native security (spec 026): Goose's own prompt injection detection and adversary mode, for every profile.
const LISTENER_STATE = { listening: ['ok', 'Endpoint listening'], off: ['accent', 'Endpoint off'], unavailable: ['err', 'Endpoint unavailable'] };

function gooseSecurity(el) {
  let data = null;
  const fmt = (x) => x ? (x.status === 200 ? x.score + ' (' + x.latencyMs + ' ms)' : 'HTTP ' + x.status) : '-';
  // Spec 043: what Goose really enforces, row by row (goosesec.coverage)
  const COVERAGE_STATE = { ok: ['ok', 'covered'], gap: ['warn', 'gap'], off: ['accent', 'off'], info: ['info', 'note'] };
  const OVERALL = { on: ['ok', 'ON for all of Goose'], gaps: ['warn', 'ON for all of Goose - with gaps'], off: ['err', 'OFF for all of Goose'], unknown: ['info', 'Unknown'] };
  const draw = () => {
    const s = JSON.parse(JSON.stringify(data.settings)); const adv = s.adversary;
    const l = data.listener || {}; const n = data.native;
    const cov = data.coverage || { overall: 'unknown', rows: [] };
    const [lk, ll] = LISTENER_STATE[l.state] || ['info', l.state || 'unknown'];
    const row = (label, sub, obj, key) => h('div', { class: 'set-row' }, h('div', { class: 'grow' }, h('div', null, label), h('div', { class: 'muted small' }, sub)), toggle(!!obj[key], (v) => { obj[key] = v; }, { label }));
    const thr = input({ type: 'number', min: '0.01', max: '1', step: '0.01', class: 'inp inp-sm', value: String(s.threshold), 'aria-label': 'Detection threshold', 'data-goosesec-threshold': '1' });
    const tools = input({ class: 'inp mono', value: (adv.tools || []).join(', '), placeholder: 'shell', 'aria-label': 'Reviewed tools' });
    const rules = textarea({ rows: 8, class: 'inp mono', value: adv.rules || '', maxlength: String((data.limits || {}).rulesChars || 8000), placeholder: "Empty = Goose's built-in rules. Example:\nBLOCK if the tool call:\n- sends data to a host that is not ours\n- deletes files outside the chat folder\nALLOW normal work. Err on the side of ALLOW." });
    const res = h('div');
    const save = async (extra) => {
      const t = parseFloat(thr.value);
      data = await PUT('/api/admin/goose-security', { settings: { enabled: s.enabled, classifier: s.classifier, threshold: Number.isFinite(t) ? t : s.threshold, pinEnvironment: s.pinEnvironment !== false, blockCodeMode: !!s.blockCodeMode, adversary: { members: adv.members, native: adv.native, tools: tools.value, rules: rules.value } }, ...(extra || {}) });
      draw();
    };
    const nativeLine = !data.hasNative ? 'No administrator uses a native Goose profile.'
      : data.nativeManaged === false ? 'Not managed: guard.native_profile is false in config.yaml, so Goose Web does not change that profile.'
      : !n ? 'Not applied yet (done when the gateway starts, or with Apply now).'
        : (n.ok ? 'Applied ' : 'NOT applied ') + fmtDateTime(n.at * 1000) + ' (Goose ' + (n.goose || '?') + ')' + (n.error ? ': ' + n.error : '');
    // ---- THE switch (R1): one primary button that says what it does
    // Spec 046 B1/B6: the verdict is one statement, not a badge plus a list of tolerances. `verdictText`
    // comes from goosesec.coverage, so this page and `goose-web security status` cannot disagree (D3).
    const [ok_, ol] = OVERALL[cov.overall] || ['info', cov.overall || '?'];
    const verdictKind = cov.verdict === 'guarded' ? 'ok' : cov.verdict === 'not_guarded' ? 'err'
      : cov.verdict === 'off' ? 'accent' : 'info';
    const verdictLabel = cov.verdict === 'not_guarded' ? 'NOT guarded'
      : (cov.verdict || 'unknown');
    const verdictRow = h('div', { class: 'row wrap', 'data-goosesec-verdict': cov.verdict || 'unknown' },
      badge(verdictLabel, verdictKind), h('div', { class: 'muted small grow' }, cov.verdictText || ''));
    const master = s.enabled
      ? actionBtn('Turn OFF Prompt Guard for all of Goose', async () => {
        if (!(await confirmDialog({ title: 'Turn off Prompt Guard for all of Goose?', message: 'Goose Web removes the prompt-injection settings it wrote from every Goose profile - every member and the administrator\'s Goose (Goose Desktop, the goose CLI, scheduled recipes) - removes the switch it pinned in the Windows environment and turns adversary review off. Goose Desktop and running CLI sessions pick this up at their next start.', confirmText: 'Turn off', danger: true }))) return;
        s.enabled = false; adv.members = false; adv.native = false; await save();
      }, { variant: 'danger-soft', success: 'Prompt Guard is off for all of Goose' })
      : actionBtn('Turn ON Prompt Guard for all of Goose', async () => {
        if (!(await confirmDialog({ title: 'Turn on Prompt Guard for all of Goose?', message: 'Goose Web writes Goose\'s own prompt-injection detection, scored by Prompt Guard 2 on this computer, into EVERY Goose profile it knows: every member, and the administrator\'s Goose - the one Goose Desktop, the goose CLI and scheduled recipes on this Windows account use (through Goose\'s own configuration API). It pins the switch in the Windows user environment, where Goose reads it first, and re-checks it every few minutes, putting back a change made anywhere else. Goose Desktop picks it up at its next start.', confirmText: 'Turn on' }))) return;
        s.enabled = true; s.classifier = true; await save();
      }, { variant: 'primary', success: 'Prompt Guard is on for all of Goose' });
    const rowsOf = (cov.rows || []).map((r) => {
      const [k, t] = COVERAGE_STATE[r.state] || ['info', r.state];
      return h('div', { class: 'set-row', 'data-coverage': r.id }, badge(t, k), h('div', { class: 'grow' },
        h('div', null, r.title), h('div', { class: 'muted small' }, r.detail),
        r.remedy ? h('div', { class: 'muted small' }, 'Closed by: ' + (r.remedy === 'apply' ? 'Apply now' :
          r.remedy === 'codeMode' ? 'Switch Code Mode off'
          : r.remedy === 'extmanager' ? 'Switch the Extension Manager off too'
          : r.remedy === 'adversary' ? 'Adversary review above'
          : r.remedy)) : null));
    });
    const byId = Object.fromEntries((cov.rows || []).map((r) => [r.id, r]));
    const fixes = [];
    if (s.enabled && byId.codeMode && byId.codeMode.state === 'gap' && !s.blockCodeMode) {
      fixes.push(actionBtn('Switch Code Mode off for all of Goose', async () => {
        if (!(await confirmDialog({ title: 'Switch Code Mode off?', message: 'Code Mode (execute_javascript) lets the model call shell and every other tool from JavaScript, and none of those calls is checked by Goose\'s prompt-injection detection, its adversary reviewer or its approval prompts. Goose Web switches it off in the administrator\'s Goose through Goose\'s extensions API and pins it off for every member - together with the member\'s Extension Manager, which could switch it on again - while Prompt Guard is on; a Goose Web chat that uses it anyway is stopped. The administrator\'s own Extension Manager is left as it is (the coverage list says what that leaves open). Switching this off again restores everything as it was.', confirmText: 'Switch it off' }))) return;
        s.blockCodeMode = true; await save();
      }, { size: 'sm', variant: 'primary', success: 'Code Mode is off' }));
    }
    if (s.enabled && byId.pin && byId.pin.state === 'gap' && n && Array.isArray(n.envForeign) && n.envForeign.length) {
      fixes.push(actionBtn('Take over the environment switch', async () => {
        if (await confirmDialog({ title: 'Replace the value someone else set?', message: 'Goose Web sets ' + n.envForeign.join(', ') + ' to true in the Windows user environment and keeps it there. The previous value is recorded in the activity log.', confirmText: 'Replace', danger: true })) await save({ adoptNative: true });
      }, { size: 'sm' }));
    }
    const hero = h('div', { class: 'card stack-sm', 'data-goosesec-hero': '1' },
      h('div', { class: 'row' }, h('h2', { class: 'grow' }, 'Prompt Guard for ALL of Goose'), badge(ol, ok_)),
      h('div', { class: 'muted small' }, 'This is the switch for Goose itself. With it on, Goose Desktop, the goose CLI, scheduled recipes and every Goose Web chat on this computer use Goose\'s own prompt-injection detection, scored by the Prompt Guard 2 model this gateway serves - also for prompts that never pass through Goose Web. The list below says what is covered right now and what is not.'),
      verdictRow,
      h('div', { class: 'row' }, master, actionBtn('Apply now', () => save(), { size: 'sm', success: 'Applied' }),
        h('span', { class: 'muted small grow' }, (data.chosen ? '' : 'Running on the defaults. ') + 'Re-checked every ' + (data.checkMinutes || 5) + ' min; changes made elsewhere are put back.')),
      cov.error ? banner('warn', 'The coverage could not be worked out (' + cov.error + ').') : null,
      h('div', { class: 'stack-sm', 'data-goosesec-coverage': '1' }, ...rowsOf),
      fixes.length ? h('div', { class: 'row' }, ...fixes) : null);
    // ---- the details, as before (spec 026) plus the two spec 043 switches
    const advanced = h('details', { class: 'card stack-sm', 'data-goosesec-settings': '1' },
      h('summary', null, 'Settings: classifier, threshold, environment pin, Code Mode, adversary review'),
      h('div', { class: 'row' }, badge(ll, lk), h('span', { class: 'muted small grow' }, l.endpoint ? l.endpoint + ' - this computer only, one token per profile' : (l.reason || 'No classification endpoint: Goose uses its patterns only.')),
        actionBtn('Check now', async () => {
          const r = await POST('/api/admin/goose-security/check', {});
          res.replaceChildren(r.ok ? h('div', { class: 'muted small' }, 'Asked the way Goose asks. Benign sample: ' + fmt(r.benign) + ' - injection sample: ' + fmt(r.injection) + ' - without a token: HTTP ' + r.withoutToken)
            : banner('error', 'The endpoint did not answer as expected: ' + (r.error || '') + ' (benign ' + fmt(r.benign) + ', injection ' + fmt(r.injection) + ')'));
        }, { size: 'sm', icon: 'activity' })),
      res,
      l.state === 'unavailable' ? banner('warn', (l.reason || 'The classification endpoint is not available.') + ' Goose still checks shell commands against its patterns; no chat text is sent anywhere.') : null,
      row('Prompt injection detection', 'Goose checks every shell command against its threat patterns and asks before running a match, also in Auto mode. In an unattended run (a scheduled recipe in Auto mode) Goose allows the command and only logs the finding - adversary review below turns that into a block.', s, 'enabled'),
      row('Score recent messages with Prompt Guard 2', 'On every shell command Goose sends the chat\'s recent user messages (never the command) to the endpoint above. A high score can only raise a pattern finding; it never lowers one.', s, 'classifier'),
      field('Threshold', thr, 'A finding at or above this asks for approval. 0.01 to 1.0, lower is stricter. Goose\'s default is 0.8.'),
      row('Pin the switch in the environment', 'SECURITY_PROMPT_ENABLED_OVERRIDE=true in every Goose Web worker and in the administrator\'s Windows user environment, where Goose reads it before config.yaml: editing config.yaml cannot switch detection off. Goose Desktop picks it up at its next start.', s, 'pinEnvironment'),
      row('Switch Code Mode off while Prompt Guard is on', 'Code Mode (execute_javascript) calls other tools - shell included - from JavaScript, and Goose checks none of those calls. On: switched off in the administrator\'s Goose, pinned off for every member together with their Extension Manager, and a Goose Web chat that uses it anyway is stopped; off again restores it as it was.', s, 'blockCodeMode'),
      h('div', { class: 'muted small' }, 'Members: ' + data.members + ' profile(s), written before every start of their agent; a member cannot change these settings. Administrator\'s Goose profile: ' + nativeLine),
      n && n.ok === false ? banner('warn', 'The administrator\'s Goose profile was not updated. Goose keeps running with its previous settings; the gateway tries again at its next check.') : null,
      n && Array.isArray(n.foreign) && n.foreign.length ? banner('info', 'Kept as you set them in the administrator\'s Goose profile (Goose Web did not write these): ' + n.foreign.join(', ') + '. ', actionBtn('Take them over', async () => {
        if (await confirmDialog({ title: 'Replace your own Goose settings?', message: 'Goose Web replaces these values with the ones on this page. The previous values are saved to the backups folder first (a token is not).', confirmText: 'Replace', danger: true })) await save({ adoptNative: true });
      }, { size: 'sm' })) : null,
      n && n.putBack && Array.isArray(n.putBack.keys) && n.putBack.keys.length ? banner('warn', 'Put back on ' + fmtDateTime(n.putBack.at * 1000) + ' after a change made outside this page: ' + n.putBack.keys.join(', ') + '. Goose Web keeps the settings it wrote in the administrator\'s Goose profile; the values it replaced are in the backups folder (native-security). To turn the protection down for that profile, do it here.') : null,
      h('h3', { class: 'exp-title' }, 'Adversary mode'),
      h('div', { class: 'muted small' }, 'A second model call reviews a tool call against the rules below before it runs, knowing what the user asked for. It is the only check that BLOCKS in unattended runs such as scheduled recipes. Think before turning it on: a BLOCK cannot be overridden by anyone, and every reviewed call costs one more model call on the chat\'s own provider. If the reviewer fails the call is allowed. While Code Mode stays on, add execute_javascript to the reviewed tools: the reviewer then reads the JavaScript.'),
      row('Review members\' tool calls', 'Writes adversary.md into every member\'s Goose profile.', adv, 'members'),
      data.hasNative ? row('Review the administrator\'s tool calls', 'Writes adversary.md into the administrator\'s Goose profile: Goose Web, Goose Desktop, the CLI and scheduled recipes on that Windows account.', adv, 'native') : null,
      n && n.adversary === 'foreign' ? banner('warn', 'The administrator\'s Goose profile has an adversary.md that Goose Web did not write. It is kept as it is, and adversary mode is on with that file\'s rules. ', actionBtn('Replace it with the rules below', async () => {
        if (await confirmDialog({ title: 'Replace adversary.md?', message: 'The existing file is copied to the backups folder first.', confirmText: 'Replace', danger: true })) { adv.native = true; await save({ adoptNative: true }); }
      }, { size: 'sm' })) : null,
      field('Reviewed tools', tools, 'Exact tool names, separated by commas. Goose reviews only these; the default is shell. An extension\'s tool is named <extension>__<tool>; Code Mode\'s is execute_javascript.'),
      field('Rules', rules, 'Plain language. Say what to BLOCK and what to ALLOW; vague rules block normal work.'),
      h('div', { class: 'row' },
        actionBtn('Save and apply', () => save(), { variant: 'primary', size: 'sm', success: 'Saved and applied' }),
        actionBtn('Replace all tokens', async () => {
          if (await confirmDialog({ title: 'Replace every classifier token?', message: 'Every profile gets a new token at once. Use this if a token may have been seen by someone else.', confirmText: 'Replace' })) { data = await POST('/api/admin/goose-security/rotate', {}); draw(); toast('Tokens replaced', { kind: 'success' }); }
        }, { size: 'sm' })),
      h('div', { class: 'muted small' }, 'Goose reads the classifier settings and adversary.md when it starts. Members\' agents restart on their own when they are idle; Goose Desktop and running CLI sessions pick them up at their next start.'));
    el.replaceChildren(h('div', { class: 'stack' }, hero, advanced));
  };
  (async () => {
    try { data = await GET('/api/admin/goose-security'); draw(); } catch (e) { el.replaceChildren(banner('error', errMsg(e))); }
  })();
}

function authTab(body) {
  body.replaceChildren(skeleton(6));
  (async () => {
    let cfg, teams = [];
    try { [cfg, teams] = await Promise.all([GET('/api/admin/auth'), loadTeams().catch(() => [])]); } catch (e) { body.replaceChildren(banner('error', errMsg(e))); return; }
    const l = { enabled: false, url: '', bindDn: '', userBase: '', userFilter: '(sAMAccountName={username})', adminGroupDn: '', groupTeamMap: {}, startTls: false, allowInsecure: false, label: 'Active Directory', ...(cfg.ldap || {}) };
    let localEnabled = cfg.localEnabled !== false;
    const oidc = (cfg.oidc || []).map((o) => ({ ...o }));
    const I = (k, ph, type = 'text') => { const i = input({ value: l[k] ?? '', placeholder: ph, type, class: 'inp mono', autocomplete: 'new-password' }); i.addEventListener('input', () => { l[k] = i.value; }); return i; };
    const bindPw = input({ type: 'password', placeholder: l.bindPassword ? '******** (set – leave to keep)' : 'not set', autocomplete: 'new-password' });
    const gmap = textarea({ rows: 3, class: 'inp mono', value: Object.entries(l.groupTeamMap || {}).map(([g, t]) => g + ' = ' + t).join('\n'), placeholder: 'CN=Goose Users,OU=Groups,DC=corp,DC=local = <teamId>' });
    const oidcBox = h('div', { class: 'stack' });
    const drawOidc = () => oidcBox.replaceChildren(...oidc.map((o, i) => {
      const F = (k, ph, type = 'text') => { const x = input({ value: o[k] ?? '', placeholder: ph, type, class: 'inp mono', autocomplete: 'new-password' }); x.addEventListener('input', () => { o[k] = x.value; }); return x; };
      const sec = input({ type: 'password', autocomplete: 'new-password', placeholder: o.clientSecret ? '******** (set – leave to keep)' : 'client secret' });
      sec.addEventListener('input', () => { o._newSecret = sec.value; });
      return h('div', { class: 'card stack' }, h('div', { class: 'row' }, h('strong', { class: 'grow' }, o.label || o.id || 'New provider'), iconBtn('trash', 'Remove', () => { oidc.splice(i, 1); drawOidc(); }, { variant: 'danger-soft' })),
        h('div', { class: 'grid2' }, field('ID (URL slug)', F('id', 'entra')), field('Button label', F('label', 'Sign in with Microsoft')), field('Issuer URL', F('issuer', 'https://login.microsoftonline.com/<tenant>/v2.0')), field('Client ID', F('clientId', '')), field('Client secret', sec), field('Scopes', F('scopes', 'openid profile email')),
          field('Admin claim', F('adminClaim', 'groups')), field('Admin claim value', F('adminValue', '<group id>')), field('Team claim', F('teamClaim', 'groups'))),
        checkbox(!!o.autoCreate, 'Create users automatically on first sign-in', (v) => { o.autoCreate = v; }),
        checkbox(!!o.allowInsecure, 'Allow an http:// provider (not recommended: only on a network you trust)', (v) => { o.allowInsecure = v; }),
        h('div', { class: 'muted small' }, 'Redirect URI: ', h('code', null, location.origin + '/api/auth/oidc/' + (o.id || '<id>') + '/callback')));
    }));
    drawOidc();
    body.replaceChildren(
      banner('info', 'Secrets are write-only: they show as ******** when set. Leave a secret field empty to keep the current value.'),
      section('Local accounts', null, h('div', { class: 'card' }, h('div', { class: 'set-row' }, h('div', { class: 'grow' }, h('div', { class: 'strong' }, 'Allow local username/password sign-in'), h('div', { class: 'muted small' }, 'Keep at least one local admin as a break-glass account.')), toggle(localEnabled, (v) => { localEnabled = v; })))),
      section('LDAP / Active Directory', null, h('div', { class: 'card stack' },
        h('div', { class: 'set-row' }, h('div', { class: 'grow strong' }, 'Enable LDAP sign-in'), toggle(!!l.enabled, (v) => { l.enabled = v; })),
        h('div', { class: 'grid2' }, field('Server URL', I('url', 'ldaps://dc01.corp.local:636')), field('Login screen label', I('label', 'Active Directory')), field('Bind DN', I('bindDn', 'CN=svc-goose,OU=Service,DC=corp,DC=local')), field('Bind password', bindPw),
          field('User search base', I('userBase', 'OU=Users,DC=corp,DC=local')), field('User filter', I('userFilter', '(sAMAccountName={username})')), field('Admin group DN', I('adminGroupDn', 'CN=Goose Admins,…'))),
        checkbox(!!l.startTls, 'Use StartTLS (for ldap://)', (v) => { l.startTls = v; }),
        checkbox(!!l.allowInsecure, 'Allow unencrypted LDAP (not recommended)', (v) => { l.allowInsecure = v; }),
        h('div', { class: 'muted small' }, 'Plain ldap:// without StartTLS sends the bind password and user passwords in clear text and is refused unless this is on. Prefer ldaps:// or StartTLS.'),
        field('Group → team mapping', gmap, 'One per line: <group DN> = <team id>. Teams: ' + (teams.map((t) => t.name + ' = ' + t.id).join(', ') || 'none')))),
      section('OpenID Connect providers', btn('Add provider', () => { oidc.push({ id: '', label: '', issuer: '', clientId: '', scopes: 'openid profile email', autoCreate: false }); drawOidc(); }, { icon: 'plus', size: 'sm' }), oidcBox),
      h('div', { class: 'row sticky-foot' }, actionBtn('Save auth settings', async () => {
        const map = {}; for (const line of gmap.value.split(/\r?\n/)) { const i = line.lastIndexOf('='); if (i > 0) map[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
        const ldap = { ...l, groupTeamMap: map }; delete ldap.bindPassword; if (bindPw.value) ldap.bindPassword = bindPw.value;
        const oo = oidc.map((o) => { const x = { ...o }; delete x._newSecret; delete x.clientSecret; if (o._newSecret) x.clientSecret = o._newSecret; return x; });
        if (oo.some((o) => !o.id || !/^[a-z0-9-]+$/.test(o.id))) throw new Error('Each OIDC provider needs a lowercase id (a-z, 0-9, -)');
        await PUT('/api/admin/auth', { ldap, oidc: oo, localEnabled });
      }, { variant: 'primary', success: 'Auth settings saved' })));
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
        h('div', { class: 'muted small' },
          d.enabled
            ? 'One loopback endpoint (' + (d.baseUrl || 'not listening') + ') that a sandboxed member reaches through '
              + 'its own relayed forwarder. Every Provider library item of a team (and every provider given to one '
              + 'person) is a route here automatically; config.yaml routes need a modelroute grant. The vendor '
              + 'credential stays here; the member profile holds only its own token.'
            : 'Off (modelgw.enabled in config.yaml). A sandboxed member can then reach only providers that are on a '
              + 'relayed loopback port themselves.')),
      d.enabled ? actionBtn('Check routes', async () => {
        try {
          data = await POST('/api/admin/modelgw/probe', {});
          toast('Every route answered', { kind: 'ok' });
        } catch (e) { toastError(e, 'The routes could not be checked'); }
        draw();
      }, { size: 'sm', icon: 'refresh' }) : null)];
    if (d.enabled && d.state !== 'listening') out.push(banner('warn', d.reason || 'The gateway is not listening.'));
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
      out.push(h('div', { class: 'muted small' }, 'No route is configured: nothing is served.'));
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
  (async () => {
    try { data = await GET('/api/admin/modelgw'); draw(); }
    catch (e) { box.replaceChildren(banner('error', errMsg(e))); }
  })();
  return section('Model gateway for sandboxed members', null, box);
}

function settingsTab(body) {
  body.replaceChildren(skeleton(5));
  (async () => {
    let s, teams = [];
    try { [s, teams] = await Promise.all([GET('/api/admin/settings'), loadTeams().catch(() => [])]); } catch (e) { body.replaceChildren(banner('error', errMsg(e))); return; }
    const brand = { name: 'Goose Web', tagline: '', ...(s.brand || {}) };
    const bn = input({ value: brand.name }); const bt = input({ value: brand.tagline || '', placeholder: 'Your AI agent, anywhere' });
    const dt = select([{ value: '', label: '— none —' }, ...teams.map((t) => ({ value: t.id, label: t.name }))], s.defaultTeamId || '');
    const hrsMax = Number(s.sessionHoursMax) || 8;
    const hrs = input({ type: 'number', min: '1', max: String(hrsMax), step: '1', value: s.sessionHours ?? hrsMax, class: 'inp inp-sm' });
    const remMax = Number(s.rememberHoursMax) || 24;   // spec 037: "Keep me signed in" lasts 0 (off) to 24 hours
    const rem = input({ type: 'number', min: '0', max: String(remMax), step: '1', value: s.rememberHours ?? remMax, class: 'inp inp-sm', 'data-remember-hours': '1' });
    const idle = input({ type: 'number', min: '0', max: '480', step: '5', value: s.idleMinutes || 0, class: 'inp inp-sm' });
    let allowSelfTotp = s.allowSelfTotp !== false, reqTotp = !!s.requireTotpForAdmins, reqTotpAll = !!s.requireTotpForAll;
    const peers = (s.peers || []).map((p) => ({ ...p }));
    const peersBox = h('div', { class: 'stack-sm' });
    const drawPeers = () => peersBox.replaceChildren(...peers.map((p, i) => {
      const n = input({ value: p.name || '', placeholder: 'build-box', class: 'inp inp-sm' }); n.addEventListener('input', () => { p.name = n.value; });
      const u = input({ value: p.url || '', placeholder: 'https://build-box:8443', class: 'inp inp-sm mono' }); u.addEventListener('input', () => { p.url = u.value; });
      const t = input({ type: 'password', placeholder: p.token ? '******** (set)' : 'API token (gwt_…)', class: 'inp inp-sm', autocomplete: 'new-password' }); t.addEventListener('input', () => { p._tok = t.value; });
      return h('div', { class: 'row kv-row' }, n, u, t, iconBtn('x', 'Remove', () => { peers.splice(i, 1); drawPeers(); }));
    }), btn('Add peer', () => { peers.push({ name: '', url: '' }); drawPeers(); }, { size: 'sm', icon: 'plus', variant: 'ghost' }));
    drawPeers();
    const files = filesAndChatsSection(s);   // specs 039, 040: largest upload, chat retention
    body.replaceChildren(
      updatesSection(),   // spec 044
      section('Branding', null, h('div', { class: 'card grid2' }, field('Name', bn), field('Tagline', bt))),
      section('Accounts', null, h('div', { class: 'card stack' }, h('div', { class: 'grid2' }, field('Default team for new users', dt), field('Sign-in lifetime (hours)', hrs, 'From 1 to ' + hrsMax + '. Counted from signing in and never extended: after it, everyone signs in again. The browser does not keep this sign-in: closing it signs you out.'),
          field('Keep me signed in lasts (hours)', rem, '0 = off: the sign-in page has no "Keep me signed in". From 1 to ' + remMax + ': a sign-in with the box ticked survives closing the browser and lasts this long, counted from signing in and never extended. A stolen device or cookie works that long. Lowering it, or 0, shortens or ends the ones that exist.'),
          field('End an unused sign-in after (minutes)', idle, '0 = off. From 5 to 480. A sign-in that no browser has used for this long ends. An open tab counts as use, so this ends forgotten sign-ins, not open ones.')),
        h('div', { class: 'set-row' }, h('div', { class: 'grow' }, 'Users may enable two-factor themselves'), toggle(allowSelfTotp, (v) => { allowSelfTotp = v; })),
        h('div', { class: 'set-row' }, h('div', { class: 'grow' }, 'Require two-factor for administrators'), toggle(reqTotp, (v) => { reqTotp = v; })),
        h('div', { class: 'set-row' }, h('div', { class: 'grow' }, 'Require two-factor for everyone (a team can require it for its members: Teams > Experience > Other)'), toggle(reqTotpAll, (v) => { reqTotpAll = v; })))),
      files.el,
      section('Herd peers', null, h('p', { class: 'muted small' }, 'Other Goose Web gateways shown in everyone’s Herd (“every machine in one sidebar”). The token must belong to a user on that machine.'), peersBox),
      h('div', { class: 'row sticky-foot' }, actionBtn('Save settings', async () => {
        const pp = peers.filter((p) => p.url).map((p) => { const x = { name: p.name || p.url, url: p.url }; if (p._tok) x.token = p._tok; else if (p.token) x.token = p.token; return x; });
        await PUT('/api/admin/settings', { brand: { name: bn.value.trim() || 'Goose Web', tagline: bt.value.trim() }, defaultTeamId: dt.value || null, sessionHours: Math.min(hrsMax, Number(hrs.value) || hrsMax), rememberHours: rem.value.trim() === '' ? remMax : Math.max(0, Math.min(remMax, Number(rem.value) || 0)), idleMinutes: Number(idle.value) || 0, allowSelfTotp, requireTotpForAdmins: reqTotp, requireTotpForAll: reqTotpAll, peers: pp, ...files.values() });
        const ac = store.get('authConfig'); if (ac) store.set('authConfig', { ...ac, brand: { name: bn.value.trim(), tagline: bt.value.trim() } });
      }, { variant: 'primary', success: 'Settings saved' })));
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
        s.integrity && String(s.integrity).toLowerCase() !== 'medium' ? banner('warn', 'The gateway runs at ' + s.integrity + ' integrity' + (s.elevated ? ' (elevated)' : '') + '. Files it creates may be owned by Administrators and lock out the normal user. Run it un-elevated at medium integrity.') : null,
        s.desktopRunning ? banner('info', 'Goose Desktop is running on this machine' + (s.scheduler && s.scheduler.owner ? '; scheduler owner: ' + s.scheduler.owner : '') + '. Only one process should own the scheduler for a profile.') : null,
        section('Versions', iconBtn('refresh', 'Refresh', () => load()), h('div', { class: 'card kv-grid' },
          kv('Gateway', s.version), kv('Goose', s.gooseVersion), kv('Goose binary', s.gooseBinary), kv('Runs as', s.user), kv('Integrity', (s.integrity || '') + (s.elevated ? ' · elevated' : '')),
          kv('Profiles root', s.profilesRoot), kv('Native root', s.nativeRoot), kv('Desktop running', s.desktopRunning ? 'yes' : 'no'), kv('Scheduler owner', s.scheduler && s.scheduler.owner))),
        sandboxSection(s.sandbox, kv),
        modelGatewaySection(),   // spec 046 A7
        section('Workers', null, table([
          { label: 'Profile', render: (w) => h('div', null, h('div', { class: 'strong' }, w.username || w.key), h('div', { class: 'muted small mono' }, w.key)) },
          { label: 'State', render: (w) => h('span', { class: 'row' }, h('span', { class: 'sdot s-' + (w.state === 'ready' ? 'done' : w.state === 'starting' ? 'working' : w.state === 'error' || w.state === 'down' ? 'error' : 'idle') }), w.state) },
          { label: 'PID / port', render: (w) => h('span', { class: 'mono small' }, (w.pid || '—') + ' / ' + (w.port || '—')) },
          { label: 'Up', render: (w) => w.startedAt ? relTime(w.startedAt) : '—' },
          { label: 'Clients', key: 'clients' }, { label: 'Runs', key: 'activeRuns' },
          // FIX idle-sessions-keep-mcp-servers: chats whose agent, with all its MCP servers, this worker holds
          { label: 'Loaded chats', render: (w) => h('span', { title: w.unloading ? 'Chats whose agent and extensions run in this worker. Idle ones are unloaded after ' + w.unloadMinutes + ' min' + (w.maxLoadedSessions ? '; above ' + w.maxLoadedSessions + ' the least recently used go first' : '') + ' (' + (w.unloadedSessions || 0) + ' so far).' : 'Chats whose agent and extensions run in this worker. Not unloaded: ' + (w.unloadOff || 'goose.session_unload_minutes is 0') + '.' }, String(w.loadedSessions || 0), w.unloading || !w.loadedSessions ? null : h('span', { class: 'muted small' }, ' (kept)')) },
          { label: 'Scheduler', render: (w) => w.scheduler ? badge('owner', 'accent') : '' },
          { label: 'Sandbox', render: (w) => w.sandboxed ? (w.sandboxBackend === 'mxc'
            ? h('span', { title: 'MXC process container - talks to the gateway over stdio; network only through its egress proxy' + (w.proxyPort ? ' (127.0.0.1:' + w.proxyPort + ')' : ' (none)') }, badge('MXC', 'ok'))
            : h('span', { title: 'AppContainer ' + (w.sandboxSid || '') + ' - talks to the gateway over stdio, no network port' }, badge('AppContainer', w.sandboxBackend === 'appcontainer' ? 'ok' : ''))) : (w.native ? badge('native', '') : '') },
          { label: 'Restarts', render: (w) => h('span', { title: w.lastError || '' }, String(w.restarts || 0), w.lastError ? h('span', { class: 'badge badge-err' }, 'error') : null) },
          { label: '', class: 'right', render: (w) => h('span', { class: 'row' },
            btn('Restart', async () => { if (w.activeRuns && !(await confirmDialog({ title: 'Restart ' + (w.username || w.key) + '?', message: w.activeRuns + ' run(s) are active and will be interrupted.', confirmText: 'Restart', danger: true }))) return; try { await POST('/api/admin/system/workers/' + encodeURIComponent(w.key) + '/restart', {}); toast('Restarting', { kind: 'success' }); setTimeout(load, 1500); } catch (e) { toastError(e); } }, { size: 'sm' }),
            btn('Stop', async () => { if (!(await confirmDialog({ title: 'Stop worker ' + (w.username || w.key) + '?', message: 'It starts again when the user connects.', confirmText: 'Stop', danger: true }))) return; try { await POST('/api/admin/system/workers/' + encodeURIComponent(w.key) + '/stop', {}); toast('Stopped', { kind: 'success' }); setTimeout(load, 800); } catch (e) { toastError(e); } }, { size: 'sm', variant: 'danger-soft' })) },
        ], s.workers || [], { empty: 'No workers running' })),
        httpsEl,
        logsSection(s.logs));
    } catch (e) { body.replaceChildren(banner('error', errMsg(e))); }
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
    h('div', { class: 'card kv-grid' },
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
  if (!t || t.error) return section('HTTPS', null, banner('error', (t && t.error) || 'HTTPS status unavailable'));
  const fmt = (c) => c && !c.error ? h('div', { class: 'small' }, h('div', null, c.subject), h('div', { class: 'muted' }, 'Valid until ' + String(c.notAfter).slice(0, 10) + ' (' + c.daysLeft + ' days)'), (c.dns || []).length || (c.ips || []).length ? h('div', { class: 'muted mono' }, [...(c.dns || []), ...(c.ips || [])].join(', ')) : null, h('div', { class: 'muted mono small', title: 'SHA-256 fingerprint' }, c.sha256)) : (c && c.error ? h('span', { class: 'err' }, c.error) : '-');
  const modeSel = select(TLS_MODES, t.source === 'admin' ? t.mode : 'config', { class: 'inp inp-sm' });
  const cert = input({ value: t.source === 'admin' ? t.certFile || '' : '', placeholder: 'C:\\certs\\goose.pem', class: 'inp inp-sm' });
  const key = input({ value: t.source === 'admin' ? t.keyFile || '' : '', placeholder: 'C:\\certs\\goose.key', class: 'inp inp-sm' });
  const files = h('div', { class: 'row wrap', hidden: modeSel.value !== 'files' }, field('Certificate (PEM)', cert), field('Key (PEM)', key));
  modeSel.addEventListener('change', () => { files.hidden = modeSel.value !== 'files'; });
  const kv = (k, v) => h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, k), h('div', null, v ?? '-'));
  return section('HTTPS', null,
    t.restartRequired ? banner('warn', 'The saved HTTPS setting (' + t.effective + ') differs from what the running gateway uses (' + (t.active ? t.activeMode : 'off') + '). It takes effect when the gateway restarts.') : null,
    h('div', { class: 'card kv-grid' },
      kv('In use now', h('span', null, badge(t.active ? 'HTTPS (' + t.activeMode + ')' : 'HTTP', t.active ? 'ok' : ''), t.active ? null : h('span', { class: 'muted small' }, ' - TLS is expected to be terminated by a reverse proxy'))),
      kv('Setting', t.mode + (t.mode === 'auto' ? ' -> ' + t.effective : '') + ' (from ' + (t.source === 'admin' ? 'this page' : 'config.yaml') + ')'),
      t.cert ? kv('Server certificate', fmt(t.cert)) : null,
      t.ca ? kv('Local CA', h('div', null, fmt(t.ca), h('a', { href: t.caUrl, download: 'goose-web-ca.crt', class: 'small' }, 'Download the CA certificate'), h('div', { class: 'muted small' }, 'Import it as a trusted root on the computers that use Goose Web (Windows: double-click > Install > Local Machine or Current User > Trusted Root Certification Authorities; on the gateway machine: goose-web tls trust).'))) : null,
      kv('Names covered when created', h('span', { class: 'mono small' }, (t.wantedNames || []).join(', ')))),
    h('div', { class: 'row wrap' }, field('Mode', modeSel), files,
      btn('Save', async () => {
        try { const r = await PUT('/api/admin/tls', { mode: modeSel.value, certFile: cert.value.trim(), keyFile: key.value.trim() }); toast(r.restartRequired ? 'Saved - restart the gateway to apply' : 'Saved', { kind: 'success' }); reload(); } catch (e) { toastError(e, 'HTTPS'); }
      }, { variant: 'primary', size: 'sm' }),
      t.effective === 'self-signed' ? btn('Renew certificate now', async () => { try { await POST('/api/admin/tls', {}); toast('Certificate renewed', { kind: 'success' }); reload(); } catch (e) { toastError(e, 'Renew'); } }, { size: 'sm', icon: 'refresh' }) : null));
}

function logsSection(l) {
  if (!l) return null;
  const mb = (b) => (b / 1048576).toFixed(b < 10485760 ? 1 : 0) + ' MB';
  const pct = l.budget ? Math.min(100, Math.round((l.bytes / l.budget) * 100)) : 0;
  const last = l.lastCheck;
  return section('Logs & activity', null, h('div', { class: 'card kv-grid' },
    h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, 'Disk budget'), h('div', null, mb(l.bytes) + ' of ' + mb(l.budget) + ' (' + pct + '%) - ' + l.percent + '% of the disk, ' + l.files + ' files')),
    h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, 'Last cleanup'), h('div', { class: 'small' }, last ? relTime(last.at * 1000) + ': deleted ' + last.deleted + ' file(s), ' + mb(last.freed || 0) + ' freed' + (last.truncated ? ', ' + last.truncated + ' truncated' : '') : 'not yet')),
    h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, 'User activity log'), h('div', { class: 'mono small' }, l.activity || 'off (logs.activity)')),
    h('div', { class: 'kv-row2' }, h('div', { class: 'muted small' }, 'Covered folders'), h('div', { class: 'mono small' }, (l.roots || []).join('\n') || '-'))),
    h('p', { class: 'muted small' }, 'Sign-ins, admin changes, agent calls and everyday chat activity (open, new, prompt - length only, never the text - stop, fork) are recorded per user with the client address; see Audit log. The oldest unused logs are deleted when the total passes the budget.'));
}

// ===================================================================== Ownership
function ownershipTab(body) {
  const out = h('div');
  const pSel = select([], '', { class: 'inp' });
  body.replaceChildren(
    banner('warn', h('span', null, h('strong', null, 'Why this matters: '), 'files created by an elevated process (Run as administrator, a SYSTEM scheduled task, or an installer) are owned by Administrators or SYSTEM. The normal Windows user running the gateway – and Goose Desktop – may then be unable to read or change them, which silently breaks sessions, recipes or config. Fix ownership with ', h('code', null, 'icacls <path> /setowner <user> /T'), ' from an elevated prompt, then avoid running Goose elevated.')),
    h('div', { class: 'row' }, field('Profile', pSel), actionBtn('Scan', async () => {
      out.replaceChildren(spinner(16));
      const r = await GET('/api/admin/ownership' + qs({ profile: pSel.value }));
      out.replaceChildren(
        h('div', { class: 'muted small' }, 'Scanned ' + (r.scanned ?? '?') + ' items under ', h('code', null, r.root || ''), r.truncated ? ' (truncated)' : ''),
        (r.foreign || []).length ? banner('error', (r.foreign.length) + ' item(s) are not owned by the gateway user.') : banner('info', 'All scanned files are owned by the gateway user.'),
        (r.foreign || []).length ? table([{ label: 'Path', render: (f) => h('span', { class: 'mono small' }, f.path) }, { label: 'Owner', render: (f) => h('span', { class: 'badge badge-warn' }, f.owner) }, { label: '', class: 'right', render: (f) => copyBtn(f.path, 'Copy path') }], r.foreign) : null);
    }, { variant: 'primary', icon: 'search' })), out);
  loadUsers().then((us) => { pSel.replaceChildren(h('option', { value: '' }, 'Gateway / native profile'), ...us.map((u) => h('option', { value: u.username }, u.displayName ? u.displayName + ' (' + u.username + ')' : u.username))); }).catch(() => {});
}

// ===================================================================== Host tasks
function hostTasksTab(body) {
  const out = h('div', null, skeleton(5));
  const q = input({ type: 'search', placeholder: 'Filter tasks…', class: 'inp inp-sm' });
  let tasks = [];
  body.replaceChildren(h('p', { class: 'muted' }, 'Windows scheduled tasks on this host. Tasks that run elevated (highest privileges or as SYSTEM) can create files owned by Administrators – see Ownership check.'),
    h('div', { class: 'row' }, q, iconBtn('refresh', 'Refresh', () => load())), out);
  const act = async (t, action) => {
    const danger = action === 'end' || action === 'disable';
    if (!(await confirmDialog({ title: action[0].toUpperCase() + action.slice(1) + ' task “' + t.name + '”?', message: t.path + (t.elevated ? '\n\nThis task runs elevated.' : ''), confirmText: action[0].toUpperCase() + action.slice(1), danger }))) return;
    try { await POST('/api/admin/hosttasks/action', { path: t.path, action }); toast('Done', { kind: 'success' }); setTimeout(load, 800); } catch (e) { toastError(e); }
  };
  const draw = () => {
    const f = q.value.toLowerCase();
    out.replaceChildren(table([
      { label: 'Task', render: (t) => h('div', null, h('div', { class: 'strong' }, t.name, t.elevated ? h('span', { class: 'badge badge-warn', title: 'Runs with highest privileges or as SYSTEM' }, icon('alert', 10), ' elevated') : null), h('div', { class: 'muted small mono' }, t.path), t.actions ? h('div', { class: 'muted small mono clamp2', title: String(t.actions) }, String(t.actions)) : null) },
      { label: 'State', render: (t) => badge(t.state || '?', /running/i.test(t.state) ? 'accent' : /disabled/i.test(t.state) ? 'err' : /ready/i.test(t.state) ? 'ok' : '') },
      { label: 'Run as', render: (t) => h('div', { class: 'small' }, t.runAs || '', h('div', { class: 'muted small' }, [t.runLevel, t.logonType].filter(Boolean).join(' · '))) },
      { label: 'Last run', render: (t) => h('div', { class: 'small' }, t.lastRun ? relTime(t.lastRun) : '—', t.lastResult !== undefined && t.lastResult !== null ? h('div', { class: 'muted small mono' }, 'result ' + t.lastResult) : null) },
      { label: 'Next run', render: (t) => t.nextRun ? h('span', { class: 'small', title: fmtDateTime(t.nextRun) }, relTime(t.nextRun)) : '—' },
      { label: '', class: 'right', render: (t) => iconBtn('more', 'Actions', (ev) => menu(ev.currentTarget, [
        { label: 'Run now', icon: 'play', onClick: () => act(t, 'run') }, { label: 'End', icon: 'stop', onClick: () => act(t, 'end') },
        /disabled/i.test(t.state) ? { label: 'Enable', icon: 'check', onClick: () => act(t, 'enable') } : { label: 'Disable', icon: 'pause', danger: true, onClick: () => act(t, 'disable') },
      ], { align: 'right' })) },
    ], tasks.filter((t) => !f || (t.name + ' ' + t.path + ' ' + (t.runAs || '')).toLowerCase().includes(f)), { empty: 'No tasks', rowClass: (t) => t.elevated ? 'warn-row' : '' }));
  };
  q.addEventListener('input', debounce(draw, 120));
  async function load() { try { tasks = arr(await GET('/api/admin/hosttasks'), 'tasks'); draw(); } catch (e) { out.replaceChildren(banner('error', errMsg(e))); } }
  load();
}

// ===================================================================== Audit
// ===================================================================== Blocked addresses (spec 007)
function ipBlocksTab(body) {
  const out = h('div', null, skeleton(4));
  const unblock = async (b, label) => {
    try { await POST('/api/admin/ip-blocks/unblock', b); toast(label, { kind: 'success' }); load(); } catch (e) { toastError(e); }
  };
  const days = (d) => (Math.round(d * 100) / 100) + (d === 1 ? ' day' : ' days');
  async function load() {
    let r;
    try { r = await GET('/api/admin/ip-blocks'); } catch (e) { out.replaceChildren(banner('error', errMsg(e))); return; }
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
      table([
        { label: 'Address', render: (x) => h('code', null, x.ip) },
        { label: 'Status', render: (x) => x.blocked ? badge('blocked', 'err') : badge('counting', 'warn') },
        { label: 'Failures', render: (x) => String(x.failures) },
        { label: 'Last user name tried', render: (x) => x.lastUsername ? h('span', { class: 'mono small' }, x.lastUsername) : h('span', { class: 'muted' }, '—') },
        { label: 'Last failure', render: (x) => x.lastFailureAt ? h('span', { title: fmtDateTime(x.lastFailureAt * 1000) }, relTime(x.lastFailureAt * 1000)) : h('span', { class: 'muted' }, '—') },
        { label: 'Blocked until', render: (x) => !x.blocked ? h('span', { class: 'muted' }, '—') : x.blockedUntil ? h('span', { title: fmtDateTime(x.blockedUntil * 1000) }, fmtDateTime(x.blockedUntil * 1000)) : 'until unblocked' },
        { label: '', class: 'right', render: (x) => btn(x.blocked ? 'Unblock' : 'Clear', () => unblock({ ip: x.ip }, (x.blocked ? 'Unblocked ' : 'Cleared ') + x.ip), { size: 'sm' }) },
      ], items, { empty: 'No blocked addresses and no failed sign-ins being counted.' }));
  }
  body.replaceChildren(out);
  load();
}

function auditTab(body) {
  let rows = [], loading = false, done = false;
  const user = input({ placeholder: 'user', class: 'inp inp-sm' });
  const action = input({ placeholder: 'action (e.g. login, rpc)', class: 'inp inp-sm' });
  const tbody = h('tbody');
  const sentinel = h('div', { class: 'side-sentinel' });
  const status = h('div', { class: 'muted small center pad' });
  const t = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', null, h('tr', null, ...['Time', 'User', 'IP', 'Action', 'Target', 'Detail', ''].map((x) => h('th', null, x)))), tbody));
  body.replaceChildren(h('div', { class: 'row' }, user, action, btn('Apply', () => reset(), { size: 'sm' }), iconBtn('refresh', 'Refresh', () => reset())), t, status, sentinel);
  const rowEl = (r) => h('tr', { class: r.ok === false ? 'err-row' : '' },
    h('td', { title: fmtDateTime(r.ts) }, h('span', { class: 'small' }, fmtDateTime(r.ts))), h('td', null, r.username || '—'), h('td', { class: 'mono small' }, r.ip || ''),
    h('td', null, badge(r.action || '', r.ok === false ? 'err' : '')), h('td', { class: 'mono small' }, r.target || ''),
    h('td', { class: 'small clamp2', title: typeof r.detail === 'string' ? r.detail : prettyJson(r.detail) }, typeof r.detail === 'string' ? r.detail : r.detail ? JSON.stringify(r.detail) : ''),
    h('td', null, r.ok === false ? icon('x', 12) : icon('check', 12)));
  const more = async () => {
    if (loading || done) return;
    loading = true; status.textContent = 'Loading…';
    try {
      const last = rows[rows.length - 1];
      const r = arr(await GET('/api/admin/audit' + qs({ limit: 100, before: last ? (last.id ?? last.ts) : '', user: user.value.trim(), action: action.value.trim() })), 'entries');
      rows.push(...r); tbody.append(...r.map(rowEl));
      if (r.length < 100) done = true;
      status.textContent = done ? (rows.length ? rows.length + ' entries' : 'No entries') : '';
    } catch (e) { status.textContent = errMsg(e); done = true; }
    loading = false;
  };
  const reset = () => { rows = []; done = false; tbody.replaceChildren(); more(); };
  [user, action].forEach((i) => i.addEventListener('keydown', (e) => { if (e.key === 'Enter') reset(); }));
  const io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) more(); });
  io.observe(sentinel);
  reset();
  return { destroy() { io.disconnect(); } };
}

// ===================================================================== Logs
function logsTab(body) {
  let auto = true; let timer = null;
  const wSel = select([{ value: '', label: 'Gateway' }], '', { class: 'inp inp-sm' });
  const lines = select(['200', '500', '1000', '2000'], '500', { class: 'inp inp-sm' });
  const q = input({ type: 'search', placeholder: 'Filter…', class: 'inp inp-sm' });
  const pre = h('pre', { class: 'term logs' });
  let data = [];
  body.replaceChildren(h('div', { class: 'row wrap' }, field('Source', wSel, null, { inline: true }), field('Lines', lines, null, { inline: true }), q, toggle(auto, (v) => { auto = v; }, { text: 'Auto-refresh' }), iconBtn('refresh', 'Refresh', () => load()), copyBtn(() => data.join('\n'), 'Copy log')), pre);
  const draw = () => {
    const f = q.value.toLowerCase();
    const stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
    pre.textContent = (f ? data.filter((l) => l.toLowerCase().includes(f)) : data).join('\n') || '(empty)';
    if (stick) pre.scrollTop = pre.scrollHeight;
  };
  q.addEventListener('input', debounce(draw, 120));
  async function load() {
    try { const r = await GET('/api/admin/logs' + qs({ worker: wSel.value, lines: lines.value })); data = arr(r, 'lines').map(String); draw(); }
    catch (e) { pre.textContent = errMsg(e); }
  }
  wSel.addEventListener('change', load); lines.addEventListener('change', load);
  GET('/api/admin/system').then((s) => { for (const w of s.workers || []) wSel.appendChild(h('option', { value: w.key }, 'Worker · ' + (w.username || w.key))); }).catch(() => {});
  load();
  timer = setInterval(() => { if (auto && document.visibilityState === 'visible') load(); }, 3000);
  return { destroy() { clearInterval(timer); } };
}
