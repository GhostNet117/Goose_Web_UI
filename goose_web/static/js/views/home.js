// New chat / home view: hero composer with folder chip + optional recipe; creates session/new then sends.
import { h, btn, iconBtn, toast, toastError, shortPath, baseName, menu, relTime, spinner, banner, confirmDialog } from '../ui.js';
import { icon, logo } from '../icons.js';
import { rpc, G } from '../rpc.js';
import { router } from '../router.js';
import { store, bus } from '../store.js';
import { Composer } from '../composer.js';
import { pickFolder, fsRoots } from './folderpicker.js';
import { pref, setPref, addRecentFolder } from '../prefs.js';
import { allowedValue, chatBlocked } from '../store.js';
import { MODES, pillSelect, knownEfforts, effortsKnown, topEffort, effortNote, loadNewChatOptions, applyNewChatOptions } from '../chatoptions.js';
import { getChat } from '../chatsession.js';
import { visibilityContext } from '../providervis.js';
import { groupsConfig, groupPicker, entryOfProvider, groupDefault, isGroupValue, joinValue, splitValue, labelIn } from '../providergroups.js';
import { upsertSession, sessionsState, sessionTitle, activityTime } from '../sessions.js';
import { setBaseTitle, herdList } from '../herd.js';
import { linkUploads, qs } from '../api.js';

export async function createSession({ cwd, recipeId = null, recipeDeeplink = null }) {
  const _meta = {};
  if (recipeId) _meta.recipeId = recipeId;
  if (recipeDeeplink) _meta.recipeDeeplink = recipeDeeplink;
  let res;
  try {
    try {
      res = await rpc.call('session/new', { cwd, mcpServers: [], _meta });
    } catch (e) {
      // SD-2 (security review 2026-11-11): an administrator starting a chat in a folder members can write is shown the
      // Goose plugins there (they would run as the administrator, unsandboxed) and must accept exactly that list.
      const d = e && e.data;
      if (!(d && d.confirm && Array.isArray(d.plugins))) throw e;
      const list = h('ul', null, ...d.plugins.map((n) => h('li', { class: 'mono' }, String(n))));
      const ok = await confirmDialog({
        title: 'Run the Goose plugins in this folder?', danger: true, confirmText: 'Run them and start the chat',
        message: h('div', null,
          h('p', null, 'Members can write to this folder, and it holds Goose plugins (.agents/plugins). Goose starts their programs on this computer as you, without a sandbox, when the chat starts:'),
          list,
          h('p', { class: 'muted small' }, 'Only continue if you know who put them there and what they run.')),
      });
      if (!ok) { const err = new Error('Chat not started: the plugins in this folder were not accepted.'); err.code = 'cancelled'; throw err; }
      res = await rpc.call('session/new', { cwd, mcpServers: [], _meta: { ..._meta, [d.confirm]: d.plugins } });
    }
  } catch (e) {
    // Fresh profiles have no provider yet: point the user at the place to fix it.
    if (/GOOSE_PROVIDER/.test(String((e && (e.data || e.message)) || ''))) {
      const err = new Error('Your profile has no default model yet, and Goose needs one to start a chat - also when you pick another provider here. Open Settings > Models & Providers and save a default (or ask your administrator to give your team a provider).');
      err.code = e.code;
      throw err;
    }
    throw e;
  }
  const id = res.sessionId;
  const info = { sessionId: id, cwd: (res._meta && res._meta.workingDir) || cwd, title: '', updatedAt: new Date().toISOString(), _meta: { createdAt: new Date().toISOString() } };
  upsertSession(info);
  const chat = getChat(id, info);
  chat.applySessionResult(res);
  chat.loaded = true; // brand new session: nothing to replay
  addRecentFolder(cwd);
  return chat;
}

export async function defaultCwd() {
  const last = pref('lastCwd');
  if (last) return last;
  try { const r = await fsRoots(); return r.defaultCwd || r.home || (r.roots && r.roots[0] && r.roots[0].path) || ''; } catch { return ''; }
}

export function renderHome(ctx, query = {}) {
  setBaseTitle('New chat · Goose');
  let cwd = query.cwd || '';
  let recipe = null; // {id, title, prompt}
  const folderChip = h('button', { type: 'button', class: 'chip chip-folder chip-lg', title: 'Choose working folder' });
  const recipeChip = h('button', { type: 'button', class: 'chip', title: 'Start from a recipe' });
  const renderChips = () => {
    folderChip.replaceChildren(icon('folder', 14), h('span', null, cwd ? shortPath(cwd, 48) : 'Choose folder…'), icon('chevronDown', 12));
    folderChip.title = cwd || 'Choose working folder';
    recipeChip.replaceChildren(icon('recipe', 14), h('span', null, recipe ? recipe.title : 'Recipe'), recipe ? iconBtn('x', 'Clear recipe', (e) => { e.stopPropagation(); recipe = null; renderChips(); }, { size: 'sm' }) : icon('chevronDown', 12));
  };
  // ----- per-chat options (spec 008): provider, model, thinking effort, approval mode -----
  const optsRow = h('div', { class: 'home-opts', role: 'group', 'aria-label': 'Options for the new chat' });
  let optData = null;
  const choice = { provider: '', model: '', effort: '', mode: '', ...(pref('newChat') || {}) };
  const saveChoice = () => setPref('newChat', { provider: choice.provider, model: choice.model, effort: choice.effort, mode: choice.mode });
  const renderOpts = () => {
    const nodes = [];
    if (optData && optData.providers.length) {
      // Spec 023 visibility + spec 024 groups: a group is one entry; choice.provider/model always hold the REAL ids.
      const gcfg = groupsConfig();
      const provs = groupPicker(optData.allProviders, gcfg, visibilityContext(optData.defaultProvider));
      if (choice.provider && !entryOfProvider(provs, choice.provider)) { choice.provider = ''; choice.model = ''; choice.effort = ''; }
      const defP = entryOfProvider(provs, optData.defaultProvider);
      const effProvider = choice.provider || optData.defaultProvider;
      const pEntry = entryOfProvider(provs, effProvider);   // the entry shown (a group for a member)
      const real = optData.allProviders.find((x) => x.id === effProvider);
      if (choice.model && !(real ? real.models : []).some((m) => m.id === choice.model)) { choice.model = ''; choice.effort = ''; }
      const defModel = (!choice.provider || choice.provider === optData.defaultProvider) && optData.defaultModel ? optData.defaultModel : (real ? real.defaultModel : '');
      nodes.push(pillSelect('cpu', 'Provider', [{ value: '', label: 'Default provider' + (defP ? ' (' + defP.name + ')' : '') }, ...provs.map((x) => ({ value: x.id, label: x.name }))],
        choice.provider && pEntry ? pEntry.id : '', (v) => {
          // a group: its default member (the default provider when it is one), with that member's default model
          const g = isGroupValue(v) ? provs.find((x) => x.id === v) : null;
          choice.provider = g ? groupDefault(g, optData.defaultProvider, '').provider : v;
          choice.model = ''; choice.effort = ''; saveChoice(); renderOpts();
        }));
      const defLabel = defModel ? labelIn(pEntry, effProvider, defModel, gcfg) : '';
      const modelOpts = pEntry && pEntry.group ? pEntry.models.map((m) => ({ value: m.value, label: m.label }))
        : (pEntry ? pEntry.models : []).map((m) => ({ value: m.id, label: m.name }));
      nodes.push(pillSelect('zap', 'Model', [{ value: '', label: 'Default model' + (defLabel ? ' (' + defLabel + ')' : '') }, ...modelOpts],
        choice.model ? (pEntry && pEntry.group ? joinValue(effProvider, choice.model) : choice.model) : '', (v) => {
          if (pEntry && pEntry.group && v) { const s = splitValue(v); choice.provider = s.provider; choice.model = s.model; }   // a label = a real provider + model
          else choice.model = v;
          choice.effort = ''; saveChoice(); renderOpts();
        }));
      const effModel = choice.model || defModel;
      const efforts = knownEfforts(effProvider, effModel);
      if (choice.effort && !efforts.some((x) => x.value === choice.effort)) choice.effort = '';
      // spec 021: the default is the highest level the model offers (applied after session/new, applyNewChatOptions)
      const top = effortsKnown(effProvider, effModel) ? topEffort(efforts) : 'highest';
      // HM-3: a short default label; the tooltip says what it means
      nodes.push(pillSelect('brain', 'Thinking effort', [{ value: '', label: 'Default effort (' + (top || 'highest') + ')' }, ...efforts], choice.effort, (v) => { choice.effort = v; saveChoice(); },
        { title: 'Thinking effort: by default the highest level this model offers' }));
      const note = effortNote(effProvider, effModel, real ? real.engine : '');
      if (note) nodes.push(h('span', { class: 'home-opts-note muted small', role: 'note', title: note }, icon('info', 12), ' Effort set by the provider'));
    }
    const modes = MODES.filter((m) => allowedValue('allowed_modes', m.value));
    if (choice.mode && !modes.some((m) => m.value === choice.mode)) choice.mode = '';
    const dm = optData ? MODES.find((m) => m.value === optData.defaultMode) : null;
    nodes.push(pillSelect('shield', 'Approval mode', [{ value: '', label: 'Default approval' + (dm ? ' (' + dm.label + ')' : '') }, ...modes], choice.mode, (v) => { choice.mode = v; saveChoice(); }));
    optsRow.replaceChildren(...nodes);
  };
  // Apply the choices to the new chat before its first prompt; unavailable ones only warn. Always runs: without an
  // effort choice the chat gets the highest effort it offers (spec 021).
  const applyChoice = async (chat) => {
    const warn = await applyNewChatOptions(chat, { ...choice });
    if (warn.length) toast('Some chat options were not applied:\n' + warn.join('\n'), { kind: 'warn', timeout: 10000 });
  };

  folderChip.addEventListener('click', async () => { const d = await pickFolder({ initial: cwd }); if (d) { cwd = d; renderChips(); composer.focus(); } });
  recipeChip.addEventListener('click', async () => {
    let list = [];
    try { list = (await rpc.call(G('recipes/list'), {})).recipes || []; } catch (e) { toastError(e, 'Recipes'); return; }
    menu(recipeChip, list.length ? [{ header: 'Start from recipe' }, ...list.slice(0, 30).map((r) => ({ label: r.recipe.title || r.id, icon: 'recipe', hint: r.slash_command ? '/' + r.slash_command : '', onClick: () => { recipe = { id: r.id, title: r.recipe.title || r.id, prompt: r.recipe.prompt || '' }; if (recipe.prompt && !composer.value) composer.value = recipe.prompt; renderChips(); } })), '-', { label: 'Manage recipes…', icon: 'settings', onClick: () => router.go('/recipes') }]
      : [{ label: 'No recipes yet — create one', icon: 'plus', onClick: () => router.go('/recipes/edit/new') }]);
  });

  const startEmpty = btn('Start without a message', async () => {
    if (!cwd) { const d = await pickFolder(); if (!d) return; cwd = d; renderChips(); }
    try {
      status.hidden = false;
      const chat = await createSession({ cwd, recipeId: recipe ? recipe.id : null });
      await applyChoice(chat);
      if (recipe && (chat.recipe && chat.recipe.prompt || recipe.prompt)) chat.prefill = (chat.recipe && chat.recipe.prompt) || recipe.prompt;
      router.go('/chat/' + encodeURIComponent(chat.id));
    } catch (e) { toastError(e, 'Could not start chat'); } finally { status.hidden = true; }
  }, { size: 'sm' });

  let sending = false;
  const composer = new Composer({
    placeholder: 'What should Goose work on?  (/ for commands, @ to mention)',
    getCwd: () => cwd,
    trailing: [startEmpty],
    onSend: async (blocks, meta = {}) => {
      if (sending) return;
      if (!cwd) { const d = await pickFolder(); if (!d) { composer.value = blocks.filter((b) => b.type === 'text').map((b) => b.text).join('\n'); return; } cwd = d; renderChips(); }
      sending = true; status.hidden = false;
      try {
        const chat = await createSession({ cwd, recipeId: recipe ? recipe.id : null });
        linkUploads(chat.id, { ids: meta.uploads || [], profile: rpc.profileParam || null });   // spec 040: files attached before the chat existed
        await applyChoice(chat);
        router.go('/chat/' + encodeURIComponent(chat.id));
        // Goose renders recipe parameters during session/new; swap an untouched template prompt for the rendered one.
        const rendered = chat.recipe && chat.recipe.prompt;
        if (recipe && rendered && recipe.prompt) {
          blocks = blocks.map((b) => (b.type === 'text' && b.text.trim() === recipe.prompt.trim() ? { ...b, text: rendered } : b));
        }
        chat.send(blocks);
      } catch (e) { toastError(e, 'Could not start chat'); composer.value = blocks.filter((b) => b.type === 'text').map((b) => b.text).join('\n'); }
      finally { sending = false; status.hidden = true; }
    },
  });
  const status = h('div', { class: 'home-status', role: 'status', hidden: true }, spinner(14), 'Starting the chat…');
  composer.ta.rows = 3;
  // Spec 041: "Ask Goose about this" on the Files page (#/new?cwd=<folder>&attach=<path>): the chat starts in that
  // folder with the file as a chip in the message box - its link (resource_link), nothing is uploaded. The parameter
  // then leaves the address, so Back does not attach it again.
  if (query.attach) {
    composer.attachExisting(query.attach);
    const rest = { ...query };
    delete rest.attach;
    history.replaceState(null, '', '#/new' + qs(rest));
  }

  const me = store.get('me');
  const name = me && me.user ? (me.user.displayName || me.user.username) : '';
  const hour = new Date().getHours();
  const greet = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';

  const recents = h('div', { class: 'home-recent' });
  const renderRecents = () => {
    const folders = (pref('recentFolders') || []).slice(0, 6);
    const sess = [...sessionsState.items.values()].sort((a, b) => activityTime(b) - activityTime(a)).slice(0, 5);
    const needs = herdList().filter((a) => a.status === 'needs_you').slice(0, 3);
    recents.replaceChildren(
      needs.length ? h('div', { class: 'home-col' }, h('div', { class: 'home-col-head' }, h('span', { class: 'sdot s-needs_you' }), 'Needs you'), ...needs.map((a) => h('a', { class: 'home-link', href: '#/chat/' + encodeURIComponent(a.sessionId) }, h('span', null, a.title || 'Untitled'), h('span', { class: 'muted' }, a.ask ? a.ask.title || '' : '')))) : null,
      folders.length ? h('div', { class: 'home-col' }, h('div', { class: 'home-col-head' }, icon('folder', 13), 'Recent folders'), ...folders.map((f) => h('button', { type: 'button', class: 'home-link', title: f, onclick: () => { cwd = f; renderChips(); composer.focus(); } }, h('span', null, baseName(f)), h('span', { class: 'muted' }, shortPath(f, 32))))) : null,
      sess.length ? h('div', { class: 'home-col' }, h('div', { class: 'home-col-head' }, icon('chat', 13), 'Recent chats'), ...sess.map((s) => h('a', { class: 'home-link', href: '#/chat/' + encodeURIComponent(s.sessionId), title: sessionTitle(s) }, h('span', null, sessionTitle(s)), h('span', { class: 'muted' }, relTime(s.updatedAt))))) : null);
  };

  const el = h('div', { class: 'view view-home' },
    h('div', { class: 'home-top' }, iconBtn('menu', 'Toggle sidebar', () => ctx.toggleSidebar(), { class: 'only-mobile' })),
    h('div', { class: 'home-center' },
      logo(52),
      h('h1', { class: 'home-title' }, greet + (name ? ', ' + name : '')),
      h('p', { class: 'home-sub' }, 'Start a conversation. Goose keeps working even if you close this tab.'),
      chatBlocked() ? banner('warn', chatBlocked()) : null,
      h('div', { class: 'home-composer' }, h('div', { class: 'home-chips' }, folderChip, recipeChip), optsRow, composer.el, status),
      recents));
  renderChips();
  renderOpts();
  loadNewChatOptions().then((d) => { optData = d; renderOpts(); }).catch(() => {});
  renderRecents();
  if (!cwd) defaultCwd().then((d) => { if (!cwd && d) { cwd = d; renderChips(); } });
  if (query.recipe) {
    rpc.call(G('recipes/list'), {}).then((r) => {
      const e = (r.recipes || []).find((x) => x.id === query.recipe);
      if (e) { recipe = { id: e.id, title: e.recipe.title || e.id, prompt: e.recipe.prompt || '' }; if (recipe.prompt) composer.value = recipe.prompt; renderChips(); }
    }).catch(() => {});
  }
  // 1.18.2: a save in another tab (provider groups, hidden providers, a remembered New chat choice) shows here at once
  const offPrefs = bus.on('prefs:changed', (keys) => {
    if (keys.includes('newChat')) Object.assign(choice, { provider: '', model: '', effort: '', mode: '', ...(pref('newChat') || {}) });
    if (keys.some((k) => ['newChat', 'providerGroups', 'providerVisibility'].includes(k))) renderOpts();
    if (keys.includes('recentFolders')) renderRecents();
  });
  requestAnimationFrame(() => composer.focus());
  return { el, focus: () => composer.focus(), destroy: offPrefs };
}
