// Folder picker dialog: /api/fs/roots + /api/fs/list, recent folders, create folder.
// Spec 051: a team's network share (kind 'network') is listed with the share icon, the name an administrator gave it
// and a "network share" tag. Where a share cannot be a chat's working folder (noCwd: Windows - its command shell
// cannot work in a network folder, and the server refuses it) it is browsed here but not chosen: the confirm button
// is off and the reason is written above the list, with Copy path, because a chat reaches the share by its path.
import { h, btn, iconBtn, modal, input, toastError, promptDialog, baseName, spinner, relTime, empty, errMsg, copyText, uid } from '../ui.js';
import { icon } from '../icons.js';
import { GET, POST, qs } from '../api.js';
import { pref, addRecentFolder } from '../prefs.js';
import { joinPath } from '../composer.js';

let rootsCache = null;
export async function fsRoots() {
  if (!rootsCache) rootsCache = await GET('/api/fs/roots');
  return rootsCache;
}

export const NO_CWD_TEXT = "A network share cannot be a chat's working folder. Start the chat in your workspace or the team folder and use the share by its path.";
// Paths compare without case and with either slash: \\server\share\x, C:\x and /x alike.
const normPath = (p) => String(p || '').replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase();
export function inRoot(p, root) {
  const a = normPath(p), d = normPath(root);
  return !!d && (a === d || a.startsWith(d + '\\'));
}
// 503 share_unreachable: the server of a team's network share did not answer (spec 051)
export const shareUnreachable = (e) => !!e && e.status === 503 && e.code === 'share_unreachable';

export function pickFolder({ title = 'Choose a working folder', initial = '', confirmText = 'Use this folder', files = false } = {}) {
  return new Promise((resolve) => {
    let current = null; let entries = []; let parent = null; let filter = ''; let access = 'write'; let roots = [];
    const roNote = h('div', { class: 'fp-ro', hidden: true }, icon('lock', 13), ' Read only: your team may read this folder, not change it. Files cannot be attached to a chat that works here.');
    const netNote = h('div', { class: 'fp-ro fp-net', id: uid('fp-net'), hidden: true }, icon('info', 13), h('span', { class: 'grow' }, NO_CWD_TEXT),
      btn('Copy path', () => { if (current) copyText(current, 'Path copied'); }, { size: 'sm', icon: 'copy', variant: 'ghost' }));
    const pathInp = input({ placeholder: 'Type or paste a path and press Enter', 'aria-label': 'Path' });
    const listEl = h('div', { class: 'fp-list', role: 'group', 'aria-label': files ? 'Files and folders' : 'Folders' });
    const rootsEl = h('div', { class: 'fp-roots', role: 'group', 'aria-label': 'Locations' });
    const filterInp = input({ placeholder: 'Filter…', 'aria-label': 'Filter this folder', class: 'inp inp-sm', oninput: () => { filter = filterInp.value.toLowerCase(); renderList(); } });
    let selectedFile = null;
    const crumbs = h('div', { class: 'fp-crumbs' });
    // a share that cannot be a chat's working folder (noCwd): browsed, not chosen - in folder mode only
    const shareOf = (p) => (files || !p ? null : roots.find((x) => x.noCwd && inRoot(p, x.path)) || null);
    let okBtn = null;
    const updateUse = () => {
      const blocked = !!shareOf(current);
      netNote.hidden = !blocked;
      if (!okBtn) return;
      okBtn.disabled = blocked;
      if (blocked) okBtn.setAttribute('aria-describedby', netNote.id); else okBtn.removeAttribute('aria-describedby');
    };

    const go = async (p) => {
      listEl.replaceChildren(h('div', { class: 'fp-loading' }, spinner(16)));
      try {
        const r = await GET('/api/fs/list' + qs({ path: p }));
        current = r.path; parent = r.parent; entries = r.entries || []; access = r.access || 'write';
        roNote.hidden = access !== 'read'; if (newBtn) newBtn.hidden = access === 'read';
        pathInp.value = current; filter = ''; filterInp.value = '';
        renderCrumbs(); renderList(); updateUse();
      } catch (e) {
        // SYS-10: what happened, in the server's words, and Try again; spec 051: an unreachable share says so
        listEl.replaceChildren(empty('alert', shareUnreachable(e) ? 'This network share is not reachable' : 'Could not open this folder', errMsg(e),
          btn('Try again', () => go(p), { size: 'sm', icon: 'refresh' })));
      }
    };
    const renderCrumbs = () => {
      const cur = String(current || '');
      const sep = cur.includes('\\') ? '\\' : '/';
      const parts = cur.split(/[\\/]+/).filter(Boolean);
      const nodes = [];
      const crumb = (target, text) => h('button', { type: 'button', class: 'crumb', title: target, onclick: () => go(target) }, text);
      // a network share (\\server\share\...) starts at the share: \\server alone is not a folder (spec 051)
      const unc = /^[\\/]{2}[^\\/]/.test(cur) && parts.length >= 2;
      let acc = '';
      if (unc) {
        const [server, share] = parts.splice(0, 2);
        acc = '\\\\' + server + '\\' + share;
        nodes.push(crumb(acc, acc));
      }
      parts.forEach((p, i) => {
        if (nodes.length) nodes.push(h('span', { class: 'crumb-sep', 'aria-hidden': 'true' }, '›'));
        acc = unc || i > 0 ? joinPath(acc, p) : (cur.startsWith('/') ? '/' + p : p + (/^[A-Za-z]:$/.test(p) ? sep : ''));
        nodes.push(crumb(acc, p));
      });
      crumbs.replaceChildren(...nodes);
    };
    const renderList = () => {
      const items = entries.filter((e) => (files || e.dir) && (!filter || e.name.toLowerCase().includes(filter)))
        .sort((a, b) => (b.dir - a.dir) || a.name.localeCompare(b.name));
      // SYS-10: an empty folder says what to do next
      const none = () => {
        const elsewhere = 'Open another folder from Locations, or type a path above.';
        if (filter) return empty('search', 'Nothing here matches “' + filterInp.value.trim() + '”', 'Try another filter, or clear it.');
        if (files) return empty('folder', 'This folder is empty', elsewhere);
        return empty('folder', 'No sub-folders here', access === 'read' || shareOf(current) ? elsewhere : 'You can work in this folder, or make a sub-folder with New folder.');
      };
      listEl.replaceChildren(
        parent ? h('button', { type: 'button', class: 'fp-item fp-up', title: 'Up one folder', 'aria-label': 'Up one folder', onclick: () => go(parent) }, icon('chevronUp', 14), h('span', null, '..')) : null,
        ...items.map((e) => h('button', {
          type: 'button', class: ['fp-item', selectedFile === e.path ? 'active' : ''], title: e.path,
          onclick: () => { if (e.dir) go(e.path); else { selectedFile = e.path; renderList(); } },
          ondblclick: () => { if (!e.dir && files) finish(e.path); },
        }, icon(e.dir ? 'folder' : 'file', 14), h('span', { class: 'fp-name' }, e.name), e.mtime ? h('span', { class: 'fp-meta' }, relTime(e.mtime)) : null)),
        items.length ? null : none());
    };
    pathInp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); go(pathInp.value.trim()); } });

    let m;
    const newBtn = iconBtn('folderPlus', 'New folder', async () => {
      if (!current) return;
      const name = await promptDialog({ title: 'New folder', label: 'Folder name', confirmText: 'Create', validate: (v) => (!v.trim() ? 'Required' : /[\\/:*?"<>|]/.test(v) ? 'Invalid characters' : null) });
      if (!name) return;
      const p = joinPath(current, name.trim());
      try { await POST('/api/fs/mkdir', { path: p }); await go(p); } catch (e) { toastError(e, 'Create folder'); }
    });
    const finish = (p) => { if (!files) addRecentFolder(p); m.close(p); };
    const recent = (pref('recentFolders') || []).slice(0, 8);
    // a location: its icon (the share icon for a network share), its name and one tag (network share, read only)
    const rootBtn = (x) => {
      const net = x.kind === 'network';
      const ro = x.access === 'read';
      const tag = [net ? 'network share' : '', ro ? 'read only' : ''].filter(Boolean).join(' · ');
      const tip = x.path + (ro ? ' (read only)' : '') + (net && x.noCwd && !files ? '\n' + NO_CWD_TEXT : '');
      return h('button', { type: 'button', class: ['fp-root', net ? 'fp-root-net' : ''], title: tip, onclick: () => go(x.path) },
        icon(net ? 'share' : ro ? 'lock' : 'folder', 13), h('span', null, x.label || baseName(x.path)), tag ? h('span', { class: 'fp-ro-tag' }, tag) : null);
    };
    okBtn = btn(confirmText, () => {
      if (files) { if (selectedFile) finish(selectedFile); return; }
      if (current && !shareOf(current)) finish(current);
    }, { variant: 'primary', icon: 'check' });
    m = modal({
      title, size: 'lg', className: 'fp-modal',
      body: h('div', { class: 'fp' },
        h('aside', { class: 'fp-side' }, h('div', { class: 'fp-side-head' }, 'Locations'), rootsEl,
          recent.length ? h('div', { class: 'fp-side-head' }, 'Recent') : null,
          ...recent.map((r) => h('button', { type: 'button', class: 'fp-root', title: r, onclick: () => go(r) }, icon('schedule', 13), h('span', null, baseName(r))))),
        h('div', { class: 'fp-main' },
          h('div', { class: 'fp-bar' }, pathInp, newBtn),
          h('div', { class: 'fp-bar2' }, crumbs, filterInp),
          roNote, netNote,
          listEl)),
      footer: [h('div', { class: 'fp-sel muted' }), btn('Cancel', () => m.close(null)), okBtn],
      onClose: (r) => resolve(r || null),
    });
    const loadRoots = async () => {
      try {
        const r = await fsRoots();
        roots = r.roots || [];
        rootsEl.replaceChildren(...roots.map(rootBtn));
        if (r.home && !roots.some((x) => x.path === r.home)) rootsEl.prepend(h('button', { type: 'button', class: 'fp-root', title: r.home, onclick: () => go(r.home) }, icon('user', 13), h('span', null, 'Home')));
        go(initial || pref('lastCwd') || r.defaultCwd || r.home || (roots[0] && roots[0].path) || '');
      } catch (e) {
        listEl.replaceChildren(empty('alert', 'Could not load your folders', errMsg(e),
          btn('Try again', () => { listEl.replaceChildren(h('div', { class: 'fp-loading' }, spinner(16))); loadRoots(); }, { size: 'sm', icon: 'refresh' })));
      }
    };
    loadRoots();
  });
}
