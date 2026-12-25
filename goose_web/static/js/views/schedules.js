// Schedules: list/create/pause/edit/run-now/delete, runs, running-job inspect/kill.
import { h, btn, iconBtn, pageHeader, input, select, field, toast, toastError, confirmDialog, modal, empty, skeleton, relTime, banner, errMsg, fmtDateTime, slug, menu, spinner, table, elapsed } from '../ui.js';
import { icon } from '../icons.js';
import { rpc, G } from '../rpc.js';
import { router } from '../router.js';
import { store, policy } from '../store.js';
import { cronEditor, describeCron } from '../cron.js';
import { setBaseTitle } from '../herd.js';

// SC-1: why schedules are off here, in plain words, and where they are turned on - or that nothing on this page does.
// The server's own reason (it can name a setting) stays under "Technical details".
function schedOff(reason) {
  const r = String(reason || '');
  if (/team does not allow/i.test(r)) return { title: 'Your team does not allow schedules', text: 'An administrator can allow them in Admin > Teams (Recipes, skills & schedules > Manage schedules).' };
  if (/desktop is running/i.test(r)) return { title: 'Goose Desktop runs the schedules of this profile', text: 'Goose Desktop is open on this profile and runs its schedules: manage them there, or close it and reload this page.' };
  if (/native_scheduler/i.test(r)) return { title: 'The schedules of this profile run in Goose Desktop', text: 'Goose Web is set to leave them to Goose Desktop. Nothing on this page changes that; an administrator can change it in the configuration of Goose Web.' };
  return { title: 'Schedules are off here', text: 'Goose Web does not run schedules for your profile, and nothing on this page turns them on: ask your administrator.' };
}
const technical = (reason) => (reason ? h('details', { class: 'tech-details' }, h('summary', null, 'Technical details'), h('code', { class: 'files-break' }, String(reason))) : null);

export function renderSchedules(ctx) {
  setBaseTitle('Schedules · Goose');
  const me = store.get('me') || {};
  const sched = me.scheduler || { enabled: true };
  const canMutate = policy('schedules') && sched.enabled !== false;
  let jobs = [];
  const listEl = h('div', { class: 'stack' }, skeleton(5));
  const off = sched.enabled === false ? schedOff(sched.reason) : null;
  const offNote = h('div');
  const offState = () => { const st = empty('schedule', off.title, off.text); st.append(technical(sched.reason)); return st; };

  const draw = () => {
    // SC-1: schedules that exist while the scheduler is off are listed read only, with the reason once above them
    offNote.replaceChildren(off && jobs.length ? banner('warn', h('span', null, h('b', null, off.title + '. '), 'The schedules below are read only here. ' + off.text), technical(sched.reason)) : null);
    if (!jobs.length) {
      listEl.replaceChildren(off ? offState() : empty('schedule', 'No schedules yet', canMutate ? 'Use New schedule to run a recipe automatically, or schedule one from its menu on the Recipes page.' : 'None are set up for your profile.',
        canMutate ? btn('New schedule', () => createDialog(), { icon: 'plus' }) : null));
      return;
    }
    listEl.replaceChildren(...jobs.map((j) => {
      const more = iconBtn('more', 'More actions for ' + j.id, () => menu(more, [
        { label: 'Run now', icon: 'play', disabled: !canMutate || j.currentlyRunning, onClick: () => runNow(j) },
        { label: 'Edit schedule…', icon: 'edit', disabled: !canMutate, onClick: () => editDialog(j) },
        { label: j.paused ? 'Resume' : 'Pause', icon: j.paused ? 'play' : 'pause', disabled: !canMutate, onClick: () => pause(j) },
        { label: 'Past runs…', icon: 'list', onClick: () => runsDialog(j) },
        j.currentlyRunning ? { label: 'Inspect running job', icon: 'eye', onClick: () => inspect(j) } : null,
        j.currentlyRunning ? { label: 'Kill running job', icon: 'stop', danger: true, disabled: !canMutate, onClick: () => kill(j) } : null,
        '-',
        { label: 'Delete…', icon: 'trash', danger: true, disabled: !canMutate, onClick: () => del(j) },
      ].filter(Boolean), { align: 'right' }));
      return h('article', { class: ['srow-card', j.paused ? 'paused' : '', j.currentlyRunning ? 'running' : ''] },
        h('div', { class: 'srow-card-icon' }, j.currentlyRunning ? h('span', { class: 'sdot s-working pulse' }) : icon(j.paused ? 'pause' : 'schedule', 16)),
        h('div', { class: 'srow-card-main' },
          h('div', { class: 'srow-card-title', title: j.id }, j.id, j.paused ? h('span', { class: 'badge badge-warn' }, 'paused') : null, j.currentlyRunning ? h('span', { class: 'badge badge-ok' }, 'running ' + (j.jobStartTime ? elapsed(j.jobStartTime) : '')) : null),
          h('div', { class: 'muted small' }, describeCron(j.cron), ' · ', h('code', null, j.cron)),
          h('div', { class: 'muted small mono', title: j.source }, j.source)),
        h('div', { class: 'srow-card-side muted small' }, j.lastRun ? 'Last run ' + relTime(j.lastRun) : 'Never run'),
        h('div', { class: 'row' },
          j.currentlyRunning && j.currentSessionId ? btn('Open run', () => router.go('/chat/' + encodeURIComponent(j.currentSessionId)), { size: 'sm', icon: 'chat' }) : null,
          btn('Run now', () => runNow(j), { size: 'sm', icon: 'play', aria: 'Run now: ' + j.id, disabled: !canMutate || j.currentlyRunning }),
          more));
    }));
  };

  const runNow = async (j) => {
    toast('Started ' + j.id + '…', { timeout: 2500 });
    try {
      const r = await rpc.call(G('schedules/run-now'), { scheduleId: j.id });
      toast('Run ' + r.status, { kind: r.status === 'completed' ? 'success' : 'warn', actions: r.sessionId ? [{ label: 'Open', onClick: () => router.go('/chat/' + encodeURIComponent(r.sessionId)) }] : [] });
      load();
    } catch (e) { toastError(e, 'Run now'); }
    load();
  };
  const pause = async (j) => { try { await rpc.call(G(j.paused ? 'schedules/unpause' : 'schedules/pause'), { scheduleId: j.id }); load(); } catch (e) { toastError(e); } };
  const del = async (j) => {
    if (!(await confirmDialog({ title: 'Delete schedule “' + j.id + '”?', message: 'Future runs will stop. Past run sessions are kept.', confirmText: 'Delete', danger: true }))) return;
    try { await rpc.call(G('schedules/delete'), { scheduleId: j.id }); toast('Schedule deleted', { kind: 'success' }); load(); } catch (e) { toastError(e); }
  };
  const kill = async (j) => {
    if (!(await confirmDialog({ title: 'Kill running job?', message: 'The current run of ' + j.id + ' will be terminated.', confirmText: 'Kill', danger: true }))) return;
    try { const r = await rpc.call(G('schedules/running-job/kill'), { jobId: j.id }); toast(r.message || 'Killed', { kind: 'success' }); load(); } catch (e) { toastError(e); }
  };
  const inspect = async (j) => {
    try {
      const r = await rpc.call(G('schedules/running-job/inspect'), { jobId: j.id });
      let m;
      m = modal({ title: 'Running job: ' + j.id, size: 'sm', body: h('dl', { class: 'kv' },
        h('dt', null, 'Running'), h('dd', null, r.running ? 'yes' : 'no'),
        h('dt', null, 'Started'), h('dd', null, fmtDateTime(r.jobStartTime) || '–'),
        h('dt', null, 'Duration'), h('dd', null, r.runningDurationSeconds !== null && r.runningDurationSeconds !== undefined ? r.runningDurationSeconds + ' s' : '–'),
        h('dt', null, 'Session'), h('dd', null, r.sessionId ? h('a', { href: '#/chat/' + encodeURIComponent(r.sessionId), onclick: () => m.close() }, r.sessionId) : '–')),
      footer: [btn('Close', () => m.close())] });
    } catch (e) { toastError(e); }
  };
  const runsDialog = async (j) => {
    const body = h('div', null, spinner(16));
    let m;
    m = modal({ title: 'Runs of ' + j.id, size: 'lg', body, footer: [btn('Close', () => m.close())] });
    try {
      const r = await rpc.call(G('schedules/sessions/list'), { scheduleId: j.id, limit: 50 });
      body.replaceChildren(table([
        { label: 'Session', render: (s) => h('a', { href: '#/chat/' + encodeURIComponent(s.sessionId), onclick: () => m.close() }, s.title || s.sessionId) },
        { label: 'When', render: (s) => h('span', { title: fmtDateTime(s.updatedAt) }, relTime(s.updatedAt)) },
        { label: 'Messages', render: (s) => String((s._meta && s._meta.messageCount) ?? '') },
      ], r.sessions || [], { empty: empty('schedule', 'No runs yet', 'Use Run now to start one, or wait for its next scheduled time.') }));
    } catch (e) { body.replaceChildren(empty('alert', 'Could not load the runs', errMsg(e))); }
  };
  const editDialog = (j) => {
    const ed = cronEditor(j.cron);
    let m;
    m = modal({ title: 'Edit schedule: ' + j.id, size: 'md', body: ed.el, footer: [btn('Cancel', () => m.close()), btn('Save', async () => {
      if (!ed.valid()) { toast('Invalid cron', { kind: 'error' }); return; }
      try { await rpc.call(G('schedules/update'), { scheduleId: j.id, cron: ed.get() }); toast('Schedule updated', { kind: 'success' }); m.close(); load(); } catch (e) { toastError(e); }
    }, { variant: 'primary' })] });
  };
  const createDialog = async () => {
    let recipes = [];
    try { recipes = (await rpc.call(G('recipes/list'), {})).recipes || []; } catch (e) { toastError(e, 'Recipes'); return; }
    if (!recipes.length) { toast('Create a recipe first, then schedule it.', { actions: [{ label: 'New recipe', onClick: () => router.go('/recipes/edit/new') }] }); return; }
    const rs = select(recipes.map((r) => ({ value: r.id, label: r.recipe.title || r.id })), recipes[0].id);
    const idInp = input({ value: slug(recipes[0].recipe.title || recipes[0].id), class: 'inp mono' });
    let idTouched = false;
    idInp.addEventListener('input', () => { idTouched = true; });
    rs.addEventListener('change', () => { if (!idTouched) { const r = recipes.find((x) => x.id === rs.value); idInp.value = slug(r.recipe.title || r.id); } });
    const ed = cronEditor('0 0 9 * * *');
    let m;
    m = modal({ title: 'New schedule', size: 'md', body: h('div', { class: 'stack' }, field('Recipe', rs), field('Schedule ID', idInp, 'Unique name for this schedule'), ed.el),
      footer: [btn('Cancel', () => m.close()), btn('Create', async () => {
        const r = recipes.find((x) => x.id === rs.value);
        if (!idInp.value.trim()) { toast('ID required', { kind: 'error' }); return; }
        if (!ed.valid()) { toast('Invalid cron', { kind: 'error' }); return; }
        try { await rpc.call(G('schedules/create'), { id: idInp.value.trim(), recipe: r.recipe, cron: ed.get() }); toast('Schedule created', { kind: 'success' }); m.close(); load(); } catch (e) { toastError(e, 'Create schedule'); }
      }, { variant: 'primary' })] });
  };

  async function load() {
    try { jobs = ((await rpc.call(G('schedules/list'), {})).jobs || []).sort((a, b) => a.id.localeCompare(b.id)); draw(); }
    catch (e) {
      // the scheduler is not active here (the banner above says why): Goose answers "Method not found", which is not an error to show
      listEl.replaceChildren(off ? offState() : empty('alert', 'Could not load your schedules', errMsg(e), btn('Try again', () => load(), { size: 'sm', icon: 'refresh' })));
    }
  }

  const el = h('div', { class: 'view view-page' },
    pageHeader(h('span', { class: 'row' }, iconBtn('menu', 'Toggle sidebar', () => ctx.toggleSidebar(), { class: 'only-mobile' }), 'Schedules'), 'Run recipes automatically.',
      [btn('Refresh', () => load(), { icon: 'refresh', size: 'sm' }), btn('New schedule', () => createDialog(), { icon: 'plus', variant: 'primary', disabled: !canMutate })]),
    h('div', { class: 'page-body' },
      offNote,
      !policy('schedules') ? banner('info', 'Your policy does not allow managing schedules.') : null,
      listEl));
  load();
  const t = setInterval(() => { if (jobs.some((j) => j.currentlyRunning)) load(); }, 10000);
  return { el, destroy: () => clearInterval(t) };
}
