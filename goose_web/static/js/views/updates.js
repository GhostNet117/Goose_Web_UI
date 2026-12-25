// Spec 046 C: one place to update both halves of the stack - Goose Web (scripts\upgrade.ps1 through the server's
// self-update) and Goose itself (the box's goose installer). Each has its own check and its own button, and each can
// be forced: "wait until nothing runs" (the default) or "restart now" for an administrator who knows what it costs.
// The page never chooses where code comes from - it shows what each server-side check found and starts that.
import { h, section, card, badge, banner, actionBtn, skeleton, errMsg, fmtDateTime, relTime, promptDialog,
         confirmDialog, toast, checkbox, empty, btn } from '../ui.js';
import { GET, POST } from '../api.js';

const STATE_KIND = {
  idle: ['info', 'No update started from here'],
  starting: ['accent', 'Starting'],
  running: ['accent', 'Running'],
  done: ['ok', 'Done'],
  failed: ['err', 'Failed'],
  unknown: ['warn', 'Unknown'],
};

const CHECK_EVERY = 10000;

function stateLine(st) {
  const [kind, label] = STATE_KIND[st.state] || ['info', st.state];
  return h('div', { class: 'row wrap' }, badge(label, kind),
    h('span', { class: 'muted small grow' },
      (st.from || '?') + ' → ' + (st.to || '?')
      + (st.by ? ', started by ' + st.by : '')
      + (st.startedAt ? ' at ' + fmtDateTime(st.startedAt * 1000) : '')
      + (st.force ? ' - forced (running work was interrupted)' : '')
      + (st.result ? ': ' + st.result : '')));
}

function progress(st) {
  return st && st.lines && st.lines.length ? h('pre', { class: 'mono small' }, st.lines.join('\n')) : null;
}

// One product block: header, check/update buttons, the check's verdict and the last run.
function product({ title, subtitle, current, check, status, supported, reason, notes, onCheck, onStart, forceLabel }) {
  const out = [h('div', { class: 'row wrap' },
    h('div', { class: 'grow' },
      h('strong', null, title + (current ? ' ' + current : '')),
      h('div', { class: 'muted small' }, subtitle)),
    supported ? actionBtn('Check for updates', onCheck, { size: 'sm', icon: 'refresh' }) : null)];
  if (!supported) out.push(banner('info', reason || 'This installation cannot update this from the browser.'));
  if (check && check.error) out.push(banner(check.stale ? 'warn' : 'error',
    check.error + (check.stale ? ' - showing the last answer from ' + relTime(check.at * 1000) : '')));
  const latest = check && check.latest;
  if (check && check.checked && !latest) out.push(h('div', { class: 'muted small' }, 'There is no release to offer yet.'));
  if (latest && check && !check.available) {
    out.push(h('div', { class: 'muted small' },
      'This is the newest release (' + latest.version + '; checked ' + fmtDateTime(check.at * 1000) + ').'));
  }
  if (latest && check && check.available && supported) {
    out.push(h('div', { class: 'row wrap' }, badge(title + ' ' + latest.version + ' is available', 'accent'),
      latest.notes ? h('a', { href: latest.notes, target: '_blank', rel: 'noopener noreferrer' }, 'Release notes') : null,
      h('span', { class: 'grow' }),
      actionBtn('Update to ' + latest.version, onStart, { variant: 'primary', size: 'sm' })));
  }
  if (status && status.state !== 'idle') {
    out.push(h('div', { class: 'stack-sm' }, stateLine(status), progress(status)));
  }
  return h('div', { class: 'stack-sm' }, ...out.filter(Boolean));
}

// The consequence of a forced run, in the words the administrator will recognise: the chats that are running now.
// (spec 046 C3: the confirmation names them; a forced start is audited with force=true.)
async function forceChoice(kind) {
  let running = [];
  try {
    const herd = await GET('/api/herd');
    running = (herd && herd.items ? herd.items : []).filter((x) => x.state === 'working' || x.state === 'needs')
      .map((x) => x.title || x.sid);
  } catch { /* the herd is a courtesy here: an unknown list must not block a forced start */ }
  const box = h('div', { class: 'stack-sm' },
    h('div', null, kind === 'web'
      ? 'A forced Goose Web update restarts Goose Web as soon as it has the new code: every chat that is running is interrupted.'
      : 'A forced Goose update replaces the goose binary while chats may be running: the workers are restarted as soon as it is installed, and their running turns are interrupted.'),
    running.length
      ? h('div', null, h('strong', null, running.length + ' running now: '), document.createTextNode(running.slice(0, 8).join(', ') + (running.length > 8 ? ' and ' + (running.length - 8) + ' more' : '')))
      : h('div', { class: 'muted small' }, 'Nothing is running right now.'));
  return { box, running };
}

function updatesSection() {
  const box = h('div', { class: 'card stack-sm', 'data-updates': '1' }, skeleton(3));
  let data = null;
  let timer = null;

  const busy = (st) => st && (st.state === 'starting' || st.state === 'running');
  const poll = () => {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      if (!box.isConnected) return;
      try { data = await GET('/api/admin/update'); draw(); } catch { /* the gateway is restarting */ }
      if (data && (busy(data.status.web) || busy(data.status.goose))) poll();
    }, CHECK_EVERY);
  };

  const start = async (product, whatSoft) => {
    const what = whatSoft || {};
    const d = data || {};
    const web = product === 'web';
    const latest = what.latest || {};
    const version = latest.version;
    const body = { product, password: '', code: '', force: false };
    if (web) { body.tag = latest.tag; body.commit = latest.commit; } else { body.version = latest.version; }
    const { box: consequence, running } = await forceChoice(product);
    const forceBox = h('div', { class: 'stack-sm' },
      checkbox(false, 'Force it: do not wait for Goose Web to be idle', (on) => { body.force = on; }),
      consequence);
    const pw = await promptDialog({
      title: 'Update ' + (web ? 'Goose Web to ' : 'Goose to ') + version,
      label: 'Confirm with your password (an account without a password here: a current authenticator code)',
      confirmText: body.force ? 'Force the update' : 'Update',
      type: 'password', autocomplete: 'current-password',
      hint: web
        ? 'Runs scripts\\upgrade.ps1 in the background: backs up the database and config.yaml, installs '
          + latest.tag + ' (commit ' + String(latest.commit).slice(0, 12) + '), runs its checks and '
          + 'restarts Goose Web. Without "force" it waits up to ' + ((d.web && d.web.waitHours) || 12)
          + ' h until nothing runs; with it, running chats are interrupted.'
        : 'Runs this box\'s Goose updater for ' + version + ' (the configured installer on Windows, the root-owned '
          + 'goose-update worker on Linux): it downloads the release, checks its SHA-256 against the release, and '
          + 'replaces the goose binary. Goose Web keeps serving; the workers pick up the new binary when they '
          + 'restart.',
      extra: forceBox,
      validate: (v) => v ? '' : 'Required',
    });
    if (pw === null) return;
    body.password = pw; body.code = pw;
    if (body.force) {
      const okGo = await confirmDialog({
        title: 'Force the ' + (web ? 'Goose Web' : 'Goose') + ' update?',
        message: running.length
          ? 'These are interrupted: ' + running.slice(0, 8).join(', ') + (running.length > 8 ? ' and ' + (running.length - 8) + ' more.' : '.')
          : 'Nothing is running now, so forcing costs nothing today. It is recorded as forced.',
        confirmText: 'Force it', danger: true,
      });
      if (!okGo) return;
    }
    data = await POST('/api/admin/update/start', body);
    draw(); poll();
  };

  const check = async () => {
    data = await POST('/api/admin/update/check', {});
    draw();
  };

  const draw = () => {
    if (!data) return;
    const web = data.web || {};
    const goose = data.goose || {};
    const cw = (data.check && data.check.web) || {};
    const cg = (data.check && data.check.goose) || {};
    const sw = (data.status && data.status.web) || { state: 'idle' };
    const sg = (data.status && data.status.goose) || { state: 'idle' };
    const out = [];
    if (web.reason && !web.supported) out.push(banner('warn', web.reason));
    out.push(product({
      title: 'Goose Web', current: web.current, check: cw, status: sw, supported: !!web.supported, reason: web.reason,
      subtitle: 'Updates come from ' + (web.repository || '?')
        + (web.origin ? ' (this installation\'s git origin: ' + web.origin + ')' : '')
        + '. Only a newer release is offered; an update keeps every chat, setting, team and user.',
      onCheck: check,
      onStart: () => start('web', cw),
    }));
    out.push(h('hr', { class: 'sep' }));
    out.push(product({
      title: 'Goose', current: goose.current, check: cg, status: sg, supported: !!goose.supported, reason: goose.reason,
      subtitle: 'The goose binary Goose Web runs on (' + (goose.repository || '?') + '). Updated through this box\'s '
        + (goose.worker ? 'root-owned goose-update worker (scripts/install.sh).' : 'own Goose updater.'),
      onCheck: check,
      onStart: () => start('goose', cg),
    }));
    box.replaceChildren(...out.filter(Boolean));
  };

  const first = async () => {
    try {
      data = await GET('/api/admin/update'); draw();
      if (busy(data.status.web) || busy(data.status.goose)) poll();
    } catch (e) {
      box.replaceChildren(empty('alert', 'Could not load the update status', errMsg(e),
        btn('Try again', () => { box.replaceChildren(skeleton(3)); first(); }, { size: 'sm', icon: 'refresh' })));
    }
  };
  first();
  return section('Updates', null, box);
}

export { updatesSection };
