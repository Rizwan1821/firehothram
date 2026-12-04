'use strict';
const $ = id => document.getElementById(id);
const csrf = document.querySelector('meta[name=csrf]').content;
const media = matchMedia('(prefers-color-scheme: light)');
const theme = $('theme');
theme.value = localStorage.getItem('fh-theme') || 'system';
function applyTheme() {
  document.documentElement.classList.toggle('light', theme.value === 'light' || (theme.value === 'system' && media.matches));
}
applyTheme();
media.addEventListener('change', applyTheme);
theme.onchange = () => { localStorage.setItem('fh-theme', theme.value); applyTheme(); };
const fmt = stamp => stamp ? new Date(stamp * 1000).toLocaleString() : 'Never';
const el = (tag, text, cls) => {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = text;
  if (cls) item.className = cls;
  return item;
};
const group = (...nodes) => { const d = el('div'); d.append(...nodes); return d; };
const notice = message => { $('status').textContent = message; };
async function api(path, data) {
  const options = data === undefined ? {} : {method:'POST', headers:{'X-CSRF':csrf,'Content-Type':'application/json'}, body:JSON.stringify(data)};
  const response = await fetch(path, options);
  if (!response.ok) {
    if (response.status === 401 && path !== '/api/login') location.reload();
    const body = await response.json().catch(() => ({}));
    throw Error(body.error || ('Request failed (' + response.status + ')'));
  }
  return response.json();
}
function guarded(fn) {
  return async event => {
    event.preventDefault();
    const target = event.currentTarget;
    const control = target.tagName === 'FORM' ? target.querySelector('button[type=submit],button:last-child') : target;
    if (control) control.disabled = true;
    try { notice(''); await fn(); } catch (err) { notice(err.message); }
    finally { if (control) control.disabled = false; }
  };
}
function btn(label, fn, cls) {
  const b = el('button', label, cls); b.type='button'; b.onclick=guarded(fn); return b;
}
function download(label, path, file) {
  const a=el('a',label); a.href=path; a.download=file; return a;
}
function panel(title, ...nodes) {
  const p=el('section',undefined,'panel'); p.append(el('h2',title),...nodes); return p;
}
const empty = message => el('p',message,'empty');
function row(title, subtitle, tail) {
  const r=el('div',undefined,'row');
  r.append(group(el('strong',title),el('div',subtitle,'meta')));
  if(tail) r.append(tail);
  return r;
}
function input(label, name, type='text', max=80) {
  const l=el('label',label), i=el('input'); i.name=name; i.type=type; i.required=true; i.maxLength=max; l.append(i); return l;
}
function select(label,name,values) {
  const l=el('label',label), s=el('select');s.name=name;s.setAttribute('aria-label',label);
  for(const [v,t] of values) {const o=el('option',t);o.value=v;s.append(o);}
  l.append(s);return l;
}
function form(fields, label, fn) {
  const f=el('form'); const b=el('button',label,'primary'); b.type='submit';f.append(...fields,b);
  f.onsubmit=guarded(()=>fn(Object.fromEntries(new FormData(f)),f));return f;
}
function table(headings, records) {
  const wrap=el('div',undefined,'tablewrap'), t=el('table'), h=el('thead'), tr=el('tr'), body=el('tbody');
  headings.forEach(x=>tr.append(el('th',x)));h.append(tr);
  for(const cells of records){const r=el('tr'); for(const value of cells){const td=el('td');if(value instanceof Node)td.append(value);else td.textContent=value;r.append(td);}body.append(r);}
  t.append(h,body);wrap.append(t);return wrap;
}
if ($('login')) $('login').onsubmit=guarded(async()=>{await api('/api/login',Object.fromEntries(new FormData($('login'))));location.reload();});
let state, caseData, generation=0, selected=null, severity='all', reviewFilter='all';
let intelligenceCase = null;
const modules={agni:'Command centre',chinnu:'Intelligence desk',spark:'Event stream',ember:'Decoy inventory',flare:'Detection rules',firebreak:'Incident desk',ash:'Evidence vault',phoenix:'Recovery'};
function page(){const key=location.hash.slice(1);return Object.hasOwn(modules,key)?key:'agni';}
const admin=()=>state.user.role==='admin';
const analyst=()=>state.user.role!=='viewer';
const tag=s=>el('span',s,'tag');
async function refresh() {
  const generationAtStart=++generation, active=page();
  const newState=await api(active==='chinnu' ? '/api/chinnu' : '/api/overview');
  const detail=active==='firebreak' && selected ? await api('/api/cases/'+selected) : null;
  if(generationAtStart!==generation || active!==page())return;
  state=newState;caseData=detail;render();
}
function render(){
  const active=page();$('module').textContent=active.toUpperCase();$('title').textContent=modules[active];
  for(const b of document.querySelectorAll('[data-page]')){if(b.dataset.page===active)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');}
  $('workspace').replaceChildren(...views[active]());$('workspace').setAttribute('aria-busy','false');
}
async function openCase(id){selected=id;if(page()!=='firebreak')location.hash='firebreak';else await refresh();}
function caseRow(c){return row(c.title,'#'+c.id+' · '+c.status+' · '+c.hits+' events',btn('Inspect',()=>openCase(c.id),'linkbtn'));}
function chart(events){
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
  svg.setAttribute('viewBox','0 0 480 112');svg.setAttribute('class','chart');svg.setAttribute('role','img');svg.setAttribute('aria-label','Recent events by five-minute interval');
  const add=(tag,attrs,text)=>{const n=document.createElementNS(svg.namespaceURI,tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);if(text)n.textContent=text;svg.append(n);};
  const bins=Array(12).fill(0),last=Math.floor(Date.now()/300000);
  for(const e of events){const i=11-(last-Math.floor(e.stamp/300));if(i>=0 && i<12)bins[i]++;}
  const max=Math.max(1,...bins);add('line',{x1:0,y1:82,x2:480,y2:82});
  bins.forEach((v,i)=>{if(v)add('rect',{x:i*40+2,y:82-68*v/max,width:32,height:68*v/max});});
  add('text',{x:0,y:103},'−55 min');add('text',{x:195,y:103},'Peak '+Math.max(...bins));add('text',{x:450,y:103},'Now');
  return svg;
}
function command(){
  const m=el('div',undefined,'metrics');
  for(const [key,title] of [['open','Active incidents'],['pending','Unreviewed events'],['traps','Enabled decoys'],['events','Retained events']]){
    const d=el('div',undefined,'metric');d.append(el('b',state.counts[key]),el('span',title));m.append(d);
  }
  const grid=el('div',undefined,'grid');
  const cases=state.cases.filter(c=>c.status!=='closed').slice(0,4);
  grid.append(panel('Signal activity',chart(state.events),el('div','Five-minute intervals · latest 200 events','meta')),
              panel('Active incidents',...(cases.length?cases.map(caseRow):[empty('No active incidents.')])));
  return [m,grid,panel('Recent signals',eventTable(state.events.slice(0,5),false))];
}
const responseLabels = {
  capture_evidence: 'Capture signed evidence',
  retire_decoy: 'Retire linked decoy'
};
const investigationSteps = {
  decoy: 'Check the EMBER placement and whether a link preview or a planned test explains these visits.',
  auth: 'Compare the failed sign-in times with authorized operator activity and shared access paths.',
  host_auth: 'Compare observation times with the original host log. Check for service-account retries or scheduled maintenance before escalating.',
  new: 'Check whether this file was expected at enrollment or created during authorized maintenance.',
  file: 'Compare the change with the approved maintenance window and other receipts for the same file.',
  missing: 'Confirm whether the file owner expected its removal. Check preceding creation and change receipts.'
};
function investigateIntelligence(id) {
  intelligenceCase = id;
  render();
  const heading = $('investigation-title');
  heading.focus();
}
function intelligenceBrief(c) {
  const heading = 'Investigation / #' + c.id;
  const summary = panel(heading, row(c.title, c.target, tag(c.priority)),
    el('p', c.reasons.join(' ')), el('p', investigationSteps[c.rule] || 'Review the linked events and operator journal.'),
    el('div', c.retained + ' retained of ' + c.hits + ' matched events · ' + fmt(c.first_seen) + ' — ' + fmt(c.last_seen), 'meta'),
    btn('Open case in FIREBREAK', () => openCase(c.id), 'linkbtn'));
  summary.firstChild.id = 'investigation-title';
  summary.firstChild.tabIndex = -1;
  if(c.attack_reference)summary.append(el('p','ATT&CK investigation reference · '+c.attack_reference,'meta'));
  if (c.related.length) {
    const links = el('div', undefined, 'actions');
    for (const id of c.related) links.append(btn('Inspect related #' + id, () => investigateIntelligence(id), 'linkbtn'));
    summary.append(links);
  }
  if (c.snapshot) summary.append(group(download('Download ASH evidence #' + c.snapshot, '/api/evidence/' + c.snapshot, 'evidence-' + c.snapshot + '.json')));
  if (c.recommendation) {
    const action = c.recommendation, label = responseLabels[action];
    const reason = action === 'capture_evidence'
      ? 'Preserve the linked events and decision history before retention removes older receipts.'
      : 'Repeated visits and an existing snapshot qualify this link for retirement. Confirm its placement is no longer needed. Retirement stops further collection on this link.';
    summary.append(el('h3', 'Recommended response'), el('p', label + '. ' + reason));
    if (admin()) {
      summary.append(form([input('Approval reason', 'note', 'text', 500)], 'Approve response', async data => {
        if (!confirm(label + ' for case #' + c.id + '?')) return;
        await api('/api/chinnu/cases/' + c.id + '/approve', {...data, action, version:c.version});
        await refresh();
        if (page() === 'chinnu') $('investigation-title')?.focus();
        notice('Approval recorded in case #' + c.id + '.');
      }));
    } else summary.append(el('p', 'Administrator approval required.', 'meta'));
  } else {
    summary.append(el('p', 'Continue the investigation in FIREBREAK. No pending response recommendation.', 'meta'));
  }
  return summary;
}
function intelligence() {
  const intro = group(el('h2', 'Cyber Hazard Intelligence, Notification & Neutralization Unit'),
    el('p', 'Silent by nature. Powerful by purpose.'));
  const cases = state.cases;
  const scope = state.truncated ? 'Newest ' + state.limit + ' active cases' : cases.length + ' active cases';
  const queue = panel('Alert priorities', el('div', scope + ' · assessed ' + fmt(state.as_of), 'meta'));
  if (cases.length) {
    queue.append(table(['Priority', 'Case', 'Matched events', 'Last signal', 'Investigation'], cases.map(c => [
      tag(c.priority + ' / ' + c.score), '#' + c.id + ' · ' + c.title, c.hits, fmt(c.last_seen),
      btn('Assess #' + c.id, () => investigateIntelligence(c.id), 'linkbtn')
    ])));
  } else queue.append(empty('No active cases. FLARE matches will appear here.'));
  const selectedCase = cases.find(c => c.id === intelligenceCase) || cases[0];
  const sections = [intro];
  if (selectedCase) sections.push(intelligenceBrief(selectedCase));
  sections.push(queue, el('p', 'Powered by CHINNU. Protected by FireHothram.', 'meta'));
  return sections;
}
function eventTable(events, editable){
  if(!events.length)return empty('No matching events.');
  return table(['Received','Signal','Target','Severity','Review'],events.map(e=>[
    fmt(e.stamp),e.kind,e.detail?group(el('strong',e.target),el('div',e.detail,'meta')):e.target,tag(e.severity),e.reviewed?'Reviewed':editable && analyst()?
      btn('Review',async()=>{await api('/api/events/'+e.id+'/review',{});await refresh();},'linkbtn'):'Pending']));
}
function stream(){
  const f=el('div',undefined,'toolbar'), a=select('Severity','severity',['all','high','medium','low'].map(v=>[v,v])),b=select('Review','review',['all','pending','reviewed'].map(v=>[v,v]));
  a.lastChild.value=severity;b.lastChild.value=reviewFilter;a.onchange=()=>{severity=a.lastChild.value;render();};b.onchange=()=>{reviewFilter=b.lastChild.value;render();};
  f.append(a,b,download('Download full report','/api/report','firehothram-report.json'));
  return [panel('Latest 200 events',f,eventTable(state.events.filter(e=>(severity==='all'||e.severity===severity) && (reviewFilter==='all'||Boolean(e.reviewed)===(reviewFilter==='reviewed'))),true)),...clients()];
}
function clients(){
  if(!admin())return [];
  const out=el('div'),f=form([input('Client name','name'),select('Permission','scope',[['ingest','Sensor · submit changes'],['feed','Integration · read events']])],'Issue token',async data=>{
    const r=await api('/api/clients',data);await refresh();
    const box=el('div',undefined,'notice');box.append(el('strong','Copy this token now'),el('pre',r.token),btn('Dismiss',async()=>box.remove()));
    $('workspace').prepend(box);
  });
  for(const c of state.clients){
    const details=[c.scope,c.health || (c.enabled?'enabled':'revoked'),'last contact '+fmt(c.last_seen)];
    if(c.heartbeat_at){
      details.push('last heartbeat '+fmt(c.heartbeat_at), c.pending+' queued');
      if(!c.scan_ok)details.push('last scan failed');
      if(!c.delivery_ok)details.push('last delivery failed');
    }
    out.append(row(c.name,details.join(' · '),c.enabled?btn('Revoke',async()=>{if(!confirm('Revoke '+c.name+'?'))return;await api('/api/clients/'+c.id+'/revoke',{});await refresh();}):null));
  }
  return [panel('Sensors and integrations',f,out)];
}
function decoys(){
  const list=el('div');
  for(const t of state.traps){const url='/trap/'+t.id;const item=row(t.name,url,t.enabled?tag('Enabled'):tag('Disabled'));if(t.enabled && admin())item.firstChild.append(btn('Disable',async()=>{if(!confirm('Disable '+t.name+'?'))return;await api('/api/traps/'+t.id+'/disable',{});await refresh();},'linkbtn'));list.append(item);}
  const parts=[];if(admin())parts.push(form([input('Decoy name','name')],'Create decoy',async data=>{await api('/api/traps',data);await refresh();}));
  parts.push(list);if(!state.traps.length)parts.push(empty('No decoys registered.'));
  return [panel('URL decoys',...parts)];
}
function rules(){
  return state.rules.map(r=>{
    const p=panel(r.title,el('p',r.kind+' · '+r.severity+' · '+r.threshold+' event(s) in 5 minutes · '+(r.enabled?'enabled':'disabled'),'meta'));
    if(admin()){
      const n=input('Event threshold','threshold','number');n.lastChild.min=1;n.lastChild.max=20;n.lastChild.value=r.threshold;
      const enabled=el('label','Enabled '),cb=el('input');cb.type='checkbox';cb.checked=Boolean(r.enabled);enabled.append(cb);
      const f=form([n,enabled],'Save rule',async data=>{await api('/api/rules/'+r.id,{threshold:Number(data.threshold),enabled:cb.checked});await refresh();notice('Rule saved.');});f.className='rule';p.append(f);
    }return p;
  });
}
function incident(){
  const list=panel('Recent incidents',...(state.cases.length?state.cases.map(caseRow):[empty('No incidents recorded.')]));
  if(!caseData)return [list];
  const c=caseData.case;
  const detail=panel('#'+c.id+' / '+c.title,row(c.target,fmt(c.first_seen)+' — '+fmt(c.last_seen),tag(c.status)));
  if(analyst()){
    const s=select('Status','status',['open','investigating','closed'].map(x=>[x,x]));s.lastChild.value=c.status;
    detail.append(form([s,input('Decision note','note','text',500)],'Save decision',async data=>{await api('/api/cases/'+c.id,{...data,version:c.version});await refresh();}));
    detail.append(btn('Capture evidence',async()=>{const e=await api('/api/cases/'+c.id+'/evidence',{});await refresh();notice('Captured evidence #'+e.id+'.');},'linkbtn'));
  }
  if(admin() && ['decoy','new','file','missing'].includes(c.rule) && c.status!=='closed'){
    detail.append(form([input('Containment reason','note','text',500)],c.rule==='decoy'?'Disable linked decoy':'Revoke linked sensor',async data=>{
      if(!confirm('Apply this containment action to the linked resource?'))return;
      await api('/api/cases/'+c.id+'/contain',{...data,version:c.version});await refresh();
    }));
  }
  detail.append(el('h3','Decision history'),...caseData.journal.map(j=>row(j.action,j.actor+' · '+fmt(j.stamp)+(j.note?' · '+j.note:''))));
  return [detail,panel('Linked events',eventTable(caseData.events,true)),list];
}
function vault(){
  const items=state.evidence.map(e=>row('Evidence #'+e.id,'Incident #'+e.case_id+' · '+e.actor+' · '+fmt(e.stamp),
    download('Download','/api/evidence/'+e.id,'evidence-'+e.id+'.json')));
  return [panel('Sealed snapshots',...(items.length?items:[empty('Capture a snapshot from an incident to preserve its current evidence.')])),
    panel('Operational report',download('Download retained events and case summaries','/api/report','firehothram-report.json'))];
}
function recovery(){
  return [panel('Back up the live database',el('p','Use the offline recovery key’s public recipient. Choose a new directory for the encrypted bundle.'),el('pre','python manage.py backup backups/shift-01 --recipient YOUR_PUBLIC_AGE_RECIPIENT\npython manage.py verify-backup backups/shift-01')),
    panel('Stage a recovery',el('p','Restore into an unused file on the same filesystem as its temporary staging directory. Recovered sessions are cleared and machine clients are revoked.'),el('pre','python manage.py restore backups/shift-01 recovered.sqlite3 --identity /private/recovery.agekey')),
    panel('Cut over',el('p','Stop the service, retain the previous database and sidecars, then point FH_DB to the staged file. Verify sign-in, case counts and an evidence export before reconnecting sensors.'))];
}
const views={agni:command,chinnu:intelligence,spark:stream,ember:decoys,flare:rules,firebreak:incident,ash:vault,phoenix:recovery};
if($('workspace')){
  document.querySelectorAll('[data-page]').forEach(b=>b.onclick=()=>{location.hash=b.dataset.page;});
  $('logout').onclick=guarded(async()=>{await api('/api/logout',{});location.reload();});
  $('refresh').onclick=guarded(refresh);
  window.addEventListener('hashchange',()=>{notice('');refresh().catch(e=>notice(e.message));});
  refresh().catch(e=>notice(e.message));
  setInterval(()=>{if(!document.hidden && page()==='agni')refresh().catch(e=>notice(e.message));},15000);
}
