'use strict';
const pages = {
  index:['Overview','layout-dashboard','Monitoring'],
  events:['Event log','scroll-text'],
  attackers:['Sources','network'],
  honeytokens:['Honeytokens','file-key-2','Deception'],
  credentials:['Credentials','key-round'],
  blocks:['Blocks','ban','Response'],
  status:['Services','server','Management'],
  setup:['Setup wizard','sliders-horizontal'],
  settings:['Settings','settings']
};
const types={connection:'TCP connection',port_scan:'Port scan',login_failed:'Failed login',admin_page:'Admin page visit',fake_credential:'Fake credential used',honeytoken:'Honeytoken triggered',bait_download:'Bait file downloaded',other:'Other'};
const origins={opencanary:'OpenCanary',dotdecoy:'DotDecoy rule',honeytoken:'Honeytoken callback'};
const modules=[['http','web','Web server',80],['ftp','file','File server',21],['mysql','database','Database',3306],['telnet','remote','Remote access',23]];
const page=location.pathname.split('/').pop().split('.')[0]||'index';
const $=id=>document.getElementById(id);
const esc=x=>String(x??'—').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
const icon=(n,size=17)=>`<svg aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${icons[n]}</svg>`;
const code=x=>`<code>${esc(x)}</code>`;
const badge=(text,tone='')=>`<span class="badge ${tone}">${esc(text)}</span>`;
const tone=l=>({High:'red',Medium:'gold',Low:'green'}[l]||'');
const risk=a=>badge(a.level,tone(a.level));
const route=(p,label='View all')=>`<a class="link" href="/${p}.html">${label} ${icon('arrow-right',14)}</a>`;
const head=(label,right='')=>`<div class="head"><h2>${label}</h2>${right}</div>`;
const panel=(title,content,right='')=>`<section>${head(title,right)}${content}</section>`;
const pretty=x=>esc(types[x]||String(x).replaceAll('_',' '));
const nav=Object.entries(pages).map(([p,[label,i,g]])=>`${g?`<h3>${g}</h3>`:''}<a href="/${p}.html" ${p===page?'aria-current="page"':''}>${icon(i)}${label}</a>`).join('');
document.title=pages[page][0]+' · DotDecoy';
$('app').innerHTML=`<aside><a id="brand" href="/">DotDecoy</a>
<nav>${nav}</nav><a id="system" href="/status.html">Checking services…</a></aside>
<div id="shade"></div><main><header><button class="bare" id="menu" aria-label="Menu">${icon('menu',22)}</button><h1>${pages[page][0]}</h1>
<span id="updated" role="status">Connecting…</span><button id="reload" class="bare" title="Refresh" aria-label="Refresh">${icon('refresh-cw')}</button></header>
<div id="tools"></div><div id="view"></div></main>`;
let events=[],sources=[],blocks=[],baits=[],info,canary,conf,loading=false,busy=false,initialized=false,offset=0;
let hours=24,blockTab='Active',timer;
const drawer=$('drawer');
function message(text,error=false){
  clearTimeout(timer);
  $('message').textContent=text;
  $('message').className=error?'error':'';
  $('message').hidden=false;
  timer=setTimeout(()=>$('message').hidden=true,5500);
}
async function api(path,body){
  const options=body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)};
  const r=await fetch('/api/'+path,{...options,cache:'no-store',signal:AbortSignal.timeout(35000)});
  const result=await r.json();
  if(!r.ok){
    const d=result.detail;
    throw Object.assign(new Error(d?.message||(typeof d==='string'?d:'Check the form values.')),{field:d?.field});
  }
  return result;
}
const serviceState=()=>canary.verified?'Verified':canary.running?'Check ports':'Stopped';
function indicators(){
  $('system').innerHTML=`<i class="dot ${canary.verified?'live':canary.running?'warn':''}"></i><div>OpenCanary<small>${serviceState()}</small></div>${icon('chevron-right',15)}`;
  $('updated').textContent='Updated '+new Date().toLocaleTimeString('en-GB');
  $('updated').className='';
}
async function refresh(){
  if(loading||busy)return;
  loading=true;
  try{
    const paths=['monitor/events','attackers','blocks','info','canary'];
    if(page==='honeytokens')paths.push('baits');
    if(page==='setup'&&!initialized)conf=(await api('config')).config||{};
    const data=await Promise.all(paths.map(p=>api(p)));
    const changed=!initialized||JSON.stringify([events,sources,blocks,info,canary?.ports,canary?.running,baits])!==JSON.stringify([...data.slice(0,4),data[4].ports,data[4].running,data[5]||[]]);
    [events,sources,blocks,info,canary,baits=[]]=data;
    indicators();
    if(!initialized)tools();
    if(changed||page==='status'||page==='index'||(page==='events'&&filters.age))render();
    initialized=true;
  }catch(e){
    $('updated').className='err';$('updated').textContent='Updates paused';
    $('system').textContent='OpenCanary · Unknown';
    if(!initialized)$('view').innerHTML='<p class="empty">Unable to load data. Check the local server.</p>';
    console.error(e);
  }finally{loading=false}
}
function table(headers,rows,empty='No activity recorded.'){
  return `<div class="scroll"><table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead>
  <tbody>${rows.map(([attr,...cells])=>`<tr ${attr}>${cells.map(c=>`<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>${rows.length?'':`<div class="empty">${empty}</div>`}</div>`;
}
const openRow=(kind,key)=>`data-show="${kind}" data-key="${esc(key)}" tabindex="0"`;
const stat=(title,n,note='',color='')=>`<div class="stat"><span>${title}</span><strong class="${color}">${n}</strong><small>${note}</small></div>`;
const service=e=>esc(e.service?.toUpperCase()||'—')+(e.dst_port?`<small> :${esc(e.dst_port)}</small>`:'');
const arrow=icon('chevron-right',15);
function eventTable(list,small=false){
  const columns=small?['Time','Source IP','Event','Service','']:['Date & time','Source IP','Service','Event','Event source',''];
  return table(columns,list.map(e=>[openRow('event',e.id),code(small?e.time.slice(11):e.time),code(e.src_ip),...(small?[pretty(e.event_type),service(e)]:[service(e),pretty(e.event_type),esc(origins[e.origin]||e.origin)]),arrow]),events.length?'No matching events.':'No events recorded.');
}
function sourceTable(list,small=false){
  return table(['Source IP','Score','Risk',...(small?[]:['Events','Decision']),''],list.map(a=>[openRow('source',a.src_ip),code(a.src_ip),`<b>${Number(a.score)}</b>`,risk(a),...(small?[]:[a.events,a.blocked?'Flagged':'—']),arrow]),'No sources recorded.');
}
function serviceList(){
  return `<div class="services">${canary.services.map(s=>{
    const on=canary.ports.some(p=>p.module===s.module&&p.port===s.port&&p.listening);
    return `<div><i class="dot ${on?'live':''}"></i><b>${esc(s.module.toUpperCase())}</b>${code(s.port)}<small>${on?'Listening':canary.running?'Unavailable':'Stopped'}</small></div>`;
  }).join('')||'<small>No services configured</small>'}</div>`;
}
function timeline(){
  const now=Date.now(),step=hours*3600000/24,start=now-24*step,counts=Array(24).fill(0);
  for(const e of events){
    const t=Date.parse(e.time.replace(' ','T'));
    if(t>=start&&t<=now)counts[Math.min(23,Math.floor((t-start)/step))]++;
  }
  const max=Math.max(2,...counts),fmt=t=>new Date(t).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'});
  const bars=counts.map((v,i)=>`<div title="${fmt(start+i*step)} – ${fmt(start+(i+1)*step)} · ${v} events"><i style="height:${v*100/max}%"></i></div>`).join('');
  return `<div class="chart"><span>${max}</span><span>0</span><div class="bars">${bars}</div>${counts.some(Boolean)?'':'<small>No events in this period</small>'}</div><div class="axis">${[0,6,12,18,24].map(i=>`<span>${i===24?'Now':fmt(start+i*step)}</span>`).join('')}</div>`;
}
function overview(){
  const dist=['High','Medium','Low'].map(l=>[l,sources.filter(a=>a.level===l).length]);
  const total=sources.length||1;
  const distribution=`<div class="distribution"><div class="strip">${dist.map(([l,n])=>`<i class="${tone(l)}" style="width:${100*n/total}%"></i>`).join('')}</div>
    ${dist.map(([l,n])=>`<div class="legend"><i class="dot ${tone(l)}"></i>${l}<small>${Math.round(n*100/total)}%</small><b>${n}</b></div>`).join('')}</div>`;
  const tabs=`<div class="tabs">${[1,6,24].map(h=>`<button data-hours="${h}" aria-pressed="${hours===h}">${h}h</button>`).join('')}</div>`;
  return `<div class="stats">${stat('High-risk sources',dist[0][1],'Score ≥ '+info.threshold,dist[0][1]?'err':'')}${stat('Events',events.length,'All services')}${stat('Sources',sources.length,'Unique IP addresses')}${stat('Honeytoken triggers',events.filter(e=>e.event_type==='honeytoken').length,'Recorded callbacks')}</div>
  <div class="grid">${panel('Activity',timeline(),tabs)}${panel('Risk distribution',distribution)}</div>
  <div class="grid">${panel('Recent events',eventTable(events.slice(0,5),true),route('events'))}${panel('Top sources',sourceTable(sources.slice(0,5),true),route('attackers'))}</div>
  ${panel('Service health',serviceList(),route('status','Manage'))}`;
}
const filters={type:'',origin:'',risk:'',age:''};
const search=placeholder=>`<label class="search">${icon('search')}<input id="search" type="search" aria-label="Search" placeholder="${placeholder}"></label>`;
function picker(key,title,values){
  return `<div class="picker"><button data-picker="${key}" aria-expanded="false"><span>${title}</span>${icon('chevron-down',15)}</button><div hidden>
  ${[['',title],...Object.entries(values)].map(([k,v])=>`<button data-filter="${key}" data-value="${esc(k)}" aria-pressed="${k===''}">${esc(v)}</button>`).join('')}</div></div>`;
}
function tools(){
  if(page==='events')$('tools').innerHTML=search('IP, service or details')+picker('type','All event types',types)+picker('origin','All event sources',origins)+picker('age','Any time',{1:'Last hour',24:'Last 24 hours',168:'Last 7 days'});
  if(page==='attackers')$('tools').innerHTML=search('Search by IP')+picker('risk','All risk levels',{High:'High',Medium:'Medium',Low:'Low'});
  if($('search'))$('search').oninput=()=>{offset=0;render()};
}
function paginate(list,fn){
  if(offset>=list.length)offset=0;
  return `<section>${fn(list.slice(offset,offset+25))}<div class="pager">${list.length?offset+1:0}–${Math.min(offset+25,list.length)} of ${list.length}
  <button data-step="-25" ${offset?'':'disabled'}>Previous</button><button data-step="25" ${offset+25>=list.length?'disabled':''}>Next</button></div></section>`;
}
function investigation(){
  const q=$('search').value.toLowerCase().trim();
  if(page==='attackers')return paginate(sources.filter(a=>a.src_ip.includes(q)&&(!filters.risk||a.level===filters.risk)),sourceTable);
  return paginate(events.filter(e=>(!filters.type||e.event_type===filters.type)&&(!filters.origin||e.origin===filters.origin)
    &&(!filters.age||Date.parse(e.time.replace(' ','T'))>=Date.now()-filters.age*3600000)
    &&[e.src_ip,e.service,e.details,e.dst_port,types[e.event_type]].join(' ').toLowerCase().includes(q)),eventTable);
}
function deception(){
  const tokens=page==='honeytokens';
  const logs=events.filter(e=>tokens?['honeytoken','bait_download'].includes(e.event_type):e.event_type==='fake_credential');
  const main=tokens?table(['Bait file','Status','Downloads','Callbacks','Last callback',''],baits.map(b=>{
    const hits=logs.filter(e=>e.ref==='GET /t/'+b.token);
    return [openRow('bait',b.token),code(b.file),b.exists&&b.decoy_url&&canary.ports.some(p=>p.module==='http'&&p.listening)?badge('Available','green'):badge('Offline'),logs.filter(e=>e.event_type==='bait_download'&&e.details.includes(b.file)).length,hits.length,code(hits[0]?.time),arrow];
  })):table(['Username','File','Uses','Last source','Last used'],info.fake_users.map(u=>{
    const hits=logs.filter(e=>e.details.endsWith(': '+u));
    return ['',code(u),esc(({backup_admin:'passwords.html',db_service:'backup.docx, passwords.html'})[u]),hits.length,code(hits[0]?.src_ip),code(hits[0]?.time)];
  }));
  return panel(tokens?'Bait files':'Planted credentials',main)+head('Activity')+paginate(logs,eventTable);
}
function decisions(){
  
  const list=blocks.filter(b=>!!b.active===(blockTab==='Active'));
  const tabs=`<div class="tabs">${['Active','Removed'].map(t=>`<button aria-pressed="${blockTab===t}" data-tab="${t}">${t}</button>`).join('')}</div>`;
  return `<p class="note">Simulation only. Traffic still passes.</p>`+panel('Block decisions',table(['Source IP','Score','Reason','Recorded','Status',''],list.map(b=>[openRow('block',b.id),code(b.src_ip),b.score,`<div class="reason">${esc(b.reason)}</div>`,code(b.time),b.active?badge('Simulated','gold'):badge('Removed'),arrow]),'No '+blockTab.toLowerCase()+' blocks.'),tabs);
}
const kv=items=>`<dl>${items.map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`;
const pre=s=>`<pre>${esc(s)}</pre>`;
function services(){
  const buttons=['start','stop','restart'].map(a=>`<button data-action="${a}" ${(a==='start'?canary.running:!canary.running)||busy?'disabled':''}>${a[0].toUpperCase()+a.slice(1)}</button>`).join('');
  return panel('OpenCanary '+badge(serviceState(),canary.verified?'green':'gold'),serviceList(),`<div class="actions">${buttons}</div>`)+
  `<div class="grid even">${panel('Node',kv([['Name',esc(canary.node_id)],['Listen address',code(canary.listen_addr)],['Started',code(canary.running?canary.started_at:null)],['Checked',code(canary.checked_at)]]),route('setup','Configure'))}
  ${panel('Collection',kv([['Lines read',canary.lines_read],['Skipped lines',canary.bad_lines],['Last event',code(canary.last_event)]]),'<button data-show="logs">View logs</button>')}</div>`;
}
function settings(){
  const names={...types,failed_logins:info.failed_login_limit+' or more failed logins'};
  return `<div class="grid even">${panel('Scoring rules',kv([...Object.entries(info.rules).map(([k,v])=>[esc(names[k]),'+'+Number(v)]),['Block threshold',info.threshold]]))}
  <div>${panel('Scan detection',kv([['Distinct ports',info.scan_min_ports],['Time window',info.scan_window+' seconds']]))}
  ${panel('Dashboard data','<div class="pad"><p>Clear recorded events and block history. Original logs are kept.</p><button class="err" data-action="reset">Clear data</button></div>')}</div></div>`;
}
function setup(){
  return `<form id="wizard"><section>${head('Decoy settings')}<div class="pad fields">
  <label>Node name<input name="node_id" maxlength="60" required value="${esc(conf['device.node_id']||'dotdecoy-lab')}"></label>
  <label>Listen address<input name="listen_addr" required value="${esc(conf['device.listen_addr']||'127.0.0.1')}"></label></div>
  ${head('Services','<small>Port</small>')}${modules.map(([m,key,label,port])=>{
    const on=conf[m+'.enabled']??(m==='http');
    return `<div class="module"><label><input type="checkbox" name="${key}On" ${on?'checked':''}>${label} <small>${m.toUpperCase()}</small></label><input aria-label="${label} port" type="number" min="1" max="65535" required name="${key}" value="${Number(conf[m+'.port']||port)}" ${on?'':'disabled'}></div>`;
  }).join('')}<div class="pad"><p id="feedback" role="status"></p><button class="primary">Review settings</button></div></section>
  <section id="review" hidden></section></form>`;
}
let draft=null,revision=0;
function wireSetup(){
  const form=$('wizard'),f=form.elements;
  form.oninput=()=>{
    revision++;draft=null;$('review').hidden=true;$('feedback').textContent='';
    modules.forEach(([,k])=>f[k].disabled=!f[k+'On'].checked);
  };
  form.onsubmit=async ev=>{
    ev.preventDefault();
    const id=++revision;
    const body={node_id:f.node_id.value.trim(),listen_addr:f.listen_addr.value.trim()};
    modules.forEach(([,k])=>body[k]=f[k+'On'].checked?Number(f[k].value):null);
    $('feedback').textContent='Checking settings…';
    try{
      const r=await api('config/preview',body);
      if(id!==revision)return;
      draft=body;
      $('feedback').textContent='';
      $('review').innerHTML=head('Review changes')+kv([['Node',esc(body.node_id)],['Address',code(body.listen_addr)],...modules.filter(([,k])=>body[k]).map(([m,k])=>[m.toUpperCase(),body[k]])])+`<div class="pad"><details><summary>Configuration</summary>${pre(JSON.stringify(r.config,null,2))}</details><button class="primary" type="button" data-action="apply">Apply and restart</button></div>`;
      $('review').hidden=false;$('review').scrollIntoView({block:'nearest'});
    }catch(e){if(id===revision){$('feedback').textContent=e.message;f[e.field]?.focus()}}
  };
}
const views={index:overview,events:investigation,attackers:investigation,honeytokens:deception,credentials:deception,blocks:decisions,status:services,settings,setup};
function render(){
  if(page==='setup'&&$('wizard'))return;
  const html=views[page]();
  if($('view').innerHTML!==html){
    const active=document.activeElement;
    const keep=active?.closest('#view')&&active.dataset;
    $('view').innerHTML=html;
    if(keep&&Object.keys(keep).length)Array.from($('view').querySelectorAll('button,tr[tabindex]')).find(n=>JSON.stringify(n.dataset)===JSON.stringify(keep))?.focus({preventScroll:true});
  }
  if(page==='setup')wireSetup();
}
function show(title,content){
  drawer.innerHTML=head(esc(title),`<button class="bare" aria-label="Close" id="close">${icon('x',20)}</button>`)+content;
  if(!drawer.open)drawer.showModal();
  drawer.scrollTop=0;$('close').focus();
}
function related(ip,id){
  const list=events.filter(e=>e.src_ip===ip&&e.id!==id);
  return head('Related events',`<small>${list.length}</small>`)+`<div class="related">${list.slice(0,12).map(e=>`<button ${openRow('event',e.id)}>${code(e.time)}${pretty(e.event_type)}${arrow}</button>`).join('')||'<p>No related events.</p>'}</div>`;
}
async function details(kind,key){
  const a=sources.find(x=>x.src_ip===key);
  if(kind==='source'&&a){
    show(key,kv([['Risk score',a.score+' / 100 '+risk(a)],['Events',a.events],['Decision',a.blocked?route('blocks','View block'):'—']])+head('Score breakdown')+`<div class="pad">${a.reasons.map(esc).join('<br>')||'No matching rules.'}</div>`+related(key));
  }else if(kind==='event'){
    const e=events.find(x=>String(x.id)===key);
    if(!e)return;
    const src=sources.find(x=>x.src_ip===e.src_ip);
    show('Event #'+e.id,kv([['Event',pretty(e.event_type)],['Timestamp',code(e.time)],['Source IP',`<button class="link bare" ${openRow('source',e.src_ip)}>${code(e.src_ip)}</button>`],['Service',esc(e.service?.toUpperCase())],['Destination port',code(e.dst_port)],['Source risk',src?src.score+' / 100 '+risk(src):'—'],['Event source',esc(origins[e.origin])],['Reference',code(e.ref)]])+head('Details')+`<p class="pad">${esc(e.details)}</p><details id="raw"><summary>Log record</summary></details>`+related(e.src_ip,e.id));
    const raw=$('raw');
    raw.ontoggle=async()=>{
      if(!raw.open||raw.dataset.loaded)return;
      raw.dataset.loaded='1';
      try{const r=await api('monitor/events/'+e.id+'/record');raw.querySelector('summary').textContent=r.kind;raw.insertAdjacentHTML('beforeend',pre(JSON.stringify(r.data,null,2)))}
      catch{raw.insertAdjacentHTML('beforeend',pre('Record unavailable.'))}
    };
  }else if(kind==='block'){
    const b=blocks.find(x=>String(x.id)===key);
    if(b)show('Block decision',kv([['Source IP',code(b.src_ip)],['Recorded',code(b.time)],['Score',b.score],['Reason',esc(b.reason)],['Status',b.active?'Simulated':'Removed']])+head('Command preview')+pre(b.command)+(b.active?`<div class="pad"><button data-action="remove" data-ip="${esc(b.src_ip)}">Remove block</button></div>`:''));
  }else if(kind==='bait'){
    const b=baits.find(x=>x.token===key);
    if(b)show(b.file,kv([['Description',esc(b.what)],['File URL',code(b.decoy_url)],['Callback URL',code(b.token_url)]]));
  }else if(kind==='logs'){
    show('Service logs',head('Process output')+pre(canary.output.join('\n'))+head('Recent log entries')+'<div id="entries"></div>');
    const entries=$('entries');
    try{entries.innerHTML=pre((await api('canary/log')).lines.join('\n')||'No entries.')}catch{entries.textContent='Logs unavailable.'}
  }
}
async function perform(el){
  if(busy)return;
  const a=el.dataset.action;
  if(a==='apply'&&!draft)return;
  const prompts={reset:'Clear all events and block history?',remove:'Remove this simulated block? This source will not be flagged again automatically.',stop:'Stop OpenCanary?',restart:'Restart OpenCanary?',apply:'Apply settings and restart OpenCanary?'};
  if(prompts[a]&&!confirm(prompts[a]))return;
  const path={apply:'config',reset:'reset',remove:'blocks/'+encodeURIComponent(el.dataset.ip)+'/remove'}[a]||'canary/'+a;
  busy=true;el.disabled=true;
  if(page==='setup')$('wizard').inert=true;
  try{
    const result=await api(path,a==='apply'?draft:{});
    if(result.applied===false)throw Error(result.message);
    if(drawer.open)drawer.close();
    message(({apply:'Settings applied',reset:'Dashboard cleared',remove:'Block removed'})[a]||result.message);
    if(a==='apply'){$('review').hidden=true;draft=null}
  }catch(e){message(e.message,true);if(page==='setup')$('feedback').textContent=e.message}
  finally{busy=false;el.disabled=false;if($('wizard'))$('wizard').inert=false;refresh()}
}
function closePickers(){
  document.querySelectorAll('[data-picker]').forEach(b=>{b.nextElementSibling.hidden=true;b.setAttribute('aria-expanded','false')});
}
document.addEventListener('keydown',e=>{
  if(e.key==='Escape'){closePickers();document.body.classList.remove('menu')}
  if(e.target.matches('tr[data-show]')&&['Enter',' '].includes(e.key)){e.preventDefault();e.target.click()}
});
document.addEventListener('click',e=>{
  const b=e.target.closest('button,[data-show],#shade');
  const opening=b?.dataset.picker&&b.nextElementSibling.hidden;
  closePickers();
  if(!b)return;
  const d=b.dataset;
  if(b.id==='menu'||b.id==='shade')document.body.classList.toggle('menu');
  else if(b.id==='reload')refresh();
  else if(b.id==='close')drawer.close();
  else if(d.picker&&opening){b.nextElementSibling.hidden=false;b.setAttribute('aria-expanded','true')}
  else if(d.filter){
    filters[d.filter]=d.value;
    b.parentElement.previousElementSibling.querySelector('span').textContent=b.textContent;
    b.parentElement.querySelectorAll('button').forEach(x=>x.setAttribute('aria-pressed',x===b));
    b.parentElement.previousElementSibling.focus();offset=0;render();
  }
  else if(d.hours){hours=Number(d.hours);render()}
  else if(d.step){offset=Math.max(0,offset+Number(d.step));render()}
  else if(d.tab){blockTab=d.tab;render()}
  else if(d.show)details(d.show,d.key);
  else if(d.action)perform(b);
});
drawer.onclick=e=>{if(e.target===drawer&&e.clientX<drawer.getBoundingClientRect().left)drawer.close()};
refresh();
setInterval(()=>{if(!document.hidden)refresh()},5000);


