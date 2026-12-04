/* Live scan visualization: progress, website map, activity feed, metrics. Real backend data only. */
const MAP={k:1,x:0,y:0,sel:null,e1:false,e2:false,prev:{}};
const STAGE_ICO=['<circle cx="12" cy="12" r="8"/><path d="m8.5 12 2.4 2.4 4.6-4.8"/>','<circle cx="12" cy="12" r="8"/><path d="M12 8v8M8 12h8"/>','<path d="M12 3l7 3v5c0 5-7 9-7 9s-7-4-7-9V6z"/>','<circle cx="11" cy="11" r="6"/><path d="m16 16 4 4"/>','<path d="M7 4h8l4 4v12H7z"/><path d="M15 4v4h4"/>'];
const KIND_ICO={stage:'<path d="M8 5l11 7-11 7z"/>',crawl:'<circle cx="11" cy="11" r="6"/><path d="m16 16 4 4"/>',target:'<circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c3 3 3 13 0 16M12 4c-3 3-3 13 0 16"/>',scope:'<path d="M12 3l7 3v5c0 5-7 9-7 9s-7-4-7-9V6z"/>',checks:'<path d="M12 3l7 3v5c0 5-7 9-7 9s-7-4-7-9V6z"/>',finding:'<path d="M12 4v10M12 18v.5"/>',error:'<circle cx="12" cy="12" r="8"/><path d="M12 8v5M12 16v.5"/>',end:'<path d="m5 12 4.5 4.5L19 7"/>'};
const ico=(p,c='')=>`<svg class="ic ${c}" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
const clock=ts=>{try{return new Date(ts).toLocaleTimeString([], {hour12:false})}catch(e){return ''}};
const dur=a=>{if(!a.started_at)return '—';let s=Math.max(0,Math.floor(((a.finished_at?new Date(a.finished_at):new Date())-new Date(a.started_at))/1000)),p=n=>String(n).padStart(2,'0');return p(Math.floor(s/3600))+':'+p(Math.floor(s%3600/60))+':'+p(s%60)};
const isRun=a=>!!a&&a.status==='running';
function bump(k,v){let c=MAP.prev[k]!==undefined&&MAP.prev[k]!==v;MAP.prev[k]=v;return c?' bump':''}

function stageBar(a){let si=a.stage_index,fin=a.status==='completed'||a.status==='partial',live=isRun(a);
  return `<div class="stages">${stages.map((s,i)=>{let done=fin||i<si,cur=!done&&isActive(a)&&i===si,bad=!done&&i===si&&(a.status==='failed'||a.status==='cancelled');
    return `<div class="stg ${done?'done':cur?'cur':''} ${cur&&live?'spin':''} ${bad?'bad':''}">${ico(STAGE_ICO[i],cur&&live?'rot':'')}<span>${s}</span>${done?'<b class="ck">✓</b>':''}</div>`}).join('')}</div>`}

function progressCard(a){let live=isRun(a),cur=a.tools.find(t=>t.status==='running');
  return `<div class="card sv${live?' live':''}"><div class="row between svhead"><div class="row"><h2 class="svtitle">${TITLES[a.status]||esc(a.status)}</h2>${live?'<span class="pill"><i class="pdot"></i>Live scan running…</span>':a.status==='paused'?'<span class="pill off">Paused</span>':''}</div><strong class="pct">${a.progress}%</strong></div>${a.error?`<p>${esc(a.error)}</p>`:''}
  <div class="pbar"><div class="pfill" style="width:${a.progress}%"><i class="head"></i></div></div>${stageBar(a)}
  <div class="svgrid"><div class="svpanel"><div class="svph"><h3>Website Map <small>(${live?'Live ':''}${isActive(a)?'Crawling':'Discovered'})</small></h3><div class="zoom"><button onclick="mapZoom(1.25)" aria-label="Zoom in">+</button><button onclick="mapZoom(.8)" aria-label="Zoom out">−</button><button onclick="mapZoom(0)" aria-label="Reset">⟲</button></div></div>${liveGraph(a)}${mapDetail(a)}
  ${!isActive(a)&&a.counts.findings?'<button class="vf" onclick="go(\'Findings\')">View Findings →</button>':''}</div>
  <div class="svpanel"><div class="svph"><h3>${ico('<rect x="3" y="4" width="18" height="16" rx="3"/><path d="m7 10 3 2-3 2M12 15h5"/>')} Activity <small>(${live?'Live':isActive(a)?'Paused':'History'})</small></h3></div>${activity(a)}${toolChips(a)}</div></div>
  <div class="metrics">${metric('URLs Discovered',a.counts.pages,'<path d="M10 14a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1"/>','m1')}${metric('Endpoints',a.counts.endpoints||0,'<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M8 8l3 3m5-3-3 3m-5 7 3-3m5 3-3-3"/>','m2')}${metric('Vulnerabilities Found',a.counts.findings,'<path d="M9 8a3 3 0 0 1 6 0v8a3 3 0 0 1-6 0zM4 12h3M17 12h3M5 7l3 2M19 7l-3 2M5 17l3-2M19 17l-3-2"/>','m3'+(a.counts.findings?' hot':''))}${metric('Scan Duration','<span id="durv">'+dur(a)+'</span>','<circle cx="12" cy="13" r="8"/><path d="M12 9v4l3 2M10 3h4"/>','m4',1)}${metric('Currently Running Tool',cur?esc(cur.name):(isActive(a)?'—':'None'),'<rect x="7" y="7" width="10" height="10" rx="2"/><path d="M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4"/>','m5',1,cur?'<i class="gdot"></i>':'')}</div></div>`}
function metric(l,v,i,c,raw,extra=''){let b=raw?'':bump(l,v);return `<div class="mt ${c}"><span class="mi">${ico(i)}</span><div><div class="ml">${l}</div><div class="mv${b}">${v}${extra}</div></div></div>`}

function activity(a){let ev=L.events,live=isRun(a);
  if(L.evFor!==a.id)return '<div class="alog" id="log"><div class="empty">Loading activity…</div></div>';
  if(!ev.length)return `<div class="alog" id="log"><div class="empty">${isActive(a)?'Waiting for the first event…':'No activity recorded for this assessment.'}</div></div>`;
  return `<div class="alog" id="log">${ev.map((e,i)=>{let last=i===ev.length-1&&isActive(a),k=KIND_ICO[e.kind]||KIND_ICO.stage;
    return `<div class="ev2 ${last?'now':''}"><span class="t">${clock(e.ts)}</span>${ico(k,'ek')}<span class="m">${esc(e.message)}</span>${last?`<i class="${live?'sp':'ring'}"></i>`:e.kind==='error'?'<i class="x">!</i>':'<i class="ok">✓</i>'}</div>`}).join('')}</div>`}
function toolChips(a){let t=(a.tools||[]).filter(x=>x.enabled!==false);if(!t.length)return '';
  return `<div class="tchips">${t.map(x=>`<span class="tc ${esc(x.status)}" title="${esc(x.detail||'')}"><i></i>${esc(x.name)} · ${esc(x.label)}</span>`).join('')}</div>`}

function liveGraph(a){let ns=(a.map&&a.map.nodes)||[],live=isRun(a);
  if(!ns.length)return `<div class="gmap"><div class="empty">${isActive(a)?'No pages discovered yet':'No pages discovered'}</div></div>`;
  let root=ns[0],l1=ns.filter(n=>n.depth===1),l2=ns.filter(n=>n.depth>=2),W=720,cap=6,pos={},per=8,GAP=92;
  let s1=MAP.e1?l1:l1.slice(0,cap),s2=MAP.e2?l2:l2.slice(0,cap),m1=l1.length>s1.length?l1.length-s1.length:0,m2=l2.length>s2.length?l2.length-s2.length:0;
  // lay a level out in rows of at most `per` slots (nodes + optional "+N more" slot) so labels never overlap
  let lay=(arr,extra,y0,key)=>{let tot=arr.length+(extra?1:0),rows=Math.max(1,Math.ceil(tot/per));
    for(let i=0;i<tot;i++){let r=Math.floor(i/per),inRow=Math.min(per,tot-r*per),c=i%per,p=[Math.round(W*(c+.5)/inRow),y0+r*GAP];if(i<arr.length)pos[arr[i].id]=p;else pos[key]=p}
    return y0+(rows-1)*GAP};
  pos[root.id]=[W/2,70];
  let y1=lay(s1,m1,190,'more1'),y2=lay(s2,m2,(s1.length||m1?y1+110:190),'more2'),H=((s2.length||m2)?y2:(s1.length||m1)?y1:70)+90;
  let latest=ns[ns.length-1],crawling=live&&a.stage_index===1,edges='',parts='',shown=[...s1,...s2];
  shown.forEach((n,i)=>{let p=pos[n.parent_id]||pos[root.id],c=pos[n.id],my=(p[1]+c[1])/2,d=`M${p[0]} ${p[1]+18} C${p[0]} ${my} ${c[0]} ${my} ${c[0]} ${c[1]-20}`,pend=n.status_code==null;
    edges+=`<path class="gl ${pend?'pend':''}" d="${d}"/>`;
    if(live&&!pend)parts+=`<circle class="pt" r="2.6"><animateMotion dur="${(2.2+(i%5)*.35).toFixed(2)}s" begin="${((i%4)*.4).toFixed(1)}s" repeatCount="indefinite" path="${d}"/></circle>`});
  let nodes=shown.map(n=>{let c=pos[n.id],pend=n.status_code==null,act=crawling&&n===latest,lb=String(n.label||'/'),lb2=lb.length>14?lb.slice(0,13)+'…':lb;
    return `<g class="nd ${pend?'pend':''} ${act?'act':''} ${MAP.sel===n.id?'sel':''}" transform="translate(${c[0]} ${c[1]})" onclick="mapPick(${n.id})" tabindex="0" role="button" aria-label="${esc(lb)}"><circle class="halo" r="22"/><circle class="nc" r="19"/><g transform="translate(-8 -8) scale(.67)">${ico('<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4"/>')}</g><text y="38" text-anchor="middle">${esc(lb2)}</text><title>${esc(n.url||lb)}</title></g>`}).join('');
  let mk=(k,n,key)=>{if(!n)return '';let c=pos[key];return `<g class="nd more" transform="translate(${c[0]} ${c[1]})" onclick="mapMore('${k}')" tabindex="0" role="button" aria-label="Show ${n} more"><circle class="nc" r="19"/><text y="5" text-anchor="middle" class="mt2">+${n}</text><text y="38" text-anchor="middle">more</text></g>`};
  let r=pos[root.id],rt=String(root.label||root.url||'target');
  return `<div class="gmap ${live?'live':''}" id="gmap"><svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMin meet"><g id="gz" transform="translate(${MAP.x} ${MAP.y}) scale(${MAP.k})">${edges}${parts}
  <g transform="translate(${r[0]} ${r[1]})" class="root"><circle class="rr r1" r="26"/><circle class="rr r2" r="26"/><circle class="rr r3" r="26"/><circle class="rc" r="26"/><g transform="translate(-10 -10) scale(.84)">${ico('<circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c3 3 3 13 0 16M12 4c-3 3-3 13 0 16"/>')}</g><text y="50" text-anchor="middle" class="rl">${esc(rt.length>26?rt.slice(0,25)+'…':rt)}</text></g>${nodes}${mk('e1',m1,'more1')}${mk('e2',m2,'more2')}</g></svg>
  <div class="legend"><span><i class="g"></i>Discovered (${ns.filter(n=>n.status_code!=null).length})</span>${crawling?'<span><i class="c"></i>Crawling (1)</span>':''}<span><i class="p"></i>Pending (${ns.filter(n=>n.status_code==null).length})</span>${(a.map.total||ns.length)>ns.length?`<span>+${a.map.total-ns.length} not loaded</span>`:''}</div></div>`}
function mapDetail(a){let n=((a.map&&a.map.nodes)||[]).find(x=>x.id===MAP.sel);if(!n)return '<div class="mdet muted">Select a node to see its endpoint details.</div>';
  return `<div class="mdet"><div class="row between"><strong>${esc(n.label)}</strong><button onclick="MAP.sel=null;render()" aria-label="Close">✕</button></div><div class="kv"><span>URL</span><code>${esc(n.url)}</code><span>Status</span><b>${n.status_code==null?'Pending':esc(n.status_code)}</b><span>Type</span><b>${esc(n.content_type||'—')}</b><span>Source</span><b>${esc(n.source)}</b><span>Depth</span><b>${esc(n.depth)}</b></div></div>`}
function mapPick(id){MAP.sel=MAP.sel===id?null:id;render()}
function mapMore(k){MAP[k]=true;render()}
function mapZoom(f){if(!f){MAP.k=1;MAP.x=0;MAP.y=0}else MAP.k=Math.max(.5,Math.min(3,MAP.k*f));applyZ()}
function applyZ(){let g=document.getElementById('gz');if(g)g.setAttribute('transform',`translate(${MAP.x} ${MAP.y}) scale(${MAP.k})`)}
let DRAG=null,MOVED=false,MAPEV=false;
function initMap(){let m=document.getElementById('gmap');if(!m)return;let svg=m.querySelector('svg');
  m.addEventListener('wheel',e=>{e.preventDefault();MAP.k=Math.max(.5,Math.min(3,MAP.k*(e.deltaY<0?1.1:.9)));applyZ()},{passive:false});
  svg.addEventListener('pointerdown',e=>{DRAG={x:e.clientX,y:e.clientY,ox:MAP.x,oy:MAP.y,svg};MOVED=false});
  svg.addEventListener('click',e=>{if(MOVED){e.stopPropagation();e.preventDefault();MOVED=false}},true);
  svg.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){let g=e.target.closest&&e.target.closest('.nd');if(g){e.preventDefault();g.dispatchEvent(new MouseEvent('click'))}}});
  if(!MAPEV){MAPEV=true;
    window.addEventListener('pointermove',e=>{if(!DRAG)return;let r=DRAG.svg.getBoundingClientRect(),vb=DRAG.svg.viewBox.baseVal.width||720,sc=vb/r.width;if(Math.abs(e.clientX-DRAG.x)+Math.abs(e.clientY-DRAG.y)>4)MOVED=true;if(MOVED){MAP.x=DRAG.ox+(e.clientX-DRAG.x)*sc;MAP.y=DRAG.oy+(e.clientY-DRAG.y)*sc;applyZ()}});
    window.addEventListener('pointerup',()=>{DRAG=null})}}
let LOGS={t:0,b:true};
function preRender(){let l=document.getElementById('log');if(l&&l.classList.contains('alog'))LOGS={t:l.scrollTop,b:l.scrollHeight-l.scrollTop-l.clientHeight<40}}
function postRender(){let l=document.getElementById('log');if(l&&l.classList.contains('alog')){if(LOGS.b&&L.a&&isActive(L.a)){l.scrollTop=Math.max(0,l.scrollHeight-l.clientHeight-80);l.scrollTo({top:l.scrollHeight,behavior:'smooth'})}else l.scrollTop=LOGS.t}initMap()}
setInterval(()=>{let a=L&&L.a,e=document.getElementById('durv');if(e&&a&&isRun(a))e.textContent=dur(a)},1000);
