const field = id => document.getElementById(id);
chrome.storage.local.get("origin").then(v => field("site").value=v.origin||"");
chrome.tabs.query({active:true,currentWindow:true}).then(([tab])=>{
 if (/^https?:/.test(tab?.url)) field("name").value=new URL(tab.url).hostname;
});
async function openPilot(withDomain) {
 try {
  const url=new URL(field("site").value);
  if(url.protocol!=="https:"||url.username||url.password||url.pathname!=="/"||url.search||url.hash)throw Error();
  const origin=url.origin;
  if(withDomain){
   const domain=field("name").value.trim();
   if(!/^[a-z0-9.-]+$/i.test(domain)){
    field("status").textContent="Bitte gültigen Domainnamen eingeben.";
    return;
   }
   url.hash=new URLSearchParams({domain,subs:field("scope").value});
  }
  await chrome.storage.local.set({origin});
  await chrome.tabs.create({url:url.href});
  window.close();
 }catch{field("status").textContent="Bitte HTTPS-Adresse der Verwaltung ohne Pfad prüfen."}
}
field("manage").onclick=()=>openPilot(false);
field('edit').onclick=()=>openPilot(true);
field('login').onclick=()=>openPilot(false);
let syncActive;
function showSync(state){
 const active=!!state.syncUrl;
 if(syncActive!==active)field('panel').open=!active;
 syncActive=active;
 field('site').readOnly=active;
 if(active)field('site').value=new URL(state.syncUrl).origin;
 field('hint').hidden=active;
 field('save').disabled=field('remove').disabled=!active;
 field('start').hidden=field('pac').hidden=active;
 field('stop').hidden=!active;
 field('result').textContent=state.syncStatus||'';
}
chrome.storage.local.get(['syncUrl','syncStatus','syncRules']).then(showSync);
async function configure(link){
 try{
  if(link!==null){
   const u=new URL(link);
   const site=new URL(field('site').value);
   if(u.origin!==site.origin||u.protocol!=='https:'||u.username||u.password||u.search||u.hash||!/^\/pac\/[\w-]{32,128}\.pac$/.test(u.pathname))throw Error('Bitte passenden HTTPS-PAC-Link und Verwaltungsadresse eintragen.');
   const ok=await chrome.permissions.request({ origins:['https://'+u.hostname+'/*']});
   if(!ok)throw Error('Berechtigung fehlt.');
  }
  field('result').textContent='Bitte warten …';
  const reply=await chrome.runtime.sendMessage({type:'configure',link});
  if(reply.error)throw Error(reply.error);
  field('pac').value='';
  showSync(await chrome.storage.local.get(['syncUrl','syncStatus','syncRules']));
 }catch(e){field('result').textContent=e.message}
}
field('start').onclick=()=>configure(field('pac').value.trim());
field('stop').onclick=()=>configure(null);

async function showMatch(){
 const [tab]=await chrome.tabs.query({active:true,currentWindow:true});
 const {syncRules,syncUrl}=await chrome.storage.local.get(['syncRules','syncUrl']);
 const box=field('match');
 box.classList.remove('exception');
 if(!syncUrl||!syncRules){box.textContent='Regelstatus benötigt Synchronisierung';return}
 if(!/^https?:/.test(tab?.url)){box.textContent='Keine Webseite geöffnet';return}
 const host=new URL(tab.url).hostname;
 const rule=matchRule(syncRules,host);
 if(!rule){box.textContent='Keine aktive Ausnahme · Standardnetz';return}
 const mode={direct:'Ausnahme · Proxy Direkt',vpn:'Standardnetz',socks:'SOCKS5'}[rule.Mode];
 box.classList.toggle('exception',rule.Mode!=='vpn');
 box.textContent=mode+' · '+rule.Domain+(rule.Expires?' · bis '+new Date(rule.Expires*1000).toLocaleString('de-DE'):'');
}
showMatch();
chrome.storage.onChanged.addListener((changes,area)=>{
 if(area==='local'&&(changes.syncRules||changes.syncUrl||changes.syncStatus)){
  chrome.storage.local.get(['syncUrl','syncStatus']).then(showSync);
  showMatch();
 }
});

const form=document.querySelector('form');
let pending;
function cancel(){
 pending=null;
 field('question').hidden=true;
}
form.oninput=cancel;
field('cancel').onclick=cancel;
field('yes').onclick=()=>{if(pending)submitRule(pending)};
field('remove').onclick=()=>begin('DELETE');
form.onsubmit=e=>{e.preventDefault();begin('POST')};
function begin(method){
 const domain=field('name').value.trim().toLowerCase().replace(/\.$/,'');
 if(!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(domain)){
  field('status').textContent='Bitte eine vollständige Domain eingeben.';
  return;
 }
 submitRule({type:'rule',method,domain,mode:field('mode').value,subs:field('scope').value==='subs',ttl:Number(field('ttl').value)});
}
async function submitRule(request){
 cancel();
 field('login').hidden=true;
 field('status').textContent='Regel wird geprüft …';
 const controls=[...form.elements];
 controls.forEach(x=>x.disabled=true);
 try{
  const result=await chrome.runtime.sendMessage(request);
  if(result.login)field('login').hidden=false;
  if(result.confirm){
   const rule=result.confirm;
   const scope=rule.Subs?' inklusive aller Subdomains':'';
   const action=request.method==='DELETE'?'löschen':'überschreiben';
   pending={...request,expected:rule};
   field('prompt').textContent='Regel für '+rule.Domain+scope+' wirklich '+action+'?';
   field('yes').textContent=request.method==='DELETE'?'Löschen':'Ersetzen';
   field('question').hidden=false;
  }
  field('status').textContent=result.message||'';
 }catch{field('status').textContent='Status unbekannt. Bitte Regelliste prüfen.'}
 finally{controls.forEach(x=>x.disabled=false)}
}
