importScripts("match.js");
const local=chrome.storage.local;
local.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'});
const alarm='pilot-refresh';
let queue=Promise.resolve();
function enqueue(fn){
 const result=queue.then(fn);
 queue=result.catch(()=>{});
 return result;
}
async function status(syncStatus){await local.set({syncStatus})}
async function refresh(link){
 const u=new URL(link);
 if(u.protocol!=='https:'||u.username||u.password||u.search||u.hash||!/^\/pac\/[\w-]{32,128}\.pac$/.test(u.pathname))throw Error('Ungültiger PAC-Link.');
 u.search='?sync=1';
 const res=await fetch(u.href,{cache:'no-store',credentials:'omit',redirect:'error',signal:AbortSignal.timeout(8000)});
 if(!res.ok||!res.headers.get('content-type')?.startsWith('application/json'))throw Error('PAC-Link prüfen.');
 const {pac:data,rules,home}=await res.json();
 if(!home||!Array.isArray(rules)||!data.startsWith('function FindProxyForURL(url,h){')||!data.includes('try{if(dnsResolve('))throw Error('Heimnetzprüfung fehlt. HOME_HOST und HOME_IP im Stack setzen.');
 const setting=chrome.proxy.settings;
 const current=await setting.get({incognito:false});
 if(!['controllable_by_this_extension','controlled_by_this_extension'].includes(current.levelOfControl))throw Error('Proxy wird anderweitig verwaltet.');
 if(current.levelOfControl!=='controlled_by_this_extension'||current.value.pacScript?.data!==data){
  await setting.set({scope:'regular',value:{mode:'pac_script',pacScript:{data}}});
 }
 await local.set({syncRules:rules});
 await status('PAC geprüft · '+new Date().toLocaleTimeString('de-DE'));
}
async function watch(origin){
 const scripts=await chrome.scripting.getRegisteredContentScripts({ids:['pilot']});
 const config={id:'pilot',matches:['https://'+new URL(origin).hostname+'/*'],js:['signal.js']};
 if(!scripts.length)await chrome.scripting.registerContentScripts([config]);
 else if(scripts[0].matches[0]!==config.matches[0])await chrome.scripting.updateContentScripts([config]);
}
async function disable(){
 if(chrome.proxy)await chrome.proxy.settings.clear({scope:'regular'});
 await chrome.alarms.clear(alarm);
 await local.remove(['syncUrl','syncStatus','syncRules']);
 if(chrome.scripting)await chrome.scripting.unregisterContentScripts({ids:['pilot']}).catch(()=>{});
}
async function configure(link){
 if(link===null)return disable();
 const origin=new URL(link).origin;
 try{
  await watch(origin);
  await refresh(link);
  await local.set({syncUrl:link,origin});
  await chrome.alarms.create(alarm,{periodInMinutes:1});
 }catch(e){
  await disable();
  throw e;
 }
}
async function poll(from){
 const {syncUrl}=await local.get('syncUrl');
 if(!syncUrl)return;
 const origin=new URL(syncUrl).origin;
 if(from&&origin!==from)return;
 try{
  if(!await chrome.alarms.get(alarm))await chrome.alarms.create(alarm,{periodInMinutes:1});
  await watch(origin);
  await refresh(syncUrl);
 }catch{await status('Aktualisierung fehlgeschlagen · Einstellungen und Heimnetz prüfen.')}
}
chrome.runtime.onMessage.addListener((msg,sender,reply)=>{
 if(msg.type==='configure'&&sender.url===chrome.runtime.getURL('popup.html')){
  enqueue(()=>configure(msg.link)).then(()=>reply({}),e=>reply({error:e.message}));
  return true;
 }
 if(msg.type==='refresh'&&sender.tab&&sender.origin)enqueue(()=>poll(sender.origin));
});
chrome.alarms.onAlarm.addListener(a=>{if(a.name===alarm)enqueue(()=>poll())});
chrome.runtime.onStartup.addListener(()=>enqueue(()=>poll()));
chrome.runtime.onInstalled.addListener(()=>enqueue(()=>poll()));

// A PAC token is read-only. Writes use the user's existing HTTPS session.
async function updateRule(msg){
 const {syncUrl}=await local.get('syncUrl');
 if(!syncUrl)return {message:'Bitte zuerst die PAC-Synchronisierung aktivieren.'};
 const origin=new URL(syncUrl).origin;
 const request=(method,rule)=>fetch(origin+'/rules',{
  method,credentials:'include',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(8000),
  headers:{'Content-Type':'application/json','X-ProxyPilot':'1'},
  body:rule?JSON.stringify(rule):undefined
 });
 const denied={login:true,message:'Bitte anmelden und danach das Popup erneut öffnen.'};
 const res=await request('GET');
 if([401,403].includes(res.status))return denied;
 if(!res.ok)return {message:'Regelliste nicht erreichbar.'};
 const {rules}=await res.json();
 if(msg.method==='GET')return {rules};
 const exact=rules.find(r=>r.Domain===msg.domain);
 const deleting=msg.method==='DELETE';
 const existing=exact||(deleting&&matchRule(rules,msg.domain));
 if(deleting&&!existing)return {message:'Keine passende Regel vorhanden.'};
 if(msg.expected&&JSON.stringify(msg.expected)!==JSON.stringify(existing)){
  return {message:'Regel wurde geändert. Bitte erneut prüfen.'};
 }
 if(existing&&!msg.expected)return {confirm:existing};
 if(!deleting&&msg.ttl===-1&&(!exact?.Expires||exact.Expires*1000<=Date.now())){
  return {message:'Bitte eine neue Gültigkeit wählen.'};
 }
 const rule=deleting?{Domain:existing.Domain}:{
  Domain:msg.domain,Mode:msg.mode,Subs:msg.subs,Enabled:true,
  Expires:msg.ttl===-1?exact.Expires:msg.ttl?Math.floor(Date.now()/1000)+msg.ttl:0
 };
 const saved=await request(msg.method,rule);
 if([401,403].includes(saved.status))return denied;
 if(!saved.ok)return {message:'Speichern fehlgeschlagen. Bitte Domain und Regelliste prüfen.'};
 const updated=(await saved.json()).rules;
 const message=rule.Domain+(deleting?' gelöscht.':' gespeichert.');
 try{
  await refresh(syncUrl);
  return {rules:updated,message:message+' Seite neu laden.'};
 }catch{
  await status('PAC-Aktualisierung fehlgeschlagen.');
  return {rules:updated,message:message+' Synchronisierung steht noch aus.'};
 }
}
chrome.runtime.onMessage.addListener((msg,sender,reply)=>{
 if(msg.type!=='rule'||sender.url!==chrome.runtime.getURL('popup.html')||!['GET','POST','DELETE'].includes(msg.method))return;
 enqueue(()=>updateRule(msg)).then(reply,()=>reply({message:'Verbindung fehlgeschlagen. Bitte Regelliste prüfen.'}));
 return true;
});
