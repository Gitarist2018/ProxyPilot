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
document.querySelector("form").onsubmit=ev=>{
 ev.preventDefault();
 openPilot(true);
};

function showSync(state){
 const active=!!state.syncUrl;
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
 box.style.background='#eeeae1';
 if(!syncUrl||!syncRules){box.textContent='Regelstatus benötigt Synchronisierung';return}
 if(!/^https?:/.test(tab?.url)){box.textContent='Keine Webseite geöffnet';return}
 const host=new URL(tab.url).hostname;
 const rule=matchRule(syncRules,host);
 if(!rule){box.textContent='Keine aktive Ausnahme · Standardnetz';return}
 const mode={direct:'Ausnahme · Proxy Direkt',vpn:'Standardnetz',socks:'SOCKS5'}[rule.Mode];
 box.style.background=rule.Mode==='vpn'?'#dceae3':'#ffeba0';
 box.textContent=mode+' · '+rule.Domain+(rule.Expires?' · bis '+new Date(rule.Expires*1000).toLocaleString('de-DE'):'');
}
showMatch();
chrome.storage.onChanged.addListener((changes,area)=>{
 if(area==='local'&&(changes.syncRules||changes.syncUrl||changes.syncStatus)){
  chrome.storage.local.get(['syncUrl','syncStatus']).then(showSync);
  showMatch();
 }
});
