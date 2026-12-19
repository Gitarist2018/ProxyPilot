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
