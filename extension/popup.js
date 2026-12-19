const field = id => document.getElementById(id);
chrome.storage.local.get("origin").then(v => field("site").value=v.origin||"");
chrome.tabs.query({active:true,currentWindow:true}).then(([tab])=>{
 if (/^https?:/.test(tab?.url)) field("name").value=new URL(tab.url).hostname;
});
document.querySelector("form").onsubmit=async ev=>{
 ev.preventDefault();
 try{
  const url=new URL(field("site").value);
  if(url.protocol!=="https:"||url.username||url.password||url.pathname!=="/"||url.search||url.hash)throw Error();
  const origin=url.origin;
  const domain=field("name").value.trim();
  if(!/^[a-z0-9.-]+$/i.test(domain))throw Error();
  await chrome.storage.local.set({origin});
  url.hash=new URLSearchParams({domain,subs:field("scope").value});
  await chrome.tabs.create({url:url.href});
  window.close();
 }catch{field("status").textContent="HTTPS-Adresse ohne Pfad und gültigen Domainnamen prüfen."}
};
