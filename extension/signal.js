// The page can request a refresh only. It never supplies proxy settings.
document.addEventListener('proxypilot-rules',()=>{
 chrome.runtime.sendMessage({type:'refresh'}).catch(()=>{});
});
