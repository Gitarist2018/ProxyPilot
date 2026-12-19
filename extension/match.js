function matchRule(rules,hostname,now=Date.now()){
 const h=hostname.toLowerCase().replace(/\.$/,'');
 // The server sorts matching candidates by descending domain length.
 return rules.find(r=>r.Enabled&&(!r.Expires||r.Expires*1000>now)&&
   (h===r.Domain||(r.Subs&&h.endsWith('.'+r.Domain))));
}
