const assert=require('node:assert/strict');
const match=require('node:vm').runInNewContext(require('node:fs').readFileSync('extension/match.js','utf8')+';matchRule');
const rules=[{Domain:'www.example.org',Enabled:true,Mode:'vpn',Expires:5},{Domain:'example.org',Enabled:true,Subs:true,Mode:'direct'}];
assert.equal(match(rules,'www.example.org',1000).Mode,'vpn');
assert.equal(match(rules,'WWW.example.org.',5000).Mode,'direct');
assert.equal(match(rules,'badexample.org'),undefined);
rules[1].Enabled=false;
assert.equal(match(rules,'example.org'),undefined);
