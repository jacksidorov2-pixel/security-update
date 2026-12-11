// Test the actual enrollment command generator and dialog event handlers.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const cp=require('node:child_process');
const src=fs.readFileSync('web/app.js','utf8'),html=fs.readFileSync('web/index.html','utf8');
const slice=(a,b)=>{const start=src.indexOf(a),end=src.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return src.slice(start,end)};
const controls=Object.fromEntries([...html.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],{value:'',textContent:'',disabled:false,hidden:false,open:false,addEventListener(n,f){this[n]=f},reset(){},showModal(){this.open=true},focus(){},select(){}}]));
const submit={disabled:false},form=controls['enroll-keys-form'];form.querySelector=()=>submit;
const requests=[],clipboard=[];
const shellStub="set -euo pipefail\ncurl(){ printf '%s' fixture; }\nsudo(){ local data; data=$(cat); [[ $data == fixture ]] || return 1; printf '%s\\n' \"$@\"; }\n";
const context=vm.createContext({assert,URL,console,controls,form,submit,requests,clipboard,location:{href:'https://updates.example:9443/'},
  navigator:{clipboard:{writeText:async v=>clipboard.push(v)}},
  FormData:class{get(k){return {label:'pilot',ttl_minutes:'60',max_uses:'1'}[k]}has(){return false}},
  cp,shellStub});
const code=slice('function defaultAgentOrigin()',"$('enroll-open')")+slice("$('enroll-keys-open').addEventListener",'let mainSection=');
vm.runInContext(`
const $=id=>{assert.ok(controls[id],id);return controls[id]};
let mainSection='servers',epoch=1;
function api(path,method,body){assert.equal(path,'/enrollment-keys');assert.equal(method,'POST');return new Promise(resolve=>requests.push({body,resolve}))}
function loadEnrollmentKeys(){}
`+code+`
(async()=>{
 const key='a'.repeat(64),url='https://updates.example:8443';
 const ordinary="curl -q --proto '=https' --tlsv1.2 -fsS '"+url+"/install.sh' | sudo bash -s -- '"+url+"' '"+key+"'";
 assert.equal(buildInstallCommand(url,key,'workstation'),ordinary);
 const headless=buildInstallCommand(url,key,'headless');
 assert.equal(headless,ordinary.replace('bash -s -- ','bash -s -- --headless '));
 for(const bad of ['http://updates.example','https://user@updates.example','https://updates.example/a','https://updates.example/?q=1','https://updates.example/#x',"https://evil.example' ; touch /tmp/x"]){assert.throws(()=>buildInstallCommand(bad,key,'headless'))}
 assert.throws(()=>buildInstallCommand(url,'bad','headless'));
 assert.throws(()=>buildInstallCommand(url,key,'unknown'));
 assert.ok(buildInstallCommand('https://[2001:db8::1]:8443',key,'headless').includes("'https://[2001:db8::1]:8443/install.sh'"));
 // Execute the generated shell pipeline with harmless local function stubs:
 // confirm exact argv and stdin, never call curl, sudo, or the real installer.
 for(const [command,mode] of [[ordinary,false],[headless,true]]){
   const got=cp.execFileSync('bash',['-c',shellStub+command],{encoding:'utf8'}).trim().split('\\n');
   assert.deepEqual(got,['bash','-s','--',...(mode?['--headless']:[]),url,key]);
 }
 controls['enroll-keys-open'].click();
 assert.equal(controls['install-mode'].value,'headless');
 const e={preventDefault(){},target:form};
 const req=form.submit(e);assert.equal(requests.length,1);
 assert.equal(JSON.stringify(requests[0].body),JSON.stringify({label:'pilot',ttl_minutes:60,max_uses:1,auto_approve:false}));
 requests[0].resolve({key});await req;
 assert.equal(controls['install-command'].value,headless);
 assert.equal(controls['copy-install'].disabled,false);
 await controls['copy-install'].click();assert.equal(clipboard.at(-1),headless);
 controls['install-mode'].value='workstation';controls['install-mode'].change();
 assert.equal(controls['install-command'].value,ordinary);
 controls['install-server'].value='http://bad';controls['install-server'].input();
 assert.equal(controls['install-command'].value,'');assert.equal(controls['copy-install'].disabled,true);
 const count=clipboard.length;await controls['copy-install'].click();assert.equal(clipboard.length,count);
 controls['enroll-keys'].open=false;controls['enroll-keys'].close();
 assert.equal(controls['key-output'].value,'');assert.equal(controls['install-command'].value,'');
 mainSection='ws';controls['enroll-keys-open'].click();assert.equal(controls['install-mode'].value,'workstation');
 const old=form.submit(e);controls['enroll-keys'].open=false;controls['enroll-keys'].close();
 controls['enroll-keys-open'].click();requests[1].resolve({key});await old;
 assert.equal(controls['key-output'].value,'');assert.equal(controls['install-command'].value,'');assert.equal(controls['key-result'].hidden,true);
 console.log('PASS: actual headless and ordinary command, exact shell arguments, clipboard, HTTPS/key validation, mode defaults and stale-secret isolation');
})()`,context).catch(e=>{console.error(e);process.exitCode=1});
