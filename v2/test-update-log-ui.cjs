const test=require("node:test"),assert=require("node:assert/strict"),vm=require("node:vm"),fs=require("node:fs");
function fixture(){
 const elements=new Map(),timers=new Map(),calls=[];let id=0,respond,clipboard="";
 function el(name){if(!elements.has(name)){const handlers={};elements.set(name,{value:"",textContent:"",checked:true,scrollHeight:500,scrollTop:0,
 addEventListener(e,fn){handlers[e]=fn;},emit(e){return handlers[e]?.({preventDefault(){}});},
 reset(){el("log-operation").value="";el("log-key").value="";}});}return elements.get(name);}
 const document={getElementById:el,hidden:false,addEventListener(e,fn){el("document").addEventListener(e,fn);}};
 const ctx={document,window:{addEventListener(e,fn){el("window").addEventListener(e,fn);}},AbortController,AbortSignal,
 navigator:{clipboard:{async writeText(s){clipboard=s;}}},fetch(url,opts){calls.push({url,opts});return respond();},
 setTimeout(fn,delay){timers.set(++id,{fn,delay});return id;},clearTimeout(id){timers.delete(id);}};
 vm.runInNewContext(fs.readFileSync(require("node:path").join(__dirname,"update-web.js"),"utf8"),ctx);
 const row={time:"2026-12-02T12:00:00+00:00",event:"started",previous:"0.1.0",target:"0.1.2",secret:"private"};
 return {el,timers,calls,document,row,clipboard:()=>clipboard,respond(fn){respond=fn;},
 response(status=200,entries=[row]){return {ok:status===200,status,async json(){return {schema:1,apply_enabled:false,entries};}};},
 connect(){el("log-operation").value="a".repeat(32);el("log-key").value="x".repeat(43);el("log-connect").emit("submit");},
 flush(){return new Promise(resolve=>setImmediate(resolve));}};
}
test("independent log, copy, scroll and no extra fields",async()=>{
 const f=fixture();f.respond(async()=>f.response());f.connect();await f.flush();
 assert.equal(f.calls[0].url,"/_otkrytie/updates/log");
 assert.equal(f.calls[0].opts.headers.Authorization,"UpdateLog "+"x".repeat(43));
 assert.equal(f.el("log-key").value,"");
 assert.match(f.el("log-output").textContent,/Начато/);assert.doesNotMatch(f.el("log-output").textContent,/private/);
 assert.equal(f.el("log-output").scrollTop,500);await f.el("log-copy").emit("click");
 assert.equal(f.clipboard(),f.el("log-output").textContent);
 f.el("log-autoscroll").checked=false;f.el("log-output").scrollTop=17;
 f.el("log-refresh").emit("click");await f.flush();assert.equal(f.el("log-output").scrollTop,17);
});
test("retry and revoked grant",async()=>{
 const f=fixture();f.respond(async()=>f.response());f.connect();await f.flush();
 f.respond(async()=>{throw Error("private");});f.el("log-refresh").emit("click");await f.flush();
 assert.equal([...f.timers.values()][0].delay,10000);
 f.document.hidden=true;f.el("document").emit("visibilitychange");assert.equal(f.timers.size,0);
 f.document.hidden=false;f.respond(async()=>f.response(403));f.el("document").emit("visibilitychange");await f.flush();
 assert.equal(f.el("log-output").textContent,"");assert.equal(f.el("log-view").hidden,true);assert.equal(f.timers.size,0);
});
test("disconnect aborts and ignores stale response",async()=>{
 const f=fixture();let resolve;f.respond(()=>new Promise(r=>{resolve=r;}));f.connect();
 f.el("log-disconnect").emit("click");assert.equal(f.calls[0].opts.signal.aborted,true);
 resolve(f.response());await f.flush();assert.equal(f.el("log-output").textContent,"");assert.equal(f.timers.size,0);
});
test("invalid entry and pagehide",async()=>{
 const f=fixture();f.respond(async()=>f.response(200,[{...f.row,event:"<script>private</script>"}]));
 f.connect();await f.flush();assert.equal(f.el("log-output").textContent,"");
 f.el("window").emit("pagehide");assert.equal(f.el("log-view").hidden,true);assert.equal(f.timers.size,0);
});
