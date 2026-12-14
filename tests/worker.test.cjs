const {test}=require('node:test');const assert=require('node:assert/strict');const vm=require('node:vm');const fs=require('node:fs');
function harness() {
  const messages = [];
  const app = fs.readFileSync('app.js', 'utf8');
  const bootstrap = app.slice(app.indexOf('function workerMain()'), app.indexOf('function status('));
  const workerContext = vm.createContext({ TextDecoder, postMessage: data => messages.push(data) });
  const pageContext = vm.createContext({
    Blob: class { constructor(parts) { this.source = parts.join(''); } },
    URL: { createObjectURL: blob => blob.source, revokeObjectURL() {} },
    Worker: class { constructor(source) { vm.runInContext(source, workerContext); } },
  });
  vm.runInContext([
    fs.readFileSync('core.js', 'utf8'),
    fs.readFileSync('recipes.js', 'utf8'),
    'let worker;',
    bootstrap,
    'startWorker();',
  ].join('\n'), pageContext);

  return {
    async send(data) {
      messages.length = 0;
      await workerContext.onmessage({ data });
      return messages;
    },
  };
}
const csv='No.,Time,Source,Destination,Protocol,Length,Info\n12,0,10.0.0.1,10.0.0.2,TCP,60,"1234 → 80 [SYN]"\n15,1,10.0.0.2,10.0.0.1,TCP,100,"80 → 1234 [SYN, ACK]"\n';
test('recipe worker counts independently and queries the exact stored evidence',async()=>{const h=harness(),C=require('../core.js'),map=C.mapping(C.parse(csv)[0]);await h.send({type:'import',file:new File([csv],'test.csv'),map,cfg:C.defaults});let m=await h.send({type:'recipes',params:{},filters:{},cfg:C.defaults,version:1});assert.equal(m.length,25);const syn=m.find(m=>m.result.id==='syn').result;assert.equal(syn.count,1);assert.equal(m.find(m=>m.result.id==='sni').result.status,'unavailable');assert.equal(syn.ids,undefined);m=await h.send({type:'query',filters:{recipeResult:syn.token},page:0,size:100,sort:{field:'frame',direction:'asc'},request:1});assert.equal(m[0].total,1);assert.equal(m[0].rows[0].frame,12);m=await h.send({type:'export',filters:{recipeResult:syn.token},sort:{field:'frame',direction:'asc'}});assert.ok(!m[0].text.includes('"15"'));m=await h.send({type:'frames',filters:{recipeResult:syn.token},mode:'frames'});assert.equal(m[0].frames.join(','),'12');await h.send({type:'recipes',id:'syn',params:{},filters:{src:'no-match'},cfg:C.defaults,version:2});m=await h.send({type:'query',filters:{recipeResult:syn.token},page:0,size:100,sort:{field:'frame',direction:'asc'},request:2});assert.equal(m[0].total,0);});
test('worker previews, imports, filters, pages, exports and replaces captures',async()=>{const h=harness(),file=new File([csv],'test.csv');let m=await h.send({type:'preview',file});assert.equal(m[0].headers[0],'No.');const C=require('../core.js'),map=C.mapping(m[0].headers);m=await h.send({type:'import',file,map,cfg:C.defaults});assert.equal(m.at(-1).type,'loaded');assert.equal(m.at(-1).count,2);m=await h.send({type:'query',filters:{},page:0,size:1,sort:{field:'frame',direction:'desc'},request:1,networks:'10.0.0.1/32'});assert.equal(m[0].rows[0].frame,15);assert.equal(m[0].total,2);assert.equal(m[0].summary.directional.outbound,60);m=await h.send({type:'frames',filters:{src:'10.0.0.1'},mode:'filter'});assert.equal(m[0].frames.join(','),'12');m=await h.send({type:'export',filters:{},sort:{field:'frame',direction:'asc'}});assert.ok(m[0].text.includes('"12"'));m=await h.send({type:'import',file:new File([csv.split('\n').slice(0,2).join('\n')],'replacement.csv'),map,cfg:C.defaults});assert.equal(m.at(-1).count,1);});
test('worker reports skipped malformed rows and invalid files',async()=>{const h=harness(),C=require('../core.js');const map=C.mapping(C.parse(csv)[0]);let m=await h.send({type:'import',file:new File([csv+'bad,row\n'],'malformed.csv'),map,cfg:C.defaults});assert.equal(m.at(-1).skipped,1);m=await h.send({type:'import',file:new File(['a,b\n"bad'],'invalid.csv'),map,cfg:C.defaults});assert.equal(m.at(-1).type,'error');assert.match(m.at(-1).message,/Unclosed/);});
test('all JavaScript passes syntax validation and UI IDs resolve',()=>{const source=fs.readFileSync('app.js','utf8'),html=fs.readFileSync('index.html','utf8');new vm.Script(source);for(const m of source.matchAll(/\$\('#([\w-]+)'\)/g))assert.ok(html.includes('id="'+m[1]+'"')||['restore'].includes(m[1]),'Missing element: '+m[1]);});
test('worker reports import time format and preserves raw millisecond export',async()=>{const h=harness(),C=require('../core.js');const input=csv.replace('12,0,','12,1700000000123,').replace('15,1,','15,1700000002123,');const map=C.mapping(C.parse(input)[0]);let m=await h.send({type:'import',file:new File([input],'epoch.csv'),map,cfg:C.defaults});assert.equal(m.at(-1).timeFormat,'epoch-milliseconds');assert.equal(m.at(-1).summary.duration,2);m=await h.send({type:'export',filters:{},sort:{field:'time',direction:'asc'}});assert.ok(m[0].text.includes('1700000000123'));m=await h.send({type:'import',file:new File([csv],'early-epoch.csv'),map,cfg:C.defaults,timeFormat:'epoch-seconds'});assert.equal(m.at(-1).timeFormat,'epoch-seconds');assert.equal(m.at(-1).summary.duration,1);});
test('conversation table renders UTC labels and original timestamp tooltips',()=>{const source=fs.readFileSync('app.js','utf8'),C=require('../core.js');const fn=source.slice(source.indexOf('function renderTables()'),source.indexOf('function renderPackets()'));const rendered=[];const ctx=vm.createContext({C,summary:{endpoints:[],conversations:[{first:1700000000.123,last:1700000002.123,firstRaw:'1700000000123',lastRaw:'1700000002123'}]},conversationTimeFormat:'epoch-milliseconds',document:{querySelectorAll:()=>[]},esc:String,fmt:String,bytes:String,table:(target,cols,rows,render)=>rendered.push({target,cols,html:rows.map(render).join('')})});vm.runInContext(fn+'\nrenderTables();',ctx);assert.ok(rendered[1].cols.some(([key,label])=>key==='first'&&label==='First seen (UTC)'));assert.ok(rendered[1].html.includes('2023-11-14 22:13:20.123 UTC'));assert.ok(rendered[1].html.includes('Original timestamp: 1700000000123'));});
