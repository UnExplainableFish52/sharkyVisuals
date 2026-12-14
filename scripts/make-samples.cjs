const fs=require('node:fs'),vm=require('node:vm'),C=require('../core.js');
const app=fs.readFileSync('app.js','utf8'),fn=app.slice(app.indexOf('function sample(){'),app.indexOf("$('#sampleBtn').onclick"));
const ctx=vm.createContext({C});vm.runInContext(fn,ctx);const enriched=ctx.sample();
fs.mkdirSync('samples',{recursive:true});fs.writeFileSync('samples/enriched.csv',enriched);fs.writeFileSync('samples/standard.csv',C.parse(enriched).map(r=>r.slice(0,7).map(C.csvCell).join(',')).join('\n'));
console.log('Wrote standard and enriched synthetic CSV fixtures.');
