/* Shared browser/worker/Node analysis engine. No network access. */
function SharkCoreFactory() {
  'use strict';
  const MAX_ROWS = 1000000;
  class CSVParser {
    constructor(delimiter, emit) { this.d=delimiter; this.emit=emit; this.row=[]; this.cell=''; this.quoted=false; this.pending=false; this.started=false; }
    push(text, final=false) {
      for (const c of text) {
        if (!this.started) { this.started=true; if(c==='\ufeff') continue; }
        if (this.pending) {
          this.pending=false;
          if(c==='"') { this.cell+='"'; continue; }
          this.quoted=false;
        }
        if(this.quoted) { if(c==='"') this.pending=true; else this.cell+=c; continue; }
        if(c==='"' && !this.cell) this.quoted=true;
        else if(c===this.d) { this.row.push(this.cell); this.cell=''; }
        else if(c==='\n') this.flush();
        else if(c!=='\r') this.cell+=c;
      }
      if(final) {
        if(this.quoted && !this.pending) throw Error('Unclosed quoted CSV field. Check the export.');
        this.quoted=false; this.pending=false;
        if(this.cell || this.row.length) this.flush();
      }
    }
    flush() { this.row.push(this.cell); if(this.row.some(c=>c.trim())) this.emit(this.row); this.row=[]; this.cell=''; }
  }
  function delimiter(text) { const line=text.split(/\r?\n/)[0]; return [',','\t',';'].map(d=>[d,line.split(d).length]).sort((a,b)=>b[1]-a[1])[0][0]; }
  function parse(text) { const rows=[]; new CSVParser(delimiter(text),r=>rows.push(r)).push(text,true); return rows; }
  const aliases={frame:['No.','No','Number','frame.number'],time:['Time','frame.time_relative','frame.time_epoch','frame.time'],src:['Source','_ws.col.Source','ip.src','ipv6.src'],dst:['Destination','_ws.col.Destination','ip.dst','ipv6.dst'],protocol:['Protocol','_ws.col.Protocol'],length:['Length','frame.len'],info:['Info','_ws.col.Info'],sport:['tcp.srcport','udp.srcport','Source Port','Src Port'],dport:['tcp.dstport','udp.dstport','Destination Port','Dst Port'],flags:['tcp.flags','TCP Flags'],stream:['tcp.stream','udp.stream'],seq:['tcp.seq'],ack:['tcp.ack'],dns:['dns.qry.name'],rcode:['dns.flags.rcode'],qtype:['dns.qry.type'],host:['http.host'],uri:['http.request.uri','http.request.full_uri'],method:['http.request.method'],status:['http.response.code'],content:['http.content_type'],tls:['tls.record.content_type'],retrans:['tcp.analysis.retransmission']};
  Object.assign(aliases,{sni:['tls.handshake.extensions_server_name'],dnsResponse:['dns.flags.response'],zeroWindow:['tcp.analysis.zero_window'],arpOpcode:['arp.opcode'],arpDuplicate:['arp.duplicate-address-detected']});
  const key=s=>s.trim().toLowerCase();
  function mapping(headers) { const m={}; for(const [field,names] of Object.entries(aliases)) m[field]=headers.findIndex(h=>names.some(a=>key(h)===key(a))); return m; }
  function num(v) { if(v===undefined || v===null || String(v).trim()==='') return null; const n=Number(v); return Number.isFinite(n)?n:null; }
  function inferTimeFormat(header,value,choice='auto') {
    if(choice && choice!=='auto')return choice;
    const h=key(header||'');
    if(h==='frame.time_relative'||h.includes('relative'))return 'relative';
    if(h==='frame.time_epoch')return 'epoch-seconds';
    const n=num(value);
    if(n===null)return value&&Number.isFinite(Date.parse(value))?'epoch-seconds':'relative';
    if(Math.abs(n)>=1e11)return 'epoch-milliseconds';
    return Math.abs(n)>=1e8?'epoch-seconds':'relative';
  }
  function time(v,format) { const n=num(v); if(n!==null)return format==='epoch-milliseconds'?n/1000:n; const d=Date.parse(v); return Number.isFinite(d)?d/1000:null; }
  function formatConversationTime(seconds,format='relative') {
    if(seconds===null||seconds===undefined||!Number.isFinite(seconds))return '—';
    if(format==='relative')return seconds.toFixed(6).replace(/\.?0+$/,'')+' s';
    const date=new Date(Math.round(seconds*1000));
    return Number.isFinite(date.getTime())?date.toISOString().replace('T',' ').replace('Z',' UTC'):'—';
  }
  function normalize(row,headers,m,index,timeChoice='auto') {
    const get=k=>m[k]>=0?(row[m[k]]||'').trim():'';
    // Choose the first populated address/transport field, important for mixed IPv4/IPv6 exports.
    const any=(names)=>names.map(n=>headers.findIndex(h=>key(h)===key(n))).filter(i=>i>=0).map(i=>(row[i]||'').trim()).find(Boolean)||'';
    const info=get('info'), portMatch=info.match(/(?:^|\s)(\d+)\s*(?:→|>|->)\s*(\d+)/);
    const explicitFlags=get('flags'); let flags=null;
    if(explicitFlags) { const n=num(explicitFlags); flags=n!==null?n:null; if(n===null) flags=flagText(explicitFlags); }
    else { const f=info.match(/\[([^\]]+)\]/g)?.map(x=>flagText(x)).find(x=>x!==null); flags=f??null; }
    const protocol=get('protocol')||'Unknown';
    const transport=any(['tcp.srcport','tcp.dstport','tcp.stream','tcp.flags'])?'TCP':any(['udp.srcport','udp.dstport','udp.stream'])?'UDP':/\bTCP\b/i.test(protocol)||flags!==null?'TCP':/\bUDP\b/i.test(protocol)?'UDP':protocol.toUpperCase();
    const extra={sni:get('sni'),dnsResponse:num(get('dnsResponse')),zeroWindow:get('zeroWindow'),arpOpcode:num(get('arpOpcode')),arpDuplicate:get('arpDuplicate')};
    const rawTime=get('time'),timeFormat=inferTimeFormat(headers[m.time],rawTime,timeChoice);
    return {...extra,id:index,frame:num(get('frame')),time:time(rawTime,timeFormat),rawTime,timeFormat,src:get('src')||any(['ip.src','ipv6.src','arp.src.proto_ipv4'])||'Unknown',dst:get('dst')||any(['ip.dst','ipv6.dst','arp.dst.proto_ipv4'])||'Unknown',protocol,transport,length:num(get('length')),info,sport:num(any(['tcp.srcport','udp.srcport'])||get('sport'))??(portMatch?+portMatch[1]:null),dport:num(any(['tcp.dstport','udp.dstport'])||get('dport'))??(portMatch?+portMatch[2]:null),flags,inferred:(!explicitFlags&&flags!==null)||(!get('sport')&&!!portMatch),stream:any(['tcp.stream','udp.stream'])||get('stream'),seq:num(get('seq')),ack:num(get('ack')),dns:get('dns'),rcode:num(get('rcode')),qtype:get('qtype'),host:get('host'),uri:get('uri'),method:get('method'),status:num(get('status')),content:get('content'),tls:get('tls'),retrans:get('retrans'),raw:row};
  }
  function flagText(s) { const names={FIN:1,SYN:2,RST:4,PSH:8,ACK:16,URG:32,ECE:64,CWR:128}; const tokens=s.toUpperCase().match(/\b(?:FIN|SYN|RST|PSH|ACK|URG|ECE|CWR|NULL)\b/g); return tokens?tokens.reduce((a,t)=>a|(names[t]||0),0):null; }
  function conversationKey(p) { return JSON.stringify([p.transport,...[`${p.src}|${p.sport??'?'}`,`${p.dst}|${p.dport??'?'}`].sort(),p.stream]); }
  function addressValue(s) {
    if(/^\d+\.\d+\.\d+\.\d+$/.test(s)){const a=s.split('.').map(Number);if(a.some(n=>n>255))return null;return {bits:32,value:a.reduce((v,n)=>(v<<8n)|BigInt(n),0n)};}
    if(!s.includes(':'))return null;
    s=s.toLowerCase().split('%')[0];
    if(s.includes('.')){const i=s.lastIndexOf(':'),v=addressValue(s.slice(i+1));if(!v||v.bits!==32)return null;s=s.slice(0,i+1)+(v.value>>16n).toString(16)+':'+(v.value&65535n).toString(16);}
    const halves=s.split('::');if(halves.length>2)return null;let groups;
    if(halves.length===2){const left=halves[0]?halves[0].split(':'):[],right=halves[1]?halves[1].split(':'):[];if(left.length+right.length>=8)return null;groups=[...left,...Array(8-left.length-right.length).fill('0'),...right];}else groups=s.split(':');
    if(groups.length!==8||groups.some(g=>! /^[0-9a-f]{1,4}$/.test(g)))return null;return {bits:128,value:groups.reduce((v,g)=>(v<<16n)|BigInt('0x'+g),0n)};
  }
  function networkContains(address,network){const [ip,prefix]=network.split('/'),a=addressValue(address),n=addressValue(ip);if(!a||!n||a.bits!==n.bits)return false;const bits=prefix===undefined?n.bits:Number(prefix);if(!Number.isInteger(bits)||bits<0||bits>n.bits)return false;const shift=BigInt(n.bits-bits);return a.value>>shift===n.value>>shift;}
  function summarize(rows,networks='') {
    const endpoints=new Map(),protocols=new Map(),conversations=new Map(); let bytes=0,min=Infinity,max=-Infinity;
    for(const p of rows) {
      bytes+=Math.max(0,p.length??0); if(p.time!==null){min=Math.min(min,p.time);max=Math.max(max,p.time);}
      for(const [ip,sent] of [[p.src,true],[p.dst,false]]) { if(!endpoints.has(ip))endpoints.set(ip,{name:ip,packets:0,bytes:0,sent:0,received:0}); const e=endpoints.get(ip); e.packets++;e.bytes+=p.length??0;e[sent?'sent':'received']+=p.length??0; }
      if(!protocols.has(p.protocol))protocols.set(p.protocol,{name:p.protocol,packets:0,bytes:0}); const pr=protocols.get(p.protocol);pr.packets++;pr.bytes+=p.length??0;
      const k=conversationKey(p); if(!conversations.has(k)) conversations.set(k,{key:k,a:p.src,b:p.dst,ap:p.sport,bp:p.dport,transport:p.transport,stream:p.stream,packets:0,bytes:0,ab:0,ba:0,first:null,last:null,coarse:p.sport===null||p.dport===null});
      const c=conversations.get(k);c.packets++;c.bytes+=p.length??0;c[p.src===c.a&&p.sport===c.ap?'ab':'ba']+=p.length??0; if(p.time!==null){if(c.first===null||p.time<c.first){c.first=p.time;c.firstRaw=p.rawTime??String(p.time);}if(c.last===null||p.time>c.last){c.last=p.time;c.lastRaw=p.rawTime??String(p.time);}}
    }
    const duration=Number.isFinite(min)?max-min:null, timeline=Array.from({length:40},(_,i)=>({time:Number.isFinite(min)?min+(duration||0)*i/40:i,packets:0,bytes:0}));
    for(const p of rows)if(p.time!==null&&duration!==null){const b=Math.min(39,Math.floor((p.time-min)/(duration||1)*40));timeline[b].packets++;timeline[b].bytes+=p.length??0;}
    const local=networks.split(',').map(s=>s.trim()).filter(Boolean),directional={inbound:0,outbound:0,internal:0,other:0};if(local.length){const cache=new Map(),isLocal=ip=>{if(!cache.has(ip))cache.set(ip,local.some(n=>networkContains(ip,n)));return cache.get(ip);};for(const p of rows){const s=isLocal(p.src),d=isLocal(p.dst);directional[s&&d?'internal':s?'outbound':d?'inbound':'other']+=p.length??0;}}
    return {count:rows.length,bytes,duration,min:Number.isFinite(min)?min:null,max:Number.isFinite(max)?max:null,endpoints:[...endpoints.values()],protocols:[...protocols.values()],conversations:[...conversations.values()],timeline,directional:local.length?directional:null,unknownLengths:rows.filter(p=>p.length===null).length};
  }
  const defaults={fanout:20,window:60,beaconCount:10,beaconCV:0.15,transfer:10000000,ratio:5};
  function analyze(rows,options={}) {
    const cfg={...defaults,...options}, findings=[], capability={};
    const timed=rows.filter(p=>p.time!==null).sort((a,b)=>a.time-b.time), tcp=timed.filter(p=>p.transport==='TCP'&&p.flags!==null);
    const add=(rule,title,evidence,detail,quality='Observed',priority='Review')=>{if(evidence.length){const times=evidence.map(p=>p.time).filter(t=>t!==null);let first=null,last=null;for(const t of times){first=first===null?t:Math.min(first,t);last=last===null?t:Math.max(last,t);}findings.push({id:'f'+findings.length,rule,title,ids:evidence.map(p=>p.id),frames:evidence.map(p=>p.frame).filter(n=>Number.isInteger(n)&&n>0),detail,quality,priority,first,last});}};
    capability.scans=timed.some(p=>p.dport!==null);capability.tcp=tcp.length>0;capability.discovery=timed.some(p=>/ARP|ICMP/i.test(p.protocol));capability.beacon=tcp.some(p=>(p.flags&18)===2);capability.transfer=rows.some(p=>p.length!==null);capability.dns=rows.some(p=>p.dns);capability.cleartext=rows.some(p=>/HTTP|FTP|TELNET|POP|IMAP|SMTP/i.test(p.protocol));capability.health=capability.tcp||rows.some(p=>p.retrans);
    function windows(input,keyOf,valueOf,rule,title) {
      const groups=new Map();for(const p of input){const k=keyOf(p);if(!groups.has(k))groups.set(k,[]);groups.get(k).push(p);}
      for(const [k,group] of groups){let left=0;const counts=new Map();for(let right=0;right<group.length;right++){const p=group[right],v=valueOf(p);counts.set(v,(counts.get(v)||0)+1);while(p.time-group[left].time>cfg.window){const old=valueOf(group[left++]);counts.set(old,counts.get(old)-1);if(!counts.get(old))counts.delete(old);}if(counts.size>=cfg.fanout){add(rule,`${title}: ${k}`,group.slice(left,right+1),`${counts.size} distinct targets in ${cfg.window}s; threshold ${cfg.fanout}.`,'Heuristic');break;}}}
    }
    const probes=timed.filter(p=>p.dport!==null&&(p.transport!=='TCP'||p.flags===null||(p.flags&18)===2));
    windows(probes,p=>`${p.src} → ${p.dst}`,p=>p.dport,'scans','Port fan-out');windows(probes,p=>`${p.src} :${p.dport}`,p=>p.dst,'scans','Host sweep');
    windows(timed.filter(p=>/ARP|ICMP/i.test(p.protocol)),p=>p.src,p=>p.dst,'discovery','Discovery sweep');
    for(const [name,mask] of [['FIN',1],['NULL',0],['Xmas',41],['ACK',16]])windows(tcp.filter(p=>(p.flags&63)===mask),p=>p.src,p=>`${p.dst}:${p.dport}`,'tcp',`${name} probe fan-out`);
    const tcpGroups=new Map(); for(const p of tcp){const k=conversationKey(p);if(!tcpGroups.has(k))tcpGroups.set(k,[]);tcpGroups.get(k).push(p);}
    const scanCandidates=new Map();
    for(const g of tcpGroups.values()) {
      for(let i=0;i<g.length;i++){const syn=g[i];if((syn.flags&18)!==2||syn.sport===null||syn.dport===null)continue;
        const next=[];for(let j=i+1;j<g.length&&g[j].time-syn.time<=10;j++){if((g[j].flags&18)===2)break;next.push(g[j]);}const response=next.find(p=>p.src===syn.dst&&p.sport===syn.dport&&(p.flags&18)===18&&(syn.seq===null||p.ack===null||p.ack===syn.seq+1));if(!response)continue;
        const after=next.filter(p=>p.time>=response.time&&p.src===syn.src&&p.sport===syn.sport);const reset=after.find(p=>(p.flags&4)!==0),ack=after.find(p=>(p.flags&16)!==0&&!(p.flags&6)&&(response.seq===null||p.ack===null||p.ack===response.seq+1));
        const close=after.find(p=>(p.flags&5)!==0);const type=ack&&close?'Completed handshake + quick teardown':reset&&!ack?'SYN / SYN-ACK / RST':null;
        if(type){const k=type+'|'+syn.src;if(!scanCandidates.has(k))scanCandidates.set(k,{type,src:syn.src,targets:new Set(),evidence:[]});const c=scanCandidates.get(k);c.targets.add(syn.dst+':'+syn.dport);c.evidence.push(syn,response,...(ack?[ack]:[]),close||reset);}
        break;
      }
    }
    for(const c of scanCandidates.values())if(c.targets.size>=cfg.fanout){const evidence=[...new Set(c.evidence)].sort((a,b)=>a.time-b.time);windows(evidence.filter(p=>(p.flags&18)===2),()=>c.src,p=>p.dst+':'+p.dport,'tcp',c.type);const f=findings.at(-1);if(f?.rule==='tcp'&&f.title===`${c.type}: ${c.src}`){const starts=f.ids.map(id=>evidence.find(p=>p.id===id));const lo=Math.min(...starts.map(p=>p.time)),hi=Math.max(...starts.map(p=>p.time))+10;f.ids=evidence.filter(p=>p.time>=lo&&p.time<=hi).map(p=>p.id);f.frames=evidence.filter(p=>p.time>=lo&&p.time<=hi&&p.frame!==null).map(p=>p.frame);f.detail+=' Matching exchanges support a possible scan; tool attribution is unknown.';}}
    const starts=new Map(),lastStart=new Map();for(const p of tcp.filter(p=>(p.flags&18)===2)){const k=`${p.src} → ${p.dst}:${p.dport}`;if(!starts.has(k))starts.set(k,[]);const a=starts.get(k),dedup=k+'|'+p.sport+'|'+p.seq,last=lastStart.get(dedup);if(last===undefined||p.time-last>60){a.push(p);lastStart.set(dedup,p.time);}}
    for(const [k,g] of starts)if(g.length>=cfg.beaconCount){const intervals=g.slice(1).map((p,i)=>p.time-g[i].time),mean=intervals.reduce((a,b)=>a+b,0)/intervals.length,cv=Math.sqrt(intervals.reduce((a,b)=>a+(b-mean)**2,0)/intervals.length)/mean;if(mean>=1&&g.at(-1).time-g[0].time>=60&&cv<=cfg.beaconCV)add('beacon',`Periodic connections: ${k}`,g,`${g.length} starts, mean ${mean.toFixed(2)}s, variation ${(cv*100).toFixed(1)}%. Scheduled legitimate traffic can look identical.`,'Heuristic');}
    const summary=summarize(rows);
    for(const c of summary.conversations)if(Math.max(c.ab,c.ba)>=cfg.transfer&&Math.max(c.ab,c.ba)/Math.max(1,Math.min(c.ab,c.ba))>=cfg.ratio)add('transfer',`Large asymmetric transfer: ${c.a} ↔ ${c.b}`,rows.filter(p=>conversationKey(p)===c.key),`${c.ab.toLocaleString()} bytes A→B; ${c.ba.toLocaleString()} bytes B→A. Captured frame bytes; file transfer/exfiltration not established.`,'Heuristic');
    const dnsGroups=new Map();for(const p of rows.filter(p=>p.dns)){if(!dnsGroups.has(p.src))dnsGroups.set(p.src,[]);dnsGroups.get(p.src).push(p);}for(const [src,g] of dnsGroups){const long=g.filter(p=>p.dns.length>=80),fail=g.filter(p=>p.rcode!==null&&p.rcode!==0);if(long.length>=5)add('dns',`Long DNS names: ${src}`,long,`${long.length} query names at least 80 characters; inspect labels and query types.`,'Heuristic');if(g.length>=10&&fail.length/g.length>=0.5)add('dns',`DNS failures: ${src}`,fail,`${fail.length}/${g.length} DNS records have nonzero response codes. Queries and responses may both be exported.`,'Heuristic');const unique=new Set(g.map(p=>p.dns));if(unique.size>=50)add('dns',`Many unique DNS names: ${src}`,g,`${unique.size} unique names; inspect subdomains and baseline before interpreting.`,'Heuristic');}
    const clear=rows.filter(p=>/^(HTTP|FTP|FTP-DATA|TELNET|POP3|IMAP|SMTP)$/i.test(p.protocol)&&!p.tls&&!/STARTTLS|STLS/i.test(p.info));if(clear.length)add('cleartext','Cleartext protocol observations',clear,'Protocol metadata indicates cleartext-capable traffic. This does not prove credential exposure; TLS upgrades can occur later.');
    const downloads=rows.filter(p=>p.status>=200&&p.status<300&&(p.content||p.uri));if(downloads.length)add('transfer','HTTP response metadata',downloads,'Successful HTTP responses with exported URL/content metadata; inspect the original capture to recover objects.');
    const retrans=rows.filter(p=>p.retrans&&p.retrans!=='0');if(retrans.length)add('health','Retransmission indicators',retrans,`${retrans.length} packets have exported retransmission annotations.`);
    for(const g of tcpGroups.values()){const resets=g.filter(p=>p.flags&4);if(resets.length>=5&&resets.length/g.length>=0.2)add('health',`Reset-heavy: ${g[0].src} ↔ ${g[0].dst}`,resets,`${resets.length}/${g.length} flag-bearing TCP packets include RST.`,'Heuristic');const syn=g.filter(p=>(p.flags&18)===2);if(syn.length>=3&&!g.some(p=>(p.flags&18)===18))add('health',`Responses not observed: ${g[0].src} → ${g[0].dst}`,syn,'At least three SYN observations without a SYN-ACK in this export. Capture loss or filtering may explain this.','Heuristic');}
    return {findings,capability};
  }
  function filter(rows,f={},findings=[]) {
    const list=s=>String(s||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean);const has=(s,v)=>!s||list(s).includes(String(v).toLowerCase());
    const finding=f.finding?findings.find(x=>x.id===f.finding):null,ids=finding?new Set(finding.ids):null;
    return rows.filter(p=>(!ids||ids.has(p.id))&&(!f.conversation||conversationKey(p)===f.conversation)&&has(f.src,p.src)&&has(f.dst,p.dst)&&(!f.endpoint||list(f.endpoint).some(x=>x===p.src.toLowerCase()||x===p.dst.toLowerCase()))&&has(f.protocol,p.protocol)&&has(f.sport,p.sport)&&has(f.dport,p.dport)&&(!f.port||has(f.port,p.sport)||has(f.port,p.dport))&&(!f.frame||has(f.frame,p.frame))&&(!f.flag||(p.flags!==null&&(f.flag==='NULL'?p.flags===0:(p.flags&flagText(f.flag))===flagText(f.flag))))&&(f.from===''||f.from===undefined||(p.time!==null&&p.time>=+f.from))&&(f.to===''||f.to===undefined||(p.time!==null&&p.time<=+f.to))&&(!f.search||p.raw.join(' ').toLowerCase().includes(f.search.toLowerCase())));
  }
  function sort(rows,field='time',direction='asc') {return [...rows].sort((a,b)=>{const x=a[field],y=b[field];if(x===null||x===undefined)return 1;if(y===null||y===undefined)return -1;return (typeof x==='number'&&typeof y==='number'?x-y:String(x).localeCompare(String(y),undefined,{numeric:true}))*(direction==='desc'?-1:1)||a.id-b.id;});}
  function csvCell(v){let s=String(v??'');if(/^[\s]*[=+@-]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"';}
  return {CSVParser,delimiter,parse,mapping,normalize,summarize,analyze,filter,sort,conversationKey,defaults,csvCell,MAX_ROWS,aliases,networkContains,addressValue,inferTimeFormat,formatConversationTime};
}
if(typeof module!=='undefined')module.exports=SharkCoreFactory();
