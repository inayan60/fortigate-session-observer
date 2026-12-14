
const frames = context.panel.data.series || [];
const w=context.panel.chart.getWidth(), h=context.panel.chart.getHeight();
const dark=context.grafana.theme?.isDark !== false;
const fg=dark?'#E8EAF1':'#20232B', muted=dark?'#B1BAC9':'#546071', border=dark?'#343C48':'#D5DAE2';
const selected=context.grafana.replaceVariables('${origem}');
const wan=context.grafana.replaceVariables('${wan}');
const valid=v=>v!==null && v!=='' && Number.isFinite(Number(v));
const rate=v=>{if(!valid(v))return '—';let x=Number(v),i=0;const u=['b/s','kb/s','Mb/s','Gb/s'];while(x>=1000&&i<3){x/=1000;i++;}return x.toLocaleString('pt-BR',{maximumFractionDigits:1})+' '+u[i];};
let rows=[];
for(const s of frames){const f=Object.fromEntries(s.fields.map(f=>[f.name,Array.from(f.values)]));for(let i=0;i<(f.ip||[]).length;i++)if(valid(f.total_bps?.[i]))rows.push(Object.fromEntries(Object.entries(f).map(([k,v])=>[k,v[i]])));}
rows.sort((a,b)=>Number(a.slot)-Number(b.slot));rows=rows.slice(0,6);
const unknownUsers=new Set(['','-','--','n/a','unknown','none','null','(null)','undefined']);
const txt=(x,y,text,size=13,color=fg,weight=400,width=w-40)=>({type:'text',left:x,top:y,silent:true,style:{text:String(text),fill:color,fontSize:size,fontWeight:weight,fontFamily:'Inter, sans-serif',width,overflow:'truncate'}});
const g=[txt(20,15,'Acessos por IP de origem',21,fg,600)];
if(!selected||selected==='-'){
 g.push(txt(20,65,'Selecione uma origem no ranking para ver aplicações e destinos.',16));
 g.push(txt(20,97,'Também é possível selecionar o IP nas tabelas de detalhes.',13,muted));
 return {backgroundColor:'transparent',animation:false,graphic:g};
}
g.push(txt(20,49,selected+' · '+(wan==='wan2'?'LINK B':'LINK A')+' · taxas estimadas da amostra',13,muted));
if(!rows.length){g.push(txt(20,105,'Sem acessos detalhados nesta amostra.',16));g.push(txt(20,138,'Selecione uma origem no ranking atual.',12,muted));return {backgroundColor:'transparent',animation:false,graphic:g};}
const ipx=Math.round(w*.52), ratex=w-170;
g.push(txt(20,88,'Aplicação / domínio observado',12,muted),txt(ipx,88,'Destino IP',12,muted),txt(ratex,88,'Taxa estimada',12,muted));
for(let i=0;i<rows.length;i++){
 const r=rows[i],y=117+i*46;
 g.push({type:'line',silent:true,shape:{x1:20,y1:y-9,x2:w-20,y2:y-9},style:{stroke:border,lineWidth:1}});
 g.push(txt(20,y,r.service||'Não identificado',14,fg,500,ipx-40));
 g.push(txt(20,y+20,r.evidence==='Domínio em sessão'?'Domínio observado em uma sessão':r.evidence==='FortiGate'?'Aplicação reconhecida pelo FortiGate':r.evidence==='Agrupado'?'Restante da amostra':'Sem identificação suficiente',11,muted,ipx-40));
 g.push(txt(ipx,y,r.destination_ip||'—',13,fg,400,ratex-ipx-15));
 const observed=typeof r.observed_user==='string'?r.observed_user.trim():'';
 if(r.evidence!=='Agrupado'&&!unknownUsers.has(observed.toLowerCase())){
  g.push(txt(ipx,y+20,'Usuário observado · '+observed,11,muted,400,w-ipx-20));
 }
 g.push(txt(ratex,y,rate(r.total_bps),16,fg,500,150));
}
g.push(txt(20,Math.min(h-30,117+rows.length*46+8),'Consumo = download + upload. Domínio em sessão não identifica todos os acessos do grupo.',11,muted));
return {backgroundColor:'transparent',animation:false,graphic:g};
