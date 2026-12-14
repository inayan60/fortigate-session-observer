
const operator = '__OPERATOR__';
const wan = '__WAN__';
const chart = context.panel.chart;
const w = chart.getWidth(), h = chart.getHeight();
const dark = context.grafana.theme?.isDark !== false;
const fg = dark ? '#E8EAF1' : '#20232B';
const muted = dark ? '#B1BAC9' : '#546071';
const line = dark ? '#343C48' : '#D5DAE2';
const blue = '#73B5FF', purple = '#C1A0FF';
const frames = context.panel.data.series || [];
const values = f => Array.from(f?.values || []);
const numeric = v => v !== null && v !== '' && Number.isFinite(Number(v));
const traffic = ref => {
  const suffix = ref === 'A' ? 'Bits received' : 'Bits sent';
  const s = frames.find(s => s.fields.some(f => f.type === 'number' && f.name.includes(suffix))) || frames.find(s => s.refId === ref);
  const tf = s?.fields.find(f => f.type === 'time');
  const vf = s?.fields.find(f => f.type === 'number' && f.name.includes(suffix)) || s?.fields.find(f => f.type === 'number');
  const ts = values(tf), vs = values(vf);
  return vs.map((v,i) => [Number(ts[i]), numeric(v) ? Number(v) : null]).filter(p=>Number.isFinite(p[0])).sort((a,b)=>a[0]-b[0]);
};
const down = traffic('A'), up = traffic('B');
const last = data => data.filter(p=>p[1] !== null).at(-1)?.[1];
const rate = v => {
  if (!Number.isFinite(v)) return 'Sem dados';
  const units = ['b/s','kb/s','Mb/s','Gb/s']; let i=0;
  while (Math.abs(v)>=1000 && i<3) {v/=1000; i++;}
  return v.toLocaleString('pt-BR',{maximumFractionDigits:1})+' '+units[i];
};
let rows=[];
for (const s of frames.filter(s=>s.refId==='C')) {
  const fields=Object.fromEntries(s.fields.map(f=>[f.name,values(f)]));
  for(let i=0;i<(fields.ip||[]).length;i++) {
    if (!numeric(fields.total_bps?.[i]) || !numeric(fields.download_bps?.[i]) || !numeric(fields.upload_bps?.[i])) continue;
    rows.push({ip:String(fields.ip[i]),user:String(fields.user?.[i]||'-'),
      down:Number(fields.download_bps?.[i]||0),up:Number(fields.upload_bps?.[i]||0),total:Number(fields.total_bps[i])});
  }
}
rows=rows.filter(r=>r.total>0).sort((a,b)=>b.total-a.total).slice(0,5);
const ages=frames.filter(s=>s.refId==='D').flatMap(s=>s.fields.filter(f=>f.type==='number').flatMap(values)).filter(numeric).map(Number);
const age=ages.at(-1);
const ageText=Number.isFinite(age) ? (age<60?Math.round(age)+' s':Math.round(age/60)+' min') : 'sem coleta';
const labelWidth = Math.min(175,Math.round(w*0.36));
const text=(x,y,t,size=13,color=fg,weight=400)=>({type:'text',left:x,top:y,silent:true,style:{text:t,fill:color,fontSize:size,fontWeight:weight,fontFamily:'Inter, sans-serif'}});
const band={type:'rect',left:0,top:0,silent:true,shape:{width:w,height:46},style:{fill:operator==='LINK A'?'#174F73':'#145E61'}};
const graphics=[band,text(20,11,operator,22,'#FFFFFF',600),
  {...text(0,16,wan.toUpperCase(),12,'#DCEFF7'),left:undefined,right:20},
  text(20,66,'Download',13,blue),text(Math.round(w*0.54),66,'Upload',13,purple),
  text(20,88,rate(last(down)),w<420?26:34,fg,500),text(Math.round(w*0.54),88,rate(last(up)),w<420?26:34,fg,500),
  text(20,141,'Última leitura acima · tendência no período',12,muted),
  {type:'line',shape:{x1:20,y1:282,x2:w-20,y2:282},silent:true,style:{stroke:line,lineWidth:1}},
  text(20,302,'Maiores consumidores',19,fg,600),
  text(20,330,'Top 5 · clique no usuário para detalhar',12,muted),
  text(20,h-44,'Ranking: amostra IPv4, não o total do link.',11,muted),
  {...text(0,h-21,'Coleta: '+ageText+(Number.isFinite(age)?' atrás':''),11,Number.isFinite(age)&&age<90?muted:'#F5B86E'),left:undefined,right:20}
];
if(!rows.length)graphics.push(text(20,390,'Sem amostra recente de consumidores',14,muted));
chart.off('click');
chart.on('click', params => {
  const index=params.componentType==='yAxis'?Number(params.value):params.dataIndex;
  if(params.componentType!=='yAxis' && !(params.componentType==='series' && params.seriesIndex>=2))return;
  const row=rows[index];
  if(!row || !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(row.ip))return;
  context.grafana.locationService.partial({'var-origem':row.ip,'var-wan':wan,viewPanel:'panel-55'},false);
});
const escape = s => String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
return {
  backgroundColor:'transparent',animation:false,graphic:graphics,
  grid:[{left:20,right:24,top:170,height:88},{left:labelWidth,right:88,top:365,height:Math.min(220,h-410)}],
  tooltip:{trigger:'axis',confine:true,backgroundColor:dark?'#202631':'#FFFFFF',borderColor:line,textStyle:{color:fg},
    formatter:ps=>{
      const bar=ps.find(p=>p.seriesIndex>=2);
      if(bar){const r=rows[bar.dataIndex];if(!r)return '';return escape(r.user==='-'?r.ip:r.user)+'<br>'+escape(r.ip)+'<br>Download: '+rate(r.down)+'<br>Upload: '+rate(r.up)+'<br>Total estimado: '+rate(r.total);}
      const date=ps[0]?.axisValue;return new Date(date).toLocaleString('pt-BR')+'<br>'+ps.map(p=>escape(p.seriesName)+': '+rate(p.value[1])).join('<br>');
    }},
  xAxis:[{type:'time',gridIndex:0,axisLine:{show:false},axisTick:{show:false},splitLine:{show:false},axisLabel:{color:muted,fontSize:10,hideOverlap:true,formatter:value=>new Date(value).toISOString().slice(11,16)},splitNumber:3},
    {type:'value',gridIndex:1,show:false,min:0}],
  yAxis:[{type:'value',gridIndex:0,show:false,min:0},
    {type:'category',triggerEvent:true,gridIndex:1,inverse:true,data:Array.from({length:5},(_,i)=>String(i)),axisLine:{show:false},axisTick:{show:false},
      axisLabel:{color:fg,align:'right',margin:12,width:labelWidth-28,overflow:'truncate',fontSize:13,
        formatter:i=>{const r=rows[Number(i)];if(!r)return '';return r.user==='-'?r.ip+'\n{ip|Não identificado}':r.user+'\n{ip|'+r.ip+'}';},
        rich:{ip:{fontSize:11,color:muted,lineHeight:20}}}}],
  series:[
    {name:'Download',type:'line',xAxisIndex:0,yAxisIndex:0,data:down,showSymbol:false,connectNulls:false,lineStyle:{width:2,color:blue},itemStyle:{color:blue},areaStyle:{color:blue,opacity:0.09}},
    {name:'Upload',type:'line',xAxisIndex:0,yAxisIndex:0,data:up,showSymbol:false,connectNulls:false,lineStyle:{width:2,color:purple},itemStyle:{color:purple}},
    {name:'Download estimado',type:'bar',xAxisIndex:1,yAxisIndex:1,stack:'traffic',barWidth:13,data:Array.from({length:5},(_,i)=>rows[i]?.down ?? null),itemStyle:{color:blue}},
    {name:'Upload estimado',type:'bar',xAxisIndex:1,yAxisIndex:1,stack:'traffic',barWidth:13,data:Array.from({length:5},(_,i)=>rows[i]?.up ?? null),itemStyle:{color:purple},
      label:{show:true,position:'right',distance:9,color:fg,fontSize:12,formatter:p=>rows[p.dataIndex]?rate(rows[p.dataIndex].total):''}}
  ]
};
