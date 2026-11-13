import fs from 'node:fs/promises';
import { Presentation, PresentationFile } from '@oai/artifact-tool';
import path from 'node:path';

const ROOT='D:/AASHISH/Projects/Firewall';
const BUILD=path.join(ROOT,'.presentation-build');
const OUT=path.join(ROOT,'deliverables');
await fs.mkdir(BUILD,{recursive:true}); await fs.mkdir(OUT,{recursive:true});
const pptxPath=path.join(OUT,'Aashish_Dagar_Internship_Presentation.pptx');
const W=1280,H=720;
const C={bg:'#081018',bg2:'#0d1922',panel:'#101f29',panel2:'#142731',line:'#29414b',mint:'#65e0c1',mint2:'#b6f2e3',white:'#eff6f5',muted:'#9eb2b6',dim:'#6f888e',gold:'#edc783',red:'#f08c8d',blue:'#81b9e8'};
const FONT='Aptos';
const p=Presentation.create({slideSize:{width:W,height:H}});
const none={style:'solid',fill:'none',width:0};
function rect(s,x,y,w,h,fill,opts={}){return s.shapes.add({geometry:opts.radius?'roundRect':'rect',name:opts.name,position:{left:x,top:y,width:w,height:h},fill,line:opts.stroke?{style:'solid',fill:opts.stroke,width:opts.strokeW??1}:none,borderRadius:opts.radius??undefined});}
function text(s,txt,x,y,w,h,size,color,opts={}){const sh=s.shapes.add({geometry:'textbox',name:opts.name,position:{left:x,top:y,width:w,height:h},fill:'none',line:none});sh.text=txt;sh.text.style={fontFamily:FONT,fontSize:size,color,bold:!!opts.bold,alignment:opts.align??'left',verticalAlignment:opts.valign??'middle',wrap:true,...(opts.italic?{italic:true}:{})};sh.text.insets=0;return sh;}
function line(s,x,y,w,color=C.line,th=1){s.shapes.add({geometry:'line',position:{left:x,top:y,width:w,height:0},fill:'none',line:{style:'solid',fill:color,width:th}})}
function dot(s,x,y,color=C.mint,r=5){s.shapes.add({geometry:'ellipse',position:{left:x-r,top:y-r,width:2*r,height:2*r},fill:color,line:none})}
function base(section,n,title,sub=''){
 const s=p.slides.add();s.background.fill=C.bg;
 rect(s,0,0,10,H,C.mint);
 text(s,'AEGIS XII  /  INTERNSHIP PRESENTATION',56,30,600,18,12,C.dim,{bold:true});
 text(s,section.toUpperCase(),1050,30,170,18,11,C.mint,{bold:true,align:'right'});
 text(s,title,56,78,1155,58,36,C.white,{bold:true});
 if(sub)text(s,sub,58,140,1120,32,17,C.muted);
 line(s,56,674,1168,C.line,1);text(s,'AASHISH DAGAR  •  SEAMLESS DEV PVT. LTD.',56,681,800,18,10,C.dim,{bold:true});text(s,String(n).padStart(2,'0')+' / 08',1120,681,100,18,10,C.dim,{align:'right'});
 return s;
}
function card(s,x,y,w,h,title,body,accent=C.mint){
 rect(s,x,y,w,h,C.panel,{radius:14,stroke:C.line});rect(s,x,y,5,h,accent,{radius:2});
 text(s,title,x+24,y+20,w-48,30,20,C.white,{bold:true});text(s,body,x+24,y+61,w-48,h-78,15,C.muted,{valign:'top'});
}
function pill(s,label,x,y,w,color=C.mint){rect(s,x,y,w,28,'#142d32',{radius:14,stroke:'#2a5252'});text(s,label,x+8,y+2,w-16,23,11,color,{bold:true,align:'center'});}

// 1 Cover
{
 const s=p.slides.add();s.background.fill=C.bg;
 rect(s,0,0,10,H,C.mint);rect(s,840,0,440,H,C.bg2);
 // concentric shield/packet motif
 for(let i=0;i<4;i++){const r=250-i*48;s.shapes.add({geometry:'ellipse',position:{left:930-r/2,top:346-r/2,width:r,height:r},fill:'none',line:{style:'solid',fill:i===0?'#1e3a43':'#17303a',width:2}})}
 // shield polygon as native custom shape
 s.shapes.add({geometry:'custom',position:{left:945,top:235,width:180,height:220},fill:'#12362f',line:{style:'solid',fill:C.mint,width:3},customPaths:[{width:180,height:220,commands:[{moveTo:{x:90,y:0}},{lineTo:{x:170,y:30}},{lineTo:{x:160,y:130}},{lineTo:{x:90,y:210}},{lineTo:{x:20,y:130}},{lineTo:{x:10,y:30}},{close:{}}]}]});
 text(s,'AEGIS XII  •  WEB DEVELOPER INTERNSHIP',64,62,700,24,13,C.mint,{bold:true});
 text(s,'Internship\n& Website Project',64,154,730,158,55,C.white,{bold:true,valign:'top'});
 text(s,'A project overview of the AEGIS XII firewall website and product',67,337,695,58,21,C.muted,{valign:'top'});
 line(s,67,423,650,C.line,2);
 text(s,'AASHISH DAGAR',67,452,540,44,27,C.white,{bold:true});
 text(s,'Enrollment No. 50827902724',67,502,540,28,17,C.mint2,{bold:true});
 text(s,'Company  ·  Seamless Dev Pvt. Ltd.',67,546,650,28,18,C.muted);
 text(s,'Topics  ·  Internship  |  Website  |  Features  |  Technology  |  Learning',67,596,730,38,14,C.muted);
 text(s,'15 JUN — 14 AUG 2026',67,660,440,22,12,C.dim,{bold:true});
 s.speakerNotes.text='Opening slide. The certificate states the internship ran from 15 June to 14 August 2026 at Seamless Dev Pvt. Ltd. The project material identifies the firewall product and its website as AEGIS XII.';
}
// 2 Internship context
{
 const s=base('Internship',2,'Internship at Seamless Dev Pvt. Ltd.','Web Developer  •  15 June – 14 August 2026');
 text(s,'A two-month placement with practical exposure to web development and team-based product work.',58,196,660,78,24,C.white,{bold:true,valign:'top'});
 card(s,58,315,348,220,'Role','Web Developer\n\nHands-on exposure to web application tasks and development-related activities.',C.mint);
 card(s,432,315,348,220,'Team environment','Worked under the guidance of the technical team and collaborated with team members.',C.blue);
 card(s,806,315,408,220,'Internship focus','Applied modern web development practices and tools while taking on assigned responsibilities.',C.gold);
 pill(s,'CERTIFICATE CONFIRMED',58,579,205,C.mint);
 text(s,'Source: Internship completion certificate dated 14 August 2026',58,624,720,24,12,C.dim);
 s.speakerNotes.text='The internship certificate confirms the role, company, dates, and general scope. It does not name specific assigned website deliverables; the website and product slides describe the project material in the workspace.';
}
// 3 Site / product overview
{
 const s=base('Website',3,'AEGIS XII website and product','A public product site introduces the firewall and guides Windows users to the download.');
 s.images.add({blob:new Uint8Array(await fs.readFile(path.join(BUILD,'website-hero.png'))),contentType:'image/png',alt:'Screenshot of the AEGIS XII public website showing product introduction and feature sections',fit:'cover',position:{left:58,top:202,width:720,height:390},geometry:'roundRect',borderRadius:14});
 rect(s,800,202,414,390,C.panel,{radius:14,stroke:C.line});
 text(s,'PUBLIC WEBSITE',828,227,300,22,12,C.mint,{bold:true});
 text(s,'AEGIS XII',828,263,340,44,31,C.white,{bold:true});
 text(s,'“A firewall that stays out of the way.”',828,315,338,56,20,C.muted,{italic:true,valign:'top'});
 line(s,828,389,350,C.line);
 text(s,'Main sections',828,411,330,24,16,C.white,{bold:true});
 text(s,'•  Features\n•  How it works\n•  Download and quick start\n•  Version and system requirements',828,449,355,118,15,C.muted,{valign:'top'});
 text(s,'The marketing site is separate from the local firewall dashboard.',58,612,950,27,15,C.gold,{bold:true});
 s.speakerNotes.text='This screenshot is rendered from frontend/website/index.html. The website describes AEGIS XII Version 1.0 for Windows 10/11. The workspace also contains a separate React/Vite dashboard served by the backend.';
}
// 4 Features
{
 const s=base('Product',4,'What AEGIS XII offers','The website presents controls for inspecting traffic and shaping firewall policy.');
 const data=[
  ['Packet inspection','Checks traffic against application-layer rules and drops packets matching a block rule.',C.mint],
  ['Process map','Connects network activity with the program that opened each socket.',C.blue],
  ['Plain-text rules','Configure IP, port, protocol, and process rules; changes reload without a restart.',C.gold],
  ['Country & range blocks','Limit traffic using country blocks or CIDR ranges.',C.mint],
  ['Timed bans','Temporarily ban addresses that trigger scan or flood rules.',C.red],
  ['Quiet operation','Runs in the background; the local dashboard opens in a browser.',C.blue],
 ];
 data.forEach((d,i)=>{const x=58+(i%3)*394,y=211+Math.floor(i/3)*205;card(s,x,y,366,174,d[0],d[1],d[2]);text(s,String(i+1).padStart(2,'0'),x+300,y+21,42,22,12,C.dim,{bold:true,align:'right'});});
 text(s,'Website copy describes the product; enforcement requires administrator access.',58,636,1000,22,14,C.gold,{bold:true});
 s.speakerNotes.text='Feature descriptions follow the project website copy. The website specifically notes that administrator access is required for packet enforcement and that the current Windows build enforces IPv4 while blocking IPv6.';
}
// 5 Workflow
{
 const s=base('Workflow',5,'How the firewall works','A simple packet path links capture, policy decisions, and an observable outcome.');
 const labels=[['01','CAPTURE','Inspect packets as they arrive at the Windows network adapter.'],['02','DECIDE','Evaluate rules, country blocks, rate limits, and detection heuristics.'],['03','ACT','Allow or drop traffic; record the decision in the event log and dashboard.']];
 const xs=[70,468,866];
 labels.forEach((d,i)=>{
  const x=xs[i];rect(s,x,258,332,238,C.panel,{radius:16,stroke:C.line});
  text(s,d[0],x+24,278,70,46,32,C.mint,{bold:true});
  text(s,d[1],x+24,344,280,34,21,C.white,{bold:true});
  text(s,d[2],x+24,390,280,78,15,C.muted,{valign:'top'});
  if(i<2){line(s,x+332,377,66,C.mint,3);s.shapes.add({geometry:'triangle',position:{left:x+390,top:368,width:18,height:18,rotation:90},fill:C.mint,line:none});}
 });
 pill(s,'NETWORK TRAFFIC',71,554,152,C.dim);pill(s,'POLICY + HEURISTICS',469,554,190,C.dim);pill(s,'LOG + DASHBOARD',867,554,176,C.dim);
 text(s,'The web page explains this flow; the firewall engine performs packet enforcement.',58,618,1030,25,15,C.muted);
 s.speakerNotes.text='The capture-decide-act sequence is drawn from the public website how-it-works section. It is a high-level product flow, not a claim that all detection features are fully qualified on every platform.';
}
// 6 Website and dashboard
{
 const s=base('Interfaces',6,'Two web experiences, two audiences','The public site explains the product; the local dashboard helps operate it.');
 rect(s,58,217,552,351,C.panel,{radius:16,stroke:C.line});
 text(s,'01  PUBLIC WEBSITE',84,241,400,24,13,C.mint,{bold:true});
 text(s,'Discover & download',84,280,440,38,27,C.white,{bold:true});
 text(s,'• Product features and workflow\n• Version and Windows requirements\n• Quick-start installation steps\n• Download link and access notes',84,339,478,132,17,C.muted,{valign:'top'});
 pill(s,'FRONTEND / WEBSITE',84,514,185,C.dim);
 rect(s,670,217,544,351,C.panel,{radius:16,stroke:C.line});
 text(s,'02  LOCAL DASHBOARD',696,241,400,24,13,C.blue,{bold:true});
 text(s,'Monitor & manage',696,280,440,38,27,C.white,{bold:true});
 text(s,'• Packet, allowed, and blocked counts\n• Active connections and traffic activity\n• Policy rule list\n• API-backed refresh and status',696,339,476,132,17,C.muted,{valign:'top'});
 pill(s,'FRONTEND / UI  +  BACKEND API',696,514,259,C.dim);
 line(s,610,391,60,C.line,3);
 text(s,'Dashboard live data depends on the firewall API being available.',58,613,1000,27,15,C.gold,{bold:true});
 s.speakerNotes.text='The repository separates frontend/website (public product information) and frontend/ui (React/Vite management interface). Dashboard code requests statistics, packets, and rules from the local API and shows an unavailable message if the backend is not running.';
}
// 7 Technology & architecture
{
 const s=base('Technology',7,'Website and system architecture','The site and management UI sit alongside a C++ firewall engine and local API.');
 const blocks=[
  {x:58,w:336,title:'PUBLIC WEBSITE',sub:'HTML  •  CSS  •  JavaScript',body:'Product introduction\nFeature and download pages',color:C.mint},
  {x:442,w:370,title:'MANAGEMENT UI',sub:'React  •  Vite  •  Lucide',body:'Overview, statistics, rules\nand traffic activity',color:C.blue},
  {x:860,w:354,title:'FIREWALL BACKEND',sub:'C++17  •  HTTP API',body:'Packet capture and rule engine\nLocal API serves the dashboard',color:C.gold},
 ];
 blocks.forEach((b,i)=>{rect(s,b.x,247,b.w,230,C.panel,{radius:14,stroke:C.line});rect(s,b.x,247,b.w,7,b.color,{radius:3});text(s,b.title,b.x+22,277,b.w-44,28,16,C.white,{bold:true});text(s,b.sub,b.x+22,322,b.w-44,24,13,b.color,{bold:true});line(s,b.x+22,363,b.w-44,C.line);text(s,b.body,b.x+22,385,b.w-44,62,15,C.muted,{valign:'top'});if(i<2){line(s,b.x+b.w,359,48,C.mint,2);s.shapes.add({geometry:'triangle',position:{left:b.x+b.w+39,top:351,width:16,height:16,rotation:90},fill:C.mint,line:none});}});
 text(s,'Runtime notes',58,531,180,24,17,C.white,{bold:true});
 text(s,'Windows packet enforcement requires administrator access. The website identifies Windows 10/11; project docs describe Linux NFQUEUE support for the engine.',58,570,1115,60,15,C.muted,{valign:'top'});
 s.speakerNotes.text='Technology labels are drawn from source and project documentation: static public website in frontend/website; React/Vite UI in frontend/ui; C++17 firewall engine and embedded API. Linux NFQUEUE support is documented in README; the website focuses on Windows 10/11.';
}
// 8 Learning / conclusion
{
 const s=base('Outcome',8,'Internship takeaways','Web development connected product information, technical features, and the user journey.');
 const rows=[
  ['PRODUCT STORY','Explain what the firewall does in plain language and guide visitors to relevant details.'],
  ['USER JOURNEY','Connect discovery, feature review, download, and quick-start instructions.'],
  ['TECHNICAL CONTEXT','Relate website content to packet inspection, rule decisions, and a local dashboard.'],
  ['TEAM PRACTICE','Build practical experience through assigned web application work and technical-team collaboration.'],
 ];
 rows.forEach((r,i)=>{const y=218+i*88;text(s,String(i+1).padStart(2,'0'),62,y,48,30,16,C.mint,{bold:true});text(s,r[0],125,y,220,30,15,C.white,{bold:true});text(s,r[1],359,y,812,49,16,C.muted,{valign:'top'});line(s,125,y+64,1050,C.line);});
 rect(s,58,596,1156,54,'#123029',{radius:12,stroke:'#276050'});
 text(s,'Thank you',82,604,190,34,22,C.mint2,{bold:true});text(s,'Aashish Dagar  •  Seamless Dev Pvt. Ltd.  •  Web Developer Internship',274,604,850,34,15,C.white);
 s.speakerNotes.text='Close by summarizing the connection between the internship role and the AEGIS XII website/product context. The certificate reports general participation in development tasks, collaboration, learning, sincerity, and assigned responsibilities; the points here are framed as presentation takeaways from the project material.';
}

// Export slide previews and the editable PowerPoint.
for(let i=0;i<p.slides.items.length;i++){
 const b=await p.export({slide:p.slides.items[i],format:'png',scale:1});
 await fs.writeFile(path.join(BUILD,`slide-${String(i+1).padStart(2,'0')}.png`),new Uint8Array(await b.arrayBuffer()));
}
const draft=path.join(BUILD,'Aashish_Dagar_Internship_Presentation_draft.pptx');
const blob=await PresentationFile.exportPptx(p);await blob.save(draft);
const montage=await p.export({format:'webp',montage:true,scale:0.45});await fs.writeFile(path.join(BUILD,'montage.webp'),new Uint8Array(await montage.arrayBuffer()));
console.log(JSON.stringify({slides:p.slides.items.length,draft,pptxPath}));


