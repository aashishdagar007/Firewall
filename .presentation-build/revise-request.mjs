import fs from 'node:fs/promises';
import path from 'node:path';
import { PresentationFile, FileBlob } from '@oai/artifact-tool';
const ROOT='D:/AASHISH/Projects/Firewall';
const BUILD=path.join(ROOT,'.presentation-build');
const src=path.join(ROOT,'deliverables','Aashish_Dagar_Internship_Presentation.pptx');
const p=await PresentationFile.importPptx(await FileBlob.load(src));
const all=await p.inspect({kind:'slide,textbox,shape',maxChars:100000});
const records=all.ndjson.trim().split('\n').map(JSON.parse);
const target=ids=>ids.map(id=>p.resolve(id));
const slide5=p.slides.items[4];
// Remove the old internal capture/decision/action workflow and its related labels.
for(const r of records.filter(x=>x.slideIndex===4&&x.position?.top>=250&&x.position?.top<660))p.resolve(r.id).delete();
const subtitle5=records.find(x=>x.slideIndex===4&&x.position?.top===140&&x.kind==='textbox');
p.resolve(subtitle5.id).text='A visitor-facing guide introduces the product and helps users get started.';
p.resolve('sh/cf2tcr61').text='PUBLIC SITE';
function addRect(s,x,y,w,h,fill,stroke='#29414B',radius=14){return s.shapes.add({geometry:'roundRect',position:{left:x,top:y,width:w,height:h},fill,line:{style:'solid',fill:stroke,width:1},borderRadius:radius});}
function addText(s,t,x,y,w,h,size,color,{bold=false,align='left'}={}){const q=s.shapes.add({geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:{style:'solid',fill:'none',width:0}});q.text=t;q.text.style={fontFamily:'Arial',fontSize:size,color,bold,alignment:align};q.text.insets=0;return q;}
function addLine(s,x,y,w,color='#29414B'){s.shapes.add({geometry:'line',position:{left:x,top:y,width:w,height:0},fill:'none',line:{style:'solid',fill:color,width:1}})}
const items=[
 ['01','HOME','A clear introduction to AEGIS XII and its purpose.','#65E0C1'],
 ['02','FEATURES','A concise overview of the product’s user-facing capabilities.','#81B9E8'],
 ['03','HOW IT WORKS','A high-level explanation of the product experience.','#EDC783'],
 ['04','DOWNLOAD','Version details and quick-start guidance for visitors.','#F08C8D']
];
items.forEach((d,i)=>{const x=58+i*294;addRect(slide5,x,250,270,250,'#101F29');addText(slide5,d[0],x+22,274,48,36,24,d[3],{bold:true});addText(slide5,d[1],x+22,329,226,30,18,'#EFF6F5',{bold:true});addLine(slide5,x+22,374,226);addText(slide5,d[2],x+22,397,226,72,15,'#9EB2B6');});
addRect(slide5,58,544,1156,62,'#142D32','#2A5252',12);addText(slide5,'PUBLIC WEBSITE',80,560,180,24,13,'#65E0C1',{bold:true});addText(slide5,'Product information and setup guidance for visitors',267,556,890,34,16,'#EFF6F5');
slide5.speakerNotes.text='This slide summarizes only visitor-facing sections shown on the public website: product introduction, features, a high-level explanation, and download guidance.';

const slide7=p.slides.items[6];
p.resolve('sh/ydkbm5sv').text='Website and system';
p.resolve('sh/zedcfa9g').text='Two interfaces in the AEGIS XII project.';
p.resolve('sh/dcbud0ra').text='OVERVIEW';
p.resolve('sh/nyh4jupo').text='The public website introduces the product; the management interface presents its user-facing overview.';
p.resolve('sh/ozq5szq9').text='Project interfaces';
// Remove the backend card and its connecting arrow, leaving the two requested interfaces.
for(const id of ['sh/r2dkrq5g','sh/s3ml0v61','sh/d4f2t0nm','sh/e5o32lor','sh/f6xkvq5c','sh/p0zmlk7u','sh/50v2pgna','sh/q143ylov'])p.resolve(id).delete();
// Rebalance the two remaining interface cards across the slide.
const updates={
 'sh/fi9c369c':{left:120,top:247,width:460,height:230},'sh/baxkjqlk':{left:120,top:247,width:460,height:7},
 'sh/a9ojq5kz':{left:145,top:277,width:410,height:28},'sh/xcz2l03q':{left:145,top:322,width:410,height:24},'sh/cbq1sv25':{left:145,top:363,width:410,height:0},'sh/n6x0fqlo':{left:145,top:385,width:410,height:62},
 'sh/o761ov2t':{left:700,top:247,width:460,height:230},'sh/f2d0b6lc':{left:700,top:247,width:460,height:7},
 'sh/eh4jil4r':{left:725,top:277,width:410,height:28},'sh/id4ju1oz':{left:725,top:322,width:410,height:24},'sh/jedkn654':{left:725,top:363,width:410,height:0},'sh/4fm1wb6p':{left:725,top:385,width:410,height:62}
};
for(const [id,pos] of Object.entries(updates))p.resolve(id).position=pos;
// The remaining UI is a separate interface, so remove the old directional connector between the cards.
p.resolve('sh/25ojml43').delete();p.resolve('sh/p8fih03e').delete();
slide7.speakerNotes.text='This slide describes the two project interfaces at a user-facing level: the public website and the management UI.';
for(const i of [4,6]){const b=await p.export({slide:p.slides.items[i],format:'png',scale:1});await fs.writeFile(path.join(BUILD,`slide-${i+1}-revised.png`),new Uint8Array(await b.arrayBuffer()));}
const draft=path.join(BUILD,'Aashish_Dagar_Internship_Presentation_draft_v3.pptx');
await (await PresentationFile.exportPptx(p)).save(draft);
console.log(JSON.stringify({slides:p.slides.items.length,draft}));
