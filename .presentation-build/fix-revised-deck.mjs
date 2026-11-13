import fs from 'node:fs/promises';
import path from 'node:path';
import { PresentationFile, FileBlob } from '@oai/artifact-tool';
const root='D:/AASHISH/Projects/Firewall', build=path.join(root,'.presentation-build');
const p=await PresentationFile.importPptx(await FileBlob.load(path.join(build,'Aashish_Dagar_Internship_Presentation_draft_v3.pptx')));
const all=await p.inspect({kind:'textbox',maxChars:100000});
const rows=all.ndjson.trim().split('\n').map(JSON.parse);
const title=rows.find(r=>r.slideIndex===4&&r.position?.top===78);
if(!title)throw Error('Slide 5 title not found');p.resolve(title.id).text='Public website journey';
const subtitle=rows.find(r=>r.slideIndex===4&&r.position?.top===140);
p.resolve(subtitle.id).text='A visitor-facing guide introduces the product and helps users get started.';
p.slides.items[4].speakerNotes.text='This slide summarizes only visitor-facing sections shown on the public website: product introduction, features, a high-level explanation, and download guidance.';
for(const i of [4,6]){const b=await p.export({slide:p.slides.items[i],format:'png',scale:1});await fs.writeFile(path.join(build,`slide-${i+1}-final-check.png`),new Uint8Array(await b.arrayBuffer()));}
const draft=path.join(build,'Aashish_Dagar_Internship_Presentation_draft_v5.pptx');await(await PresentationFile.exportPptx(p)).save(draft);
console.log(JSON.stringify({slides:p.slides.items.length,draft}));
