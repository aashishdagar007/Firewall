import { PresentationFile, FileBlob } from '@oai/artifact-tool';
const p=await PresentationFile.importPptx(await FileBlob.load('D:/AASHISH/Projects/Firewall/deliverables/Aashish_Dagar_Internship_Presentation.pptx'));
const r=await p.inspect({kind:'slide,textbox,shape',maxChars:100000});
for(const ln of r.ndjson.split('\n')){if(!ln)continue;const x=JSON.parse(ln);if([4,6].includes(x.slideIndex))console.log(ln)}
