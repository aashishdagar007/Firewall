import { PresentationFile, FileBlob } from '@oai/artifact-tool';
const p=await PresentationFile.importPptx(await FileBlob.load('D:/AASHISH/Projects/Firewall/deliverables/Aashish_Dagar_Internship_Presentation.pptx'));
for(const i of [4,6]){
 const s=p.slides.items[i];
 const r=await p.inspect({kind:'textbox,shape',target:{id:s.id,beforeLines:0,afterLines:150},maxChars:12000});
 console.log('SLIDE',i+1,s.id,r.ndjson);
}
