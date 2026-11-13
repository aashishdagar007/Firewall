import { PresentationFile, FileBlob } from '@oai/artifact-tool';
const p=await PresentationFile.importPptx(await FileBlob.load('D:/AASHISH/Projects/Firewall/deliverables/Aashish_Dagar_Internship_Presentation.pptx'));
const r=await p.inspect({kind:'slide,textbox,shape',maxChars:24000}); console.log(r.ndjson);
