import fs from 'node:fs/promises';
import path from 'node:path';
import { PresentationFile, FileBlob } from '@oai/artifact-tool';
const input='D:/AASHISH/Projects/Firewall/deliverables/Aashish_Dagar_Internship_Presentation.pptx';
const p=await PresentationFile.importPptx(await FileBlob.load(input));
const found=await p.inspect({kind:'textbox',search:'The marketing site is separate from the local firewall dashboard.',maxChars:2500});
console.log(found.ndjson);
