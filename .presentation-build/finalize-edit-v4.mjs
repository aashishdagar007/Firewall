import path from 'node:path';
import {pathToFileURL} from 'node:url';
const {finalizePresentation}=await import(pathToFileURL('C:/Users/cra9m/.codex/plugins/cache/openai-primary-runtime/presentations/26.1112.11217/skills/presentations/container_tools/artifact_tool_utils.mjs').href);
const workspaceDir='D:/AASHISH/Projects/Firewall';
const skillDir='C:/Users/cra9m/.codex/plugins/cache/openai-primary-runtime/presentations/26.1112.11217/skills/presentations';
const candidatePath=path.join(workspaceDir,'.presentation-build','Aashish_Dagar_Internship_Presentation_draft_v4.pptx');
const finalPath=path.join(workspaceDir,'deliverables','Aashish_Dagar_Internship_Presentation_revised.pptx');
const stagingDir=path.join(workspaceDir,'.presentation-build','.codex-finalizer');
const result=await finalizePresentation({
 explicitTotalSlideCount:8,
 requiredNativeTableOwnerSlides:[],requiredNativeChartOwnerSlides:[],
 workspaceDir,candidatePath,finalPath,
 pythonExecutable:'C:/Users/cra9m/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',
 integrityValidatorPath:path.join(skillDir,'container_tools/inspect_presentation_package_integrity.py'),
 layoutValidatorPath:path.join(skillDir,'container_tools/inspect_presentation_layout_geometry.py'),
 layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit'],
 fontPolicy:{basis:'design',families:['Arial']},
 verifyArtifactToolImport:true,
 receiptPath:path.join(stagingDir,'Aashish_Dagar_Internship_Presentation_revised.validation.json')
});
console.log(JSON.stringify(result));



