import { chromium } from 'playwright';
const b=await chromium.launch({headless:true,executablePath:'C:/Program Files (x86)/Microsoft/Edge/Application/157.0.4341.46/msedge.exe',args:['--no-sandbox']});
const page=await b.newPage({viewport:{width:1440,height:1100},deviceScaleFactor:1});
await page.goto('file:///D:/AASHISH/Projects/Firewall/frontend/website/index.html',{waitUntil:'networkidle'});
await page.screenshot({path:'D:/AASHISH/Projects/Firewall/.presentation-build/website.png',fullPage:true});
console.log(await page.title());await b.close();
