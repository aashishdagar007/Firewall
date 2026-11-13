import { chromium } from 'playwright';
const b=await chromium.launch({headless:true,executablePath:'C:/Program Files (x86)/Microsoft/Edge/Application/157.0.4341.46/msedge.exe',args:['--no-sandbox']});
const page=await b.newPage({viewport:{width:1440,height:800},deviceScaleFactor:1});
await page.goto('file:///D:/AASHISH/Projects/Firewall/frontend/website/index.html',{waitUntil:'networkidle'});
await page.screenshot({path:'D:/AASHISH/Projects/Firewall/.presentation-build/website-hero.png',clip:{x:0,y:0,width:1440,height:800}});
await b.close();
