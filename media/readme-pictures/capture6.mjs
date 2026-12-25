import p from '/opt/data/apps/hyperframes/node_modules/puppeteer-core/lib/puppeteer/puppeteer-core.js';
import fs from 'fs';
const W=ms=>new Promise(r=>setTimeout(r,ms));
const b=await p.launch({executablePath:'/opt/data/tools/chromium-1260/chrome-linux64/chrome',headless:true,args:['--no-sandbox','--disable-gpu']});
async function site({w,h,d=2,theme='dark',saved}){const c=await b.createBrowserContext();const pg=await c.newPage();if(saved)await pg.evaluateOnNewDocument(t=>localStorage.setItem('ciphey-theme',t),saved);await pg.setViewport({width:w,height:h,deviceScaleFactor:d});await pg.emulateMediaFeatures([{name:'prefers-color-scheme',value:theme}]);await pg.goto('https://bee-san.github.io/Ciphey/',{waitUntil:'networkidle0'});return pg}
async function run(pg,t){await pg.focus('#input');await pg.evaluate(t=>document.execCommand('insertText',false,t),t);await W(200);await pg.click('#identify');await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900)}
const rect=(pg,q)=>pg.evaluate(q=>[...document.querySelectorAll(q)].map(e=>{const r=e.getBoundingClientRect();return[r.x,r.y,r.width,r.height,e.innerText?.slice(0,60)]}),q);
const log={};
let pg=await site({w:760,h:2400,d:3});await pg.evaluate(()=>document.querySelector('#examples [data-example="ctf-flag"]').click());await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900);
await pg.evaluate(()=>document.querySelectorAll('#graph .box')[1].click());await W(1500);await pg.screenshot({path:'cap/hand-list.png'});
log.find=await rect(pg,'#find-decoder');log.cont=await rect(pg,'#panel .button--primary');log.ways=(await rect(pg,'#panel .way')).filter(r=>r[3]>0);
await pg.evaluate(()=>[...document.querySelectorAll('#panel .way')].find(e=>e.offsetParent&&/^Atbash/.test(e.innerText)).click());await W(1500);await pg.mouse.move(2,2);await pg.evaluate(()=>scrollTo(0,0));await W(300);await pg.screenshot({path:'cap/hand-graph.png'});log.graph=await rect(pg,'#graph');log.box=await rect(pg,'#graph .box');log.t=await pg.evaluate(()=>[document.querySelector('#panel').innerText.slice(0,120),document.documentElement.scrollHeight]);
log.ways=log.ways.slice(0,8);console.log(JSON.stringify(log));await b.close();
