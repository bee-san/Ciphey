import p from '/opt/data/apps/hyperframes/node_modules/puppeteer-core/lib/puppeteer/puppeteer-core.js';
import fs from 'fs';
const W=ms=>new Promise(r=>setTimeout(r,ms));
const b=await p.launch({executablePath:'/opt/data/tools/chromium-1260/chrome-linux64/chrome',headless:true,args:['--no-sandbox','--disable-gpu']});
async function site({w,h,d=2,theme='dark',saved}){const c=await b.createBrowserContext();const pg=await c.newPage();if(saved)await pg.evaluateOnNewDocument(t=>localStorage.setItem('ciphey-theme',t),saved);await pg.setViewport({width:w,height:h,deviceScaleFactor:d});await pg.emulateMediaFeatures([{name:'prefers-color-scheme',value:theme}]);await pg.goto('https://bee-san.github.io/Ciphey/',{waitUntil:'networkidle0'});return pg}
async function run(pg,t){await pg.focus('#input');await pg.evaluate(t=>document.execCommand('insertText',false,t),t);await W(200);await pg.click('#identify');await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900)}
const rect=(pg,q)=>pg.evaluate(q=>[...document.querySelectorAll(q)].map(e=>{const r=e.getBoundingClientRect();return[r.x,r.y,r.width,r.height,e.innerText?.slice(0,60)]}),q);
const log={};
for(const t of ['barbie','evangelion','miku','tron-legacy','lumon','girly','nerv','light']){const pg=await site({w:660,h:470,d:2.5,saved:t==='light'?undefined:t,theme:t==='light'?'light':'dark'});
 await pg.evaluate(()=>document.querySelector('#examples [data-example="base64x3"]').click());await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(1200);await pg.evaluate(()=>{document.fonts.ready;scrollTo(0,0)});await pg.mouse.move(2,2);
 await pg.screenshot({path:`cap/mini-${t}.png`});await pg.close()}
await b.close();
