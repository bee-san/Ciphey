import p from '/opt/data/apps/hyperframes/node_modules/puppeteer-core/lib/puppeteer/puppeteer-core.js';
import fs from 'fs';
const W=ms=>new Promise(r=>setTimeout(r,ms));
const b=await p.launch({executablePath:'/opt/data/tools/chromium-1260/chrome-linux64/chrome',headless:true,args:['--no-sandbox','--disable-gpu']});
async function site({w,h,d=2,theme='dark',saved}){const c=await b.createBrowserContext();const pg=await c.newPage();if(saved)await pg.evaluateOnNewDocument(t=>localStorage.setItem('ciphey-theme',t),saved);await pg.setViewport({width:w,height:h,deviceScaleFactor:d});await pg.emulateMediaFeatures([{name:'prefers-color-scheme',value:theme}]);await pg.goto('https://bee-san.github.io/Ciphey/',{waitUntil:'networkidle0'});return pg}
async function run(pg,t){await pg.focus('#input');await pg.evaluate(t=>document.execCommand('insertText',false,t),t);await W(200);await pg.click('#identify');await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900)}
const rect=(pg,q)=>pg.evaluate(q=>[...document.querySelectorAll(q)].map(e=>{const r=e.getBoundingClientRect();return[r.x,r.y,r.width,r.height,e.innerText?.slice(0,60)]}),q);
const log={};
// 1 five encodings, wide
for(const [n,w,h] of [['wide',1280,900],['mid',760,900]]){const pg=await site({w,h});await pg.screenshot({path:`cap/${n}-empty.png`});
 const ex=await pg.evaluate(()=>[...document.querySelectorAll('#examples [data-example]')].map(e=>[e.dataset.example,e.innerText]));log.ex=ex;
 await pg.click('#examples [data-example]:last-child').catch(()=>{});
 await pg.evaluate(()=>{const a=[...document.querySelectorAll('#examples [data-example]')];a[a.length-1].click()});
 await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900);
 await pg.screenshot({path:`cap/${n}-five.png`});await pg.click('#path-only');await W(500);await pg.screenshot({path:`cap/${n}-five-path.png`,fullPage:true});log[n]={card:await rect(pg,'.answer__card'),graph:await rect(pg,'#graph'),box:await rect(pg,'#graph .box')};await pg.close()}
// 2 identify
const ids={jwt:null,ip:'192.168.0.1',md5:null,uuid:'123e4567-e89b-12d3-a456-426614174000',aws:null,email:'hello@example.com',mac:'00:1A:2B:3C:4D:5E',btc:'1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',yt:'https://www.youtube.com/watch?v=dQw4w9WgXcQ',flag:'flag{this_is_fine}'};
for(const [k,t] of Object.entries(ids)){const pg=await site({w:640,h:900});
 if(t)await run(pg,t);else{await pg.click(`#examples [data-example="${k}"]`);await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900)}
 const c=await pg.$('.answer__card');await c.screenshot({path:`cap/id-${k}.png`});log['id-'+k]=await rect(pg,'.answer__card');await pg.close()}
// 3 themes
for(const t of ['light','miku','barbie','lumon','evangelion','nerv','girly','tron-legacy','tron-clu','tron-encom','capptucin','darcula']){const pg=await site({w:1100,h:760,d:1.5,saved:t==='light'?undefined:t,theme:t==='light'?'light':'dark'});
 await pg.evaluate(()=>document.querySelector('#examples [data-example="base64x3"]').click());await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900);await pg.evaluate(()=>document.fonts.ready);
 await pg.screenshot({path:`cap/theme-${t}.png`});log['t-'+t]=await pg.evaluate(()=>document.documentElement.dataset.theme);await pg.close()}
fs.writeFileSync('cap/log.json',JSON.stringify(log,null,1));console.log(JSON.stringify(log).slice(0,7000));await b.close();
