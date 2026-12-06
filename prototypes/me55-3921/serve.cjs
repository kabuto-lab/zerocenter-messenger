// Local preview only. Whitelisting keeps development notes and review evidence private.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const root=__dirname;
const files={
  '/':'index.html','/index.html':'index.html','/styles.css':'styles.css',
  '/materials.css':'materials.css','/app.js':'app.js','/assets/vk-icons.js':'assets/vk-icons.js',
  '/assets/fonts/JetBrainsMono-Variable.woff2':'assets/fonts/JetBrainsMono-Variable.woff2',
  '/assets/demo-qr.svg':'assets/demo-qr.svg','/assets/profile-qr.svg':'assets/profile-qr.svg',
  '/assets/licenses/VK-Icons-LICENSE.txt':'assets/licenses/VK-Icons-LICENSE.txt',
  '/assets/licenses/JetBrainsMono-OFL.txt':'assets/licenses/JetBrainsMono-OFL.txt'
};
const types={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.svg':'image/svg+xml','.woff2':'font/woff2','.txt':'text/plain; charset=utf-8'};
const server=http.createServer((req,res)=>{
  const pathname=new URL(req.url,'http://127.0.0.1').pathname;
  const file=files[pathname];
  if(!file){res.writeHead(404,{'Content-Type':'text/plain; charset=utf-8'});res.end('Not found');return;}
  fs.readFile(path.join(root,file),(err,data)=>{
    if(err){res.writeHead(404);res.end('Not found');return;}
    res.writeHead(200,{'Content-Type':types[path.extname(file)],'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'"});res.end(data);
  });
});
server.listen(43921,'127.0.0.1',()=>process.stdout.write('ME55 prototype: http://127.0.0.1:43921\n'));
