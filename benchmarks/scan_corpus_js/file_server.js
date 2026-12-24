const http = require('http');
const url = require('url');
const fs = require('fs');
const path = require('path');

const PUBLIC = path.resolve(__dirname, 'public');

http.createServer((req, res) => {
  const { pathname, query } = url.parse(req.url, true);
  if (pathname === '/raw') {
    fs.readFile(query.file, (err, data) => res.end(data));  // expect: CWE-22
    return;
  }
  const target = path.normalize(path.join(PUBLIC, pathname));
  if (!target.startsWith(PUBLIC)) {
    res.statusCode = 403;
    return res.end();
  }
  fs.createReadStream(target).pipe(res);
}).listen(8000);
