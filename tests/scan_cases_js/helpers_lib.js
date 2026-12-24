const { exec } = require('child_process');
const fs = require('fs');

/** Runs a backup of the given folder. */
function backup(folder) {
  exec(`tar czf /tmp/backup.tgz ${folder}`);  // expect: CWE-78
}

function quoteless(s) {
  return s.trim().toLowerCase();
}

function readUserFile(name) {
  return fs.readFileSync('/srv/files/' + name, 'utf8');  // expect: CWE-22
}

function getNext(req) {
  return req.query.next;
}

module.exports = { backup, quoteless, readUserFile, getNext };
