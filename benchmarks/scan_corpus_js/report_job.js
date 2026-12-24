#!/usr/bin/env node
const { execSync } = require('child_process');

const month = process.argv[2];
const days = Number(process.argv[3] || 30);

execSync(`./scripts/report.sh --month ${month}`);  // expect: CWE-78
execSync(`./scripts/cleanup.sh --older-than ${days}`);
